use super::Registration;
use crate::message::Message;
use crate::{Error, Handle};
use core::marker::PhantomData;
use core::mem::size_of;
use core::ops::Range;
use core::ptr::from_ref;
use user_types::fs::OpenFlagsMask;
use user_types::io::{IoOpcode, MAX_IOCTL_INPUT, BufferAccess, IoOp, PathDescriptor};
use user_types::startup::{ImageIntegrity, ProcessLaunch};

#[repr(transparent)]
#[derive(Debug, Clone, Copy)]
pub struct Operation<'a> {
    op: IoOp,
    borrow: PhantomData<&'a Registration>,
}

impl<'a> Operation<'a> {
    pub unsafe fn from_raw(op: IoOp) -> Self {
        Self {
            op,
            borrow: PhantomData,
        }
    }

    pub fn wire(&self) -> &IoOp {
        &self.op
    }

    #[must_use]
    pub fn with_token(mut self, token: u64) -> Self {
        self.op.token = token;
        self
    }

    fn new(opcode: IoOpcode) -> Self {
        Self {
            op: IoOp {
                opcode: opcode as u32,
                ..IoOp::default()
            },
            borrow: PhantomData,
        }
    }

    fn target(opcode: IoOpcode, handle: &'a Handle) -> Self {
        let mut request = Self::new(opcode);
        request.op.target_handle = handle.as_raw();
        request
    }

    fn path(opcode: IoOpcode, path: &'a str) -> Result<Self, Error> {
        if path.is_empty() || path.as_bytes().contains(&0) {
            return Err(Error::InvalidArgument);
        }
        let mut request = Self::new(opcode);
        request.op.buffer = path.as_ptr() as u64;
        request.op.length = path.len() as u64;
        Ok(request)
    }

    fn check_range(
        buffer: &Registration,
        range: &Range<usize>,
        writable: bool,
    ) -> Result<(), Error> {
        if range.start > range.end
            || range.end > buffer.len()
            || writable && buffer.access() != BufferAccess::ReadWrite
        {
            return Err(Error::InvalidArgument);
        }
        Ok(())
    }

    #[inline(always)]
    fn transfer(
        opcode: IoOpcode,
        file: &'a Handle,
        buffer: &'a Registration,
        range: Range<usize>,
        offset: u64,
    ) -> Result<Self, Error> {
        Self::check_range(buffer, &range, opcode == IoOpcode::FileRead)?;
        let mut request = Self::target(opcode, file);
        request.op.buffer = buffer.as_raw();
        request.op.extra0 = range.start as u64;
        request.op.length = range.len() as u64;
        offset.checked_add(request.op.length).ok_or(Error::Overflow)?;
        request.op.offset = offset;
        Ok(request)
    }

    pub fn open(path: &'a str, flags: impl Into<OpenFlagsMask>) -> Result<Self, Error> {
        let flags = flags.into();
        flags.validate().map_err(|_| Error::InvalidArgument)?;
        let mut request = Self::path(IoOpcode::FileOpen, path)?;
        request.op.flags = flags.0;
        Ok(request)
    }

    #[inline]
    pub fn read(
        file: &'a Handle,
        buffer: &'a Registration,
        range: Range<usize>,
        offset: u64,
    ) -> Result<Self, Error> {
        Self::transfer(IoOpcode::FileRead, file, buffer, range, offset)
    }

    #[inline]
    pub fn write(
        file: &'a Handle,
        buffer: &'a Registration,
        range: Range<usize>,
        offset: u64,
    ) -> Result<Self, Error> {
        Self::transfer(IoOpcode::FileWrite, file, buffer, range, offset)
    }

    pub fn append(
        file: &'a Handle,
        buffer: &'a Registration,
        range: Range<usize>,
    ) -> Result<Self, Error> {
        Self::transfer(IoOpcode::FileAppend, file, buffer, range, 0)
    }

    pub fn delete(file: &'a Handle) -> Self {
        Self::target(IoOpcode::FileDelete, file)
    }

    pub fn delete_path(path: &'a str) -> Result<Self, Error> {
        Self::path(IoOpcode::FileDelete, path)
    }

    pub fn list_dir(
        path: &'a str,
        output: Option<(&'a Registration, Range<usize>)>,
    ) -> Result<Self, Error> {
        let mut request = Self::path(IoOpcode::ListDir, path)?;
        if let Some((buffer, range)) = output {
            Self::check_range(buffer, &range, true)?;
            request.op.target_handle = buffer.as_raw();
            request.op.extra0 = range.start as u64;
            request.op.extra1 = range.len() as u64;
        }
        Ok(request)
    }

    pub fn create_dir(path: &'a str) -> Result<Self, Error> {
        Self::path(IoOpcode::CreateDir, path)
    }

    pub fn remove_dir(path: &'a str) -> Result<Self, Error> {
        Self::path(IoOpcode::RemoveDir, path)
    }

    pub fn change_directory(path: &'a str) -> Result<Self, Error> {
        Self::path(IoOpcode::ChangeDirectory, path)
    }

    pub fn rename(file: &'a Handle, path: &'a str) -> Result<Self, Error> {
        let mut request = Self::path(IoOpcode::FileRename, path)?;
        request.op.target_handle = file.as_raw();
        Ok(request)
    }

    pub fn flush(file: &'a Handle) -> Self {
        Self::target(IoOpcode::FileFlush, file)
    }

    pub fn metadata(file: &'a Handle) -> Self {
        Self::target(IoOpcode::FileMetadata, file)
    }

    pub fn set_len(file: &'a Handle, length: u64) -> Self {
        let mut request = Self::target(IoOpcode::FileSetLen, file);
        request.op.length = length;
        request
    }

    pub fn zero_range(file: &'a Handle, offset: u64, length: u64) -> Result<Self, Error> {
        offset.checked_add(length).ok_or(Error::Overflow)?;
        let mut request = Self::target(IoOpcode::FileZeroRange, file);
        request.op.offset = offset;
        request.op.length = length;
        Ok(request)
    }

    pub fn mq_wait(queue: &'a Handle, observed: u64) -> Self {
        let mut request = Self::target(IoOpcode::MqWait, queue);
        request.op.offset = observed;
        request
    }

    pub fn message_send(queue: &'a Handle, message: &'a Message<'a>, await_receipt: bool) -> Self {
        let opcode = if await_receipt {
            IoOpcode::MessageSendAwait
        } else {
            IoOpcode::MessageSend
        };
        let mut request = Self::target(opcode, queue);
        request.op.buffer = from_ref(message.as_wire()) as u64;
        request
    }

    pub unsafe fn destroy(handle: &'a Handle) -> Self {
        Self::target(IoOpcode::ObjectDestroy, handle)
    }

    pub unsafe fn module_load(
        path: &'a str,
        directories: &'a [PathDescriptor],
    ) -> Result<Self, Error> {
        let mut request = Self::path(IoOpcode::ModuleLoad, path)?;
        if !directories.is_empty() {
            request.op.extra0 = directories.as_ptr() as u64;
            request.op.extra1 = directories.len() as u64;
        }
        Ok(request)
    }

    pub unsafe fn launch(launch: &'a ProcessLaunch) -> Self {
        unsafe { Self::launch_with_integrity(launch, None) }
    }

    pub unsafe fn launch_with_integrity(
        launch: &'a ProcessLaunch,
        integrity: Option<&'a ImageIntegrity>,
    ) -> Self {
        let mut request = Self::new(IoOpcode::Launch);
        request.op.buffer = from_ref(launch) as u64;
        request.op.length = size_of::<ProcessLaunch>() as u64;
        request.op.extra0 = integrity.map_or(0, |value| from_ref(value) as u64);
        request
    }

    pub fn thread_wait(thread: &'a Handle) -> Self {
        Self::target(IoOpcode::ThreadWait, thread)
    }

    pub fn process_wait(process: &'a Handle) -> Self {
        Self::target(IoOpcode::ProcessWait, process)
    }

    pub fn debug_nop() -> Self {
        Self::new(IoOpcode::DebugNop)
    }

    pub fn timer_wait(timeout_ns: u64) -> Self {
        let mut request = Self::new(IoOpcode::TimerWait);
        request.op.offset = timeout_ns;
        request
    }

    pub fn ioctl(
        device: &'a Handle,
        code: u32,
        input: &'a [u8],
        output: Option<(&'a Registration, Range<usize>)>,
    ) -> Result<Self, Error> {
        if input.len() as u64 > MAX_IOCTL_INPUT {
            return Err(Error::InvalidArgument);
        }
        let mut request = Self::target(IoOpcode::Ioctl, device);
        request.op.flags = code;
        if !input.is_empty() {
            request.op.offset = input.as_ptr() as u64;
            request.op.extra1 = input.len() as u64;
        }
        if let Some((buffer, range)) = output {
            Self::check_range(buffer, &range, true)?;
            request.op.buffer = buffer.as_raw();
            request.op.extra0 = range.start as u64;
            request.op.length = range.len() as u64;
        }
        Ok(request)
    }
}
