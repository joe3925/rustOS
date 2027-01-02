use crate::io::{BlockingQueue, Completion, Operation};
use crate::message::MessageQueue;
use crate::{Error, Handle, check};
#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
use alloc::{string::String, vec::Vec};
use core::ffi::CStr;
use core::fmt::NumBuffer;
use core::marker::PhantomData;
use core::slice::from_raw_parts;
use core::str::from_utf8;
use user_sys::{sys_get_working_dir, sys_image_path, sys_process_exit, sys_process_id};
use user_types::io::{IoOpcode, PathDescriptor};
use user_types::object::{DIRECTORY_RIGHTS, ObjectTag};
pub use user_types::startup::{
    ExitReason, ImageIntegrity, ProcessExitStatus, ProcessStartup, STARTUP_INITIAL, STDERR, STDIN,
    STDOUT,
};
use user_types::startup::{MAX_STARTUP_BYTES, PROCESS_STARTUP_VERSION, ProcessLaunch};
use user_types::status::is_err;

pub struct Startup<'a> {
    pub flags: u64,
    pub page_size: u64,
    pub heap_base: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
    pub arguments: &'a [u8],
    pub environment: &'a [u8],
    pub system_queue: MessageQueue,
    pub bootstrap_queue: Option<Handle>,
    pub stdio: [Option<Handle>; 3],
}

unsafe fn startup_bytes<'a>(address: u64, length: u64) -> Result<&'a [u8], Error> {
    if address == 0 && length == 0 {
        return Ok(&[]);
    }
    let address = usize::try_from(address).map_err(|_| Error::InvalidData)?;
    let length = usize::try_from(length).map_err(|_| Error::InvalidData)?;
    if address == 0 || length == 0 || address.checked_add(length).is_none() {
        return Err(Error::InvalidData);
    }
    Ok(unsafe { from_raw_parts(address as *const u8, length) })
}

impl<'a> Startup<'a> {
    pub unsafe fn from_raw(pointer: *const ProcessStartup) -> Result<Self, Error> {
        if pointer.is_null()
            || !pointer.is_aligned()
            || unsafe { pointer.cast::<u64>().read() } != PROCESS_STARTUP_VERSION
        {
            return Err(Error::InvalidData);
        }
        let header = unsafe { pointer.read() };
        if !header.page_size.is_power_of_two()
            || (header.heap_base == 0) != (header.heap_reserve == 0)
            || header.heap_commit > header.heap_reserve
            || header.heap_base.checked_add(header.heap_reserve).is_none()
            || (header.heap_base | header.heap_reserve | header.heap_commit)
                & (header.page_size - 1)
                != 0
            || header
                .arguments_length
                .checked_add(header.environment_length)
                .is_none_or(|total| total > MAX_STARTUP_BYTES as u64)
            || header.system_queue == 0
        {
            return Err(Error::InvalidData);
        }
        let [stdin, stdout, stderr] = header.stdio;
        let handles = [
            header.system_queue,
            header.bootstrap_queue,
            stdin,
            stdout,
            stderr,
        ];
        for (index, &handle) in handles.iter().enumerate() {
            if is_err(handle) || (handle != 0 && handles[..index].contains(&handle)) {
                return Err(Error::InvalidData);
            }
        }
        let arguments = unsafe { startup_bytes(header.arguments, header.arguments_length)? };
        let environment = unsafe { startup_bytes(header.environment, header.environment_length)? };
        let optional = |handle| (handle != 0).then(|| unsafe { Handle::from_raw(handle) });
        let bootstrap_queue = optional(header.bootstrap_queue);
        let stdio = header.stdio.map(optional);
        let system_queue = unsafe {
            MessageQueue::from_layout(
                Handle::from_raw(header.system_queue),
                header.system_queue_layout,
            )?
        };
        Ok(Self {
            flags: header.flags,
            page_size: header.page_size,
            heap_base: header.heap_base,
            heap_reserve: header.heap_reserve,
            heap_commit: header.heap_commit,
            arguments,
            environment,
            system_queue,
            bootstrap_queue,
            stdio,
        })
    }
}

pub fn id() -> Result<u64, Error> {
    check(unsafe { sys_process_id() })
}

pub fn objects() -> Result<Handle, Error> {
    const PREFIX: &[u8] = br"\Process\";
    const SUFFIX: &[u8] = br"\Objects";
    const PID_DIGITS: usize = u64::MAX.ilog10() as usize + 1;
    let mut path = [0; PREFIX.len() + PID_DIGITS + SUFFIX.len()];
    let mut digits = NumBuffer::new();
    let mut len = 0;
    for part in [PREFIX, id()?.format_into(&mut digits).as_bytes(), SUFFIX] {
        path[len..len + part.len()].copy_from_slice(part);
        len += part.len();
    }
    let path = from_utf8(&path[..len]).map_err(|_| Error::InvalidData)?;
    Handle::open(path, ObjectTag::Directory, DIRECTORY_RIGHTS)
}

pub fn exit(code: u32) -> ! {
    let result = unsafe { sys_process_exit(code) };
    panic!("SYS_PROCESS_EXIT returned {result:#x}")
}

pub fn image_path_into(output: &mut [u8]) -> Result<&str, Error> {
    let length = check(unsafe { sys_image_path(output.as_mut_ptr(), output.len()) })?;
    let length = usize::try_from(length).map_err(|_| Error::Overflow)?;
    let path = output.get(..length).ok_or(Error::BufferTooSmall(length))?;
    from_utf8(path).map_err(|_| Error::InvalidData)
}

pub fn working_directory_into<'a>(
    process: Option<&Handle>,
    output: &'a mut [u8],
) -> Result<&'a str, Error> {
    let target = process.map_or(0, Handle::as_raw);
    let address = check(unsafe { sys_get_working_dir(target) })?;
    if address == 0 {
        return Err(Error::InvalidData);
    }
    let bytes = unsafe { CStr::from_ptr(address as *const _) }.to_bytes();
    let path = output
        .get_mut(..bytes.len())
        .ok_or(Error::BufferTooSmall(bytes.len()))?;
    path.copy_from_slice(bytes);
    from_utf8(path).map_err(|_| Error::InvalidData)
}

#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
fn owned_path(read: impl Fn(&mut [u8]) -> Result<&str, Error>) -> Result<String, Error> {
    let mut bytes = Vec::new();
    loop {
        let capacity = bytes.len();
        match read(&mut bytes) {
            Err(Error::BufferTooSmall(required)) if required > capacity => {
                bytes
                    .try_reserve_exact(required - capacity)
                    .map_err(|_| Error::Allocation)?;
                bytes.resize(required, 0);
            }
            Err(error) => return Err(error),
            Ok(path) => {
                let length = path.len();
                bytes.truncate(length);
                return String::from_utf8(bytes).map_err(|_| Error::InvalidData);
            }
        }
    }
}

#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
pub fn image_path() -> Result<String, Error> {
    owned_path(image_path_into)
}

#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
pub fn working_directory(process: Option<&Handle>) -> Result<String, Error> {
    owned_path(|output| working_directory_into(process, output))
}

pub(crate) fn path_descriptor(path: &str) -> Result<PathDescriptor, Error> {
    if path.is_empty() || path.len() > 4096 || path.contains('\0') {
        return Err(Error::InvalidArgument);
    }
    Ok(PathDescriptor {
        address: path.as_ptr() as u64,
        length: path.len() as u64,
    })
}

pub struct Launch<'a> {
    request: ProcessLaunch,
    integrity: Option<&'a ImageIntegrity>,
    borrowed: PhantomData<(&'a Handle, &'a [u8])>,
}

impl<'a> Launch<'a> {
    pub fn new(image: &'a str) -> Result<Self, Error> {
        Ok(Self {
            request: ProcessLaunch {
                image: path_descriptor(image)?,
                ..Default::default()
            },
            integrity: None,
            borrowed: PhantomData,
        })
    }

    pub fn with_context(context: &'a Handle) -> Self {
        Self {
            request: ProcessLaunch {
                security_context: context.as_raw(),
                ..Default::default()
            },
            integrity: None,
            borrowed: PhantomData,
        }
    }

    pub fn user(mut self, id: u64, groups: &'a [u64], deny_only: &'a [u64]) -> Result<Self, Error> {
        if id == 0 || groups.is_empty() {
            return Err(Error::InvalidArgument);
        }
        self.request.account_groups = groups.as_ptr() as u64;
        self.request.group_count = groups.len() as u64;
        self.request.deny_groups = deny_only.as_ptr() as u64;
        self.request.deny_count = deny_only.len() as u64;
        self.request.user_id = id;
        Ok(self)
    }

    pub fn image_integrity(mut self, integrity: &'a ImageIntegrity) -> Self {
        self.integrity = Some(integrity);
        self
    }

    pub fn arguments(mut self, bytes: &'a [u8]) -> Self {
        self.request.arguments = if bytes.is_empty() {
            0
        } else {
            bytes.as_ptr() as u64
        };
        self.request.arguments_length = bytes.len() as u64;
        self
    }

    pub fn environment(mut self, bytes: &'a [u8]) -> Self {
        self.request.environment = if bytes.is_empty() {
            0
        } else {
            bytes.as_ptr() as u64
        };
        self.request.environment_length = bytes.len() as u64;
        self
    }

    pub fn working_directory(mut self, path: &'a str) -> Result<Self, Error> {
        self.request.working_directory = path_descriptor(path)?;
        Ok(self)
    }

    pub fn stdio(mut self, handles: [Option<&'a Handle>; 3]) -> Self {
        self.request.stdio = handles.map(|handle| handle.map_or(0, Handle::as_raw));
        self
    }

    pub fn bootstrap_queue(mut self, queue: &'a MessageQueue) -> Self {
        self.request.bootstrap_queue = queue.handle().as_raw();
        self
    }

    pub fn operation(&self) -> Result<Operation<'_>, Error> {
        if self
            .request
            .arguments_length
            .checked_add(self.request.environment_length)
            .is_none_or(|total| total > MAX_STARTUP_BYTES as u64)
        {
            return Err(Error::InvalidArgument);
        }
        Ok(unsafe { Operation::launch_with_integrity(&self.request, self.integrity) })
    }

    pub fn spawn(&self, queue: &mut BlockingQueue) -> Result<Child, Error> {
        Child::from_completion(queue.execute(self.operation()?)?)
    }
}

#[derive(Debug)]
pub struct Child {
    handle: Handle,
    id: u64,
}

impl Child {
    pub fn from_completion(completion: Completion) -> Result<Self, Error> {
        if completion.opcode != IoOpcode::Launch || completion.extra == 0 {
            return Err(Error::InvalidData);
        }
        let id = completion.extra;
        let handle = completion.into_handle()?;
        Ok(Self { handle, id })
    }

    pub const fn handle(&self) -> &Handle {
        &self.handle
    }

    pub const fn id(&self) -> u64 {
        self.id
    }

    pub fn into_handle(self) -> Handle {
        self.handle
    }

    pub fn wait(&self, queue: &mut BlockingQueue) -> Result<ProcessExitStatus, Error> {
        exit_status(&queue.execute(Operation::process_wait(&self.handle))?)
    }
}

pub fn exit_status(completion: &Completion) -> Result<ProcessExitStatus, Error> {
    if completion.opcode != IoOpcode::ProcessWait {
        return Err(Error::InvalidData);
    }
    let reason = match completion.extra {
        value if value == ExitReason::Exited as u64 => ExitReason::Exited,
        value if value == ExitReason::Terminated as u64 => ExitReason::Terminated,
        value if value == ExitReason::Fault as u64 => ExitReason::Fault,
        _ => return Err(Error::InvalidData),
    };
    let code = u32::try_from(completion.result).map_err(|_| Error::InvalidData)?;
    Ok(ProcessExitStatus { code, reason })
}
