use crate::io::{BlockingQueue, Completion, Operation, Registration};
use crate::memory::Section;
use crate::{Error, Handle};
use core::str::{SplitTerminator, from_utf8};
use user_types::fs::FILE_DIRECTORY;
pub use user_types::fs::{OpenFlags, OpenFlagsMask};
use user_types::io::UserBufferAccess;
use user_types::status::IO_STATUS_BUFFER_TOO_SMALL;

#[derive(Debug)]
pub struct File {
    handle: Handle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Metadata {
    pub size: u64,
    pub attributes: u32,
    pub is_dir: bool,
}

impl File {
    pub fn open(
        queue: &mut BlockingQueue,
        path: &str,
        flags: impl Into<OpenFlagsMask>,
    ) -> Result<Self, Error> {
        let handle = queue
            .execute(Operation::open(path, flags)?)?
            .into_handle()?;
        Ok(Self { handle })
    }

    pub fn from_handle(handle: Handle) -> Self {
        Self { handle }
    }

    pub const fn handle(&self) -> &Handle {
        &self.handle
    }

    pub fn into_handle(self) -> Handle {
        self.handle
    }

    pub fn metadata(&self, queue: &mut BlockingQueue) -> Result<Metadata, Error> {
        let completion = queue.execute(Operation::metadata(&self.handle))?;
        Ok(Metadata {
            size: completion.result,
            attributes: completion.extra as u32,
            is_dir: completion.extra & FILE_DIRECTORY != 0,
        })
    }

    pub fn read(&self, queue: &mut BlockingQueue, output: &mut [u8]) -> Result<usize, Error> {
        self.read_into(queue, output, None)
    }

    pub fn read_at(
        &self,
        queue: &mut BlockingQueue,
        output: &mut [u8],
        offset: u64,
    ) -> Result<usize, Error> {
        self.read_into(queue, output, Some(offset))
    }

    fn read_into(
        &self,
        queue: &mut BlockingQueue,
        output: &mut [u8],
        offset: Option<u64>,
    ) -> Result<usize, Error> {
        let len = output.len();
        if len == 0 {
            return Ok(0);
        }
        let buffer =
            unsafe { Registration::new(output.as_mut_ptr(), len, UserBufferAccess::ReadWrite)? };
        let op = Operation::read(&self.handle, &buffer, 0..len, offset)?;
        Ok(transfer(queue, op, len)?.result as usize)
    }

    pub fn write(&self, queue: &mut BlockingQueue, input: &[u8]) -> Result<usize, Error> {
        self.write_from(queue, input, None, false)
    }

    pub fn write_at(
        &self,
        queue: &mut BlockingQueue,
        input: &[u8],
        offset: u64,
    ) -> Result<usize, Error> {
        self.write_from(queue, input, Some(offset), false)
    }

    pub fn append(&self, queue: &mut BlockingQueue, input: &[u8]) -> Result<usize, Error> {
        self.write_from(queue, input, None, true)
    }

    fn write_from(
        &self,
        queue: &mut BlockingQueue,
        input: &[u8],
        offset: Option<u64>,
        append: bool,
    ) -> Result<usize, Error> {
        let len = input.len();
        if len == 0 {
            return Ok(0);
        }
        let buffer =
            unsafe { Registration::new(input.as_ptr().cast_mut(), len, UserBufferAccess::Read)? };
        let op = if append {
            Operation::append(&self.handle, &buffer, 0..len)?
        } else {
            Operation::write(&self.handle, &buffer, 0..len, offset)?
        };
        Ok(transfer(queue, op, len)?.result as usize)
    }
}

fn transfer(queue: &mut BlockingQueue, op: Operation<'_>, len: usize) -> Result<Completion, Error> {
    match queue.execute(op) {
        Err(Error::Io {
            status: IO_STATUS_BUFFER_TOO_SMALL,
            result,
            ..
        }) => Err(Error::BufferTooSmall(result as usize)),
        Ok(completion) if completion.result > len as u64 => Err(Error::InvalidData),
        result => result,
    }
}

pub fn list_dir<'a>(
    queue: &mut BlockingQueue,
    path: &str,
    output: &'a mut [u8],
) -> Result<SplitTerminator<'a, char>, Error> {
    let len = output.len();
    let completion = {
        let buffer = if len == 0 {
            None
        } else {
            Some(unsafe {
                Registration::new(output.as_mut_ptr(), len, UserBufferAccess::ReadWrite)?
            })
        };
        let op = Operation::list_dir(path, buffer.as_ref().map(|b| (b, 0..len)))?;
        transfer(queue, op, len)?
    };
    let names = from_utf8(&output[..completion.result as usize]).map_err(|_| Error::InvalidData)?;
    let entries = names.split_terminator('\0');
    if !names.is_empty() && !names.ends_with('\0')
        || entries.clone().count() as u64 != completion.extra
    {
        return Err(Error::InvalidData);
    }
    Ok(entries)
}

pub fn ioctl(
    queue: &mut BlockingQueue,
    device: &Handle,
    code: u32,
    input: &[u8],
    output: &mut [u8],
) -> Result<(usize, Option<Section>), Error> {
    let len = output.len();
    let buffer = if len == 0 {
        None
    } else {
        Some(unsafe { Registration::new(output.as_mut_ptr(), len, UserBufferAccess::ReadWrite)? })
    };
    let op = Operation::ioctl(device, code, input, buffer.as_ref().map(|b| (b, 0..len)))?;
    let mut completion = transfer(queue, op, len)?;
    Ok((
        completion.result as usize,
        completion.take_handle().map(Section::from_handle),
    ))
}
