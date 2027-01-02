use core::mem::size_of;
use core::ptr::copy_nonoverlapping;
use user_types::object::{DIRECTORY_RIGHTS, ObjectRights, ObjectTag};

#[derive(Debug, Clone, Copy)]
pub struct ObjectQueryContext {
    pub caller_pid: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectQueryError {
    UnsupportedClass,
    InvalidObject,
    ResultTooLarge,
}

pub const MAX_OBJECT_QUERY_SIZE: usize = 128;

pub unsafe trait ObjectQueryInfo: Copy {}

pub struct ObjectQueryBuffer {
    bytes: [u8; MAX_OBJECT_QUERY_SIZE],
    len: usize,
}

impl ObjectQueryBuffer {
    pub const fn new() -> Self {
        Self {
            bytes: [0; MAX_OBJECT_QUERY_SIZE],
            len: 0,
        }
    }

    pub fn write<T: ObjectQueryInfo>(&mut self, value: &T) -> Result<(), ObjectQueryError> {
        let len = size_of::<T>();
        if len > self.bytes.len() {
            return Err(ObjectQueryError::ResultTooLarge);
        }
        unsafe {
            copy_nonoverlapping(
                (value as *const T).cast::<u8>(),
                self.bytes.as_mut_ptr(),
                len,
            );
        }
        self.len = len;
        Ok(())
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

pub trait ObjectBehavior: Send + Sync {
    fn class(&self) -> ObjectTag;
    fn supported_rights(&self) -> ObjectRights {
        let observe = ObjectRights::OBSERVE;
        let submit = ObjectRights::SUBMIT;
        let consume = ObjectRights::CONSUME;
        let wait = ObjectRights::WAIT;
        let configure = ObjectRights::CONFIGURE;
        let destroy = ObjectRights::DESTROY;
        match self.class() {
            ObjectTag::Program => observe | wait | destroy,
            ObjectTag::Thread => observe | wait | configure | destroy,
            ObjectTag::Queue => observe | submit | consume | configure | ObjectRights::TRANSFER | destroy,
            ObjectTag::MemorySection => ObjectRights::MAP | ObjectRights::TRANSFER,
            ObjectTag::MappingTarget => ObjectRights::MAP | ObjectRights::TRANSFER,
            ObjectTag::CompletionQueue | ObjectTag::Generic => {
                observe | submit | consume | wait | configure | destroy
            }
            ObjectTag::File => observe | submit | wait | configure | destroy,
            ObjectTag::Module => observe | destroy,
            ObjectTag::IoBufferBacking => observe | submit | destroy,
            ObjectTag::ExecutorDomain => observe | submit | configure | destroy,
            ObjectTag::Symlink => destroy,
            ObjectTag::Directory => DIRECTORY_RIGHTS,
            ObjectTag::SecurityContext => observe | ObjectRights::LAUNCH,
            ObjectTag::Device => ObjectRights::empty(),
        }
    }

    fn query(
        &self,
        _context: ObjectQueryContext,
        _information_class: u32,
        _output: &mut ObjectQueryBuffer,
    ) -> Result<(), ObjectQueryError> {
        Err(ObjectQueryError::UnsupportedClass)
    }
}
