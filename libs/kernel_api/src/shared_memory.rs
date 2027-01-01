use crate::error::{DriverErrorKind, KernelError, error};
use crate::status::PageMapError;
use kernel_sys::{allocate_shared_memory, revoke_device_memory};

#[derive(Debug)]
pub struct SharedMemory {
    id: u64,
    address: u64,
}

impl SharedMemory {
    pub fn allocate(bytes: usize, writable_prefix: usize) -> Result<Self, KernelError> {
        let (id, address) =
            unsafe { allocate_shared_memory(bytes, writable_prefix) }.map_err(|failure| {
                error(match failure {
                    PageMapError::TranslationFailed => DriverErrorKind::InvalidParameter,
                    _ => DriverErrorKind::InsufficientResources,
                })
            })?;
        Ok(Self { id, address })
    }

    pub const fn id(&self) -> u64 {
        self.id
    }

    pub const fn as_ptr(&self) -> *mut u8 {
        self.address as *mut u8
    }
}

impl Drop for SharedMemory {
    fn drop(&mut self) {
        unsafe { revoke_device_memory(self.id) };
    }
}
