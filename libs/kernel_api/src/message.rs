use crate::error::{DriverErrorKind, KernelError, error};
use kernel_sys::{kernel_mq_closed, kernel_mq_open, kernel_mq_release, kernel_mq_send};
use user_types::object::RawHandle;

#[derive(Debug)]
pub struct QueueTarget {
    target: *const (),
    owner_pid: u64,
}

unsafe impl Send for QueueTarget {}
unsafe impl Sync for QueueTarget {}

impl QueueTarget {
    pub fn open(handle: RawHandle, requestor_pid: u64) -> Result<Self, KernelError> {
        let target = unsafe { kernel_mq_open(handle, requestor_pid) }.map_err(error)?;
        Ok(Self {
            target,
            owner_pid: requestor_pid,
        })
    }

    pub fn owner_pid(&self) -> u64 {
        self.owner_pid
    }

    pub fn is_closed(&self) -> bool {
        unsafe { kernel_mq_closed(self.target) }
    }

    pub fn send(&self, kind: u32, data: &[u8]) -> Result<(), KernelError> {
        unsafe { kernel_mq_send(self.target, kind, data) }.map_err(error)
    }

    pub fn notify(&self, kind: u32) -> Result<(), KernelError> {
        match unsafe { kernel_mq_send(self.target, kind, &[]) } {
            Ok(()) | Err(DriverErrorKind::DeviceNotReady) => Ok(()),
            Err(kind) => Err(error(kind)),
        }
    }
}

impl Drop for QueueTarget {
    fn drop(&mut self) {
        unsafe { kernel_mq_release(self.target) }
    }
}
