#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
mod buffer;
#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
mod driver;
mod operation;

use crate::thread::yield_now;
use crate::{Error, Handle, check, timeout_ns};
use core::slice;
use core::time::Duration;
use user_sys::{
    sys_completion_poll, sys_completion_queue_create, sys_completion_wait,
    sys_executor_domain_configure, sys_executor_domain_create, sys_io_buffer_register,
    sys_io_cancel, sys_io_enqueue, sys_io_enqueue_many,
};
use user_types::executor::{
    USER_EXECUTOR_UPDATE_WEIGHT, UserExecutorDomainCreate, UserExecutorDomainUpdate,
};
use user_types::io::{MAX_QUEUE_CAPACITY, UserIoOp};
use user_types::object::ObjectRights;
use user_types::status::IO_STATUS_SUCCESS;

#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
pub use buffer::{BufferPool, IoBuffer};
#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
pub use driver::{Driver, Request, Submitter};
pub use operation::{Operation, SeekFrom};
pub use user_types::io::{IoOpcode, RequestId, UserBufferAccess, UserIoCompletion};

#[derive(Debug)]
pub struct Registration {
    handle: Handle,
    len: usize,
    access: UserBufferAccess,
}

impl Registration {
    pub unsafe fn new(
        address: *mut u8,
        length: usize,
        access: UserBufferAccess,
    ) -> Result<Self, Error> {
        if address.is_null() || length == 0 {
            return Err(Error::InvalidArgument);
        }
        let handle = unsafe {
            Handle::from_result(sys_io_buffer_register(
                address as u64,
                length,
                access as u32,
            ))?
        };
        Ok(Self {
            handle,
            len: length,
            access,
        })
    }

    pub fn as_raw(&self) -> u64 {
        self.handle.as_raw()
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn access(&self) -> UserBufferAccess {
        self.access
    }
}

#[derive(Debug)]
pub struct IoDomain {
    handle: Handle,
}

impl IoDomain {
    pub fn new(weight: u64) -> Result<Self, Error> {
        let config = UserExecutorDomainCreate { weight };
        let handle = unsafe { Handle::from_result(sys_executor_domain_create(&config))? };
        Ok(Self { handle })
    }

    pub fn set_weight(&self, weight: u64) -> Result<(), Error> {
        let update = UserExecutorDomainUpdate {
            fields: USER_EXECUTOR_UPDATE_WEIGHT,
            weight,
        };
        check(unsafe { sys_executor_domain_configure(self.handle.as_raw(), &update) })?;
        Ok(())
    }

    pub fn handle(&self) -> &Handle {
        &self.handle
    }
}

#[derive(Debug)]
pub struct CompletionQueue {
    handle: Handle,
    _domain: Handle,
}

impl CompletionQueue {
    pub fn new(domain: &IoDomain, requests: usize, completions: usize) -> Result<Self, Error> {
        if !(1..=MAX_QUEUE_CAPACITY).contains(&requests)
            || !(1..=MAX_QUEUE_CAPACITY).contains(&completions)
        {
            return Err(Error::InvalidArgument);
        }
        let retained = domain.handle.duplicate(ObjectRights::SUBMIT)?;
        let handle = unsafe {
            Handle::from_result(sys_completion_queue_create(
                retained.as_raw(),
                requests,
                completions,
                0,
            ))?
        };
        Ok(Self {
            handle,
            _domain: retained,
        })
    }

    pub fn submit(&self, operation: Operation<'_>) -> Result<RequestId, Error> {
        check(unsafe { sys_io_enqueue(self.handle.as_raw(), operation.wire()) })
    }

    pub fn submit_many(
        &self,
        operations: &[Operation<'_>],
        ids: &mut [RequestId],
    ) -> Result<usize, Error> {
        if ids.len() < operations.len() {
            return Err(Error::BufferTooSmall(operations.len()));
        }
        let accepted = check(unsafe {
            sys_io_enqueue_many(
                self.handle.as_raw(),
                operations.as_ptr().cast::<UserIoOp>(),
                operations.len(),
                ids.as_mut_ptr(),
            )
        })?;
        if accepted > operations.len() as u64 {
            return Err(Error::InvalidData);
        }
        Ok(accepted as usize)
    }

    pub fn cancel(&self, id: RequestId) -> Result<(), Error> {
        check(unsafe { sys_io_cancel(self.handle.as_raw(), id) })?;
        Ok(())
    }

    pub fn wait(
        &self,
        batch: &mut [UserIoCompletion],
        timeout: Option<Duration>,
    ) -> Result<usize, Error> {
        let count = check(unsafe {
            if timeout == Some(Duration::ZERO) {
                sys_completion_poll(self.handle.as_raw(), batch.as_mut_ptr(), batch.len())
            } else {
                sys_completion_wait(
                    self.handle.as_raw(),
                    batch.as_mut_ptr(),
                    batch.len(),
                    timeout_ns(timeout),
                )
            }
        })?;
        if count > batch.len() as u64 {
            return Err(Error::InvalidData);
        }
        Ok(count as usize)
    }
}

#[derive(Debug)]
pub struct Completion {
    pub request_id: RequestId,
    pub user_token: u64,
    pub opcode: IoOpcode,
    pub result: u64,
    pub extra: u64,
    handle: Option<Handle>,
}

impl Completion {
    pub unsafe fn from_raw(raw: UserIoCompletion) -> Result<Self, Error> {
        if raw.status != IO_STATUS_SUCCESS {
            return Err(Error::Io {
                status: raw.status,
                result: raw.result,
                extra: raw.extra,
            });
        }
        let opcode = IoOpcode::from_raw(raw.opcode).ok_or(Error::InvalidData)?;
        let handle = match opcode {
            IoOpcode::FileOpen | IoOpcode::ModuleLoad | IoOpcode::Launch => {
                Some(unsafe { Handle::from_result(raw.result)? })
            }
            IoOpcode::Ioctl if raw.extra != 0 => Some(unsafe { Handle::from_result(raw.extra)? }),
            _ => None,
        };
        Ok(Self {
            request_id: raw.request_id,
            user_token: raw.user_token,
            opcode,
            result: raw.result,
            extra: raw.extra,
            handle,
        })
    }

    pub fn into_handle(self) -> Result<Handle, Error> {
        self.handle.ok_or(Error::InvalidData)
    }

    pub fn take_handle(&mut self) -> Option<Handle> {
        self.handle.take()
    }
}

#[derive(Debug)]
pub struct BlockingQueue {
    queue: CompletionQueue,
}

impl BlockingQueue {
    pub fn new(domain: &IoDomain) -> Result<Self, Error> {
        Ok(Self {
            queue: CompletionQueue::new(domain, 1, 1)?,
        })
    }

    pub fn execute(&mut self, op: Operation<'_>) -> Result<Completion, Error> {
        let mut raw = UserIoCompletion::default();
        let id = self.queue.submit(op)?;
        loop {
            match self.queue.wait(slice::from_mut(&mut raw), None) {
                Ok(1) if raw.request_id == id => return unsafe { Completion::from_raw(raw) },
                Ok(_) => continue,
                Err(_) => {
                    let _ = self.queue.cancel(id);
                    let _ = yield_now();
                }
            }
        }
    }
}
