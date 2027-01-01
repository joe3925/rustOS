#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
mod buffer;
#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
mod driver;
mod operation;

use crate::memory::Section;
use crate::{Error, Handle, check, timeout_ns};
use core::mem::size_of;
use core::ptr::null_mut;
use core::time::Duration;
use user_sys::{
    submit_descriptor, submit_io, sys_completion_poll, sys_completion_queue_create, sys_completion_wait,
    sys_completion_wait_one, sys_executor_domain_configure, sys_executor_domain_create, sys_io_buffer_register,
    sys_io_cancel, sys_io_enqueue_batch, sys_io_enqueue_many, sys_io_submit, try_submit_registers,
};
use user_types::executor::{
    EXECUTOR_UPDATE_WEIGHT, ExecutorDomainCreate, ExecutorDomainUpdate,
};
use user_types::io::{IO_BATCH_INDIRECT, MAX_QUEUE_CAPACITY, IoBatch, IoOp};
use user_types::object::ObjectRights;
use user_types::status::{IO_STATUS_BUFFER_TOO_SMALL, IO_STATUS_SUCCESS};

#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
pub use buffer::{BufferPool, IoBuffer};
#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
pub use driver::{Driver, Request, Submitter};
pub use operation::Operation;
pub use user_types::fs::{OpenFlags, OpenFlagsMask};
pub use user_types::io::{IoOpcode, RequestId, BufferAccess, IoCompletion};

#[derive(Debug)]
pub struct Registration {
    handle: Handle,
    len: usize,
    access: BufferAccess,
}

impl Registration {
    pub unsafe fn new(
        address: *mut u8,
        length: usize,
        access: BufferAccess,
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

    pub fn access(&self) -> BufferAccess {
        self.access
    }
}

#[derive(Debug)]
pub struct IoDomain {
    handle: Handle,
}

impl IoDomain {
    pub fn new(weight: u64) -> Result<Self, Error> {
        let config = ExecutorDomainCreate { weight };
        let handle = unsafe { Handle::from_result(sys_executor_domain_create(&config))? };
        Ok(Self { handle })
    }

    pub fn submit(&self, queue: &CompletionQueue, operation: Operation<'_>) -> Result<RequestId, Error> {
        check(unsafe { sys_io_submit(self.handle.as_raw(), queue.handle.as_raw(), operation.wire()) })
    }

    pub fn set_weight(&self, weight: u64) -> Result<(), Error> {
        let update = ExecutorDomainUpdate {
            fields: EXECUTOR_UPDATE_WEIGHT,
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

#[macro_export]
macro_rules! submit_strided {
    ($queue:expr, $records:expr, $record:path, $field:tt, $ids:expr $(,)?) => {{
        let queue: &$crate::io::CompletionQueue = &$queue;
        let records: &[_] = $records;
        let ids: &mut [$crate::io::RequestId] = $ids;
        let offset = if let ::core::option::Option::Some(record) = records.first() {
            let &$record { $field: ref field, .. } = record;
            let op: *const $crate::io::Operation<'_> = &raw const *field;
            op.addr() - ::core::ptr::from_ref(record).addr()
        } else {
            0
        };
        unsafe { queue.submit_strided(records, offset, ids) }
    }};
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
        check(unsafe { submit_io(self.handle.as_raw(), operation.wire(), None) })
    }

    pub fn submit_many(
        &self,
        operations: &[Operation<'_>],
        ids: &mut [RequestId],
    ) -> Result<usize, Error> {
        if let [operation] = operations {
            let id = self.submit(*operation)?;
            if let Some(out) = ids.first_mut() {
                *out = id;
            }
            return Ok(1);
        }
        unsafe { self.submit_strided(operations, 0, ids) }
    }

    pub unsafe fn submit_strided<T>(
        &self,
        records: &[T],
        offset: usize,
        ids: &mut [RequestId],
    ) -> Result<usize, Error> {
        let base = records.as_ptr().cast::<u8>().wrapping_add(offset);
        self.submit_batch(base, records.len(), size_of::<T>(), 0, ids)
    }

    pub fn submit_indirect(
        &self,
        operations: &[&Operation<'_>],
        ids: &mut [RequestId],
    ) -> Result<usize, Error> {
        self.submit_batch(
            operations.as_ptr().cast(), operations.len(), size_of::<&Operation<'_>>(),
            IO_BATCH_INDIRECT, ids,
        )
    }

    #[inline]
    fn submit_batch(
        &self,
        base: *const u8,
        count: usize,
        stride: usize,
        flags: u64,
        ids: &mut [RequestId],
    ) -> Result<usize, Error> {
        if count == 0 {
            return Ok(0);
        }
        let output = if ids.is_empty() {
            null_mut()
        } else if ids.len() < count {
            return Err(Error::BufferTooSmall(count));
        } else {
            ids.as_mut_ptr()
        };
        let queue = self.handle.as_raw();
        let accepted = check(if flags == 0 && stride == size_of::<IoOp>() {
            unsafe { sys_io_enqueue_many(queue, base.cast(), count, output) }
        } else {
            let batch = IoBatch {
                base: base as u64,
                count: count as u64,
                stride: stride as u64,
                flags,
                request_ids: output as u64,
            };
            unsafe { sys_io_enqueue_batch(queue, &batch) }
        })?;
        if accepted > count as u64 {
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
        batch: &mut [IoCompletion],
        timeout: Option<Duration>,
    ) -> Result<usize, Error> {
        let count = check(unsafe {
            if let [slot] = batch {
                sys_completion_wait_one(self.handle.as_raw(), slot, timeout_ns(timeout))
            } else if timeout == Some(Duration::ZERO) {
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
    pub token: u64,
    pub opcode: IoOpcode,
    pub result: u64,
    pub extra: u64,
    handle: Option<Handle>,
}

impl Completion {
    #[inline(always)]
    fn check_status(raw: &IoCompletion) -> Result<(), Error> {
        if raw.status != IO_STATUS_SUCCESS {
            return Err(Error::Io {
                status: raw.status,
                result: raw.result,
                extra: raw.extra,
            });
        }
        Ok(())
    }

    #[inline(always)]
    pub unsafe fn from_raw(raw: IoCompletion) -> Result<Self, Error> {
        Self::check_status(&raw)?;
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
            token: raw.token,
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

    #[inline(always)]
    pub fn execute(&mut self, op: Operation<'_>) -> Result<Completion, Error> {
        let queue = self.queue.handle.as_raw();
        unsafe { try_submit_registers(queue, op.wire(), false) }.map_or_else(
            #[inline(never)]
            move || {
                let raw = unsafe { submit_descriptor(queue, op.wire(), false) };
                check(raw.request_id)?;
                unsafe { Completion::from_raw(raw) }
            },
            |(opcode, raw)| {
                check(raw.request_id)?;
                Completion::check_status(&raw)?;
                Ok(Completion {
                    request_id: raw.request_id,
                    token: raw.token,
                    opcode,
                    result: raw.result,
                    extra: raw.extra,
                    handle: None,
                })
            },
        )
    }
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
        Some(unsafe { Registration::new(output.as_mut_ptr(), len, BufferAccess::ReadWrite)? })
    };
    let op = Operation::ioctl(device, code, input, buffer.as_ref().map(|b| (b, 0..len)))?;
    match queue.execute(op) {
        Ok(mut completion) if completion.result <= len as u64 => Ok((
            completion.result as usize,
            completion.take_handle().map(Section::from_handle),
        )),
        Ok(_) => Err(Error::InvalidData),
        Err(Error::Io {
            status: IO_STATUS_BUFFER_TOO_SMALL,
            result,
            ..
        }) => Err(Error::BufferTooSmall(result as usize)),
        Err(error) => Err(error),
    }
}
