use crate::{borrow, input_bytes, output, status};
use core::mem::MaybeUninit;
use user_api::io::{self, BufferAccess, IoDomain, Operation, Registration};
use user_api::process::{Child, ProcessExitStatus, exit_status};
use user_api::user_types::object::RawHandle;
use user_api::user_types::startup::ProcessLaunch;
use user_api::user_types::status::{
    IO_STATUS_BUFFER_TOO_SMALL, IO_STATUS_INVALID_HANDLE, IO_STATUS_INVALID_PARAMETER,
    IO_STATUS_SUCCESS,
};
use user_api::{Error, Handle};

#[repr(C)]
pub struct BlockingQueue {
    queue: MaybeUninit<io::BlockingQueue>,
    live: u64,
}

const _: () = {
    assert!(size_of::<BlockingQueue>() == 24);
    assert!(align_of::<BlockingQueue>() == 8);
};

unsafe fn queue_mut<'a>(queue: *mut BlockingQueue) -> Result<&'a mut io::BlockingQueue, Error> {
    if queue.is_null() || !queue.is_aligned() {
        return Err(Error::InvalidArgument);
    }
    let state = unsafe { &mut *queue };
    if state.live != 1 {
        return Err(Error::Closed);
    }
    Ok(unsafe { state.queue.assume_init_mut() })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn blocking_queue_create(weight: u64, queue: *mut BlockingQueue) -> u64 {
    unsafe {
        output(queue, || {
            let domain = IoDomain::new(weight)?;
            Ok(BlockingQueue {
                queue: MaybeUninit::new(io::BlockingQueue::new(&domain)?),
                live: 1,
            })
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn blocking_queue_close(queue: *mut BlockingQueue) -> u64 {
    if queue.is_null() || !queue.is_aligned() {
        return IO_STATUS_INVALID_PARAMETER;
    }
    let state = unsafe { &mut *queue };
    if state.live != 1 {
        return IO_STATUS_INVALID_HANDLE;
    }
    state.live = 0;
    unsafe { state.queue.assume_init_drop() };
    IO_STATUS_SUCCESS
}

#[unsafe(no_mangle)]
unsafe extern "C" fn process_launch(
    queue: *mut BlockingQueue,
    options: *const ProcessLaunch,
    process: *mut RawHandle,
) -> u64 {
    if options.is_null() || !options.is_aligned() {
        return IO_STATUS_INVALID_PARAMETER;
    }
    unsafe {
        output(process, || {
            let completed = queue_mut(queue)?.execute(Operation::launch(&*options))?;
            Ok(Child::from_completion(completed)?.into_handle().into_raw())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn process_wait(
    queue: *mut BlockingQueue,
    process: RawHandle,
    result: *mut ProcessExitStatus,
) -> u64 {
    unsafe {
        output(result, || {
            let completed =
                queue_mut(queue)?.execute(Operation::process_wait(borrow(&process)?))?;
            exit_status(&completed)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn timer_wait(queue: *mut BlockingQueue, nanoseconds: u64) -> u64 {
    unsafe { queue_mut(queue) }
        .and_then(|q| q.execute(Operation::timer_wait(nanoseconds)))
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn thread_wait(queue: *mut BlockingQueue, raw: RawHandle) -> u64 {
    unsafe { queue_mut(queue) }
        .and_then(|q| q.execute(Operation::thread_wait(borrow(&raw)?)))
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn ioctl(
    queue: *mut BlockingQueue,
    device: RawHandle,
    code: u32,
    input: *const u8,
    input_length: usize,
    buffer: *mut u8,
    capacity: usize,
    written: *mut usize,
    section: *mut RawHandle,
) -> u64 {
    if !section.is_null() && !section.is_aligned() {
        return IO_STATUS_INVALID_PARAMETER;
    }
    unsafe {
        output(written, || {
            let queue = queue_mut(queue)?;
            let input = input_bytes(input, input_length)?;
            let registration = if capacity == 0 {
                None
            } else {
                Some(Registration::new(
                    buffer,
                    capacity,
                    BufferAccess::ReadWrite,
                )?)
            };
            let op = Operation::ioctl(
                borrow(&device)?,
                code,
                input,
                registration.as_ref().map(|b| (b, 0..capacity)),
            )?;
            match queue.execute(op) {
                Ok(mut completed) if completed.result <= capacity as u64 => {
                    if !section.is_null() {
                        section.write(completed.take_handle().map_or(0, Handle::into_raw));
                    }
                    Ok(completed.result as usize)
                }
                Ok(_) => Err(Error::InvalidData),
                Err(Error::Io {
                    status: IO_STATUS_BUFFER_TOO_SMALL,
                    result,
                    ..
                }) => {
                    written.write(result as usize);
                    Err(Error::BufferTooSmall(result as usize))
                }
                Err(error) => Err(error),
            }
        })
    }
}
