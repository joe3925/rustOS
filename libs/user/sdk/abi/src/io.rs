use crate::{borrow, input_bytes, output, status, text};
use core::ffi::c_char;
use core::mem::{ManuallyDrop, MaybeUninit};
use user_api::fs::{File, OpenFlagsMask};
use user_api::io::{
    BlockingQueue, Completion, IoDomain, Operation, Registration, SeekFrom, UserBufferAccess,
};
use user_api::process::{Child, ProcessExitStatus, exit_status};
use user_api::user_types::fs::{SEEK_CURRENT, SEEK_END, SEEK_START};
use user_api::user_types::object::UserHandle;
use user_api::user_types::startup::ProcessLaunch;
use user_api::user_types::status::{
    IO_STATUS_BUFFER_TOO_SMALL, IO_STATUS_INVALID_HANDLE, IO_STATUS_INVALID_PARAMETER,
    IO_STATUS_SUCCESS, is_err,
};
use user_api::{Error, Handle};

#[repr(C)]
pub struct UserBlockingQueue {
    queue: MaybeUninit<BlockingQueue>,
    live: u64,
}

const _: () = {
    assert!(size_of::<UserBlockingQueue>() == 24);
    assert!(align_of::<UserBlockingQueue>() == 8);
};

#[repr(C)]
pub struct UserFileMetadata {
    size: u64,
    attributes: u32,
    is_directory: u32,
}

unsafe fn queue_mut<'a>(queue: *mut UserBlockingQueue) -> Result<&'a mut BlockingQueue, Error> {
    if queue.is_null() || !queue.is_aligned() {
        return Err(Error::InvalidArgument);
    }
    let state = unsafe { &mut *queue };
    if state.live != 1 {
        return Err(Error::Closed);
    }
    Ok(unsafe { state.queue.assume_init_mut() })
}

unsafe fn file(raw: UserHandle) -> Result<ManuallyDrop<File>, Error> {
    if raw == 0 || is_err(raw) {
        return Err(Error::InvalidArgument);
    }
    Ok(ManuallyDrop::new(File::from_handle(unsafe {
        Handle::from_raw(raw)
    })))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_blocking_queue_create(weight: u64, queue: *mut UserBlockingQueue) -> u64 {
    unsafe {
        output(queue, || {
            let domain = IoDomain::new(weight)?;
            Ok(UserBlockingQueue {
                queue: MaybeUninit::new(BlockingQueue::new(&domain)?),
                live: 1,
            })
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_blocking_queue_close(queue: *mut UserBlockingQueue) -> u64 {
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
unsafe extern "C" fn user_process_launch(
    queue: *mut UserBlockingQueue,
    options: *const ProcessLaunch,
    process: *mut UserHandle,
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
unsafe extern "C" fn user_process_wait(
    queue: *mut UserBlockingQueue,
    process: UserHandle,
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
unsafe extern "C" fn user_timer_wait(queue: *mut UserBlockingQueue, nanoseconds: u64) -> u64 {
    unsafe { queue_mut(queue) }
        .and_then(|q| q.execute(Operation::timer_wait(nanoseconds)))
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_open(
    queue: *mut UserBlockingQueue,
    path: *const c_char,
    length: usize,
    flags: u32,
    opened: *mut UserHandle,
) -> u64 {
    unsafe {
        output(opened, || {
            let file = File::open(
                queue_mut(queue)?,
                text(path, length)?,
                OpenFlagsMask::from_bits(flags),
            )?;
            Ok(file.into_handle().into_raw())
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_metadata(
    queue: *mut UserBlockingQueue,
    raw: UserHandle,
    metadata: *mut UserFileMetadata,
) -> u64 {
    unsafe {
        output(metadata, || {
            let info = file(raw)?.metadata(queue_mut(queue)?)?;
            Ok(UserFileMetadata {
                size: info.size,
                attributes: info.attributes,
                is_directory: u32::from(info.is_dir),
            })
        })
    }
}

unsafe fn read(
    queue: *mut UserBlockingQueue,
    raw: UserHandle,
    buffer: *mut u8,
    length: usize,
    position: *mut u64,
    transferred: *mut usize,
) -> u64 {
    if position.is_null() || !position.is_aligned() || position == transferred.cast() {
        return IO_STATUS_INVALID_PARAMETER;
    }
    unsafe {
        output(transferred, || {
            let queue = queue_mut(queue)?;
            let file = borrow(&raw)?;
            if length == 0 {
                return Ok(0);
            }
            let offset = position.read();
            let registration = Registration::new(buffer, length, UserBufferAccess::ReadWrite)?;
            let result = queue.execute(Operation::read(file, &registration, 0..length, offset)?);
            let count = match &result {
                Ok(completion) => completion.result,
                Err(Error::Io { result, .. }) => *result,
                Err(error) => return Err(*error),
            };
            if count > length as u64 {
                return Err(Error::InvalidData);
            }
            position.write(offset + count);
            if result.is_err() {
                transferred.write(count as usize);
            }
            result.map(|_| count as usize)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_cursor_read(
    queue: *mut UserBlockingQueue,
    raw: UserHandle,
    position: *mut u64,
    buffer: *mut u8,
    length: usize,
    transferred: *mut usize,
) -> u64 {
    unsafe { read(queue, raw, buffer, length, position, transferred) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_read_at(
    queue: *mut UserBlockingQueue,
    raw: UserHandle,
    buffer: *mut u8,
    length: usize,
    offset: u64,
    transferred: *mut usize,
) -> u64 {
    let mut position = offset;
    unsafe { read(queue, raw, buffer, length, &mut position, transferred) }
}

unsafe fn write_cursor(
    queue: *mut UserBlockingQueue,
    raw: UserHandle,
    position: *mut u64,
    buffer: *const u8,
    length: usize,
    transferred: *mut usize,
    append: bool,
) -> u64 {
    if position.is_null() || !position.is_aligned() || position == transferred.cast() {
        return IO_STATUS_INVALID_PARAMETER;
    }
    unsafe {
        output(transferred, || {
            let queue = queue_mut(queue)?;
            let mut file = file(raw)?;
            let input = input_bytes(buffer, length)?;
            file.seek(queue, SeekFrom::Start(position.read()))?;
            let result = if append {
                file.append(queue, input)
            } else {
                file.write(queue, input)
            };
            position.write(file.position());
            if let Err(Error::Io { result: count, .. }) = result {
                if count > length as u64 {
                    return Err(Error::InvalidData);
                }
                transferred.write(count as usize);
            }
            result
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_cursor_write(
    queue: *mut UserBlockingQueue,
    raw: UserHandle,
    position: *mut u64,
    buffer: *const u8,
    length: usize,
    transferred: *mut usize,
) -> u64 {
    unsafe { write_cursor(queue, raw, position, buffer, length, transferred, false) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_cursor_append(
    queue: *mut UserBlockingQueue,
    raw: UserHandle,
    position: *mut u64,
    buffer: *const u8,
    length: usize,
    transferred: *mut usize,
) -> u64 {
    unsafe { write_cursor(queue, raw, position, buffer, length, transferred, true) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_write_at(
    queue: *mut UserBlockingQueue,
    raw: UserHandle,
    buffer: *const u8,
    length: usize,
    offset: u64,
    transferred: *mut usize,
) -> u64 {
    let mut position = offset;
    unsafe { write_cursor(queue, raw, &mut position, buffer, length, transferred, false) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_append(
    queue: *mut UserBlockingQueue,
    raw: UserHandle,
    buffer: *const u8,
    length: usize,
    transferred: *mut usize,
) -> u64 {
    let mut position = 0;
    unsafe { write_cursor(queue, raw, &mut position, buffer, length, transferred, true) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_flush(queue: *mut UserBlockingQueue, raw: UserHandle) -> u64 {
    unsafe { queue_mut(queue) }
        .and_then(|q| q.execute(Operation::flush(borrow(&raw)?)))
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_set_len(
    queue: *mut UserBlockingQueue,
    raw: UserHandle,
    length: u64,
) -> u64 {
    unsafe { queue_mut(queue) }
        .and_then(|q| q.execute(Operation::set_len(borrow(&raw)?, length)))
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_delete(queue: *mut UserBlockingQueue, raw: UserHandle) -> u64 {
    unsafe { queue_mut(queue) }
        .and_then(|q| q.execute(Operation::delete(borrow(&raw)?)))
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_thread_wait(queue: *mut UserBlockingQueue, raw: UserHandle) -> u64 {
    unsafe { queue_mut(queue) }
        .and_then(|q| q.execute(Operation::thread_wait(borrow(&raw)?)))
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_cursor_seek(
    queue: *mut UserBlockingQueue,
    raw: UserHandle,
    position: *mut u64,
    origin: u32,
    offset: i64,
) -> u64 {
    let from = match origin {
        SEEK_START if offset >= 0 => SeekFrom::Start(offset as u64),
        SEEK_CURRENT => SeekFrom::Current(offset),
        SEEK_END => SeekFrom::End(offset),
        _ => return IO_STATUS_INVALID_PARAMETER,
    };
    unsafe {
        output(position, || {
            let queue = queue_mut(queue)?;
            let mut file = file(raw)?;
            if origin == SEEK_CURRENT {
                file.seek(queue, SeekFrom::Start(position.read()))?;
            }
            file.seek(queue, from)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_zero_range(
    queue: *mut UserBlockingQueue,
    file: UserHandle,
    offset: u64,
    length: u64,
) -> u64 {
    unsafe { queue_mut(queue) }
        .and_then(|q| q.execute(Operation::zero_range(borrow(&file)?, offset, length)?))
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_file_rename(
    queue: *mut UserBlockingQueue,
    file: UserHandle,
    path: *const c_char,
    length: usize,
) -> u64 {
    unsafe { queue_mut(queue) }
        .and_then(|q| {
            let path = unsafe { text(path, length)? };
            q.execute(Operation::rename(borrow(&file)?, path)?)
        })
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_delete_path(
    queue: *mut UserBlockingQueue,
    path: *const c_char,
    length: usize,
) -> u64 {
    unsafe { queue_mut(queue) }
        .and_then(|q| {
            let path = unsafe { text(path, length)? };
            q.execute(Operation::delete_path(path)?)
        })
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_create_directory(
    queue: *mut UserBlockingQueue,
    path: *const c_char,
    length: usize,
) -> u64 {
    unsafe { queue_mut(queue) }
        .and_then(|q| {
            let path = unsafe { text(path, length)? };
            q.execute(Operation::create_dir(path)?)
        })
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_remove_directory(
    queue: *mut UserBlockingQueue,
    path: *const c_char,
    length: usize,
) -> u64 {
    unsafe { queue_mut(queue) }
        .and_then(|q| {
            let path = unsafe { text(path, length)? };
            q.execute(Operation::remove_dir(path)?)
        })
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_change_directory(
    queue: *mut UserBlockingQueue,
    path: *const c_char,
    length: usize,
) -> u64 {
    unsafe { queue_mut(queue) }
        .and_then(|q| {
            let path = unsafe { text(path, length)? };
            q.execute(Operation::change_directory(path)?)
        })
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

unsafe fn receive(
    queue: *mut UserBlockingQueue,
    buffer: *mut u8,
    capacity: usize,
    written: *mut usize,
    execute: impl FnOnce(&mut BlockingQueue, Option<&Registration>) -> Result<Completion, Error>,
) -> Result<Completion, Error> {
    if written.is_null() || !written.is_aligned() {
        return Err(Error::InvalidArgument);
    }
    let queue = unsafe { queue_mut(queue)? };
    let registration = if capacity == 0 {
        None
    } else {
        Some(unsafe { Registration::new(buffer, capacity, UserBufferAccess::ReadWrite)? })
    };
    match execute(queue, registration.as_ref()) {
        Ok(completed) if completed.result <= capacity as u64 => {
            unsafe { written.write(completed.result as usize) };
            Ok(completed)
        }
        Ok(_) => Err(Error::InvalidData),
        Err(Error::Io {
            status: IO_STATUS_BUFFER_TOO_SMALL,
            result,
            ..
        }) => {
            unsafe { written.write(result as usize) };
            Err(Error::BufferTooSmall(result as usize))
        }
        Err(error) => Err(error),
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_list_directory(
    queue: *mut UserBlockingQueue,
    path: *const c_char,
    length: usize,
    buffer: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> u64 {
    unsafe {
        receive(queue, buffer, capacity, written, |q, out| {
            let path = text(path, length)?;
            q.execute(Operation::list_dir(path, out.map(|b| (b, 0..capacity)))?)
        })
    }
    .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_ioctl(
    queue: *mut UserBlockingQueue,
    device: UserHandle,
    code: u32,
    input: *const u8,
    input_length: usize,
    buffer: *mut u8,
    capacity: usize,
    written: *mut usize,
    section: *mut UserHandle,
) -> u64 {
    if !section.is_null() && !section.is_aligned() {
        return IO_STATUS_INVALID_PARAMETER;
    }
    unsafe {
        receive(queue, buffer, capacity, written, |q, out| {
            let input = input_bytes(input, input_length)?;
            q.execute(Operation::ioctl(
                borrow(&device)?,
                code,
                input,
                out.map(|b| (b, 0..capacity)),
            )?)
        })
    }
    .map_or_else(status, |mut completed| {
        if !section.is_null() {
            unsafe { section.write(completed.take_handle().map_or(0, Handle::into_raw)) };
        }
        IO_STATUS_SUCCESS
    })
}
