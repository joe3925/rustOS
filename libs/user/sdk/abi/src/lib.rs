#![no_std]

mod io;

use core::ffi::{c_char, c_void};
use core::hint::spin_loop;
use core::panic::PanicInfo;
use core::ptr::from_ref;
use core::slice::{from_raw_parts, from_raw_parts_mut};
use core::str::from_utf8;
use user_api::memory::Reservation;
use user_api::object::{ObjectRights, ObjectTag};
use user_api::system::{SystemInfo, WallTime};
use user_api::user_types::io::{UserIoBatch, UserIoCompletion, UserIoOp};
use user_api::user_types::object::UserHandle;
use user_api::user_types::status::{
    CommonErr, IO_STATUS_BUFFER_TOO_SMALL, IO_STATUS_INVALID_HANDLE, IO_STATUS_INVALID_PARAMETER,
    IO_STATUS_NO_MEMORY, IO_STATUS_SUCCESS, SyscallError, is_err,
};
use user_api::user_types::user_syscalls;
use user_api::{Error, Handle, check, process, system, thread, user_sys};

#[panic_handler]
fn panic(_: &PanicInfo<'_>) -> ! {
    unsafe { user_sys::sys_process_exit(u32::MAX) };
    loop {
        spin_loop();
    }
}

macro_rules! export_syscalls {
    ($($id:ident = $number:literal => $name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(
            #[unsafe(export_name = concat!("user_", stringify!($name)))]
            unsafe extern "C" fn $name($($arg: $ty),*) -> u64 {
                unsafe { user_sys::$name($($arg),*) }
            }
        )*

        #[unsafe(export_name = "user_sys_io_enqueue")]
        unsafe extern "C" fn sys_io_enqueue(queue: UserHandle, op: *const UserIoOp) -> u64 {
            unsafe { user_sys::sys_io_enqueue(queue, op) }
        }

        #[unsafe(export_name = "user_sys_io_enqueue_batch")]
        unsafe extern "C" fn sys_io_enqueue_batch(queue: UserHandle, batch: *const UserIoBatch) -> u64 {
            unsafe { user_sys::sys_io_enqueue_batch(queue, batch) }
        }

        #[unsafe(export_name = "user_sys_io_submit")]
        unsafe extern "C" fn sys_io_submit(domain: UserHandle, queue: UserHandle, op: *const UserIoOp) -> u64 {
            unsafe { user_sys::sys_io_submit(domain, queue, op) }
        }

        #[unsafe(export_name = "user_sys_io_execute")]
        unsafe extern "C" fn sys_io_execute(
            queue: UserHandle,
            op: *const UserIoOp,
            out: *mut UserIoCompletion,
        ) -> u64 {
            if op.is_null() || !op.is_aligned() || out.is_null() || !out.is_aligned() {
                return SyscallError::Common(CommonErr::InvalidPtr, 0).encode();
            }
            let input = unsafe { op.read() };
            let mut completion = UserIoCompletion::default();
            let id = unsafe { user_sys::sys_io_execute(queue, &input, &mut completion) };
            if !is_err(id) {
                unsafe { out.write(completion) };
            }
            id
        }
    };
}

user_syscalls!(export_syscalls);

pub const USER_E_INVALID_DATA: u64 = 0xc000_003e;
pub const USER_E_OVERFLOW: u64 = 0xc000_0095;

fn status(error: Error) -> u64 {
    match error {
        Error::Syscall(err) => err.encode(),
        Error::UnknownSyscall(raw) => raw,
        Error::Io { status, .. } => status,
        Error::InvalidArgument => IO_STATUS_INVALID_PARAMETER,
        Error::InvalidData => USER_E_INVALID_DATA,
        Error::Overflow => USER_E_OVERFLOW,
        Error::Allocation => IO_STATUS_NO_MEMORY,
        Error::BufferTooSmall(_) => IO_STATUS_BUFFER_TOO_SMALL,
        Error::Closed => IO_STATUS_INVALID_HANDLE,
    }
}

unsafe fn output<T>(out: *mut T, call: impl FnOnce() -> Result<T, Error>) -> u64 {
    if out.is_null() || !out.is_aligned() {
        return IO_STATUS_INVALID_PARAMETER;
    }
    match call() {
        Ok(value) => {
            unsafe { out.write(value) };
            IO_STATUS_SUCCESS
        }
        Err(error) => status(error),
    }
}

unsafe fn input_bytes<'a>(ptr: *const u8, length: usize) -> Result<&'a [u8], Error> {
    if length == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() || length > isize::MAX as usize {
        return Err(Error::InvalidArgument);
    }
    Ok(unsafe { from_raw_parts(ptr, length) })
}

unsafe fn output_bytes<'a>(ptr: *mut u8, length: usize) -> Result<&'a mut [u8], Error> {
    if length == 0 {
        return Ok(&mut []);
    }
    if ptr.is_null() || length > isize::MAX as usize {
        return Err(Error::InvalidArgument);
    }
    unsafe { ptr.write_bytes(0, length) };
    Ok(unsafe { from_raw_parts_mut(ptr, length) })
}

unsafe fn text<'a>(ptr: *const c_char, length: usize) -> Result<&'a str, Error> {
    from_utf8(unsafe { input_bytes(ptr.cast(), length) }?).map_err(|_| Error::InvalidArgument)
}

fn borrow(raw: &UserHandle) -> Result<&Handle, Error> {
    if *raw == 0 || is_err(*raw) {
        return Err(Error::InvalidArgument);
    }
    Ok(unsafe { &*from_ref(raw).cast::<Handle>() })
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_print(message: *const c_char, length: usize) -> u64 {
    unsafe { text(message, length) }
        .and_then(system::print)
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_system_info(info: *mut SystemInfo) -> u64 {
    unsafe { output(info, system::info) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_clock_monotonic(nanoseconds: *mut u64) -> u64 {
    unsafe {
        output(nanoseconds, || {
            system::monotonic().map(|value| value.as_nanos() as u64)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_clock_realtime(time: *mut WallTime) -> u64 {
    unsafe { output(time, system::realtime) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_random(buffer: *mut u8, length: usize) -> u64 {
    unsafe { output_bytes(buffer, length) }
        .and_then(system::random)
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_process_id(pid: *mut u64) -> u64 {
    unsafe { output(pid, process::id) }
}

#[unsafe(no_mangle)]
extern "C" fn user_process_exit(code: u32) -> ! {
    process::exit(code)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_thread_current(out: *mut UserHandle) -> u64 {
    unsafe { output(out, || thread::current().map(Handle::into_raw)) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_thread_exit() -> ! {
    unsafe { thread::exit() }
}

#[unsafe(no_mangle)]
extern "C" fn user_thread_yield() -> u64 {
    thread::yield_now().map_or_else(status, |_| IO_STATUS_SUCCESS)
}

unsafe fn path_into(
    buffer: *mut c_char,
    capacity: usize,
    length: *mut usize,
    read: impl FnOnce(&mut [u8]) -> Result<&str, Error>,
) -> u64 {
    if length.is_null() || !length.is_aligned() {
        return IO_STATUS_INVALID_PARAMETER;
    }
    match unsafe { output_bytes(buffer.cast(), capacity) }.and_then(read) {
        Ok(path) => {
            unsafe { length.write(path.len()) };
            IO_STATUS_SUCCESS
        }
        Err(Error::BufferTooSmall(required)) => {
            unsafe { length.write(required) };
            IO_STATUS_BUFFER_TOO_SMALL
        }
        Err(error) => status(error),
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_image_path(
    buffer: *mut c_char,
    capacity: usize,
    length: *mut usize,
) -> u64 {
    unsafe { path_into(buffer, capacity, length, process::image_path_into) }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_working_directory(
    process: UserHandle,
    buffer: *mut c_char,
    capacity: usize,
    length: *mut usize,
) -> u64 {
    unsafe {
        path_into(buffer, capacity, length, |bytes| {
            let target = if process == 0 {
                None
            } else {
                Some(borrow(&process)?)
            };
            process::working_directory_into(target, bytes)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_handle_close(raw: UserHandle) -> u64 {
    if raw == 0 || is_err(raw) {
        return IO_STATUS_INVALID_HANDLE;
    }
    unsafe { Handle::from_raw(raw) }
        .close()
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_handle_duplicate(
    raw: UserHandle,
    rights: u64,
    out: *mut UserHandle,
) -> u64 {
    unsafe {
        output(out, || {
            let rights = ObjectRights::from_bits(rights).ok_or(Error::InvalidArgument)?;
            borrow(&raw)?.duplicate(rights).map(Handle::into_raw)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_object_open(
    path: *const c_char,
    length: usize,
    tag: u32,
    rights: u64,
    out: *mut UserHandle,
) -> u64 {
    unsafe {
        output(out, || {
            let tag = ObjectTag::try_from(tag).map_err(|_| Error::InvalidArgument)?;
            let rights = ObjectRights::from_bits(rights).ok_or(Error::InvalidArgument)?;
            Handle::open(text(path, length)?, tag, rights).map(Handle::into_raw)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_memory_reserve(
    bytes: usize,
    commit: usize,
    base: *mut *mut c_void,
) -> u64 {
    unsafe {
        output(base, || {
            let (address, _) = Reservation::reserve(bytes, commit)?.into_raw();
            Ok(address as *mut c_void)
        })
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_memory_commit(address: *mut c_void, bytes: usize) -> u64 {
    check(unsafe { user_sys::sys_memory_commit(address as u64, bytes as u64) })
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_memory_decommit(address: *mut c_void, bytes: usize) -> u64 {
    check(unsafe { user_sys::sys_memory_decommit(address as u64, bytes as u64) })
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn user_memory_release(base: *mut c_void) -> u64 {
    check(unsafe { user_sys::sys_memory_release(base as u64) })
        .map_or_else(status, |_| IO_STATUS_SUCCESS)
}
