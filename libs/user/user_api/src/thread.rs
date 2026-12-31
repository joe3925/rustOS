use crate::{Error, Handle, check, timeout_ns};
use core::sync::atomic::AtomicU32;
use core::time::Duration;
use user_sys::{
    sys_create_task, sys_destroy_task, sys_get_thread, sys_thread_exit, sys_thread_exit_code,
    sys_wait_on_address, sys_wake_by_address, sys_yield,
};
use user_types::status::{WAIT_CHANGED, WAIT_TIMEOUT, WAIT_WOKEN};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitOutcome {
    Woken,
    Changed,
    TimedOut,
}

pub fn current() -> Result<Handle, Error> {
    unsafe { Handle::from_result(sys_get_thread()) }
}

pub unsafe fn create(
    entry: unsafe extern "C" fn(usize) -> !,
    context: usize,
    stack_reserve: u64,
    stack_commit: u64,
) -> Result<Handle, Error> {
    unsafe {
        Handle::from_result(sys_create_task(
            entry as usize,
            context,
            stack_reserve,
            stack_commit,
        ))
    }
}

pub unsafe fn terminate(thread: &Handle) -> Result<(), Error> {
    check(unsafe { sys_destroy_task(thread.as_raw()) })?;
    Ok(())
}

pub unsafe fn exit() -> ! {
    let result = unsafe { sys_thread_exit() };
    panic!("SYS_THREAD_EXIT returned {result:#x}")
}

pub unsafe fn exit_code(code: u32) -> ! {
    let result = unsafe { sys_thread_exit_code(code) };
    panic!("SYS_THREAD_EXIT_CODE returned {result:#x}")
}

pub fn yield_now() -> Result<(), Error> {
    check(unsafe { sys_yield() })?;
    Ok(())
}

pub fn wait_on_address(
    word: &AtomicU32,
    expected: u32,
    timeout: Option<Duration>,
) -> Result<WaitOutcome, Error> {
    let result =
        check(unsafe { sys_wait_on_address(word.as_ptr(), expected, timeout_ns(timeout)) })?;
    match result {
        WAIT_WOKEN => Ok(WaitOutcome::Woken),
        WAIT_CHANGED => Ok(WaitOutcome::Changed),
        WAIT_TIMEOUT => Ok(WaitOutcome::TimedOut),
        _ => Err(Error::InvalidData),
    }
}

pub fn wake_by_address(word: &AtomicU32, count: u32) -> Result<u32, Error> {
    let woken = check(unsafe { sys_wake_by_address(word.as_ptr(), count) })?;
    if woken > u64::from(count) {
        return Err(Error::InvalidData);
    }
    Ok(woken as u32)
}
