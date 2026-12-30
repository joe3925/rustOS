use core::intrinsics::likely;
use core::sync::atomic::Ordering;
use crate::memory::user_pins::PrivateMemory;
#[cfg(not(target_arch = "x86_64"))]
use crate::platform::CpuPlatform;
use crate::platform::{ActivePlatform, InterruptPlatform};
#[cfg(target_arch = "x86_64")]
use crate::scheduling::task::UserStack;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::yield_terminated_task;
use user_types::status::{CommonErr, SyscallError};
use user_types::syscall::{
    ARGUMENT_COUNT, IO_ARGUMENT_COUNT, SYSCALL_COUNT, SYS_COMPLETION_WAIT, SYS_IO_SUBMIT,
    SYS_OBJECT_CLOSE, SYS_WAIT_ON_ADDRESS,
};
use user_types::user_syscalls;
use syscall_impl::*;

pub(crate) mod syscall_impl;

type Handler = fn([u64; ARGUMENT_COUNT]) -> Result<u64, SyscallError>;

macro_rules! invoke {
    (sys_memory_reserve, $bytes:expr, $commit:expr) => {
        sys_private_memory(PrivateMemory::Reserve { bytes: $bytes, commit: $commit })
    };
    (sys_memory_commit, $address:expr, $bytes:expr) => {
        sys_private_memory(PrivateMemory::Commit { address: $address, bytes: $bytes })
    };
    (sys_memory_decommit, $address:expr, $bytes:expr) => {
        sys_private_memory(PrivateMemory::Decommit { address: $address, bytes: $bytes })
    };
    (sys_memory_release, $address:expr) => {
        sys_private_memory(PrivateMemory::Release { address: $address })
    };
    ($handler:ident $(, $arg:expr)*) => {
        $handler($($arg),*)
    };
}

macro_rules! syscall_table {
    ($($id:ident = $number:literal => $name:ident($($arg:ident: $ty:ty),*);)*) => {
        const SYSCALL_TABLE: [Option<Handler>; SYSCALL_COUNT] = {
            let mut table: [Option<Handler>; SYSCALL_COUNT] = [None; SYSCALL_COUNT];
            $(
                assert!($number != SYS_IO_SUBMIT && table[$number].is_none());
                table[$number] = Some(|[$($arg,)* ..]| invoke!($name $(, $arg as $ty)*));
            )*
            table
        };
    };
}

user_syscalls!(syscall_table);

#[unsafe(export_name = "kernel_syscall_dispatch")]
pub(crate) extern "C" fn dispatch(
    num: usize,
    args: &mut [u64; IO_ARGUMENT_COUNT],
    #[cfg(target_arch = "x86_64")] current: *const UserStack,
) -> u64 {
    #[cfg(not(target_arch = "x86_64"))]
    let current = ActivePlatform::current_percpu().syscall_user_stack.load(Ordering::Acquire);
    let stack = unsafe { current.as_ref() }.expect("syscall without a user stack");
    let syscall = &stack.syscall;
    if !syscall.exit.load(Ordering::Acquire) {
        ActivePlatform::enable_interrupts();
        let release_binding = || drop(unsafe { (*syscall.transfer.get()).take() });
        let result = if likely(num == SYS_IO_SUBMIT) {
            match sys_io_submit(stack, args) {
                Ok(id) => id,
                Err(error) => {
                    release_binding();
                    error.encode()
                }
            }
        } else {
            match num {
                SYS_OBJECT_CLOSE => release_binding(),
                SYS_COMPLETION_WAIT if args[2] != 0 && args[3] != 0 => release_binding(),
                SYS_WAIT_ON_ADDRESS if args[2] != 0 => release_binding(),
                _ => {}
            }
            SYSCALL_TABLE.get(num).copied().flatten()
                .ok_or(SyscallError::Common(CommonErr::NotImplemented, num as u32))
                .and_then(|handler| handler([args[0], args[1], args[2], args[3]]))
                .unwrap_or_else(SyscallError::encode)
        };
        ActivePlatform::disable_interrupts();
        if syscall.evict.load(Ordering::Relaxed) {
            ActivePlatform::enable_interrupts();
            release_binding();
            ActivePlatform::disable_interrupts();
            syscall.evict.store(false, Ordering::Relaxed);
        }
        if !syscall.exit.load(Ordering::Acquire) {
            return result;
        }
    }
    scheduler().get_local_current_task().expect("syscall without a running task").finish_exit();
    ActivePlatform::enable_interrupts();
    yield_terminated_task(0);
    unreachable!()
}
