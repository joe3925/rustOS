use core::intrinsics::likely;
use core::sync::atomic::Ordering;
use crate::arch::exception_handlers::return_to_user;
use crate::memory::user_pins::PrivateMemory;
#[cfg(not(target_arch = "x86_64"))]
use crate::platform::CpuPlatform;
use crate::platform::{ActivePlatform, InterruptPlatform};
use crate::scheduling::state::FpuState;
use crate::scheduling::task::UserStack;
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::yield_terminated_task;
use user_types::status::{CommonErr, SyscallError};
use user_types::syscall::{
    ARGUMENT_COUNT, IO_ARGUMENT_COUNT, SYSCALL_COUNT, SYS_COMPLETION_WAIT, SYS_COMPLETION_WAIT_REGISTERS,
    SYS_PNP_REBUILD_INDEX, SYS_REGISTRY_UPDATE, SYS_DRIVER_VALIDATE, SYS_EXCEPTION_CONTINUE, SYS_EXCEPTION_RAISE, SYS_IO_SUBMIT,
    SYS_FILE_SECURITY, SYS_OBJECT_CLOSE, SYS_REGISTRY_CREATE_KEY, SYS_REGISTRY_SET_VALUE, SYS_WAIT_ON_ADDRESS,
};
use user_types::syscalls as user_syscalls;
use syscall_impl::*;

pub(crate) mod syscall_impl;

type Handler = fn(&UserStack, Option<&mut FpuState>, [u64; ARGUMENT_COUNT]) -> Result<u64, SyscallError>;

macro_rules! invoke {
    ($stack:ident, $fp:ident, sys_completion_wait, $handle:expr, $out:expr, $max:expr, $timeout:expr) => {
        sys_completion_wait($handle, $timeout, CompletionOutput::Batch($out, $max))
    };
    ($stack:ident, $fp:ident, sys_exception_raise, $record:expr, $context:expr) => {
        sys_exception_raise($stack, $fp, $record, $context)
    };
    ($stack:ident, $fp:ident, sys_exception_continue, $id:expr, $context:expr) => {
        sys_exception_continue($stack, $fp, $id, $context)
    };
    ($stack:ident, $fp:ident, sys_exception_unhandled, $id:expr) => {
        sys_exception_unhandled($stack, $id)
    };
    ($stack:ident, $fp:ident, sys_exception_read, $id:expr, $out:expr, $capacity:expr) => {
        sys_exception_read($stack, $id, $out, $capacity)
    };
    ($stack:ident, $fp:ident, sys_mq_request, $target:expr, $ptr:expr, $metadata:expr, $flags:expr) => {
        sys_mq_request($stack, $target, $ptr, $metadata, $flags)
    };
    ($stack:ident, $fp:ident, sys_memory_reserve, $bytes:expr, $commit:expr) => {
        sys_private_memory(PrivateMemory::Reserve { bytes: $bytes, commit: $commit })
    };
    ($stack:ident, $fp:ident, sys_memory_commit, $address:expr, $bytes:expr) => {
        sys_private_memory(PrivateMemory::Commit { address: $address, bytes: $bytes })
    };
    ($stack:ident, $fp:ident, sys_memory_decommit, $address:expr, $bytes:expr) => {
        sys_private_memory(PrivateMemory::Decommit { address: $address, bytes: $bytes })
    };
    ($stack:ident, $fp:ident, sys_memory_release, $address:expr) => {
        sys_private_memory(PrivateMemory::Release { address: $address })
    };
    ($stack:ident, $fp:ident, $handler:ident $(, $arg:expr)*) => {
        $handler($($arg),*)
    };
}

macro_rules! syscall_table {
    ($($id:ident = $number:literal => $name:ident($($arg:ident: $ty:ty),*);)*) => {
        const SYSCALL_TABLE: [Option<Handler>; SYSCALL_COUNT] = {
            let mut table: [Option<Handler>; SYSCALL_COUNT] = [None; SYSCALL_COUNT];
            $(
                assert!($number != SYS_IO_SUBMIT && table[$number].is_none());
                table[$number] = Some(|_stack, _fp, [$($arg,)* ..]| invoke!(_stack, _fp, $name $(, $arg as $ty)*));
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
    mut saved_fpu: Option<&mut FpuState>,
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
        } else if num == SYS_COMPLETION_WAIT_REGISTERS {
            if args[3] != 0 {
                release_binding();
            }
            sys_completion_wait(args[0], args[3], CompletionOutput::Registers(args))
                .unwrap_or_else(SyscallError::encode)
        } else {
            match num {
                SYS_FILE_SECURITY | SYS_OBJECT_CLOSE | SYS_REGISTRY_CREATE_KEY | SYS_REGISTRY_SET_VALUE
                | SYS_DRIVER_VALIDATE | SYS_PNP_REBUILD_INDEX | SYS_REGISTRY_UPDATE => release_binding(),
                SYS_COMPLETION_WAIT if args[2] != 0 && args[3] != 0 => release_binding(),
                SYS_WAIT_ON_ADDRESS if args[2] != 0 => release_binding(),
                _ => {}
            }
            SYSCALL_TABLE.get(num).copied().flatten()
                .ok_or(SyscallError::Common(CommonErr::NotImplemented, num as u32))
                .and_then(|handler| handler(stack, saved_fpu.as_deref_mut(), [args[0], args[1], args[2], args[3]]))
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
            if matches!(num, SYS_EXCEPTION_CONTINUE | SYS_EXCEPTION_RAISE)
                && let Some(exceptions) = &stack.exceptions
                && let Some(fpu) = saved_fpu
            {
                let pending = exceptions.lock().pending.take();
                if let Some(state) = pending {
                    unsafe { return_to_user(&state, fpu) };
                }
            }
            return result;
        }
    }
    scheduler().get_local_current_task().expect("syscall without a running task").finish_exit();
    ActivePlatform::enable_interrupts();
    yield_terminated_task(0);
    unreachable!()
}
