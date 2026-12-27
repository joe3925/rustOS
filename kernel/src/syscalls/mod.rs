use core::sync::atomic::Ordering;
use crate::memory::user_pins::PrivateMemory;
use crate::platform::{ActivePlatform, InterruptPlatform};
use crate::scheduling::scheduler::scheduler;
use crate::scheduling::task::{SYSCALL_ACTIVE, SYSCALL_EXIT_PENDING, yield_terminated_task};
use user_types::status::{CommonErr, SyscallError};
use user_types::syscall::{ARGUMENT_COUNT, SYSCALL_COUNT};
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
        const SYSCALL_TABLE: [Handler; SYSCALL_COUNT] = {
            let mut index = 0;
            $(
                assert!($number == index);
                index += 1;
            )*
            assert!(index == SYSCALL_COUNT);
            [$(
                |[$($arg,)* ..]| invoke!($name $(, $arg as $ty)*),
            )*]
        };
    };
}

user_syscalls!(syscall_table);

#[unsafe(export_name = "kernel_syscall_dispatch")]
pub(crate) extern "C" fn dispatch(num: usize, args: &[u64; ARGUMENT_COUNT]) -> u64 {
    let task = scheduler().get_local_current_task().expect("syscall without a running task");
    if task.syscall_state.compare_exchange(0, SYSCALL_ACTIVE, Ordering::AcqRel, Ordering::Acquire).is_ok() {
        ActivePlatform::enable_interrupts();
        let result = SYSCALL_TABLE.get(num)
            .ok_or(SyscallError::Common(CommonErr::NotImplemented, num as u32))
            .and_then(|handler| handler(*args))
            .unwrap_or_else(SyscallError::encode);
        ActivePlatform::disable_interrupts();
        if task.syscall_state.fetch_and(!SYSCALL_ACTIVE, Ordering::AcqRel) & SYSCALL_EXIT_PENDING == 0 {
            return result;
        }
    }
    task.terminate();
    drop(task);
    ActivePlatform::enable_interrupts();
    yield_terminated_task(0);
    unreachable!()
}
