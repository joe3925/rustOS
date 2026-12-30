#![no_std]

#[cfg(any(target_os = "leeward", leeward))]
use core::arch::asm;
use core::ptr::{from_ref, null_mut};
use user_types::io::{IO_BATCH_DESCRIPTOR, IoOpcode, UserIoBatch, UserIoCompletion, UserIoOp};
use user_types::object::UserHandle;
use user_types::status::{CommonErr, SyscallError, is_err};
use user_types::syscall::{ARGUMENT_COUNT, IO_SUBMIT_DESCRIPTOR, IO_SUBMIT_QUEUE};
#[cfg(not(all(any(target_os = "leeward", leeward), target_arch = "x86_64")))]
use user_types::syscall::SYS_IO_SUBMIT;
#[cfg(all(any(target_os = "leeward", leeward), target_arch = "x86_64"))]
use user_types::syscall::SYS_IO_SUBMIT_VOLATILE_FPU;
use user_types::user_syscalls;

#[cfg(any(target_os = "leeward", leeward))]
#[inline(always)]
unsafe fn invoke(number: u64, [a, b, c, d]: [u64; ARGUMENT_COUNT]) -> u64 {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("Leeward syscalls require x86-64 or AArch64");

    let result;
    #[cfg(target_arch = "x86_64")]
    unsafe {
        asm!(
            "syscall",
            inlateout("rax") number => result,
            in("r10") a,
            in("rdx") b,
            in("r8") c,
            in("r9") d,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    #[cfg(target_arch = "aarch64")]
    unsafe {
        asm!(
            "svc #0",
            in("x8") number,
            inlateout("x0") a => result,
            in("x1") b,
            in("x2") c,
            in("x3") d,
            options(nostack),
        );
    }
    result
}

#[cfg(not(any(target_os = "leeward", leeward)))]
#[inline(always)]
unsafe fn invoke(number: u64, _: [u64; ARGUMENT_COUNT]) -> u64 {
    SyscallError::Common(CommonErr::NotImplemented, number as u32).encode()
}

#[cfg(any(target_os = "leeward", leeward))]
#[inline(always)]
unsafe fn invoke_io(queue: UserHandle, [kind, target, buffer, length, offset, extra0]: [u64; 6]) -> [u64; 4] {
    let (id, status, result, extra);
    unsafe {
        #[cfg(target_arch = "x86_64")]
        asm!(
            "syscall",
            inlateout("rax") SYS_IO_SUBMIT_VOLATILE_FPU as u64 => id,
            in("r10") queue,
            inlateout("rdx") kind => status,
            inlateout("r8") target => result,
            inlateout("r9") buffer => extra,
            in("r12") length,
            in("r13") offset,
            in("r14") extra0,
            clobber_abi("sysv64"),
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "svc #0",
            in("x8") SYS_IO_SUBMIT as u64,
            inlateout("x0") queue => id,
            inlateout("x1") kind => status,
            inlateout("x2") target => result,
            inlateout("x3") buffer => extra,
            in("x4") length,
            in("x5") offset,
            in("x6") extra0,
            options(nostack),
        );
    }
    [id, status, result, extra]
}

#[cfg(not(any(target_os = "leeward", leeward)))]
#[inline(always)]
unsafe fn invoke_io(_: UserHandle, _: [u64; 6]) -> [u64; 4] {
    [SyscallError::Common(CommonErr::NotImplemented, SYS_IO_SUBMIT as u32).encode(), 0, 0, 0]
}

#[inline(always)]
unsafe fn submit(queue: UserHandle, op: &UserIoOp, args: [u64; 6]) -> UserIoCompletion {
    let [request_id, status, result, extra] = unsafe { invoke_io(queue, args) };
    UserIoCompletion {
        request_id,
        user_token: op.user_token,
        opcode: op.opcode,
        reserved: 0,
        status,
        result,
        extra,
    }
}

#[inline(always)]
pub unsafe fn try_submit_registers(
    queue: UserHandle,
    op: &UserIoOp,
    queued: bool,
) -> Option<(IoOpcode, UserIoCompletion)> {
    let opcode = match op.opcode {
        x if x == IoOpcode::FileRead as u32 => IoOpcode::FileRead,
        x if x == IoOpcode::FileWrite as u32 => IoOpcode::FileWrite,
        x if x == IoOpcode::FileFlush as u32 => IoOpcode::FileFlush,
        x if x == IoOpcode::DebugNop as u32 => IoOpcode::DebugNop,
        _ => return None,
    };
    let kind = u64::from(op.opcode) | (u64::from(op.flags) << 32);
    if kind & (IO_SUBMIT_DESCRIPTOR | IO_SUBMIT_QUEUE) != 0 || queued && op.user_token != 0 {
        return None;
    }
    let mode = if queued { IO_SUBMIT_QUEUE } else { 0 };
    let args = [mode | kind, op.target_handle, op.buffer, op.length, op.offset, op.extra0];
    Some((opcode, unsafe { submit(queue, op, args) }))
}

#[inline]
pub unsafe fn submit_descriptor(queue: UserHandle, op: &UserIoOp, queued: bool) -> UserIoCompletion {
    let mode = if queued { IO_SUBMIT_QUEUE } else { 0 };
    let args = [mode | IO_SUBMIT_DESCRIPTOR, from_ref(op) as u64, 0, 0, 0, 0];
    unsafe { submit(queue, op, args) }
}

#[inline(always)]
pub unsafe fn submit_io(queue: UserHandle, op: &UserIoOp, out: Option<&mut UserIoCompletion>) -> u64 {
    let queued = out.is_none();
    let raw = unsafe {
        match try_submit_registers(queue, op, queued) {
            Some((_, raw)) => raw,
            None => submit_descriptor(queue, op, queued),
        }
    };
    if let Some(out) = out && !is_err(raw.request_id) {
        *out = raw;
    }
    raw.request_id
}

#[inline]
pub unsafe fn sys_io_execute(queue: UserHandle, op: &UserIoOp, out: &mut UserIoCompletion) -> u64 {
    unsafe { submit_io(queue, op, Some(out)) }
}

#[inline]
pub unsafe fn sys_io_enqueue(queue: UserHandle, op: *const UserIoOp) -> u64 {
    let args = [IO_SUBMIT_QUEUE | IO_SUBMIT_DESCRIPTOR, op as u64, 0, 0, 0, 0];
    unsafe { invoke_io(queue, args)[0] }
}

#[inline]
pub unsafe fn sys_io_enqueue_batch(queue: UserHandle, batch: *const UserIoBatch) -> u64 {
    unsafe { sys_io_enqueue_many(queue, batch.cast(), IO_BATCH_DESCRIPTOR as usize, null_mut()) }
}

#[inline]
pub unsafe fn sys_io_submit(domain: UserHandle, queue: UserHandle, op: *const UserIoOp) -> u64 {
    if domain == 0 {
        return SyscallError::Common(CommonErr::InvalidHandle, 0).encode();
    }
    let args = [IO_SUBMIT_QUEUE | IO_SUBMIT_DESCRIPTOR, op as u64, domain, 0, 0, 0];
    unsafe { invoke_io(queue, args)[0] }
}

macro_rules! arguments {
    () => {
        [0; ARGUMENT_COUNT]
    };
    ($a:expr) => {
        [$a, 0, 0, 0]
    };
    ($a:expr, $b:expr) => {
        [$a, $b, 0, 0]
    };
    ($a:expr, $b:expr, $c:expr) => {
        [$a, $b, $c, 0]
    };
    ($a:expr, $b:expr, $c:expr, $d:expr) => {
        [$a, $b, $c, $d]
    };
}

macro_rules! bindings {
    ($($id:ident = $number:literal => $name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(
            #[inline]
            pub unsafe fn $name($($arg: $ty),*) -> u64 {
                unsafe { invoke($number, arguments!($($arg as u64),*)) }
            }
        )*
    };
}

user_syscalls!(bindings);
