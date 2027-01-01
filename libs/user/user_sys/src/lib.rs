#![no_std]

#[cfg(any(target_os = "leeward", leeward))]
use core::arch::asm;
use core::ptr::{from_ref, null_mut};
use user_types::io::{IO_BATCH_DESCRIPTOR, IoOpcode, IoBatch, IoCompletion, IoOp};
use user_types::object::RawHandle;
use user_types::status::{CommonErr, SyscallError, is_err};
use user_types::syscall::{
    ARGUMENT_COUNT, IO_ARGUMENT_COUNT, IO_SUBMIT_DESCRIPTOR, IO_SUBMIT_QUEUE, SYS_COMPLETION_WAIT_REGISTERS, SYS_IO_SUBMIT,
};
#[cfg(all(any(target_os = "leeward", leeward), target_arch = "x86_64"))]
use user_types::syscall::SYS_IO_VOLATILE_FPU;
use user_types::syscalls;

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
unsafe fn invoke_io(number: usize, queue: RawHandle, args: [u64; 6]) -> [u64; IO_ARGUMENT_COUNT] {
    let [mut a, mut b, mut c, mut d, mut e, mut f] = args;
    let result;
    unsafe {
        #[cfg(target_arch = "x86_64")]
        asm!(
            "syscall",
            inlateout("rax") (number | SYS_IO_VOLATILE_FPU) as u64 => result,
            in("r10") queue,
            inlateout("rdx") a,
            inlateout("r8") b,
            inlateout("r9") c,
            inlateout("r12") d,
            inlateout("r13") e,
            inlateout("r14") f,
            clobber_abi("sysv64"),
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        asm!(
            "svc #0",
            in("x8") number as u64,
            inlateout("x0") queue => result,
            inlateout("x1") a,
            inlateout("x2") b,
            inlateout("x3") c,
            inlateout("x4") d,
            inlateout("x5") e,
            inlateout("x6") f,
            options(nostack),
        );
    }
    [result, a, b, c, d, e, f]
}

#[cfg(not(any(target_os = "leeward", leeward)))]
#[inline(always)]
unsafe fn invoke_io(number: usize, _: RawHandle, _: [u64; 6]) -> [u64; IO_ARGUMENT_COUNT] {
    let mut result = [0; IO_ARGUMENT_COUNT];
    result[0] = SyscallError::Common(CommonErr::NotImplemented, number as u32).encode();
    result
}

#[inline(always)]
pub unsafe fn sys_completion_wait_one(queue: RawHandle, out: &mut IoCompletion, timeout_ns: u64) -> u64 {
    let [count, request_id, token, opcode, status, result, extra] = unsafe {
        invoke_io(SYS_COMPLETION_WAIT_REGISTERS, queue, [0, 0, timeout_ns, 0, 0, 0])
    };
    if count == 1 {
        *out = IoCompletion { request_id, token, opcode: opcode as u32, reserved: 0, status, result, extra };
    }
    count
}

#[inline(always)]
unsafe fn submit(queue: RawHandle, op: &IoOp, args: [u64; 6]) -> IoCompletion {
    let [request_id, status, result, extra, ..] = unsafe { invoke_io(SYS_IO_SUBMIT, queue, args) };
    IoCompletion {
        request_id,
        token: op.token,
        opcode: op.opcode,
        reserved: 0,
        status,
        result,
        extra,
    }
}

#[inline(always)]
pub unsafe fn try_submit_registers(
    queue: RawHandle,
    op: &IoOp,
    queued: bool,
) -> Option<(IoOpcode, IoCompletion)> {
    let opcode = match op.opcode {
        x if x == IoOpcode::FileRead as u32 => IoOpcode::FileRead,
        x if x == IoOpcode::FileWrite as u32 => IoOpcode::FileWrite,
        x if x == IoOpcode::FileFlush as u32 => IoOpcode::FileFlush,
        x if x == IoOpcode::DebugNop as u32 => IoOpcode::DebugNop,
        x if queued && x == IoOpcode::MqWait as u32 && op.flags == 0 => {
            let args = [IO_SUBMIT_QUEUE | u64::from(x), op.target_handle, 0, 0, op.offset, op.token];
            return Some((IoOpcode::MqWait, unsafe { submit(queue, op, args) }));
        }
        _ => return None,
    };
    let kind = u64::from(op.opcode) | (u64::from(op.flags) << 32);
    if kind & (IO_SUBMIT_DESCRIPTOR | IO_SUBMIT_QUEUE) != 0 || queued && op.token != 0 {
        return None;
    }
    let mode = if queued { IO_SUBMIT_QUEUE } else { 0 };
    let args = [mode | kind, op.target_handle, op.buffer, op.length, op.offset, op.extra0];
    Some((opcode, unsafe { submit(queue, op, args) }))
}

#[inline]
pub unsafe fn submit_descriptor(queue: RawHandle, op: &IoOp, queued: bool) -> IoCompletion {
    let mode = if queued { IO_SUBMIT_QUEUE } else { 0 };
    let args = [mode | IO_SUBMIT_DESCRIPTOR, from_ref(op) as u64, 0, 0, 0, 0];
    unsafe { submit(queue, op, args) }
}

#[inline(always)]
pub unsafe fn submit_io(queue: RawHandle, op: &IoOp, out: Option<&mut IoCompletion>) -> u64 {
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
pub unsafe fn sys_io_execute(queue: RawHandle, op: &IoOp, out: &mut IoCompletion) -> u64 {
    unsafe { submit_io(queue, op, Some(out)) }
}

#[inline]
pub unsafe fn sys_io_enqueue(queue: RawHandle, op: *const IoOp) -> u64 {
    let args = [IO_SUBMIT_QUEUE | IO_SUBMIT_DESCRIPTOR, op as u64, 0, 0, 0, 0];
    unsafe { invoke_io(SYS_IO_SUBMIT, queue, args)[0] }
}

#[inline]
pub unsafe fn sys_io_enqueue_batch(queue: RawHandle, batch: *const IoBatch) -> u64 {
    unsafe { sys_io_enqueue_many(queue, batch.cast(), IO_BATCH_DESCRIPTOR as usize, null_mut()) }
}

#[inline]
pub unsafe fn sys_io_submit(domain: RawHandle, queue: RawHandle, op: *const IoOp) -> u64 {
    if domain == 0 {
        return SyscallError::Common(CommonErr::InvalidHandle, 0).encode();
    }
    let args = [IO_SUBMIT_QUEUE | IO_SUBMIT_DESCRIPTOR, op as u64, domain, 0, 0, 0];
    unsafe { invoke_io(SYS_IO_SUBMIT, queue, args)[0] }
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

syscalls!(bindings);
