#![no_std]

#[cfg(any(target_os = "rustos", rustos))]
use core::arch::asm;
#[cfg(not(any(target_os = "rustos", rustos)))]
use user_types::status::{CommonErr, SyscallError};
use user_types::syscall::ARGUMENT_COUNT;
use user_types::user_syscalls;

#[cfg(any(target_os = "rustos", rustos))]
#[inline(always)]
unsafe fn invoke(number: u64, [a, b, c, d]: [u64; ARGUMENT_COUNT]) -> u64 {
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    compile_error!("RustOS syscalls require x86-64 or AArch64");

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

#[cfg(not(any(target_os = "rustos", rustos)))]
#[inline(always)]
unsafe fn invoke(number: u64, _: [u64; ARGUMENT_COUNT]) -> u64 {
    SyscallError::Common(CommonErr::NotImplemented, number as u32).encode()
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
