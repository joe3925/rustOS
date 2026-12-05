use core::arch::{asm, naked_asm};
use crate::arch::PlatformInfo;

pub struct Platform;

impl PlatformInfo for Platform {
    const NAME: &'static str = "aarch64";

    fn cycle_counter() -> u64 {
        let value: u64;

        unsafe {
            asm!(
                "isb",
                "mrs {value}, cntvct_el0",
                value = out(reg) value,
                options(nomem, nostack, preserves_flags)
            );
        }

        value
    }
}

#[unsafe(naked)]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn __chkstk() {
    naked_asm!(
        "mov x16, sp",
        "mov x17, x15",
        "lsl x17, x17, #4",
        "cmp x17, #0x1000",
        "b.lo 2f",
        "1:",
        "sub x16, x16, #0x1000",
        "ldr xzr, [x16]",
        "sub x17, x17, #0x1000",
        "cmp x17, #0x1000",
        "b.hs 1b",
        "2:",
        "sub x16, x16, x17",
        "ldr xzr, [x16]",
        "ret"
    );
}
