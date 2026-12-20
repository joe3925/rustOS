use core::arch::{asm, naked_asm};
use crate::arch::{MmioPlatform, PlatformInfo, VirtAddr};
use crate::port::PortAccess;

pub struct Platform;

impl PlatformInfo for Platform {
    const NAME: &'static str = "aarch64";

    const SIMD_BYTES: usize = 16;
    const HAS_PORT_IO: bool = false;
    const HAS_I8042: bool = false;

    #[inline(always)]
    fn capture_instruction_pointer() -> usize {
        let instruction_pointer: usize;
        unsafe {
            asm!(
                "adr {}, .",
                out(reg) instruction_pointer,
                options(nomem, nostack, preserves_flags),
            );
        }
        instruction_pointer
    }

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

impl MmioPlatform for Platform {
    #[inline(always)]
    unsafe fn read_mmio_u32(address: VirtAddr) -> u32 {
        let value: u32;
        unsafe {
            asm!(
                "ldr {value:w}, [{address}]",
                value = lateout(reg) value,
                address = in(reg) address.as_u64(),
                options(nostack),
            );
        }
        value
    }

    #[inline(always)]
    unsafe fn write_mmio_u32(address: VirtAddr, value: u32) {
        unsafe {
            asm!(
                "str {value:w}, [{address}]",
                value = in(reg) value,
                address = in(reg) address.as_u64(),
                options(nostack),
            );
        }
    }
}

impl PortAccess for Platform {
    unsafe fn read_u8(port: u16) -> u8 {
        panic!("I/O-port read is unsupported on this platform: port={port:#x}")
    }

    unsafe fn read_u16(port: u16) -> u16 {
        panic!("I/O-port read is unsupported on this platform: port={port:#x}")
    }

    unsafe fn read_u32(port: u16) -> u32 {
        panic!("I/O-port read is unsupported on this platform: port={port:#x}")
    }

    unsafe fn write_u8(port: u16, _value: u8) {
        panic!("I/O-port write is unsupported on this platform: port={port:#x}")
    }

    unsafe fn write_u16(port: u16, _value: u16) {
        panic!("I/O-port write is unsupported on this platform: port={port:#x}")
    }

    unsafe fn write_u32(port: u16, _value: u32) {
        panic!("I/O-port write is unsupported on this platform: port={port:#x}")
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
