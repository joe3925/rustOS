use aarch64_cpu::asm::barrier::{SY, isb};
use aarch64_cpu::registers::{DAIF, VBAR_EL1, Writeable};
use crate::platform::{DebugTransportPlatform, Platform};
use kernel_abi::arch::{Aarch64BootArchInfo, KERNEL_PE_BASE};
use super::interrupts::entry::aarch64_exception_vectors;
use super::interrupts::init::init_boot_interrupts;

pub struct Aarch64Platform;

impl Platform for Aarch64Platform {
    type BootArchInfo = Aarch64BootArchInfo;

    const NAME: &'static str = "aarch64";
    const KERNEL_IMAGE_BASE: u64 = KERNEL_PE_BASE;

    fn init_early_kernel() {
        VBAR_EL1.set(&raw const aarch64_exception_vectors as u64);
        isb(SY);
    }

    fn init_boot_processor() {
        DAIF.set(0xf << 6);

        <Self as DebugTransportPlatform>::init_debug_metadata_transport();
        init_boot_interrupts();
    }
}
