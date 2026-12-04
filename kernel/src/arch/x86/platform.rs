use crate::platform::{AddressSpacePlatform, DebugTransportPlatform, InterruptPlatform, Platform};
use kernel_abi::arch::{KERNEL_PE_BASE, X86BootArchInfo};
use super::gdt::PER_CPU_GDT;
use super::idt::table::load_idt;
use super::syscalls::syscall::syscall_init;

pub struct X86Platform;

impl Platform for X86Platform {
    type BootArchInfo = X86BootArchInfo;

    const NAME: &'static str = "x86_64";
    const KERNEL_IMAGE_BASE: u64 = KERNEL_PE_BASE;

    fn init_early_kernel() {
        super::serial::init_once();
    }

    fn init_boot_processor() {
        load_idt();
        Self::init_kernel_root();
        unsafe {
            PER_CPU_GDT.lock().init_gdt();
        }
        Self::disable_interrupts();
        syscall_init();
        <Self as DebugTransportPlatform>::init_debug_metadata_transport();
    }
}
