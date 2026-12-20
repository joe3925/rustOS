use crate::console::write_metadata_bytes;
use core::arch::asm;
use crate::arch::debug_transport;
use crate::platform::{DebugPlatform, DebugTransportPlatform};
use super::platform::X86Platform;
use super::serial::{init_once, try_read_byte};
use x86_64::structures::idt::InterruptDescriptorTable;
#[cfg(any(feature = "kernel-bench", feature = "kernel-correctness"))]
use kernel_types::port::Port;

pub(crate) fn poll_rx_once() {
    debug_transport::poll_rx_once(try_read_byte);
}

fn metadata_sink(bytes: &[u8]) -> bool {
    debug_transport::metadata_sink(bytes, try_read_byte, write_metadata_bytes)
}

impl DebugTransportPlatform for X86Platform {
    fn init_debug_metadata_transport() {
        debug_transport::initialize(init_once, metadata_sink, try_read_byte);
    }

    fn sync_debug_module_load(module_id: u32) {
        debug_transport::sync_debug_module_load(module_id, poll_rx_once);
    }
}

impl DebugPlatform for X86Platform {
    fn breakpoint() {
        unsafe {
            asm!("int 3");
        }
    }

    #[cfg(any(feature = "kernel-bench", feature = "kernel-correctness"))]
    fn signal_benchmark_exit(success: bool) {
        unsafe { Port::<u32>::new(0xf4).write(if success { 0x10 } else { 0x11 }) };
    }

    fn panic_barrier() {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe { asm!("mfence", options(nostack, preserves_flags)) };
    }

    fn fatal_reset() -> ! {
        static EMPTY_IDT: InterruptDescriptorTable = InterruptDescriptorTable::new();
        unsafe {
            EMPTY_IDT.load();
            asm!("ud2", options(noreturn));
        }
    }
}
