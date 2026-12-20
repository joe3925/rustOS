use crate::console::write_metadata_bytes;
use core::arch::asm;
use crate::arch::debug_transport;
use crate::machine::machine_info;
use crate::platform::{CpuPlatform, DebugPlatform, DebugTransportPlatform};
use super::cpu::psci_call;
use super::platform::Aarch64Platform;
use super::serial::{try_read_byte};

const PSCI_SYSTEM_RESET: u64 = 0x8400_0009;

pub(crate) fn poll_rx_once() {
    debug_transport::poll_rx_once(try_read_byte);
}

fn metadata_sink(bytes: &[u8]) -> bool {
    debug_transport::metadata_sink(bytes, try_read_byte, write_metadata_bytes)
}

pub(crate) fn init_debug_metadata_transport() {
    debug_transport::initialize(|| {}, metadata_sink, try_read_byte);
}

impl DebugTransportPlatform for Aarch64Platform {
    fn init_debug_metadata_transport() {
        init_debug_metadata_transport();
    }

    fn sync_debug_module_load(module_id: u32) {
        debug_transport::sync_debug_module_load(module_id, poll_rx_once);
    }
}

impl DebugPlatform for Aarch64Platform {
    fn breakpoint() {
        unsafe {
            asm!("brk #0", options(nomem, nostack));
        }
    }

    #[cfg(any(feature = "kernel-bench", feature = "kernel-correctness"))]
    fn signal_benchmark_exit(_success: bool) {
        if let Some(conduit) = machine_info().cpu_topology().psci_conduit {
            psci_call(conduit, 0x8400_0008, 0, 0, 0);
        }
    }

    fn panic_barrier() {
        #[cfg_attr(irq_check, irq::trusted(unsafe))]
        unsafe { asm!("dsb sy", options(nostack, preserves_flags)) };
    }

    fn fatal_reset() -> ! {
        if let Some(conduit) = machine_info().cpu_topology().psci_conduit {
            psci_call(conduit, PSCI_SYSTEM_RESET, 0, 0, 0);
        }
        <Aarch64Platform as CpuPlatform>::halt()
    }
}
