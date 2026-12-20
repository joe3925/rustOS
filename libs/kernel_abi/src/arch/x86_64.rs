use crate::{BootArchInfo, Optional, PeTlsDirectory64};

use crate::layout::x86_64::BOOT_VIRTUAL_LAYOUT;

pub const PE_MACHINE: u16 = 0x8664;
pub const INSTRUCTION_ALIGNMENT: u64 = 1;
pub const KERNEL_PE_BASE: u64 = BOOT_VIRTUAL_LAYOUT.kernel_image_base;

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct X86BootArchInfo {
    pub physical_memory_offset: u64,
    pub physical_memory_len: u64,
    pub pe_tls_directory: Optional<PeTlsDirectory64>,
}

impl X86BootArchInfo {
    pub const fn empty() -> Self {
        Self {
            physical_memory_offset: 0,
            physical_memory_len: 0,
            pe_tls_directory: Optional::None,
        }
    }
}

impl BootArchInfo for X86BootArchInfo {
    const EMPTY: Self = Self::empty();
}
