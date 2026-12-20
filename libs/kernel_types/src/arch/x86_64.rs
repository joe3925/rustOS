use core::arch::asm;
use crate::arch::{
    MmioPlatform, PageFlags, PhysAddr, PlatformInfo, VirtAddr,
};
use crate::port::PortAccess;
use crate::status::{PageMapError, PageMapFailure};
use x86_64::instructions::port::Port;
use x86_64::structures::paging::{PageTableFlags, Size1GiB, Size2MiB, Size4KiB, page};
use x86_64::structures::paging::mapper::MapToError;

pub struct Platform;

pub type X86Platform = Platform;

impl PlatformInfo for Platform {
    const NAME: &'static str = "x86_64";

    const SIMD_BYTES: usize = if cfg!(target_feature = "avx512bw") {
        64
    } else if cfg!(target_feature = "avx2") {
        32
    } else {
        16
    };
    const HAS_PORT_IO: bool = true;
    const HAS_I8042: bool = true;

    #[inline(always)]
    fn capture_instruction_pointer() -> usize {
        let instruction_pointer: usize;
        unsafe {
            asm!(
                "lea {}, [rip]",
                out(reg) instruction_pointer,
                options(nomem, nostack, preserves_flags),
            );
        }
        instruction_pointer
    }

    fn cycle_counter() -> u64 {
        let lo: u32;
        let hi: u32;
        unsafe {
            asm!(
                "rdtsc",
                out("eax") lo,
                out("edx") hi,
                options(nomem, nostack, preserves_flags)
            );
        }
        ((hi as u64) << 32) | (lo as u64)
    }
}

impl MmioPlatform for Platform {
    #[inline(always)]
    unsafe fn read_mmio_u32(address: VirtAddr) -> u32 {
        let value: u32;
        unsafe {
            asm!(
                "mov {value:e}, dword ptr [{address}]",
                value = lateout(reg) value,
                address = in(reg) address.as_u64(),
                options(nostack, preserves_flags),
            );
        }
        value
    }

    #[inline(always)]
    unsafe fn write_mmio_u32(address: VirtAddr, value: u32) {
        unsafe {
            asm!(
                "mov dword ptr [{address}], {value:e}",
                address = in(reg) address.as_u64(),
                value = in(reg) value,
                options(nostack, preserves_flags),
            );
        }
    }
}

impl PortAccess for Platform {
    #[inline]
    unsafe fn read_u8(port: u16) -> u8 {
        let mut port = Port::<u8>::new(port);
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe { port.read() }
    }

    #[inline]
    unsafe fn read_u16(port: u16) -> u16 {
        let mut port = Port::<u16>::new(port);
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe { port.read() }
    }

    #[inline]
    unsafe fn read_u32(port: u16) -> u32 {
        let mut port = Port::<u32>::new(port);
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe { port.read() }
    }

    #[inline]
    unsafe fn write_u8(port: u16, value: u8) {
        let mut port = Port::<u8>::new(port);
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe { port.write(value) }
    }

    #[inline]
    unsafe fn write_u16(port: u16, value: u16) {
        let mut port = Port::<u16>::new(port);
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe { port.write(value) }
    }

    #[inline]
    unsafe fn write_u32(port: u16, value: u32) {
        let mut port = Port::<u32>::new(port);
        #[cfg_attr(irq_check, irq::allow_incomplete(unsafe))]
        unsafe { port.write(value) }
    }
}

impl From<x86_64::VirtAddr> for VirtAddr {
    fn from(value: x86_64::VirtAddr) -> Self {
        Self::new(value.as_u64())
    }
}

impl From<VirtAddr> for x86_64::VirtAddr {
    fn from(value: VirtAddr) -> Self {
        x86_64::VirtAddr::new(value.as_u64())
    }
}

impl From<x86_64::PhysAddr> for PhysAddr {
    fn from(value: x86_64::PhysAddr) -> Self {
        Self::new(value.as_u64())
    }
}

impl From<PhysAddr> for x86_64::PhysAddr {
    fn from(value: PhysAddr) -> Self {
        x86_64::PhysAddr::new(value.as_u64())
    }
}

impl From<PageTableFlags> for PageFlags {
    fn from(value: PageTableFlags) -> Self {
        Self::from_bits_retain(value.bits())
    }
}

impl From<PageFlags> for PageTableFlags {
    fn from(value: PageFlags) -> Self {
        PageTableFlags::from_bits_truncate(value.bits())
    }
}

impl From<MapToError<Size4KiB>> for PageMapError {
    fn from(e: MapToError<Size4KiB>) -> Self {
        PageMapError::Page4KiB(PageMapFailure::from(e))
    }
}

impl From<MapToError<Size2MiB>> for PageMapError {
    fn from(e: MapToError<Size2MiB>) -> Self {
        PageMapError::Page2MiB(PageMapFailure::from(e))
    }
}

impl From<MapToError<Size1GiB>> for PageMapError {
    fn from(e: MapToError<Size1GiB>) -> Self {
        PageMapError::Page1GiB(PageMapFailure::from(e))
    }
}

impl<S> From<MapToError<S>> for PageMapFailure
where
    S: page::PageSize,
{
    fn from(e: MapToError<S>) -> Self {
        match e {
            MapToError::FrameAllocationFailed => {
                PageMapFailure::FrameAllocationFailed
            }
            MapToError::PageAlreadyMapped(_) => {
                PageMapFailure::PageAlreadyMapped
            }
            MapToError::ParentEntryHugePage => {
                PageMapFailure::ParentEntryHugePage
            }
        }
    }
}

macro_rules! chkstk {
    ($name:ident) => {
        #[unsafe(naked)]
        #[unsafe(no_mangle)]
        pub unsafe extern "C" fn $name() {
            core::arch::naked_asm!(
                "test rax, rax",
                "jnz 2f",
                "mov rax, rcx",
                "2:",
                "mov r10, rax",
                "mov r11, rsp",
                "cmp r10, 0x1000",
                "jb 4f",
                "3:",
                "sub r11, 0x1000",
                "test byte ptr [r11], 0",
                "sub r10, 0x1000",
                "cmp r10, 0x1000",
                "jae 3b",
                "4:",
                "sub r11, r10",
                "test byte ptr [r11], 0",
                "ret"
            );
        }
    };
}

chkstk!(__chkstk);
chkstk!(__chkstk_ms);
