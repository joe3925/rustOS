use core::arch::asm;
use crate::arch::{
    PageFlags, PhysAddr, PlatformInfo, VirtAddr,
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
