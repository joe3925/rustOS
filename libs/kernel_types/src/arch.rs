use bitflags::bitflags;
use core::ops::{Add, AddAssign, Sub};

#[cfg(not(target_pointer_width = "64"))]
compile_error!("SparseRangeRadix requires 64-bit pointers");

#[cfg(target_arch = "x86_64")]
#[path = "arch/x86_64.rs"]
pub mod x86;

#[cfg(target_arch = "x86_64")]
pub use x86::Platform;

#[cfg(target_arch = "x86_64")]
#[path = "arch/coherent.rs"]
pub(crate) mod dma;

#[cfg(target_arch = "aarch64")]
#[path = "arch/aarch64.rs"]
pub mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64::Platform;

#[cfg(target_arch = "aarch64")]
#[path = "arch/aarch64/dma.rs"]
pub(crate) mod dma;

#[cfg(all(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    any(test, feature = "hosted-tests")
))]
pub struct Platform;

#[cfg(all(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    any(test, feature = "hosted-tests")
))]
#[path = "arch/coherent.rs"]
pub(crate) mod dma;

pub trait PlatformInfo {
    const NAME: &'static str;
    const SIMD_BYTES: usize;
    const HAS_PORT_IO: bool;
    const HAS_I8042: bool;

    fn capture_instruction_pointer() -> usize;
    fn cycle_counter() -> u64;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranslatedBlock {
    pub phys_addr: PhysAddr,
    pub block_size: u64,
}

pub trait MmioPlatform: PlatformInfo {
    unsafe fn read_mmio_u32(address: VirtAddr) -> u32;
    unsafe fn write_mmio_u32(address: VirtAddr, value: u32);
}

pub trait PagingPlatform: PlatformInfo {
    fn translate_addr(addr: VirtAddr) -> Option<TranslatedBlock>;
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VirtAddr(u64);

impl VirtAddr {
    pub const fn new(addr: u64) -> Self {
        Self(addr)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub fn from_ptr<T>(ptr: *const T) -> Self {
        Self(ptr as u64)
    }

    pub const fn as_ptr<T>(self) -> *const T {
        self.0 as *const T
    }

    pub const fn as_mut_ptr<T>(self) -> *mut T {
        self.0 as *mut T
    }
}

impl Add<u64> for VirtAddr {
    type Output = Self;

    fn add(self, rhs: u64) -> Self::Output {
        Self(self.0 + rhs)
    }
}

impl AddAssign<u64> for VirtAddr {
    fn add_assign(&mut self, rhs: u64) {
        self.0 += rhs;
    }
}

impl Sub for VirtAddr {
    type Output = u64;

    fn sub(self, rhs: Self) -> Self::Output {
        self.0 - rhs.0
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PhysAddr(u64);

impl PhysAddr {
    pub const fn new(addr: u64) -> Self {
        Self(addr)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AddressSpaceRoot(u64);

impl AddressSpaceRoot {
    pub const unsafe fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }

    pub const fn physical_address(self) -> PhysAddr {
        PhysAddr::new(self.0)
    }
}

bitflags! {
    #[repr(transparent)]
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct PageFlags: u64 {
        const PRESENT = 1 << 0;
        const WRITABLE = 1 << 1;
        const USER_ACCESSIBLE = 1 << 2;
        const WRITE_THROUGH = 1 << 3;
        const NO_CACHE = 1 << 4;
        const ACCESSED = 1 << 5;
        const DIRTY = 1 << 6;
        const HUGE_PAGE = 1 << 7;
        const GLOBAL = 1 << 8;
        const NO_EXECUTE = 1 << 63;
        const _ = !0;
    }
}

#[cfg(all(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    any(test, feature = "hosted-tests")
))]
impl PlatformInfo for Platform {
    const NAME: &'static str = "generic";
    const SIMD_BYTES: usize = 16;
    const HAS_PORT_IO: bool = false;
    const HAS_I8042: bool = false;

    fn capture_instruction_pointer() -> usize {
        0
    }

    fn cycle_counter() -> u64 {
        0
    }
}

impl PagingPlatform for Platform {
    fn translate_addr(addr: VirtAddr) -> Option<TranslatedBlock> {
        resolve_virtual_range_frame(addr).map(|(block_size, phys_addr)| TranslatedBlock {
            phys_addr,
            block_size,
        })
    }
}

#[cfg(any(test, feature = "hosted-tests"))]
fn resolve_virtual_range_frame(addr: VirtAddr) -> Option<(u64, PhysAddr)> {
    Some((4096, PhysAddr::new(addr.as_u64())))
}

#[cfg(not(any(test, feature = "hosted-tests")))]
fn resolve_virtual_range_frame(addr: VirtAddr) -> Option<(u64, PhysAddr)> {
    unsafe extern "C" {
        #[link_name = "resolve_virtual_range_frame"]
        fn sys_resolve_virtual_range_frame(
            root: AddressSpaceRoot,
            addr: VirtAddr,
        ) -> Option<(u64, PhysAddr)>;
        fn kernel_address_space_root() -> AddressSpaceRoot;
    }

    unsafe { sys_resolve_virtual_range_frame(kernel_address_space_root(), addr) }
}
