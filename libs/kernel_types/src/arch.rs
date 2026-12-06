use bitflags::bitflags;
use core::ops::{Add, AddAssign, Sub};

#[cfg(target_arch = "x86_64")]
#[path = "arch/x86_64.rs"]
pub mod x86;

#[cfg(target_arch = "x86_64")]
pub use x86::Platform;

#[cfg(target_arch = "aarch64")]
#[path = "arch/aarch64.rs"]
pub mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use aarch64::Platform;

#[cfg(all(
    not(any(target_arch = "x86_64", target_arch = "aarch64")),
    any(test, feature = "hosted-tests")
))]
pub struct Platform;

pub trait PlatformInfo {
    const NAME: &'static str;
    fn cycle_counter() -> u64;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TranslatedBlock {
    pub phys_addr: PhysAddr,
    pub block_size: u64,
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
