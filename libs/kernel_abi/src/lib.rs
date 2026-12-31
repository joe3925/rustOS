#![no_std]

use core::slice;
use core::fmt::Debug;
use core::ops::{Deref, DerefMut};
use core::ptr::{null, null_mut};
use core::slice::from_raw_parts_mut;
use core::str::from_utf8_unchecked;

pub mod arch;
mod exports;
pub mod layout;

pub const LEEWARD_BOOT_INFO_MAGIC: u64 = 0x5255_5354_4F53_5045;

pub const MAX_BOOT_MEMORY_REGIONS: usize = 512;
pub const BOOT_ABI_VERSION: u32 = 4;
pub const BOOT_SETUP: u32 = 1 << 0;
pub const MAX_KERNEL_SECTIONS: usize = 96;
pub const MAX_KERNEL_IMPORT_SYMBOLS: usize = 512;
pub const MAX_KERNEL_EXPORT_SYMBOLS: usize = 1024;
pub const MAX_KERNEL_SYMBOL_STRING_BYTES: usize = 128 * 1024;
pub const MAX_BOOT_DRIVERS: usize = 256;

pub trait BootArchInfo: Copy + Debug {
    const EMPTY: Self;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct EmptyArchInfo {
    pub reserved: u64,
}

impl BootArchInfo for EmptyArchInfo {
    const EMPTY: Self = Self { reserved: 0 };
}

#[derive(Debug)]
#[repr(C)]
pub struct BootInfo<A: BootArchInfo = EmptyArchInfo> {
    pub magic: u64,
    pub version: u32,
    pub flags: u32,
    pub rsdp_addr: Optional<u64>,
    pub arch_info: A,
    pub memory_regions: MemoryRegions,
    pub framebuffer: Optional<FrameBuffer>,
    pub fdt_header: Optional<*const FdtHeader>,
    pub kernel_imports: KernelSymbols,
    pub kernel_exports: KernelSymbols,
    pub system_partition: [u8; 16],
    pub read_only: bool,
    pub payload: BootPayload,
    pub kernel_addr: u64,
    pub kernel_len: u64,
    pub kernel_image_offset: u64,
    pub kernel_image_base: u64,
    pub kernel_image_size: u64,
    pub kernel_entry: u64,
    pub kernel_text: Optional<KernelTextSection>,
    pub kernel_sections: KernelSections,
    pub unix_seconds: Optional<i64>,
    pub nanoseconds: u32,
    pub random_seed: Optional<[u8; 32]>,
}

impl<A: BootArchInfo> BootInfo<A> {
    pub const fn empty() -> Self {
        Self {
            magic: LEEWARD_BOOT_INFO_MAGIC,
            version: BOOT_ABI_VERSION,
            flags: 0,
            rsdp_addr: Optional::None,
            arch_info: A::EMPTY,
            memory_regions: MemoryRegions {
                ptr: null_mut(),
                len: 0,
            },
            framebuffer: Optional::None,
            fdt_header: Optional::None,
            kernel_imports: KernelSymbols {
                ptr: null(),
                len: 0,
            },
            kernel_exports: KernelSymbols {
                ptr: null(),
                len: 0,
            },
            system_partition: [0; 16],
            read_only: false,
            payload: BootPayload::empty(),
            kernel_addr: 0,
            kernel_len: 0,
            kernel_image_offset: 0,
            kernel_image_base: 0,
            kernel_image_size: 0,
            kernel_entry: 0,
            kernel_text: Optional::None,
            unix_seconds: Optional::None,
            nanoseconds: 0,
            random_seed: Optional::None,
            kernel_sections: KernelSections {
                ptr: null(),
                len: 0,
            },
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BootSlice<T> {
    ptr: *const T,
    len: usize,
}

unsafe impl<T: Sync> Sync for BootSlice<T> {}

impl<T> BootSlice<T> {
    pub const fn empty() -> Self { Self { ptr: null(), len: 0 } }

    pub const fn from_static(values: &'static [T]) -> Self {
        Self { ptr: values.as_ptr(), len: values.len() }
    }

    pub const unsafe fn from_raw_parts(ptr: *const T, len: usize) -> Self {
        Self { ptr, len }
    }

    pub const fn as_ptr(&self) -> *const T { self.ptr }
    pub const fn len(&self) -> usize { self.len }
    pub const fn is_empty(&self) -> bool { self.len == 0 }

    pub fn as_slice(&self) -> &[T] {
        if self.len == 0 { return &[]; }
        unsafe { slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl<T> Deref for BootSlice<T> {
    type Target = [T];
    fn deref(&self) -> &Self::Target { self.as_slice() }
}

pub type BootByteSlice = BootSlice<u8>;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BootDriverInfo {
    pub service_name: BootByteSlice,
    pub image_path: BootByteSlice,
    pub toml_path: BootByteSlice,
    pub image: BootByteSlice,
    pub toml: BootByteSlice,
    pub role: u32,
    pub unload: u32,
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct BootPayload {
    pub physical_address: u64,
    pub page_count: u64,
    pub drivers: BootSlice<BootDriverInfo>,
    pub snapshots: [BootByteSlice; 2],
    pub wal: BootByteSlice,
    pub initial_path: BootByteSlice,
    pub initial_image: BootByteSlice,
    pub library_paths: BootByteSlice,
}

impl BootPayload {
    pub fn valid_userspace_path(path: &str) -> bool {
        path.len() <= 4096
            && (path.starts_with("C:/") || path.starts_with("C:\\"))
            && path[3..].split(['/', '\\']).all(|part| {
                !part.is_empty() && !part.ends_with([' ', '.']) && !part.contains([':', '\0'])
            })
    }

    pub fn valid_initial_process(path: &str) -> bool {
        Self::valid_userspace_path(path)
            && path[3..].contains(['/', '\\'])
            && path.rsplit_once('.').is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("exe"))
    }

    pub const fn empty() -> Self {
        Self {
            physical_address: 0,
            page_count: 0,
            drivers: BootSlice::empty(),
            snapshots: [BootByteSlice::empty(); 2],
            wal: BootByteSlice::empty(),
            initial_path: BootByteSlice::empty(),
            initial_image: BootByteSlice::empty(),
            library_paths: BootByteSlice::empty(),
        }
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct FdtHeader {
    pub magic: u32,
    pub totalsize: u32,
    pub off_dt_struct: u32,
    pub off_dt_strings: u32,
    pub off_mem_rsvmap: u32,
    pub version: u32,
    pub last_comp_version: u32,
    pub boot_cpuid_phys: u32,
    pub size_dt_strings: u32,
    pub size_dt_struct: u32,
}

impl FdtHeader {
    pub const MAGIC: u32 = 0xd00d_feed;

    #[inline]
    pub fn magic(&self) -> u32 {
        u32::from_be(self.magic)
    }

    #[inline]
    pub fn total_size(&self) -> u32 {
        u32::from_be(self.totalsize)
    }

    #[inline]
    pub fn struct_offset(&self) -> u32 {
        u32::from_be(self.off_dt_struct)
    }

    #[inline]
    pub fn strings_offset(&self) -> u32 {
        u32::from_be(self.off_dt_strings)
    }

    #[inline]
    pub fn strings_size(&self) -> u32 {
        u32::from_be(self.size_dt_strings)
    }

    #[inline]
    pub fn struct_size(&self) -> u32 {
        u32::from_be(self.size_dt_struct)
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct MemoryRegions {
    ptr: *mut MemoryRegion,
    len: usize,
}

impl MemoryRegions {
    pub const unsafe fn from_raw_parts(ptr: *mut MemoryRegion, len: usize) -> Self {
        Self { ptr, len }
    }

    pub const fn as_ptr(&self) -> *const MemoryRegion {
        self.ptr.cast_const()
    }

    pub const fn as_mut_ptr(&mut self) -> *mut MemoryRegion {
        self.ptr
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Deref for MemoryRegions {
    type Target = [MemoryRegion];

    fn deref(&self) -> &Self::Target {
        if self.len == 0 {
            return &[];
        }
        unsafe { slice::from_raw_parts(self.ptr, self.len) }
    }
}

impl DerefMut for MemoryRegions {
    fn deref_mut(&mut self) -> &mut Self::Target {
        if self.len == 0 {
            return &mut [];
        }
        unsafe { from_raw_parts_mut(self.ptr, self.len) }
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(C)]
pub struct MemoryRegion {
    pub start: u64,
    pub end: u64,
    pub kind: MemoryRegionKind,
}

impl MemoryRegion {
    pub const fn empty() -> Self {
        Self {
            start: 0,
            end: 0,
            kind: MemoryRegionKind::Bootloader,
        }
    }
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[repr(C)]
pub enum MemoryRegionKind {
    Usable,
    Bootloader,
    Reserved,
    Unknown(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(C)]
pub enum Optional<T> {
    Some(T),
    None,
}

impl<T> Optional<T> {
    pub fn into_option(self) -> Option<T> {
        self.into()
    }

    pub const fn as_ref(&self) -> Option<&T> {
        match self {
            Self::Some(value) => Some(value),
            Self::None => None,
        }
    }

    pub fn as_mut(&mut self) -> Option<&mut T> {
        match self {
            Self::Some(value) => Some(value),
            Self::None => None,
        }
    }
}

impl<T> From<Option<T>> for Optional<T> {
    fn from(value: Option<T>) -> Self {
        match value {
            Some(value) => Self::Some(value),
            None => Self::None,
        }
    }
}

impl<T> From<Optional<T>> for Option<T> {
    fn from(value: Optional<T>) -> Self {
        match value {
            Optional::Some(value) => Some(value),
            Optional::None => None,
        }
    }
}

#[derive(Debug)]
#[repr(C)]
pub struct FrameBuffer {
    buffer_start: u64,
    info: FrameBufferInfo,
}

impl FrameBuffer {
    pub const unsafe fn new(buffer_start: u64, info: FrameBufferInfo) -> Self {
        Self { buffer_start, info }
    }

    pub fn buffer(&self) -> &[u8] {
        unsafe { slice::from_raw_parts(self.buffer_start as *const u8, self.info.byte_len) }
    }

    pub fn buffer_mut(&mut self) -> &mut [u8] {
        unsafe { from_raw_parts_mut(self.buffer_start as *mut u8, self.info.byte_len) }
    }
    pub unsafe fn into_buffer_mut<'a>(self) -> &'a mut [u8] {
        unsafe { from_raw_parts_mut(self.buffer_start as *mut u8, self.info.byte_len) }
    }

    pub const fn info(&self) -> FrameBufferInfo {
        self.info
    }

    pub const fn buffer_start(&self) -> u64 {
        self.buffer_start
    }
}

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct FrameBufferInfo {
    pub byte_len: usize,
    pub width: usize,
    pub height: usize,
    pub pixel_format: PixelFormat,
    pub bytes_per_pixel: usize,
    pub stride: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub enum PixelFormat {
    Rgb,
    Bgr,
    U8,
    Unknown {
        red_position: u8,
        green_position: u8,
        blue_position: u8,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct KernelSymbolString {
    ptr: *const u8,
    len: usize,
}

impl KernelSymbolString {
    pub const fn empty() -> Self {
        Self {
            ptr: null(),
            len: 0,
        }
    }

    pub const unsafe fn from_raw_parts(ptr: *const u8, len: usize) -> Self {
        Self { ptr, len }
    }

    pub const fn as_ptr(&self) -> *const u8 {
        self.ptr
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_str(&self) -> &str {
        if self.len == 0 {
            return "";
        }
        unsafe {
            let bytes = slice::from_raw_parts(self.ptr, self.len);
            from_utf8_unchecked(bytes)
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct KernelSymbol {
    pub name: KernelSymbolString,
    pub module: KernelSymbolString,
}

impl KernelSymbol {
    pub const fn empty() -> Self {
        Self {
            name: KernelSymbolString::empty(),
            module: KernelSymbolString::empty(),
        }
    }
}

pub type KernelSymbols = BootSlice<KernelSymbol>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct KernelTextSection {
    pub base: u64,
    pub size: u64,
}

pub type KernelSections = BootSlice<KernelSection>;

#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct KernelSection {
    pub name: [u8; 8],
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
    pub loaded_address: u64,
}

impl KernelSection {
    pub const fn empty() -> Self {
        Self {
            name: [0; 8],
            virtual_address: 0,
            virtual_size: 0,
            raw_offset: 0,
            raw_size: 0,
            characteristics: 0,
            loaded_address: 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct PeTlsDirectory64 {
    pub start_address_of_raw_data: u64,
    pub end_address_of_raw_data: u64,
    pub address_of_index: u64,
    pub address_of_callbacks: u64,
    pub size_of_zero_fill: u32,
    pub characteristics: u32,
}
