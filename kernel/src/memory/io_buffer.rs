use alloc::sync::Arc;
use core::fmt;
use core::fmt::{Debug, Formatter};
use crate::memory::paging::address_space::kernel_address_space_root;
use crate::memory::paging::layout::base_page_size;
use crate::memory::paging::map::{
    map_contiguous_physical_range, unmap_kernel_range_keep_frames_unchecked,
};
use crate::memory::paging::types::PhysicalMemoryIter;
use crate::memory::paging::virt_tracker::reserve_auto_kernel_range;
use crate::memory::user_pins::UserRangePin;
use kernel_types::arch::{PageFlags, PhysAddr};
use kernel_types::dma::{
    FromDevice, IoBuffer, IoBufferBacking, IoBufferBackingConfig,
    IoBufferError, ToDevice,
};
use kernel_types::memory::{KernelMapping, PhysicalMappingCache};
use kernel_types::status::PageMapError;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserBufferAccess {
    Read = 0,
    ReadWrite = 1,
}

impl UserBufferAccess {
    pub fn from_raw(raw: u32) -> Option<Self> {
        match raw {
            0 => Some(Self::Read),
            1 => Some(Self::ReadWrite),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub struct KernelIoMapping {
    mapping: KernelMapping,
}

impl KernelIoMapping {
    /// This will map the Physical Memory Range to a contiguous virtual region from the kernels dynamic range.
    /// The mappings will be writable.
    fn map_pages(mut physical_memory: PhysicalMemoryIter<'_>) -> Result<Self, PageMapError> {
        let mapped_len = physical_memory.len();
        if mapped_len == 0 {
            return Err(PageMapError::NoMemory);
        }

        let reservation = reserve_auto_kernel_range(mapped_len).map_err(|_| PageMapError::NoMemory)?;
        let base = reservation.start();
        let flags = PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::GLOBAL;
        let mut mapped = 0u64;

        let result = (|| {
            for extent in &mut physical_memory {
                let extent_len = extent.len();
                let next_mapped = mapped.checked_add(extent_len).ok_or(PageMapError::NoMemory)?;
                if next_mapped > mapped_len {
                    return Err(PageMapError::TranslationFailed);
                }
                unsafe {
                    map_contiguous_physical_range(
                        kernel_address_space_root(),
                        base + mapped,
                        PhysAddr::new(extent.physical_address()),
                        extent_len,
                        flags,
                        Some(PhysicalMappingCache::Cached),
                    )?;
                }
                mapped = next_mapped;
            }
            if mapped != mapped_len {
                return Err(PageMapError::TranslationFailed);
            }
            Ok(())
        })();
        if let Err(error) = result {
            if mapped != 0 {
                unsafe { unmap_kernel_range_keep_frames_unchecked(base, mapped) };
            }
            return Err(error);
        }

        let mapping = unsafe { reservation.into_borrowed_mapping(0, mapped_len) }
            .map_err(|reservation| {
                unsafe { unmap_kernel_range_keep_frames_unchecked(base, mapped_len) };
                drop(reservation);
                PageMapError::TranslationFailed
            })?;
        Ok(Self { mapping })
    }
}

pub struct MappedIoBufferBacking {
    backing: Arc<IoBufferBacking<'static>>,
    access: UserBufferAccess,
}

impl Debug for MappedIoBufferBacking {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MappedIoBufferBacking")
            .field("length", &self.backing.len())
            .field("access", &self.access)
            .finish()
    }
}

impl MappedIoBufferBacking {
    /// Maps a pinned user address range into kernel space, returns a backing io buffer
    /// Saftey: The pinned range must live as long as the returned backing
    pub unsafe fn new(
        pinned_memory: UserRangePin,
        length: usize,
        access: UserBufferAccess,
    ) -> Result<Self, IoBufferError> {
        if length == 0 || length as u64 > pinned_memory.len() {
            return Err(IoBufferError::InvalidRange);
        }

        let page_size = base_page_size();
        let page_offset = pinned_memory.base_address().as_u64() & (page_size - 1);

        let mapping = KernelIoMapping::map_pages((&pinned_memory).into_iter())
            .map_err(|_| IoBufferError::InvalidRange)?;

        let mapped_offset =
            usize::try_from(page_offset).map_err(|_| IoBufferError::InvalidRange)?;
        let backing = unsafe {
            IoBufferBacking::from_pinned_mapping(
                mapping.mapping,
                pinned_memory,
                mapped_offset,
                length,
                access == UserBufferAccess::ReadWrite,
                IoBufferBackingConfig::worst_case_for_len(length),
            )?
        };
        Ok(Self { backing, access })
    }

    pub fn create_to_device(
        self: Arc<Self>,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'static, 'static, ToDevice>, IoBufferError> {
        self.backing.lease_to_device(offset, len)
    }

    pub fn create_from_device(
        self: Arc<Self>,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'static, 'static, FromDevice>, IoBufferError> {
        if self.access != UserBufferAccess::ReadWrite {
            return Err(IoBufferError::InvalidBackingKind);
        }
        self.backing.lease_from_device(offset, len)
    }

    pub fn len(&self) -> usize {
        self.backing.len()
    }

    pub fn access(&self) -> UserBufferAccess {
        self.access
    }
}
