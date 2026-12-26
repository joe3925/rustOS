use super::UserMemoryLock;
use crate::memory::paging::frame_alloc::KernelFrameAllocator;
use crate::memory::paging::layout::base_page_size;
use crate::memory::paging::map::{map_contiguous_physical_range, unmap_borrowed};
use crate::memory::paging::types::MappingSize;
use crate::platform::{ActivePlatform, PagingPlatform};
use crate::util::boot_info;
use alloc::borrow::Cow;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ptr::copy_nonoverlapping;
use core::slice::from_raw_parts;
use kernel_types::arch::{PageFlags, PhysAddr, VirtAddr};
use kernel_types::status::PageMapError;
use spin::Mutex;

static IMAGES: Mutex<BTreeMap<String, Weak<SharedPages>>> = Mutex::new(BTreeMap::new());

#[derive(Clone)]
pub(crate) struct ImagePage<'a> {
    pub bytes: Cow<'a, [u8]>,
    pub flags: PageFlags,
    pub private: bool,
}

impl ImagePage<'_> {
    pub(crate) fn bytes_mut(&mut self) -> Result<&mut [u8], PageMapError> {
        if let Cow::Borrowed(bytes) = &self.bytes {
            let mut owned = Vec::new();
            owned
                .try_reserve_exact(bytes.len())
                .map_err(|_| PageMapError::NoMemory)?;
            owned.extend_from_slice(bytes);
            self.bytes = Cow::Owned(owned);
        }
        Ok(self.bytes.to_mut())
    }

    fn shareable(&self) -> bool {
        !self.private && !self.flags.contains(PageFlags::WRITABLE)
    }
}

#[derive(Debug)]
struct Frame {
    physical: PhysAddr,
    flags: PageFlags,
}

impl Frame {
    fn new(page: &ImagePage<'_>) -> Result<Self, PageMapError> {
        let frame = Self {
            physical: KernelFrameAllocator::allocate_base_frame().ok_or(PageMapError::NoMemory)?,
            flags: page.flags,
        };
        let info = &boot_info().arch_info;
        let end = frame
            .physical
            .as_u64()
            .checked_add(page.bytes.len() as u64)
            .ok_or(PageMapError::NoMemoryMap)?;
        if end > info.physical_memory_len || info.physical_memory_offset.checked_add(end).is_none()
        {
            return Err(PageMapError::NoMemoryMap);
        }
        let address = info.physical_memory_offset + frame.physical.as_u64();
        unsafe {
            copy_nonoverlapping(page.bytes.as_ptr(), address as *mut u8, page.bytes.len());
            if !page.flags.contains(PageFlags::NO_EXECUTE) {
                ActivePlatform::clean_executable_mapping_write(
                    VirtAddr::new(address),
                    page.bytes.len(),
                );
            }
        }
        Ok(frame)
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        unsafe {
            KernelFrameAllocator::free_mapping_frame(
                self.physical,
                MappingSize {
                    bytes: base_page_size(),
                },
            );
        }
    }
}

#[derive(Debug)]
struct SharedPages {
    frames: Vec<Option<Frame>>,
}

#[derive(Debug)]
pub(super) struct ImageMapping {
    pub(super) size: u64,
    _shared: Option<Arc<SharedPages>>,
    _private: Vec<Frame>,
}

impl UserMemoryLock<'_> {
    pub(crate) fn map_image(
        &mut self,
        base: VirtAddr,
        pages: &[ImagePage<'_>],
        library: Option<&str>,
    ) -> Result<(), PageMapError> {
        let page_size = base_page_size();
        let size = (pages.len() as u64)
            .checked_mul(page_size)
            .ok_or(PageMapError::NoMemory)?;
        let start = base.as_u64();
        let end = start.checked_add(size).ok_or(PageMapError::NoMemory)?;
        let layout = ActivePlatform::user_virtual_layout();
        if self.tree.closed
            || start < layout.start
            || end > layout.end
            || size == 0
            || !start.is_multiple_of(page_size)
            || self.is_pinned(start, end)
            || self.tree.images.contains_key(&start)
            || pages.iter().any(|p| {
                p.bytes.len() != page_size as usize
                    || !p
                        .flags
                        .contains(PageFlags::PRESENT | PageFlags::USER_ACCESSIBLE)
                    || (p.flags.contains(PageFlags::WRITABLE)
                        && !p.flags.contains(PageFlags::NO_EXECUTE))
            })
        {
            return Err(PageMapError::TranslationFailed);
        }

        let mut shared = None;
        if let Some(path) = library {
            let key = path.to_ascii_lowercase();
            let mut candidate = None;
            loop {
                let previous = {
                    let mut cache = IMAGES.lock();
                    cache.retain(|_, image| image.strong_count() != 0);
                    cache.get(&key).and_then(Weak::upgrade)
                };
                if let Some(image) = &previous
                    && image.frames.len() == pages.len()
                    && image.frames.iter().zip(pages).all(|(frame, page)| {
                        let Some(frame) = frame else {
                            return !page.shareable();
                        };
                        let address =
                            boot_info().arch_info.physical_memory_offset + frame.physical.as_u64();
                        page.shareable()
                            && frame.flags == page.flags
                            && unsafe {
                                from_raw_parts(address as *const u8, page_size as usize)
                                    == page.bytes.as_ref()
                            }
                    })
                {
                    shared = previous;
                    break;
                }
                if candidate.is_none() {
                    let mut frames = Vec::new();
                    frames
                        .try_reserve_exact(pages.len())
                        .map_err(|_| PageMapError::NoMemory)?;
                    for page in pages {
                        frames.push(if page.shareable() {
                            Some(Frame::new(page)?)
                        } else {
                            None
                        });
                    }
                    candidate = Some(
                        Arc::try_new(SharedPages { frames }).map_err(|_| PageMapError::NoMemory)?,
                    );
                }
                let mut cache = IMAGES.lock();
                if cache.get(&key).is_some_and(|current| {
                    current.strong_count() != 0
                        && previous
                            .as_ref()
                            .is_none_or(|old| current.as_ptr() != Arc::as_ptr(old))
                }) {
                    continue;
                }
                cache.insert(key, Arc::downgrade(candidate.as_ref().unwrap()));
                shared = candidate;
                break;
            }
        }

        let mut private = Vec::new();
        let count = pages
            .iter()
            .filter(|p| shared.is_none() || !p.shareable())
            .count();
        private
            .try_reserve_exact(count)
            .map_err(|_| PageMapError::NoMemory)?;
        for page in pages {
            if shared.is_none() || !page.shareable() {
                private.push(Frame::new(page)?);
            }
        }
        ActivePlatform::finish_executable_mapping_writes();
        let root = self.owner.address_space_root;
        let mut private_frames = private.iter();
        for index in 0..pages.len() {
            let frame = shared
                .as_ref()
                .and_then(|s| s.frames[index].as_ref())
                .unwrap_or_else(|| private_frames.next().unwrap());
            let offset = index as u64 * page_size;
            if let Err(error) = unsafe {
                map_contiguous_physical_range(
                    root,
                    base + offset,
                    frame.physical,
                    page_size,
                    frame.flags,
                    None,
                )
            } {
                unsafe { unmap_borrowed(root, base, offset) };
                return Err(error);
            }
        }
        self.tree.images.insert(
            start,
            ImageMapping {
                size,
                _shared: shared,
                _private: private,
            },
        );
        Ok(())
    }
}
