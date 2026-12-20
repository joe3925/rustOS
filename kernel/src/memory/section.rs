use crate::memory::paging::layout::{align_up_to_base_page, base_page_size};
use crate::memory::paging::map::{allocate_auto_kernel_mapping, kernel_virt_to_phys};
use crate::memory::user_pins::UserView;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ptr::write_bytes;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_types::arch::{PageFlags, PhysAddr};
use kernel_types::memory::{KernelMapping, PhysicalMappingCache};
use kernel_types::status::PageMapError;
use spin::Mutex;

static NEXT_REGION: AtomicU64 = AtomicU64::new(1);
static REGIONS: Mutex<BTreeMap<u64, Arc<Region>>> = Mutex::new(BTreeMap::new());

#[derive(Debug)]
struct State {
    removed: bool,
    acquired: bool,
    views: Vec<Arc<UserView>>,
}

#[derive(Debug)]
struct Region {
    start: u64,
    size: u64,
    cache: Option<PhysicalMappingCache>,
    state: Mutex<State>,
}

#[derive(Debug)]
pub struct MemorySection {
    region: Arc<Region>,
    pages: Option<KernelMapping>,
}

pub fn register_region(start: u64, size: u64, cache: PhysicalMappingCache) -> Option<u64> {
    let page = base_page_size();
    let end = start.checked_add(size)?;
    if start == 0 || size == 0 || !start.is_multiple_of(page) || !end.is_multiple_of(page) {
        return None;
    }
    let mut regions = REGIONS.lock();
    if regions
        .values()
        .any(|r| r.start < end && start < r.start + r.size)
    {
        return None;
    }
    let id = NEXT_REGION
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .ok()?;
    regions.insert(
        id,
        Arc::new(Region {
            start,
            size,
            cache: Some(cache),
            state: Mutex::new(State {
                removed: false,
                acquired: false,
                views: Vec::new(),
            }),
        }),
    );
    Some(id)
}

pub fn revoke_region(id: u64) {
    let mut regions = REGIONS.lock();
    if let Some(region) = regions.remove(&id) {
        let mut state = region.state.lock();
        state.removed = true;
        for view in state.views.drain(..) {
            view.unmap();
        }
    }
}

impl MemorySection {
    pub fn allocate(bytes: u64) -> Result<Arc<Self>, PageMapError> {
        let size = align_up_to_base_page(bytes).ok_or(PageMapError::NoMemory)?;
        if size == 0 || size > 512 * 1024 * 1024 {
            return Err(PageMapError::NoMemory);
        }
        let pages = allocate_auto_kernel_mapping(
            size,
            PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE,
        )?;
        unsafe {
            write_bytes(pages.address().as_u64() as *mut u8, 0, size as usize);
        }
        Ok(Arc::new(Self {
            region: Arc::new(Region {
                start: 0,
                size,
                cache: None,
                state: Mutex::new(State {
                    acquired: true,
                    removed: false,
                    views: Vec::new(),
                }),
            }),
            pages: Some(pages),
        }))
    }

    pub fn acquire(id: u64) -> Option<Arc<Self>> {
        let region = REGIONS.lock().get(&id)?.clone();
        let mut state = region.state.lock();
        if state.removed || state.acquired {
            return None;
        }
        state.acquired = true;
        drop(state);
        Some(Arc::new(Self {
            region,
            pages: None,
        }))
    }

    pub fn map(&self, target: Arc<UserView>, writable: bool) -> Result<u64, PageMapError> {
        let mut state = self.region.state.lock();
        state.views.retain(|view| view.is_live());
        if state.removed || (self.pages.is_none() && !state.views.is_empty()) {
            return Err(PageMapError::RangePinned);
        }
        state
            .views
            .try_reserve(1)
            .map_err(|_| PageMapError::NoMemory)?;
        unsafe {
            target.map(self.region.size, self.region.cache, |offset| {
                let phys = match &self.pages {
                    Some(pages) => kernel_virt_to_phys(pages.address() + offset)?.1,
                    None => PhysAddr::new(self.region.start + offset),
                };
                Some((phys, writable))
            })?;
        }
        state.views.push(target);
        Ok(self.region.size)
    }

    pub fn unmap(&self, target: &Arc<UserView>) -> Result<(), PageMapError> {
        let mut state = self.region.state.lock();
        let index = state
            .views
            .iter()
            .position(|view| Arc::ptr_eq(view, target))
            .ok_or(PageMapError::TranslationFailed)?;
        state.views.swap_remove(index).unmap();
        Ok(())
    }
}

impl Drop for MemorySection {
    fn drop(&mut self) {
        let mut state = self.region.state.lock();
        for view in state.views.drain(..) {
            view.unmap();
        }
        state.acquired = false;
    }
}
