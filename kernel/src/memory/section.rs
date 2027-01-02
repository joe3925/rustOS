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
    pages: Option<KernelMapping>,
}

#[derive(Debug)]
struct Region {
    start: u64,
    size: u64,
    cache: Option<PhysicalMappingCache>,
    writable_prefix: u64,
    state: Mutex<State>,
}

#[derive(Debug)]
pub struct MemorySection {
    region: Arc<Region>,
    single_view: bool,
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
        .any(|r| r.cache.is_some() && r.start < end && start < r.start + r.size)
    {
        return None;
    }
    let id = NEXT_REGION
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .ok()?;
    regions.insert(
        id,
        Arc::new(Region {
            start,
            size,
            cache: Some(cache),
            writable_prefix: size,
            state: Mutex::new(State {
                removed: false,
                acquired: false,
                views: Vec::new(),
                pages: None,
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
        if state.pages.is_some() {
            return;
        }
        for view in state.views.drain(..) {
            view.unmap();
        }
    }
}

impl Region {
    fn ram(bytes: u64, writable_prefix: Option<u64>) -> Result<Arc<Self>, PageMapError> {
        let size = align_up_to_base_page(bytes).ok_or(PageMapError::NoMemory)?;
        if size == 0 || size > 512 * 1024 * 1024 {
            return Err(PageMapError::NoMemory);
        }
        if writable_prefix.is_some_and(|prefix| prefix > bytes || !prefix.is_multiple_of(base_page_size())) {
            return Err(PageMapError::TranslationFailed);
        }
        let pages = allocate_auto_kernel_mapping(
            size,
            PageFlags::PRESENT | PageFlags::WRITABLE | PageFlags::NO_EXECUTE,
        )?;
        unsafe {
            write_bytes(pages.address().as_u64() as *mut u8, 0, size as usize);
        }
        Ok(Arc::new(Self {
            start: pages.address().as_u64(),
            size,
            cache: None,
            writable_prefix: writable_prefix.unwrap_or(size),
            state: Mutex::new(State {
                acquired: writable_prefix.is_none(),
                removed: false,
                views: Vec::new(),
                pages: Some(pages),
            }),
        }))
    }
}

pub extern "C" fn allocate_shared_memory(
    bytes: usize,
    writable_prefix: usize,
) -> Result<(u64, u64), PageMapError> {
    let region = Region::ram(bytes as u64, Some(writable_prefix as u64))?;
    let address = region.start;
    let id = NEXT_REGION
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
        .map_err(|_| PageMapError::NoMemory)?;
    REGIONS.lock().insert(id, region);
    Ok((id, address))
}

impl MemorySection {
    pub fn allocate(bytes: u64) -> Result<Arc<Self>, PageMapError> {
        Ok(Arc::new(Self {
            region: Region::ram(bytes, None)?,
            single_view: false,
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
            single_view: true,
        }))
    }

    pub fn is_ram(&self) -> bool {
        self.region.cache.is_none()
    }

    pub fn map(&self, target: Arc<UserView>, writable: bool) -> Result<u64, PageMapError> {
        let mut state = self.region.state.lock();
        state.views.retain(|view| view.is_live());
        if state.removed || (self.single_view && !state.views.is_empty()) {
            return Err(PageMapError::RangePinned);
        }
        state
            .views
            .try_reserve(1)
            .map_err(|_| PageMapError::NoMemory)?;
        unsafe {
            target.map(self.region.size, self.region.cache, |offset| {
                let phys = match &state.pages {
                    Some(pages) => kernel_virt_to_phys(pages.address() + offset)?.1,
                    None => PhysAddr::new(self.region.start + offset),
                };
                Some((phys, writable && offset < self.region.writable_prefix))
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
