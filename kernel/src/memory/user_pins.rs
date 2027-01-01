pub(crate) mod image;

use self::image::ImageMapping;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Range;
use core::ptr::copy_nonoverlapping;
use core::sync::atomic::{AtomicU64, Ordering};
use crate::memory::paging::address_space::{AddressSpaceRoot, destroy_user_address_space};
use crate::memory::paging::layout::{align_up_to_base_page, base_page_size, supported_mapping_sizes};
use crate::memory::paging::map::{
    map_contiguous_physical_range, map_range_inner, unmap_borrowed, unmap_user_range_locked,
};
use crate::memory::paging::types::{MappingSize, PhysicalMemoryIter};
use crate::platform::{ActivePlatform, PagingPlatform, resolve_mapping_in_root};
use crate::util::boot_info;
use kernel_types::arch::{PageFlags, PhysAddr, VirtAddr};
use kernel_types::dma::PhysicalFrameExtent;
use kernel_types::memory::{PhysicalMappingCache, RangeManager, RangeReservation};
use kernel_types::status::PageMapError;
use spin::{Mutex, MutexGuard};

#[derive(Debug)]
struct PinNode {
    start: u64,
    end: u64,
    id: u64,
    height: u8,
    max_end: u64,
    left: Option<Box<PinNode>>,
    right: Option<Box<PinNode>>,
}

impl PinNode {
    fn new(start: u64, end: u64, id: u64) -> Self {
        Self {
            start,
            end,
            id,
            height: 1,
            max_end: end,
            left: None,
            right: None,
        }
    }

    fn key(&self) -> (u64, u64) {
        (self.start, self.id)
    }

    fn refresh(&mut self) {
        self.height = 1 + height(&self.left).max(height(&self.right));
        self.max_end = self.end.max(max_end(&self.left)).max(max_end(&self.right));
    }
}

fn height(node: &Option<Box<PinNode>>) -> u8 {
    node.as_ref().map_or(0, |node| node.height)
}

fn max_end(node: &Option<Box<PinNode>>) -> u64 {
    node.as_ref().map_or(0, |node| node.max_end)
}

fn rotate_left(mut root: Box<PinNode>) -> Box<PinNode> {
    let mut pivot = root.right.take().expect("AVL right child");
    root.right = pivot.left.take();
    root.refresh();
    pivot.left = Some(root);
    pivot.refresh();
    pivot
}

fn rotate_right(mut root: Box<PinNode>) -> Box<PinNode> {
    let mut pivot = root.left.take().expect("AVL left child");
    root.left = pivot.right.take();
    root.refresh();
    pivot.right = Some(root);
    pivot.refresh();
    pivot
}

fn rebalance(mut node: Box<PinNode>) -> Box<PinNode> {
    node.refresh();
    let balance = i16::from(height(&node.left)) - i16::from(height(&node.right));
    if balance > 1 {
        let left = node.left.as_ref().expect("left-heavy AVL node");
        if height(&left.right) > height(&left.left) {
            node.left = node.left.take().map(rotate_left);
        }
        return rotate_right(node);
    }
    if balance < -1 {
        let right = node.right.as_ref().expect("right-heavy AVL node");
        if height(&right.left) > height(&right.right) {
            node.right = node.right.take().map(rotate_right);
        }
        return rotate_left(node);
    }
    node
}

fn insert(root: Option<Box<PinNode>>, node: Box<PinNode>) -> Box<PinNode> {
    let Some(mut root) = root else {
        return node;
    };
    if node.key() < root.key() {
        root.left = Some(insert(root.left.take(), node));
    } else {
        root.right = Some(insert(root.right.take(), node));
    }
    rebalance(root)
}

fn take_min(mut root: Box<PinNode>) -> (Option<Box<PinNode>>, Box<PinNode>) {
    let Some(left) = root.left.take() else {
        let right = root.right.take();
        root.refresh();
        return (right, root);
    };
    let (new_left, minimum) = take_min(left);
    root.left = new_left;
    (Some(rebalance(root)), minimum)
}

fn remove(root: Option<Box<PinNode>>, key: (u64, u64)) -> Option<Box<PinNode>> {
    let mut root = root?;
    if key < root.key() {
        root.left = remove(root.left.take(), key);
        return Some(rebalance(root));
    }
    if key > root.key() {
        root.right = remove(root.right.take(), key);
        return Some(rebalance(root));
    }

    match (root.left.take(), root.right.take()) {
        (None, right) => right,
        (left, None) => left,
        (left, Some(right)) => {
            let (new_right, mut successor) = take_min(right);
            successor.left = left;
            successor.right = new_right;
            Some(rebalance(successor))
        }
    }
}

fn overlaps(root: &Option<Box<PinNode>>, start: u64, end: u64) -> bool {
    let Some(node) = root else {
        return false;
    };
    if node.left.as_ref().is_some_and(|left| left.max_end > start)
        && overlaps(&node.left, start, end)
    {
        return true;
    }
    if node.start < end && start < node.end {
        return true;
    }
    node.start < end && overlaps(&node.right, start, end)
}

#[derive(Debug)]
struct PrivateRegion {
    reservation: RangeReservation,
    committed: Vec<Range<u64>>,
}

impl PrivateRegion {
    fn commit(&mut self, root: AddressSpaceRoot, start: u64, end: u64) -> Result<(), PageMapError> {
        let runs = &mut self.committed;
        let first = runs.partition_point(|run| run.end < start);
        let last = runs.partition_point(|run| run.start <= end);
        if first == last {
            runs.try_reserve(1).map_err(|_| PageMapError::NoMemory)?;
        } else if runs[first].start <= start && end <= runs[first].end {
            return Ok(());
        }

        let overlap = runs[first..last].iter().any(|run| run.start < end && start < run.end);
        let flags = PageFlags::PRESENT | PageFlags::WRITABLE
            | PageFlags::USER_ACCESSIBLE | PageFlags::NO_EXECUTE;
        unsafe {
            map_range_inner(
                root,
                VirtAddr::new(start),
                end - start,
                flags,
                overlap,
                &[MappingSize { bytes: base_page_size() }],
            )?;
        }
        if first == last {
            runs.insert(first, start..end);
        } else {
            runs[first] = runs[first].start.min(start)..runs[last - 1].end.max(end);
            runs.drain(first + 1..last);
        }
        Ok(())
    }

    fn decommit(&mut self, root: AddressSpaceRoot, start: u64, end: u64) -> Result<(), PageMapError> {
        let runs = &mut self.committed;
        let first = runs.partition_point(|run| run.end <= start);
        let last = runs.partition_point(|run| run.start < end);
        if first == last {
            return Ok(());
        }
        let left = runs[first].start;
        let right = runs[last - 1].end;
        if left < start && end < right && last == first + 1 {
            runs.try_reserve(1).map_err(|_| PageMapError::NoMemory)?;
        }
        for run in &runs[first..last] {
            let base = run.start.max(start);
            unsafe { unmap_user_range_locked(root, VirtAddr::new(base), run.end.min(end) - base)? };
        }
        runs.drain(first..last);
        if end < right {
            runs.insert(first, end..right);
        }
        if left < start {
            runs.insert(first, left..start);
        }
        Ok(())
    }
}

pub(crate) enum PrivateMemory {
    Reserve { bytes: u64, commit: u64 },
    Commit { address: u64, bytes: u64 },
    Decommit { address: u64, bytes: u64 },
    Release { address: u64 },
}

#[derive(Debug)]
struct PinTree {
    closed: bool,
    root: Option<Box<PinNode>>,
    deferred_teardown: Option<DeferredTeardown>,
    pending_images: Vec<RangeReservation>,
    images: BTreeMap<u64, ImageMapping>,
    views: BTreeMap<u64, (RangeReservation, u64)>,
    private: Vec<PrivateRegion>,
}

impl Default for PinTree {
    fn default() -> Self {
        Self {
            root: None,
            closed: false,
            deferred_teardown: None,
            pending_images: Vec::new(),
            images: BTreeMap::new(),
            views: BTreeMap::new(),
            private: Vec::new(),
        }
    }
}

#[derive(Debug)]
struct DeferredTeardown {
    root: AddressSpaceRoot,
    tracker: Arc<RangeManager>,
}

fn unmap_allocation(
    root: AddressSpaceRoot,
    images: &mut BTreeMap<u64, ImageMapping>,
    base: VirtAddr,
    size: u64,
) -> Result<(), PageMapError> {
    let start = base.as_u64();
    let end = start.checked_add(size).ok_or(PageMapError::TranslationFailed)?;
    if let Some((&address, image)) = images.range(..end).next_back()
        && address + image.size > start
    {
        if start != address || size != image.size {
            return Err(PageMapError::RangePinned);
        }
        unsafe { unmap_borrowed(root, base, size) };
        images.remove(&start);
        return Ok(());
    }
    unsafe { unmap_user_range_locked(root, base, size) }
}

impl PinTree {
    fn retry_images(&mut self, root: AddressSpaceRoot) {
        if self.pending_images.is_empty() {
            return;
        }
        self.pending_images.retain(|range| {
            overlaps(&self.root, range.start().as_u64(), range.end().as_u64())
                || unmap_allocation(root, &mut self.images, range.start(), range.size()).is_err()
        });
    }

    fn insert(&mut self, start: u64, end: u64, id: u64) -> Result<(), ()> {
        let node = Box::try_new(PinNode::new(start, end, id)).map_err(|_| ())?;
        self.root = Some(insert(self.root.take(), node));
        Ok(())
    }

    fn remove(&mut self, start: u64, id: u64) {
        self.root = remove(self.root.take(), (start, id));
    }

    fn overlaps(&self, start: u64, end: u64) -> bool {
        self.views.range(..end).next_back().is_some_and(|(_, (range, _))| range.end().as_u64() > start)
            || overlaps(&self.root, start, end)
    }
}

#[derive(Debug)]
pub struct UserMemoryPins {
    address_space_root: AddressSpaceRoot,
    next_id: AtomicU64,
    tree: Mutex<PinTree>,
}

impl UserMemoryPins {
    pub fn new(address_space_root: AddressSpaceRoot) -> Self {
        Self {
            address_space_root,
            next_id: AtomicU64::default(),
            tree: Mutex::new(PinTree::default()),
        }
    }
    pub fn address_space_root(&self) -> AddressSpaceRoot {
        self.address_space_root
    }

    pub(crate) unsafe fn map_user_data(
        self: &Arc<Self>,
        start: u64,
        size: u64,
        on_fault: bool,
    ) -> Result<bool, PageMapError> {
        let layout = ActivePlatform::user_virtual_layout();
        let end = start.checked_add(size).ok_or(PageMapError::TranslationFailed)?;
        if start < layout.start || end > layout.end || size == 0
            || !start.is_multiple_of(layout.base_page_size)
            || !size.is_multiple_of(layout.base_page_size)
        {
            return Err(PageMapError::TranslationFailed);
        }
        let memory = if on_fault {
            let Some(tree) = self.tree.try_lock() else {
                return Ok(false);
            };
            UserMemoryLock { owner: self, tree, executable_writes: false }
        } else {
            self.lock()
        };
        let flags = PageFlags::PRESENT | PageFlags::WRITABLE
            | PageFlags::USER_ACCESSIBLE | PageFlags::NO_EXECUTE;
        unsafe { memory.map_range(VirtAddr::new(start), size, flags)? };
        Ok(true)
    }

    pub fn lock(self: &Arc<Self>) -> UserMemoryLock<'_> {
        let mut tree = self.tree.lock();
        tree.retry_images(self.address_space_root);
        UserMemoryLock {
            owner: self,
            tree,
            executable_writes: false,
        }
    }

    /// Tears down immediately when there are no pins, otherwise transfers
    /// teardown ownership to the final `UserRangePin`.
    pub fn teardown_or_defer(
        &self,
        root: AddressSpaceRoot,
        tracker: Arc<RangeManager>,
    ) {
        let mut tree = self.tree.lock();
        if tree.closed {
            return;
        }
        tree.closed = true;
        for (start, (_range, size)) in core::mem::take(&mut tree.views) {
            unsafe { unmap_borrowed(root, VirtAddr::new(start), size) };
        }
        if tree.root.is_some() {
            debug_assert!(tree.deferred_teardown.is_none());
            tree.deferred_teardown = Some(DeferredTeardown { root, tracker });
            return;
        }
        teardown_user_mappings(root, &tracker, &mut tree);
        tree.pending_images.clear();
    }
}

#[derive(Debug)]
pub(crate) struct MappedImage {
    pub(crate) range: Option<RangeReservation>,
    pub(crate) memory: Arc<UserMemoryPins>,
}

impl Drop for MappedImage {
    fn drop(&mut self) {
        if let Some(range) = self.range.take() {
            let mut tree = self.memory.tree.lock();
            if tree.closed && tree.deferred_teardown.is_none() {
                return;
            }
            if tree.overlaps(range.start().as_u64(), range.end().as_u64())
                || unmap_allocation(
                    self.memory.address_space_root, &mut tree.images, range.start(), range.size(),
                ).is_err()
            {
                tree.pending_images.push(range);
            }
        }
    }
}

pub struct UserMemoryLock<'a> {
    owner: &'a Arc<UserMemoryPins>,
    tree: MutexGuard<'a, PinTree>,
    executable_writes: bool,
}

impl UserMemoryLock<'_> {
    pub(crate) fn private_memory(
        &mut self,
        tracker: &Arc<RangeManager>,
        operation: PrivateMemory,
    ) -> Result<u64, PageMapError> {
        if self.tree.closed {
            return Err(PageMapError::TranslationFailed);
        }
        let root = self.owner.address_space_root;
        let (address, length) = match operation {
            PrivateMemory::Reserve { bytes, commit } => {
                if bytes == 0 || commit > bytes {
                    return Err(PageMapError::TranslationFailed);
                }
                let commit = align_up_to_base_page(commit).ok_or(PageMapError::TranslationFailed)?;
                let regions = &mut self.tree.private;
                regions.try_reserve(1).map_err(|_| PageMapError::NoMemory)?;
                let reservation = tracker.reserve_auto(bytes).map_err(|_| PageMapError::NoMemory)?;
                let base = reservation.start().as_u64();
                let mut region = PrivateRegion { reservation, committed: Vec::new() };
                if commit != 0 {
                    region.commit(root, base, base + commit)?;
                }
                let index = regions.partition_point(|r| r.reservation.start().as_u64() < base);
                regions.insert(index, region);
                return Ok(base);
            }
            PrivateMemory::Commit { address, bytes } | PrivateMemory::Decommit { address, bytes } => {
                (address, Some(bytes))
            }
            PrivateMemory::Release { address } => (address, None),
        };
        if !address.is_multiple_of(base_page_size()) {
            return Err(PageMapError::TranslationFailed);
        }
        let index = self.tree.private
            .partition_point(|r| r.reservation.start().as_u64() <= address)
            .checked_sub(1)
            .ok_or(PageMapError::TranslationFailed)?;
        let reservation = &self.tree.private[index].reservation;
        let end = match length {
            Some(bytes) => {
                let size = align_up_to_base_page(bytes).ok_or(PageMapError::TranslationFailed)?;
                if !reservation.contains(address - reservation.start().as_u64(), size) {
                    return Err(PageMapError::TranslationFailed);
                }
                address + size
            }
            None if reservation.start().as_u64() == address => reservation.end().as_u64(),
            None => return Err(PageMapError::TranslationFailed),
        };
        if matches!(operation, PrivateMemory::Commit { .. }) {
            self.tree.private[index].commit(root, address, end)?;
        } else {
            if self.is_pinned(address, end) {
                return Err(PageMapError::RangePinned);
            }
            self.tree.private[index].decommit(root, address, end)?;
            if length.is_none() {
                self.tree.private.remove(index);
            }
        }
        Ok(0)
    }

    pub unsafe fn access_bytes(
        &mut self,
        start: VirtAddr,
        len: usize,
        writable: bool,
        require_user: bool,
        mut access: impl FnMut(*mut u8, usize, usize),
    ) -> Result<(), ()> {
        if self.tree.closed {
            return Err(());
        }
        if writable {
            self.visit_bytes(start.as_u64(), len, writable, require_user, None)?;
        }
        self.visit_bytes(start.as_u64(), len, writable, require_user, Some(&mut access))
    }

    pub(crate) fn validate_user_range(&mut self, start: u64, len: usize, writable: bool) -> Result<(), ()> {
        if self.tree.closed {
            return Err(());
        }
        self.visit_bytes(start, len, writable, true, None)
    }

    fn checked_end(&self, start: u64, len: usize, require_user: bool) -> Result<u64, ()> {
        let end = start.checked_add(len as u64).ok_or(())?;
        if self.tree.views.range(..end).next_back().is_some_and(|(_, (range, _))| range.end().as_u64() > start) {
            return Err(());
        }
        if require_user {
            let layout = ActivePlatform::user_virtual_layout();
            if !(layout.start..layout.end).contains(&start) || end > layout.end {
                return Err(());
            }
        }
        Ok(end)
    }

    fn visit_bytes(
        &mut self,
        start: u64,
        len: usize,
        writable: bool,
        require_user: bool,
        mut access: Option<&mut dyn FnMut(*mut u8, usize, usize)>,
    ) -> Result<(), ()> {
        let end = self.checked_end(start, len, require_user)?;
        let info = &boot_info().arch_info;
        let mut cursor = start;
        while cursor < end {
            let mapping = resolve_mapping_in_root(
                self.owner.address_space_root,
                VirtAddr::new(cursor),
            ).ok_or(())?;
            if (writable && !mapping.writable)
                || (require_user && !mapping.user_readable)
                || (require_user && writable && !mapping.user_writable)
            {
                return Err(());
            }
            let count = (end - cursor).min(mapping.mapping_size - cursor % mapping.mapping_size);
            let phys = mapping.phys_addr.as_u64();
            if phys.checked_add(count).ok_or(())? > info.physical_memory_len {
                return Err(());
            }
            let address = info.physical_memory_offset.checked_add(phys).ok_or(())?;
            if let Some(access) = &mut access {
                access(address as *mut u8, (cursor - start) as usize, count as usize);
                if writable && mapping.executable {
                    unsafe {
                        ActivePlatform::clean_executable_mapping_write(
                            VirtAddr::new(address), count as usize,
                        );
                    }
                    self.executable_writes = true;
                }
            }
            cursor += count;
        }
        Ok(())
    }

    pub(crate) unsafe fn copy_from_user(&mut self, start: u64, dst: *mut u8, len: usize) -> Result<(), ()> {
        if self.tree.closed {
            return Err(());
        }
        self.checked_end(start, len, true)?;
        if len == 0 {
            return Ok(());
        }
        if let Some(result) = unsafe {
            ActivePlatform::try_copy_user_bytes(self.owner.address_space_root, dst, start as *const u8, len)
        } {
            return result;
        }
        self.visit_bytes(start, len, false, true, Some(&mut |src, offset, count| unsafe {
            copy_nonoverlapping(src, dst.add(offset), count);
        }))
    }

    pub(crate) fn copy_to_user(&mut self, start: u64, bytes: &[u8]) -> Result<(), ()> {
        if self.tree.closed {
            return Err(());
        }
        self.write_checked(start, bytes, false)
    }

    fn write_checked(&mut self, start: u64, bytes: &[u8], pinned: bool) -> Result<(), ()> {
        self.checked_end(start, bytes.len(), true)?;
        if bytes.is_empty() {
            return Ok(());
        }
        let page = base_page_size();
        let crosses_page = bytes.len() as u64 > page - (start & (page - 1));
        if !pinned && crosses_page {
            self.validate_user_range(start, bytes.len(), true)?;
        }
        if !self.tree.closed && let Some(result) = unsafe {
            ActivePlatform::try_copy_user_bytes(
                self.owner.address_space_root, start as *mut u8, bytes.as_ptr(), bytes.len(),
            )
        } {
            return result;
        }
        self.visit_bytes(start, bytes.len(), true, true, Some(&mut |target, offset, count| unsafe {
            copy_nonoverlapping(bytes.as_ptr().add(offset), target, count);
        }))
    }

    pub fn is_pinned(&self, start: u64, end: u64) -> bool {
        start < end && self.tree.overlaps(start, end)
    }

    pub fn pin(&mut self, start: u64, length: usize, writable: bool) -> Result<UserRangePin, PageMapError> {
        if length == 0 {
            return Err(PageMapError::TranslationFailed);
        }
        self.validate_user_range(start, length, writable)
            .map_err(|_| PageMapError::TranslationFailed)?;
        let end = start + length as u64;
        let id = self.owner.next_id.fetch_add(1, Ordering::Relaxed);
        self.tree.insert(start, end, id).map_err(|_| PageMapError::NoMemory)?;
        Ok(UserRangePin {
            owner: self.owner.clone(),
            writable,
            start,
            end,
            id,
        })
    }

    pub unsafe fn map_range(
        &self,
        addr: VirtAddr,
        size: u64,
        flags: PageFlags,
    ) -> Result<(), PageMapError> {
        let size = align_up_to_base_page(size).ok_or(PageMapError::TranslationFailed)?;
        let end = addr.as_u64().checked_add(size).ok_or(PageMapError::TranslationFailed)?;
        if self.tree.closed || self.is_pinned(addr.as_u64(), end) {
            return Err(PageMapError::RangePinned);
        }
        unsafe {
            map_range_inner(
                self.owner.address_space_root,
                addr,
                size,
                flags,
                false,
                supported_mapping_sizes(),
            )
        }
    }

    pub unsafe fn unmap_range(
        &mut self,
        addr: VirtAddr,
        size: u64,
    ) -> Result<(), PageMapError> {
        let size = align_up_to_base_page(size).ok_or(PageMapError::TranslationFailed)?;
        let end = addr.as_u64().checked_add(size).ok_or(PageMapError::TranslationFailed)?;
        if self.tree.closed || self.is_pinned(addr.as_u64(), end) {
            return Err(PageMapError::RangePinned);
        }
        unmap_allocation(self.owner.address_space_root, &mut self.tree.images, addr, size)
    }
}

impl Drop for UserMemoryLock<'_> {
    fn drop(&mut self) {
        if self.executable_writes {
            ActivePlatform::finish_executable_mapping_writes();
        }
    }
}

#[derive(Debug)]
pub struct UserRangePin {
    writable: bool,
    owner: Arc<UserMemoryPins>,
    start: u64,
    end: u64,
    id: u64,
}
impl UserRangePin {
    pub fn write(&self, offset: usize, bytes: &[u8]) -> Result<(), ()> {
        if !self.writable || offset.checked_add(bytes.len()).ok_or(())? as u64 > self.len() {
            return Err(());
        }
        self.owner.lock().write_checked(self.start + offset as u64, bytes, true)
    }

    pub fn base_address(&self) -> VirtAddr {
        VirtAddr::new(self.start)
    }
    pub fn len(&self) -> u64 {
        self.end - self.start
    }
}
impl<'a> IntoIterator for &'a UserRangePin {
    type Item = PhysicalFrameExtent;
    type IntoIter = PhysicalMemoryIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        PhysicalMemoryIter::new(self, self.owner.address_space_root())
    }
}
impl Drop for UserRangePin {
    fn drop(&mut self) {
        let mut tree = self.owner.tree.lock();
        tree.remove(self.start, self.id);
        tree.retry_images(self.owner.address_space_root);
        if tree.root.is_none() {
            if let Some(teardown) = tree.deferred_teardown.take() {
                teardown_user_mappings(teardown.root, &teardown.tracker, &mut tree);
                tree.pending_images.clear();
            }
        }
    }
}

fn teardown_user_mappings(root: AddressSpaceRoot, tracker: &RangeManager, tree: &mut PinTree) {
    for (base, image) in core::mem::take(&mut tree.images) {
        unsafe { unmap_borrowed(root, VirtAddr::new(base), image.size) };
    }
    for mut region in tree.private.drain(..) {
        region.decommit(root, 0, u64::MAX).expect("failed to tear down private memory");
    }
    unsafe {
        for (start, size) in tracker.get_allocations() {
            unmap_user_range_locked(root, VirtAddr::new(start), size)
                .expect("failed to tear down user mapping");
        }
        destroy_user_address_space(root).expect("failed to destroy inactive user address space");
    }
}

#[derive(Debug)]
pub struct UserView {
    pub address: VirtAddr,
    pub memory: Arc<UserMemoryPins>,
}

impl UserView {
    pub fn reserve(
        memory: &Arc<UserMemoryPins>,
        tracker: &Arc<RangeManager>,
        size: u64,
    ) -> Result<Self, PageMapError> {
        let mut tree = memory.tree.lock();
        if tree.closed || size == 0 {
            return Err(PageMapError::TranslationFailed);
        }
        let range = tracker.reserve_auto(size).map_err(|_| PageMapError::NoMemory)?;
        let address = range.start();
        tree.views.insert(address.as_u64(), (range, 0));
        Ok(Self {
            address,
            memory: memory.clone(),
        })
    }

    pub unsafe fn map(
        &self,
        size: u64,
        cache: Option<PhysicalMappingCache>,
        mut page_at: impl FnMut(u64) -> Option<(PhysAddr, bool)>,
    ) -> Result<(), PageMapError> {
        let mut tree = self.memory.tree.lock();
        let base = self.address;
        let page = base_page_size();
        let (range, mapped) = tree
            .views
            .get_mut(&base.as_u64())
            .ok_or(PageMapError::TranslationFailed)?;
        if *mapped != 0 || !range.contains(0, size) || !size.is_multiple_of(page) {
            return Err(PageMapError::RangePinned);
        }
        let root = self.memory.address_space_root;
        while *mapped < size {
            let result =
                page_at(*mapped)
                    .ok_or(PageMapError::TranslationFailed)
                    .and_then(|(phys, writable)| {
                        let mut flags =
                            PageFlags::PRESENT | PageFlags::USER_ACCESSIBLE | PageFlags::NO_EXECUTE;
                        if writable {
                            flags |= PageFlags::WRITABLE;
                        }
                        unsafe {
                            map_contiguous_physical_range(root, base + *mapped, phys, page, flags, cache)
                        }
                    });
            if let Err(error) = result {
                unsafe { unmap_borrowed(root, base, *mapped) };
                *mapped = 0;
                return Err(error);
            }
            *mapped += page;
        }
        Ok(())
    }

    pub fn is_live(&self) -> bool {
        !self.memory.tree.lock().closed
    }

    pub fn unmap(&self) {
        let mut tree = self.memory.tree.lock();
        if let Some((_, size)) = tree.views.get_mut(&self.address.as_u64()) {
            unsafe { unmap_borrowed(self.memory.address_space_root, self.address, *size) };
            *size = 0;
        }
    }
}

impl Drop for UserView {
    fn drop(&mut self) {
        let mut tree = self.memory.tree.lock();
        if let Some((_range, size)) = tree.views.remove(&self.address.as_u64()) {
            unsafe { unmap_borrowed(self.memory.address_space_root, self.address, size) };
        }
    }
}
