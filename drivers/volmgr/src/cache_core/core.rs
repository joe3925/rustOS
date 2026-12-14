use super::notify::{WritebackNotifier, WritebackRegistration};
use crate::cache::DefaultIndex;
use crate::cache_core::flush::{
    FlushFilter, FlushRunScratchLease, FlushScratch, FlushSnapshotLease, MAX_WRITE_CHAIN,
    PreparedFlushExtent, PreparedRun,
};
use crate::cache_core::page::CachePage;
use crate::cache_traits::{CacheConfig, CacheError, VolumeCacheBackend};
use alloc::boxed::Box;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::cmp::min;
use core::future::{Future, poll_fn};
use core::hint::{cold_path, likely, unlikely};
use core::mem;
use core::mem::transmute;
use core::ops::Range;
use core::pin::Pin;
use core::ptr::write_bytes;
use core::slice::{from_raw_parts, from_raw_parts_mut};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use core::task::{Context, Poll};
use kernel_api::kernel_types::dma::{
    FromDevice, IoBuffer, IoBufferBacking, IoBufferBackingConfig, IoBufferBackingDesc,
    IoBufferError, ToDevice,
};
use kernel_api::memory::{
    KernelMapping, PageTableFlags, VirtAddr, allocate_auto_contiguous_kernel_mapping,
};
use kernel_api::println;
use kernel_api::request::{Read, Write};
use kernel_api::device::DeviceObject;
use kernel_api::runtime::{spawn_owned, yield_once};
#[cfg(test)]
use kernel_api::runtime::spawn_detached;
use kernel_sync::locks::AsyncRwLockReadGuard;
use spin::Mutex;

fn spawn_cache_work<F: Future<Output = ()> + Send + 'static>(owner: Option<Arc<DeviceObject>>, work: F) -> bool {
    if let Some(owner) = owner {
        spawn_owned(&owner, move |_device| work).is_ok()
    } else {
        #[cfg(test)]
        { spawn_detached(work); true }
        #[cfg(not(test))]
        panic!("volume cache lost its task owner");
    }
}

const FLUSH_WRITE_CHAIN: usize = MAX_WRITE_CHAIN;
const CACHE_GRANULE: usize = 1024;
const READ_AHEAD_BATCH_BYTES: usize = 4 * 1024 * 1024;
const READ_AHEAD_REQUESTS: usize = 2;

trait ReadDestination {
    fn copy_from_slice(&mut self, offset: usize, bytes: &[u8]) -> Result<(), IoBufferError>;
}

impl ReadDestination for [u8] {
    fn copy_from_slice(&mut self, offset: usize, bytes: &[u8]) -> Result<(), IoBufferError> {
        self[offset..offset + bytes.len()].copy_from_slice(bytes);
        Ok(())
    }
}

impl ReadDestination for IoBuffer<'_, '_, FromDevice> {
    fn copy_from_slice(&mut self, offset: usize, bytes: &[u8]) -> Result<(), IoBufferError> {
        IoBuffer::copy_from_slice(self, offset, bytes)
    }
}

struct ReadAhead {
    blocks: usize,
    active: AtomicUsize,
    miss_next: AtomicU64,
    state: Mutex<ReadAheadState>,
}

struct ReadAheadState {
    start: u64,
    next: u64,
    last_lba: u64,
    pending: [Option<Range<u64>>; READ_AHEAD_REQUESTS],
}

impl ReadAhead {
    async fn wait<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &Arc<VolumeCache<B, BLOCK_SIZE>>,
        range: Range<u64>,
    ) {
        if self.active.load(Ordering::Acquire) == 0 {
            return;
        }
        let mut registration = cache.writeback.writeback_notifier.registration();
        poll_fn(|cx| {
            loop {
                let epoch = cache.writeback.writeback_notifier.epoch();
                let pending = self
                    .state
                    .lock()
                    .pending
                    .iter()
                    .flatten()
                    .any(|pending| pending.start < range.end && range.start < pending.end);
                if !pending {
                    return Poll::Ready(());
                }
                if registration.register_if_unchanged(epoch, cx.waker()) {
                    return Poll::Pending;
                }
            }
        })
        .await;
    }

    fn observe<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &Arc<VolumeCache<B, BLOCK_SIZE>>,
        lba: u64,
    ) -> bool {
        if !cache.cfg.read_allocate
            || cache.cfg.capacity_blocks < 16
            || cache.closed.load(Ordering::Acquire)
        {
            return false;
        }
        let blocks = self.blocks;
        // Prefetch publishes complete cache pages. Leave any partial final page
        // to read_block_into_page, whose backend read handles the short tail.
        let end_lba = cache.pages.backend.volume_len() / BLOCK_SIZE as u64;
        if lba >= end_lba {
            return false;
        }
        let horizon = lba
            .saturating_add((blocks * READ_AHEAD_REQUESTS) as u64)
            .min(end_lba);
        let mut launches: [Option<Range<u64>>; READ_AHEAD_REQUESTS] =
            [const { None }; READ_AHEAD_REQUESTS];
        {
            let mut state = self.state.lock();
            if lba < state.last_lba || lba >= state.next {
                if state.pending.iter().any(Option::is_some) {
                    return false;
                }
                state.start = lba;
                state.next = lba;
            }
            state.last_lba = lba;
            for (slot, launch) in launches.iter_mut().enumerate() {
                if state.pending[slot].is_none() && state.next < horizon {
                    let end = state.next.saturating_add(blocks as u64).min(end_lba);
                    if end == state.next {
                        break;
                    }
                    let range = state.next..end;
                    state.next = end;
                    state.pending[slot] = Some(range.clone());
                    *launch = Some(range);
                    self.active.fetch_add(1, Ordering::Release);
                }
            }
        }
        let mut submitted = false;
        for (slot, range) in launches.into_iter().enumerate() {
            let Some(range) = range else {
                continue;
            };
            let cache_for_rejection = Arc::clone(cache);
            let cache = Arc::clone(cache);
            let owner = cache.pages.backend.task_owner();
            if spawn_cache_work(owner, async move {
                let stream_start = cache.read_ahead.state.lock().start;
                let stream_start = (range.start.saturating_sub(stream_start)
                    >= cache.cfg.capacity_blocks as u64)
                    .then_some(stream_start);
                let mut cursor = range.start;
                let mut pages: Vec<(u64, Arc<CachePage>)> = Vec::with_capacity(blocks);
                let mut reads = Vec::with_capacity(blocks);
                while cursor < range.end && !cache.closed.load(Ordering::Acquire) {
                    if cache.pages.try_get_page(cursor).is_some() {
                        cursor += 1;
                        continue;
                    }
                    while cursor < range.end {
                        if cache.pages.try_get_page(cursor).is_some() {
                            break;
                        }
                        let free = cache.pages.free_pages.lock().pop();
                        let Some(page) = free.or_else(|| {
                            cache.pages.try_reclaim_cache_page(
                                &cache,
                                cursor,
                                pages
                                    .last()
                                    .map(|(_, page)| (page.slot + 1) % cache.cfg.capacity_blocks),
                                stream_start,
                                false,
                            )
                        }) else {
                            break;
                        };
                        page.reset();
                        let page = cache.pages.insert_page_or_get_existing(cursor, page);
                        pages.push((cursor, page));
                        cursor += 1;
                    }
                    if pages.is_empty() {
                        break;
                    }
                    let mut guards = Vec::with_capacity(pages.len());
                    for (_, page) in &pages {
                        guards.push(page.data_lock.write().await);
                    }
                    let mut status = Ok(());
                    let mut start = 0usize;
                    while start < pages.len() {
                        if pages[start].1.valid_mask.load(Ordering::Acquire) != 0 {
                            start += 1;
                            continue;
                        }
                        let mut end = start + 1;
                        while end < pages.len()
                            && pages[end].1.slot == pages[end - 1].1.slot + 1
                            && pages[end].0 == pages[end - 1].0 + 1
                            && pages[end].1.valid_mask.load(Ordering::Acquire) == 0
                        {
                            end += 1;
                        }
                        let len = (end - start) * BLOCK_SIZE;
                        let buffer = match cache
                            .pages
                            .create_cache_from_device_buffer(&pages[start].1, len)
                        {
                            Ok(buffer) => buffer,
                            Err(error) => {
                                status = Err(error);
                                break;
                            }
                        };
                        let Some(offset) = pages[start].0.checked_mul(BLOCK_SIZE as u64) else {
                            status = Err(CacheError::OffsetOverflow);
                            break;
                        };
                        reads.push(Read::new(offset, len, false, Some(buffer)));
                        start = end;
                    }
                    if status.is_ok() && !reads.is_empty() {
                        for index in 0..reads.len().saturating_sub(1) {
                            unsafe {
                                let next = reads.as_mut_ptr().add(index + 1);
                                reads[index].append_next(next);
                            }
                        }
                        status = cache
                            .pages
                            .backend
                            .read_request(&mut reads[0])
                            .await
                            .map_err(CacheError::Backend);
                    }
                    reads.clear();
                    if status.is_ok() {
                        for (_, page) in &pages {
                            if page.valid_mask.load(Ordering::Acquire) == 0 {
                                page.valid_mask.store(
                                    PageStore::<B, BLOCK_SIZE>::full_granule_mask(),
                                    Ordering::Release,
                                );
                                page.prefetched.store(true, Ordering::Relaxed);
                            }
                        }
                    }
                    drop(guards);
                    pages.clear();
                    if status.is_err() {
                        break;
                    }
                }
                cache.read_ahead.state.lock().pending[slot] = None;
                cache.read_ahead.active.fetch_sub(1, Ordering::Release);
                cache.writeback.writeback_notifier.notify_all();
            }) {
                submitted = true;
            } else {
                cache_for_rejection.read_ahead.state.lock().pending[slot] = None;
                cache_for_rejection.read_ahead.active.fetch_sub(1, Ordering::Release);
                cache_for_rejection.writeback.writeback_notifier.notify_all();
            }
        }
        submitted
    }
}

struct FlushActiveGuard<'a> {
    active: &'a AtomicBool,
    notifier: &'a WritebackNotifier,
}

impl Drop for FlushActiveGuard<'_> {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
        self.notifier.notify_all();
    }
}

struct Shard<I> {
    index: I,
}

enum WriteAcquire {
    Cached(Arc<CachePage>),
    Direct,
}

enum WritebackWaitResult {
    Clean,
    NeedsFlush,
}

enum FilteredWritebackState {
    Clean,
    NeedsFlush,
    ActiveWriteback,
}

struct WritebackProgressWait<'cache, 'filter, B, const BLOCK_SIZE: usize>
where
    B: VolumeCacheBackend,
{
    cache: &'cache VolumeCache<B, BLOCK_SIZE>,
    filter: &'filter FlushFilter,
    yielded: bool,
    registration: WritebackRegistration<'cache>,
}

impl<'cache, 'filter, B, const BLOCK_SIZE: usize> Future
    for WritebackProgressWait<'cache, 'filter, B, BLOCK_SIZE>
where
    B: VolumeCacheBackend,
{
    type Output = WritebackWaitResult;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();

        loop {
            let observed_epoch = this.cache.writeback.writeback_notifier.epoch();

            match this
                .cache
                .writeback
                .filtered_writeback_state(&this.cache, this.filter)
            {
                FilteredWritebackState::Clean => return Poll::Ready(WritebackWaitResult::Clean),
                FilteredWritebackState::NeedsFlush => {
                    if !this.yielded {
                        this.yielded = true;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    return Poll::Ready(WritebackWaitResult::NeedsFlush);
                }
                FilteredWritebackState::ActiveWriteback => {
                    if this
                        .registration
                        .register_if_unchanged(observed_epoch, cx.waker())
                    {
                        return Poll::Pending;
                    }
                }
            }
        }
    }
}
struct FlushWorkerLease<B: VolumeCacheBackend, const BLOCK_SIZE: usize> {
    cache: Arc<VolumeCache<B, BLOCK_SIZE>>,
    worker: Option<FlushScratch>,
    completed: Arc<Mutex<Vec<Result<usize, CacheError<B::Error>>>>>,
    result: Option<Result<usize, CacheError<B::Error>>>,
}

impl<B: VolumeCacheBackend, const BLOCK_SIZE: usize> Drop for FlushWorkerLease<B, BLOCK_SIZE> {
    fn drop(&mut self) {
        let mut worker = self.worker.take().expect("flush worker lease released twice");
        if let Some(writes) = worker.writes.as_mut() {
            for write in writes.iter_mut() {
                *write = None;
            }
        }
        self.cache.writeback.finish_prepared_flush_extents(&worker.prepared, false);
        worker.prepared.clear();
        worker.runs.clear();
        self.cache.writeback.flush_workers.lock().push(worker);
        self.completed.lock().push(self.result.take().unwrap_or(Err(CacheError::Closed)));
        self.cache.writeback.writeback_notifier.notify_all();
    }
}

struct FlushSlotWait<'cache, B, const BLOCK_SIZE: usize>
where
    B: VolumeCacheBackend,
{
    cache: &'cache VolumeCache<B, BLOCK_SIZE>,
    registration: WritebackRegistration<'cache>,
}

impl<'cache, B, const BLOCK_SIZE: usize> Future for FlushSlotWait<'cache, B, BLOCK_SIZE>
where
    B: VolumeCacheBackend,
{
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        let cache = this.cache;

        loop {
            if cache
                .writeback
                .flush_active
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Poll::Ready(());
            }

            let observed_epoch = cache.writeback.writeback_notifier.epoch();

            if cache
                .writeback
                .flush_active
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Poll::Ready(());
            }

            if this
                .registration
                .register_if_unchanged(observed_epoch, cx.waker())
            {
                return Poll::Pending;
            }
        }
    }
}
struct PageStore<B, const BLOCK_SIZE: usize>
where
    B: VolumeCacheBackend,
{
    backend: Arc<B>,
    shards: Vec<Mutex<Shard<DefaultIndex<Arc<CachePage>>>>>,
    slot_lbas: Vec<AtomicU64>,
    free_pages: Mutex<Vec<Arc<CachePage>>>,
    direct_page: Mutex<Option<Arc<CachePage>>>,
    write_stream_blocks: usize,
    read_stream_blocks: usize,
    write_stream: Mutex<(u64, u64)>,
    cache_base: VirtAddr,
    cache_backing: Option<IoBufferBacking<'static>>,
    _cache_mapping: Option<KernelMapping>,
}

struct Writeback {
    dirty_slots: Vec<AtomicU64>,
    dirty_pages: Arc<AtomicUsize>,
    flush_scratch: Mutex<FlushScratch>,
    flush_workers: Mutex<Vec<FlushScratch>>,
    writeback_batch_blocks: usize,
    writeback_notifier: WritebackNotifier,
    background_writeback_active: AtomicBool,
    flush_active: AtomicBool,
}

pub(crate) struct VolumeCache<B, const BLOCK_SIZE: usize>
where
    B: VolumeCacheBackend,
{
    writeback: Writeback,
    pages: PageStore<B, BLOCK_SIZE>,
    read_ahead: ReadAhead,
    cfg: CacheConfig,
    closed: AtomicBool,
}

impl<B, const BLOCK_SIZE: usize> VolumeCache<B, BLOCK_SIZE>
where
    B: VolumeCacheBackend,
{
    pub async fn new(backend: Arc<B>, cfg: CacheConfig) -> Result<Self, CacheError<B::Error>> {
        if unlikely(
            BLOCK_SIZE == 0
                || cfg.capacity_blocks == 0
                || BLOCK_SIZE % CACHE_GRANULE != 0
                || BLOCK_SIZE / CACHE_GRANULE > 64,
        ) {
            cold_path();
            return Err(CacheError::InvalidConfig);
        }

        if cfg.shards == 0
            || cfg.flush_parallelism == 0
            || cfg.dirty_high_watermark_blocks == 0
            || cfg.dirty_high_watermark_blocks > cfg.capacity_blocks
            || cfg.dirty_low_watermark_blocks > cfg.dirty_high_watermark_blocks
        {
            return Err(CacheError::InvalidConfig);
        }

        if cfg.writeback_batch_bytes == 0 || cfg.writeback_batch_bytes % BLOCK_SIZE != 0 {
            return Err(CacheError::InvalidConfig);
        }
        let writeback_batch_blocks =
            (cfg.writeback_batch_bytes / BLOCK_SIZE).min(cfg.capacity_blocks);
        let read_ahead_blocks = (READ_AHEAD_BATCH_BYTES / BLOCK_SIZE)
            .max(1)
            .min((cfg.capacity_blocks / 8).max(1));
        let (write_stream_blocks, read_stream_blocks) = if let Some(bytes) = cfg.stream_reuse_bytes
        {
            let blocks = bytes / BLOCK_SIZE;
            if bytes % BLOCK_SIZE != 0
                || blocks < writeback_batch_blocks.max(read_ahead_blocks)
                || blocks > cfg.capacity_blocks
            {
                return Err(CacheError::InvalidConfig);
            }
            (blocks, blocks)
        } else {
            let write_batches = cfg
                .flush_parallelism
                .saturating_add(1)
                .min(cfg.capacity_blocks / writeback_batch_blocks);
            let read_batches = READ_AHEAD_REQUESTS
                .saturating_add(1)
                .min(cfg.capacity_blocks / read_ahead_blocks);
            (
                write_batches * writeback_batch_blocks,
                read_batches * read_ahead_blocks,
            )
        };

        let backing_blocks = cfg
            .capacity_blocks
            .checked_add(1)
            .ok_or(CacheError::InvalidConfig)?;

        let cache_bytes = backing_blocks
            .checked_mul(BLOCK_SIZE)
            .ok_or(CacheError::InvalidConfig)?;

        let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
        let cache_mapping = allocate_auto_contiguous_kernel_mapping(cache_bytes as u64, flags)
            .map_err(|_| CacheError::InsufficientResources)?;
        let cache_base = cache_mapping.address();

        unsafe {
            write_bytes(cache_base.as_u64() as *mut u8, 0, cache_bytes);
        }

        let cache_slice: &'static mut [u8] =
            unsafe { from_raw_parts_mut(cache_base.as_u64() as *mut u8, cache_bytes) };

        let mut backing_cfg = IoBufferBackingConfig::worst_case_for_len(cache_bytes);
        backing_cfg.lease_capacity = backing_cfg.lease_capacity.max(backing_blocks);
        backing_cfg.dma_record_capacity = backing_cfg.dma_record_capacity.max(backing_blocks);

        let mut cache_backing =
            match IoBufferBacking::new(IoBufferBackingDesc::SliceMut(cache_slice), backing_cfg) {
                Ok(backing) => backing,
                Err(e) => {
                    return Err(CacheError::InvalidIoBuffer(e));
                }
            };

        if cfg.dma_map_entire_cache {
            if let Err(e) = backend.dma_map_cache(&mut cache_backing).await {
                drop(cache_backing);

                return Err(CacheError::Backend(e));
            }
        }

        let shard_count = cfg.shards;
        let index_reserve = cfg.capacity_blocks;

        let mut shards = Vec::new();
        if shards.try_reserve_exact(shard_count).is_err() {
            drop(cache_backing);

            return Err(CacheError::InsufficientResources);
        }

        let mut i = 0usize;
        while i < shard_count {
            let mut index = DefaultIndex::new();
            index.reserve_or_panic(index_reserve);
            shards.push(Mutex::new(Shard { index }));
            i += 1;
        }

        let mut free_pages = Vec::new();
        if free_pages.try_reserve_exact(cfg.capacity_blocks).is_err() {
            drop(shards);
            drop(cache_backing);

            return Err(CacheError::InsufficientResources);
        }

        let mut slot = cfg.capacity_blocks;
        while slot != 0 {
            slot -= 1;
            free_pages.push(Arc::new(CachePage::new(slot)));
        }

        let direct_page = Arc::new(CachePage::new(cfg.capacity_blocks));

        let mut slot_lbas = Vec::new();
        slot_lbas
            .try_reserve_exact(cfg.capacity_blocks)
            .map_err(|_| CacheError::InsufficientResources)?;
        slot_lbas.resize_with(cfg.capacity_blocks, || AtomicU64::new(0));

        let dirty_words = cfg.capacity_blocks.div_ceil(64);
        let mut dirty_slots = Vec::new();
        dirty_slots
            .try_reserve_exact(dirty_words)
            .map_err(|_| CacheError::InsufficientResources)?;
        dirty_slots.resize_with(dirty_words, || AtomicU64::new(0));

        let flush_scratch = match FlushScratch::new(cfg.capacity_blocks, FLUSH_WRITE_CHAIN) {
            Ok(scratch) => scratch,
            Err(_) => {
                drop(direct_page);
                drop(free_pages);
                drop(shards);
                drop(cache_backing);

                return Err(CacheError::InsufficientResources);
            }
        };

        let mut flush_workers = Vec::new();
        flush_workers
            .try_reserve_exact(cfg.flush_parallelism)
            .map_err(|_| CacheError::InsufficientResources)?;
        for _ in 0..cfg.flush_parallelism {
            flush_workers.push(
                FlushScratch::new(0, writeback_batch_blocks)
                    .map_err(|_| CacheError::InsufficientResources)?,
            );
        }

        Ok(Self {
            writeback: Writeback {
                dirty_slots,
                dirty_pages: Arc::new(AtomicUsize::new(0)),
                flush_scratch: Mutex::new(flush_scratch),
                flush_workers: Mutex::new(flush_workers),
                writeback_batch_blocks,
                writeback_notifier: WritebackNotifier::new(),
                background_writeback_active: AtomicBool::new(false),
                flush_active: AtomicBool::new(false),
            },
            pages: PageStore {
                backend,
                shards,
                slot_lbas,
                free_pages: Mutex::new(free_pages),
                direct_page: Mutex::new(Some(direct_page)),
                write_stream_blocks,
                read_stream_blocks,
                write_stream: Mutex::new((0, 0)),
                cache_base,
                cache_backing: Some(cache_backing),
                _cache_mapping: Some(cache_mapping),
            },
            read_ahead: ReadAhead {
                blocks: read_ahead_blocks,
                active: AtomicUsize::new(0),
                miss_next: AtomicU64::new(u64::MAX),
                state: Mutex::new(ReadAheadState {
                    start: 0,
                    next: 0,
                    last_lba: 0,
                    pending: [const { None }; READ_AHEAD_REQUESTS],
                }),
            },
            cfg,
            closed: AtomicBool::new(false),
        })
    }

    fn check_open(&self) -> Result<(), CacheError<B::Error>> {
        if unlikely(self.closed.load(Ordering::Acquire)) {
            cold_path();
            return Err(CacheError::Closed);
        }
        Ok(())
    }

    async fn get_or_create_read_page(
        self: &Arc<Self>,
        lba: u64,
    ) -> Result<Arc<CachePage>, CacheError<B::Error>> {
        if let Some(page) = self.pages.try_get_page(lba) {
            return Ok(page);
        }

        cold_path();

        if unlikely(!self.cfg.read_allocate) {
            cold_path();
            return Err(CacheError::NoFreePages);
        }

        let next_lba = lba.saturating_add(1);
        if self.read_ahead.miss_next.swap(next_lba, Ordering::Relaxed) == lba {
            let mut registration = self.writeback.writeback_notifier.registration();
            poll_fn(|cx| {
                loop {
                    let epoch = self.writeback.writeback_notifier.epoch();
                    let pending = {
                        let state = self.read_ahead.state.lock();
                        (lba < state.last_lba || lba >= state.next)
                            && state.pending.iter().any(Option::is_some)
                    };
                    if !pending {
                        return Poll::Ready(());
                    }
                    if registration.register_if_unchanged(epoch, cx.waker()) {
                        return Poll::Pending;
                    }
                }
            })
            .await;
            self.read_ahead.observe(self, lba);
        }
        self.read_ahead.wait(self, lba..next_lba).await;
        if let Some(page) = self.pages.try_get_page(lba) {
            return Ok(page);
        }
        let page = self
            .pages
            .acquire_cache_page(self, lba, None, false)
            .await?;
        let page = self.pages.insert_page_or_get_existing(lba, page);
        self.pages.read_block_into_page(lba, &page).await?;
        Ok(page)
    }

    async fn get_or_create_write_page(
        self: &Arc<Self>,
        lba: u64,
        advance_stream: bool,
    ) -> Result<WriteAcquire, CacheError<B::Error>> {
        if let Some(page) = self.pages.try_get_page(lba) {
            if advance_stream {
                let mut stream = self.pages.write_stream.lock();
                if stream.1 == lba {
                    stream.1 = lba.saturating_add(1);
                }
            }
            return Ok(WriteAcquire::Cached(page));
        }

        cold_path();

        if !self.cfg.write_allocate {
            return Ok(WriteAcquire::Direct);
        }

        let stream_start = {
            let mut stream = self.pages.write_stream.lock();
            if stream.1 != lba {
                stream.0 = lba;
            }
            stream.1 = lba.saturating_add(1);
            (lba.saturating_sub(stream.0) >= self.writeback.writeback_batch_blocks as u64)
                .then_some(stream.0)
        };
        let page = self
            .pages
            .acquire_cache_page(self, lba, stream_start, true)
            .await?;
        let page = self.pages.insert_page_or_get_existing(lba, page);
        let high_watermark = self
            .cfg
            .dirty_high_watermark_blocks
            .min(
                self.writeback
                    .writeback_batch_blocks
                    .saturating_mul(self.cfg.flush_parallelism),
            )
            .min(
                self.pages
                    .write_stream_blocks
                    .saturating_sub(self.writeback.writeback_batch_blocks)
                    .max(self.writeback.writeback_batch_blocks),
            );
        if stream_start.is_some()
            && self.writeback.dirty_pages.load(Ordering::Acquire) >= high_watermark
            && self.pages.free_pages.lock().is_empty()
        {
            Writeback::maybe_start_background_writeback(
                self,
                Some(high_watermark.saturating_sub(self.writeback.writeback_batch_blocks)),
            );
        }
        Ok(WriteAcquire::Cached(page))
    }

    pub(crate) fn flush_owner_background(cache: &Arc<Self>, owner: u64) {
        if unlikely(cache.closed.load(Ordering::Acquire)) {
            cold_path();
            return;
        }

        let cache = Arc::clone(cache);

        let task_owner = cache.pages.backend.task_owner();
        spawn_cache_work(task_owner, async move {
            if let Err(err) = cache
                .writeback
                .flush_internal_owner_to_backend(&cache, owner)
                .await
            {
                Writeback::report_background_writeback_error::<B>(&err);
            }
        });
    }

    pub async fn close_and_flush(self: &Arc<Self>) -> Result<(), CacheError<B::Error>> {
        self.writeback.flush_internal_all(self).await?;
        self.close();
        Ok(())
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.writeback.writeback_notifier.notify_all();
    }

    fn direct_write_miss_len(cache: &Arc<Self>, offset: u64, remaining_len: usize) -> usize {
        let bs_u64 = PageStore::<B, BLOCK_SIZE>::block_size_u64();
        let mut len = 0usize;
        let mut cur_off = offset;

        while len < remaining_len {
            let lba = cur_off / bs_u64;

            if len != 0 && cache.pages.try_get_page(lba).is_some() {
                break;
            }

            let block_off = (cur_off % bs_u64) as usize;
            let take = min(BLOCK_SIZE - block_off, remaining_len - len);
            len += take;
            cur_off += take as u64;
        }

        len
    }

    async fn write_at_inner<'buffer>(
        cache: &Arc<Self>,
        offset: u64,
        buffer: IoBuffer<'buffer, 'buffer, ToDevice>,
        len: usize,
        owner: u64,
    ) -> Result<(), CacheError<B::Error>> {
        cache.check_open()?;
        let _ = PageStore::<B, BLOCK_SIZE>::end_offset(offset, len)?;

        if unlikely(len == 0) {
            cold_path();
            return Ok(());
        }
        if unlikely(buffer.len() < len) {
            cold_path();
            return Err(CacheError::InvalidConfig);
        }

        let mut remaining = Some(buffer);
        let mut buffer_offset = 0usize;
        let mut written = 0usize;
        let mut cur_off = offset;
        let bs_u64 = PageStore::<B, BLOCK_SIZE>::block_size_u64();
        let mut no_free_flush_started = false;

        while written < len {
            let lba = cur_off / bs_u64;
            let block_off = (cur_off % bs_u64) as usize;
            let take = min(BLOCK_SIZE - block_off, len - written);

            let acquired = match cache.get_or_create_write_page(lba, block_off == 0).await {
                Ok(acquired) => acquired,
                Err(CacheError::NoFreePages) if cache.cfg.direct_io_on_no_free_pages => {
                    cold_path();

                    if !no_free_flush_started {
                        Writeback::maybe_start_background_writeback(cache, None);
                        no_free_flush_started = true;
                    }
                    WriteAcquire::Direct
                }
                Err(err) => {
                    cold_path();
                    return Err(err);
                }
            };

            match acquired {
                WriteAcquire::Cached(page) => {
                    let bits = PageStore::<B, BLOCK_SIZE>::granule_mask_for_range(block_off, take)?;

                    if block_off % CACHE_GRANULE != 0 || take % CACHE_GRANULE != 0 {
                        cache
                            .pages
                            .ensure_page_range_valid(lba, &page, block_off, take)
                            .await?;
                    }

                    loop {
                        let guard = match page.data_lock.try_write() {
                            Some(guard) => guard,
                            None => page.data_lock.write().await,
                        };
                        if page.writeback_mask.load(Ordering::Acquire) & bits != 0 {
                            drop(guard);
                            let mut registration =
                                cache.writeback.writeback_notifier.registration();
                            poll_fn(|cx| {
                                loop {
                                    let epoch = cache.writeback.writeback_notifier.epoch();
                                    if page.writeback_mask.load(Ordering::Acquire) & bits == 0 {
                                        return Poll::Ready(());
                                    }
                                    if registration.register_if_unchanged(epoch, cx.waker()) {
                                        return Poll::Pending;
                                    }
                                }
                            })
                            .await;
                            continue;
                        }
                        let mut state = page.dirty_lock.lock();
                        let owner_bits = state.owner(owner)
                            .map_err(|_| CacheError::InsufficientResources)?;
                        let destination = unsafe {
                            &mut from_raw_parts_mut(cache.pages.page_ptr(&page), BLOCK_SIZE)
                                [block_off..block_off + take]
                        };
                        remaining
                            .as_ref()
                            .expect("write buffer disappeared")
                            .copy_to_slice(buffer_offset, destination)
                            .map_err(CacheError::InvalidIoBuffer)?;
                        page.prefetched.store(false, Ordering::Relaxed);
                        *owner_bits |= bits;
                        let valid = page.valid_mask.load(Ordering::Relaxed);
                        if valid & bits != bits {
                            page.valid_mask.store(valid | bits, Ordering::Release);
                        }
                        let generation = page.generation.load(Ordering::Relaxed);
                        let generation = generation.wrapping_add(1);
                        page.generation.store(generation, Ordering::Release);

                        let dirty = page.dirty_mask.load(Ordering::Relaxed);
                        let mut first_dirty = bits & !dirty;
                        while first_dirty != 0 {
                            let index = first_dirty.trailing_zeros() as usize;
                            state.since[index] = generation;
                            first_dirty &= first_dirty - 1;
                        }
                        if dirty & bits != bits {
                            page.dirty_mask.store(dirty | bits, Ordering::Release);
                        }
                        if dirty == 0 {
                            cache.writeback.dirty_pages.fetch_add(1, Ordering::AcqRel);
                            cache.writeback.dirty_slots[page.slot / 64].fetch_or(1u64 << (page.slot % 64), Ordering::AcqRel);
                        }
                        break;
                    }
                    if block_off + take == BLOCK_SIZE
                        && (page.slot + 1) % cache.writeback.writeback_batch_blocks == 0
                        && cache.writeback.flush_active.load(Ordering::Acquire)
                    {
                        cache.writeback.writeback_notifier.notify_all();
                    }
                }
                WriteAcquire::Direct => {
                    cold_path();

                    let direct_len = Self::direct_write_miss_len(cache, cur_off, len - written);

                    cache
                        .pages
                        .direct_write_at(
                            cur_off,
                            &mut remaining,
                            &mut buffer_offset,
                            direct_len,
                            owner,
                        )
                        .await?;

                    written += direct_len;
                    cur_off += direct_len as u64;
                    continue;
                }
            }

            buffer_offset += take;
            written += take;
            cur_off += take as u64;
        }

        Ok(())
    }

    async fn read_at<D: ReadDestination + ?Sized>(
        self: &Arc<Self>,
        offset: u64,
        len: usize,
        out: &mut D,
    ) -> Result<(), CacheError<B::Error>> {
        self.check_open()?;
        let _ = PageStore::<B, BLOCK_SIZE>::end_offset(offset, len)?;

        if unlikely(len == 0) {
            cold_path();
            return Ok(());
        }

        let mut dst_pos = 0usize;
        let mut cur_off = offset;
        let bs_u64 = PageStore::<B, BLOCK_SIZE>::block_size_u64();
        let mut no_free_flush_started = false;

        while dst_pos < len {
            let lba = cur_off / bs_u64;
            let block_off = (cur_off % bs_u64) as usize;
            let take = min(BLOCK_SIZE - block_off, len - dst_pos);

            let page = match self.get_or_create_read_page(lba).await {
                Ok(page) => page,
                Err(CacheError::NoFreePages) if self.cfg.direct_io_on_no_free_pages => {
                    cold_path();

                    if !no_free_flush_started {
                        Writeback::maybe_start_background_writeback(self, None);
                        no_free_flush_started = true;
                    }

                    self.pages
                        .direct_read_at(cur_off, out, dst_pos, take)
                        .await?;

                    dst_pos += take;
                    cur_off += take as u64;
                    continue;
                }
                Err(err) => {
                    cold_path();
                    return Err(err);
                }
            };

            if block_off == 0
                && page.prefetched.load(Ordering::Relaxed)
                && self.read_ahead.observe(self, lba)
            {
                yield_once().await;
            }

            self.pages
                .ensure_page_range_valid(lba, &page, block_off, take)
                .await?;

            {
                let guard = match page.data_lock.try_read() {
                    Some(guard) => guard,
                    None => page.data_lock.read().await,
                };
                unsafe {
                    out.copy_from_slice(
                        dst_pos,
                        &self.pages.page_slice(&page, &guard)[block_off..block_off + take],
                    )
                    .map_err(CacheError::InvalidIoBuffer)?;
                }
            }

            dst_pos += take;
            cur_off += take as u64;
        }

        Ok(())
    }
}

impl<B, const BLOCK_SIZE: usize> VolumeCache<B, BLOCK_SIZE>
where
    B: VolumeCacheBackend,
{
    pub async fn read_request<'req, 'data>(
        self: &Arc<Self>,
        req: &mut Read<'data>,
    ) -> Result<(), CacheError<B::Error>> {
        self.check_open()?;

        for entry in req.iter_mut() {
            let mut single = Read::new(
                entry.offset,
                entry.len,
                entry.no_buffer,
                entry.buffer.take(),
            );
            let result = async {
                let req = &mut single;
                let (offset, len_req, no_buffer, req_data_len) = {
                    let r = &*req;
                    (
                        r.offset,
                        r.len,
                        r.no_buffer,
                        r.buffer.as_ref().map_or(0, |buffer| buffer.len()),
                    )
                };

                let len = if no_buffer {
                    len_req
                } else {
                    min(len_req, req_data_len)
                };

                req.len = len;
                let _ = PageStore::<B, BLOCK_SIZE>::end_offset(offset, len)?;

                if unlikely(len == 0) {
                    cold_path();
                    return Ok(());
                }

                if no_buffer {
                    {
                        let w = &mut *req;
                        w.len = len;
                    }

                    self.pages
                        .backend
                        .read_request(req)
                        .await
                        .map_err(CacheError::Backend)?;
                    return Ok(());
                }

                if !self.cfg.read_allocate
                    && (offset as usize) % BLOCK_SIZE == 0
                    && len % BLOCK_SIZE == 0
                {
                    let block_range =
                        PageStore::<B, BLOCK_SIZE>::block_range_from_bytes(offset, len)?;
                    let mut has_cached_page = false;
                    let mut lba = block_range.start;

                    while lba < block_range.end {
                        if self.pages.try_get_page(lba).is_some() {
                            has_cached_page = true;
                            break;
                        }

                        lba += 1;
                    }

                    if !has_cached_page && self.pages.free_pages.lock().is_empty() {
                        req.len = len;

                        self.pages
                            .backend
                            .read_request(req)
                            .await
                            .map_err(CacheError::Backend)?;

                        return Ok(());
                    }
                }

                let buffer = req.buffer.as_mut().ok_or(CacheError::InvalidConfig)?;
                if let Some(dst) = buffer.try_as_mut_slice() {
                    return self.read_at(offset, len, &mut dst[..len]).await;
                }
                self.read_at(offset, len, buffer).await
            }
            .await;
            entry.len = single.len;
            entry.buffer = single.buffer.take();
            result?;
        }
        Ok(())
    }

    pub async fn write_request<'req, 'data>(
        self: &Arc<Self>,
        req: &mut Write<'data>,
    ) -> Result<(), CacheError<B::Error>> {
        self.check_open()?;

        for entry in req.iter_mut() {
            let mut single = Write::new(
                entry.offset,
                entry.len,
                entry.no_buffer,
                entry.owner,
                entry.buffer.take(),
            );
            let result = async {
                let req = &mut single;
                let (offset, len_req, no_buffer, owner, req_data_len) = {
                    let r = &*req;
                    (
                        r.offset,
                        r.len,
                        r.no_buffer,
                        r.owner,
                        r.buffer.as_ref().map_or(0, |buffer| buffer.len()),
                    )
                };

                let len = if no_buffer {
                    len_req
                } else {
                    min(len_req, req_data_len)
                };

                req.len = len;
                let _ = PageStore::<B, BLOCK_SIZE>::end_offset(offset, len)?;

                if unlikely(len == 0) {
                    cold_path();
                    return Ok(());
                }

                let range = PageStore::<B, BLOCK_SIZE>::block_range_from_bytes(offset, len)?;
                self.read_ahead.wait(self, range).await;

                if no_buffer {
                    {
                        let w = &mut *req;
                        w.len = len;
                    }

                    self.pages
                        .backend
                        .write_request(req)
                        .await
                        .map_err(CacheError::Backend)?;
                    return Ok(());
                }

                if !self.cfg.write_allocate
                    && (offset as usize) % BLOCK_SIZE == 0
                    && len % BLOCK_SIZE == 0
                {
                    let block_range =
                        PageStore::<B, BLOCK_SIZE>::block_range_from_bytes(offset, len)?;
                    let mut has_cached_page = false;
                    let mut lba = block_range.start;

                    while lba < block_range.end {
                        if self.pages.try_get_page(lba).is_some() {
                            has_cached_page = true;
                            break;
                        }

                        lba += 1;
                    }

                    if !has_cached_page && self.pages.free_pages.lock().is_empty() {
                        req.len = len;

                        self.pages
                            .backend
                            .write_request(req)
                            .await
                            .map_err(CacheError::Backend)?;

                        Writeback::maybe_start_background_writeback(self, None);
                        return Ok(());
                    }
                }

                let buffer = req.buffer.take().ok_or(CacheError::InvalidConfig)?;

                VolumeCache::<B, BLOCK_SIZE>::write_at_inner(self, offset, buffer, len, owner)
                    .await?;
                Writeback::maybe_start_background_writeback(self, None);
                Ok(())
            }
            .await;
            entry.len = single.len;
            entry.buffer = single.buffer.take();
            result?;
        }
        Ok(())
    }
    pub async fn flush(self: &Arc<Self>) -> Result<(), CacheError<B::Error>> {
        self.writeback.flush_internal_all(self).await
    }

    pub async fn flush_owner(self: &Arc<Self>, owner: u64) -> Result<(), CacheError<B::Error>> {
        self.writeback
            .flush_internal_owner_to_backend(self, owner)
            .await
    }

    pub fn flush_background_pass(self: &Arc<Self>) {
        if unlikely(self.closed.load(Ordering::Acquire)) {
            cold_path();
            return;
        }

        let cache = Arc::clone(self);

        let task_owner = cache.pages.backend.task_owner();
        spawn_cache_work(task_owner, async move {
            if let Err(err) = cache.writeback.flush_internal_all(&cache).await {
                Writeback::report_background_writeback_error::<B>(&err);
            }
        });
    }
}

impl<B, const BLOCK_SIZE: usize> PageStore<B, BLOCK_SIZE>
where
    B: VolumeCacheBackend,
{
    #[inline]
    fn block_size_u64() -> u64 {
        BLOCK_SIZE as u64
    }

    #[inline]
    fn page_offset(slot: usize) -> usize {
        slot * BLOCK_SIZE
    }

    #[inline]
    fn full_granule_mask() -> u64 {
        let granules = BLOCK_SIZE / CACHE_GRANULE;
        if granules == 64 {
            u64::MAX
        } else {
            (1u64 << granules) - 1
        }
    }

    #[inline]
    fn granule_mask(granule_start: usize, granule_count: usize) -> u64 {
        if granule_count == 64 {
            u64::MAX
        } else {
            ((1u64 << granule_count) - 1) << granule_start
        }
    }

    #[inline]
    fn granule_mask_for_range(block_off: usize, len: usize) -> Result<u64, CacheError<B::Error>> {
        if unlikely(len == 0) {
            cold_path();
            return Ok(0);
        }

        let end = block_off
            .checked_add(len)
            .ok_or(CacheError::OffsetOverflow)?;
        let granule_start = block_off / CACHE_GRANULE;
        let granule_end = (end + CACHE_GRANULE - 1) / CACHE_GRANULE;
        let granule_count = granule_end
            .checked_sub(granule_start)
            .ok_or(CacheError::OffsetOverflow)?;

        Ok(PageStore::<B, BLOCK_SIZE>::granule_mask(
            granule_start,
            granule_count,
        ))
    }

    #[inline]
    fn first_mask_run(mask: u64) -> Option<(usize, usize, u64)> {
        if mask == 0 {
            return None;
        }

        let start = mask.trailing_zeros() as usize;
        let shifted = mask >> start;
        let count = (!shifted).trailing_zeros() as usize;
        let bits = PageStore::<B, BLOCK_SIZE>::granule_mask(start, count);
        Some((start, count, bits))
    }

    #[inline]
    fn cache_backing(&self) -> Result<&IoBufferBacking<'static>, CacheError<B::Error>> {
        self.cache_backing.as_ref().ok_or(CacheError::InvalidConfig)
    }

    #[inline]
    unsafe fn page_slice<'a>(
        &'a self,
        page: &'a CachePage,
        _guard: &'a AsyncRwLockReadGuard<'_, ()>,
    ) -> &'a [u8] {
        let ptr = (self.cache_base.as_u64() as usize
            + PageStore::<B, BLOCK_SIZE>::page_offset(page.slot)) as *const u8;
        unsafe { from_raw_parts(ptr, BLOCK_SIZE) }
    }

    #[inline]
    fn page_ptr(&self, page: &CachePage) -> *mut u8 {
        (self.cache_base.as_u64() as usize + PageStore::<B, BLOCK_SIZE>::page_offset(page.slot))
            as *mut u8
    }

    fn create_cache_from_device_buffer_at<'a>(
        &'a self,
        page: &CachePage,
        block_off: usize,
        len: usize,
    ) -> Result<IoBuffer<'a, 'a, FromDevice>, CacheError<B::Error>> {
        let start = PageStore::<B, BLOCK_SIZE>::page_offset(page.slot)
            .checked_add(block_off)
            .ok_or(CacheError::OffsetOverflow)?;

        self.cache_backing()?
            .create_from_device(start, len)
            .map_err(|err| {
                cold_path();
                CacheError::InvalidIoBuffer(err)
            })
    }

    fn create_cache_from_device_buffer<'a>(
        &'a self,
        page: &CachePage,
        len: usize,
    ) -> Result<IoBuffer<'a, 'a, FromDevice>, CacheError<B::Error>> {
        self.create_cache_from_device_buffer_at(page, 0, len)
    }

    fn create_cache_to_device_buffer_at<'a>(
        &'a self,
        page: &CachePage,
        block_off: usize,
        len: usize,
    ) -> Result<IoBuffer<'a, 'a, ToDevice>, CacheError<B::Error>> {
        let start = PageStore::<B, BLOCK_SIZE>::page_offset(page.slot)
            .checked_add(block_off)
            .ok_or(CacheError::OffsetOverflow)?;

        self.cache_backing()?
            .create_to_device(start, len)
            .map_err(|err| {
                cold_path();
                CacheError::InvalidIoBuffer(err)
            })
    }

    async fn write_buffer_to_backend<'buffer>(
        &self,
        offset: u64,
        buffer: IoBuffer<'buffer, 'buffer, ToDevice>,
        owner: u64,
    ) -> Result<(), CacheError<B::Error>> {
        if unlikely(buffer.is_empty()) {
            cold_path();
            return Ok(());
        }

        let len = buffer.len();

        let mut req = Write::new(offset, len, false, owner, Some(buffer));

        let status = self.backend.write_request(&mut req).await;
        drop(req);

        status.map_err(CacheError::Backend)?;
        Ok(())
    }

    fn end_offset(offset: u64, len: usize) -> Result<u64, CacheError<B::Error>> {
        offset
            .checked_add(len as u64)
            .ok_or(CacheError::OffsetOverflow)
    }

    fn block_range_from_bytes(offset: u64, len: usize) -> Result<Range<u64>, CacheError<B::Error>> {
        let end = PageStore::<B, BLOCK_SIZE>::end_offset(offset, len)?;
        let bs = PageStore::<B, BLOCK_SIZE>::block_size_u64();
        let start_block = offset / bs;
        let end_block = if end == offset {
            start_block
        } else {
            ((end - 1) / bs) + 1
        };
        Ok(start_block..end_block)
    }

    fn shard_index(&self, lba: u64) -> usize {
        (lba as usize) % self.shards.len()
    }

    fn try_get_page(&self, lba: u64) -> Option<Arc<CachePage>> {
        let idx = self.shard_index(lba);
        let mut shard = self.shards[idx].lock();
        shard.index.get(&lba).map(|page| Arc::clone(&*page))
    }

    fn page_can_be_reclaimed(page: &Arc<CachePage>) -> bool {
        page.is_evictable() && Arc::strong_count(page) == 1
    }

    fn page_can_be_flushed_for_reclaim(page: &Arc<CachePage>) -> bool {
        page.dirty_mask.load(Ordering::Acquire) != 0
            && page.writeback_mask.load(Ordering::Acquire) == 0
            && Arc::strong_count(page) == 1
    }

    fn recycle_or_drop_page(&self, page: Arc<CachePage>) {
        if Arc::strong_count(&page) == 1 {
            page.reset();
            self.free_pages.lock().push(page);
        }
    }

    fn reclaim_page_from_shard_locked(
        &self,
        shard: &mut Shard<DefaultIndex<Arc<CachePage>>>,
    ) -> Option<Arc<CachePage>> {
        let reclaim_key = shard
            .index
            .oldest_matching(shard.index.len().div_ceil(2), |_, page| {
                PageStore::<B, BLOCK_SIZE>::page_can_be_reclaimed(page)
            });

        if let Some(lba) = reclaim_key {
            let Some(page) = shard.index.remove(&lba) else {
                return None;
            };
            page.reset();
            return Some(page);
        }

        None
    }

    fn try_reclaim_cache_page(
        &self,
        cache: &VolumeCache<B, BLOCK_SIZE>,
        lba: u64,
        preferred_slot: Option<usize>,
        stream_start: Option<u64>,
        writing: bool,
    ) -> Option<Arc<CachePage>> {
        let stream_blocks = if writing {
            self.write_stream_blocks
        } else {
            self.read_stream_blocks
        };
        let next_slot = stream_start
            .map(|start| {
                let position = if writing { lba } else { lba - start };
                (position % stream_blocks as u64) as usize
            })
            .or(preferred_slot)
            .or_else(|| {
                let previous_lba = lba.checked_sub(1)?;
                let shard = self.shards[self.shard_index(previous_lba)].lock();
                shard
                    .index
                    .peek(&previous_lba)
                    .map(|page| (page.slot + 1) % cache.cfg.capacity_blocks)
            });
        if let Some(slot) = next_slot {
            let old_lba = self.slot_lbas[slot].load(Ordering::Acquire);
            let mut shard = self.shards[self.shard_index(old_lba)].lock();
            let stream_page = stream_start.is_some_and(|start| {
                old_lba >= start && old_lba < lba && lba - old_lba >= stream_blocks as u64
            }) && shard
                .index
                .peek(&old_lba)
                .is_some_and(|page| page.slot == slot);
            if stream_page
                || shard
                    .index
                    .oldest_matching(shard.index.len().div_ceil(2), |key, page| {
                        key == old_lba && page.slot == slot
                    })
                    == Some(old_lba)
            {
                let page = shard
                    .index
                    .peek(&old_lba)
                    .expect("reclaim page disappeared");
                if PageStore::<B, BLOCK_SIZE>::page_can_be_reclaimed(page) {
                    let page = shard
                        .index
                        .remove(&old_lba)
                        .expect("reclaim page disappeared");
                    page.reset();
                    return Some(page);
                }
                if page.dirty_mask.load(Ordering::Acquire) != 0
                    || cache.writeback.flush_active.load(Ordering::Acquire)
                {
                    return None;
                }
            }
        }
        let preferred_idx = self.shard_index(lba);
        {
            let mut shard = self.shards[preferred_idx].lock();
            if let Some(page) = self.reclaim_page_from_shard_locked(&mut shard) {
                return Some(page);
            }
        }

        let mut idx = 0usize;
        while idx < self.shards.len() {
            if idx != preferred_idx {
                let mut shard = self.shards[idx].lock();
                if let Some(page) = self.reclaim_page_from_shard_locked(&mut shard) {
                    return Some(page);
                }
            }
            idx += 1;
        }

        None
    }

    fn oldest_dirty_reclaim_candidate_in_shard(
        &self,
        shard_idx: usize,
    ) -> Option<(u64, Arc<CachePage>)> {
        let shard = self.shards[shard_idx].lock();
        let lba = shard.index.oldest_matching(usize::MAX, |_, page| {
            PageStore::<B, BLOCK_SIZE>::page_can_be_flushed_for_reclaim(page)
        })?;
        let page = shard.index.peek(&lba)?;
        Some((lba, Arc::clone(page)))
    }

    fn oldest_dirty_reclaim_candidate(
        &self,
        preferred_idx: usize,
    ) -> Option<(u64, Arc<CachePage>)> {
        if let Some(candidate) = self.oldest_dirty_reclaim_candidate_in_shard(preferred_idx) {
            return Some(candidate);
        }

        let mut idx = 0usize;
        while idx < self.shards.len() {
            if idx != preferred_idx {
                if let Some(candidate) = self.oldest_dirty_reclaim_candidate_in_shard(idx) {
                    return Some(candidate);
                }
            }
            idx += 1;
        }

        None
    }

    async fn acquire_cache_page(
        &self,
        cache: &Arc<VolumeCache<B, BLOCK_SIZE>>,
        lba: u64,
        stream_start: Option<u64>,
        writing: bool,
    ) -> Result<Arc<CachePage>, CacheError<B::Error>> {
        if let Some(page) = self.free_pages.lock().pop() {
            page.reset();
            return Ok(page);
        }

        let preferred_idx = self.shard_index(lba);
        if let Some(page) = self.try_reclaim_cache_page(cache, lba, None, stream_start, writing) {
            page.reset();
            return Ok(page);
        }

        if cache.writeback.dirty_pages.load(Ordering::Acquire) != 0
            || cache.writeback.flush_active.load(Ordering::Acquire)
        {
            let mut registration = cache.writeback.writeback_notifier.registration();
            let reclaimed = poll_fn(|cx| {
                loop {
                    let epoch = cache.writeback.writeback_notifier.epoch();
                    if let Some(page) =
                        self.try_reclaim_cache_page(cache, lba, None, stream_start, writing)
                    {
                        return Poll::Ready(Some(page));
                    }
                    if !cache.writeback.flush_active.load(Ordering::Acquire) {
                        return Poll::Ready(None);
                    }
                    if registration.register_if_unchanged(epoch, cx.waker()) {
                        return Poll::Pending;
                    }
                }
            })
            .await;
            if let Some(page) = reclaimed {
                page.reset();
                return Ok(page);
            }
            cache
                .writeback
                .flush_internal_filtered(cache, &FlushFilter::All)
                .await?;
            let free_page = self.free_pages.lock().pop();
            if let Some(page) = free_page
                .or_else(|| self.try_reclaim_cache_page(cache, lba, None, stream_start, writing))
            {
                page.reset();
                return Ok(page);
            }
        }

        loop {
            cache.check_open()?;
            if let Some(page) = self.free_pages.lock().pop() {
                page.reset();
                return Ok(page);
            }
            for shard in &self.shards {
                let mut shard = shard.lock();
                let key = shard.index.oldest_matching(usize::MAX, |_, page| {
                    PageStore::<B, BLOCK_SIZE>::page_can_be_reclaimed(page)
                });
                if let Some(key) = key {
                    let page = shard
                        .index
                        .remove(&key)
                        .expect("cache reclaim candidate is present");
                    page.reset();
                    return Ok(page);
                }
            }
            if !cache.writeback.flush_active.load(Ordering::Acquire)
                && cache
                    .writeback
                    .flush_oldest_dirty_reclaim_candidate(cache, preferred_idx)
                    .await?
            {
                continue;
            }
            let mut yielded = false;
            poll_fn(|cx| {
                if yielded {
                    Poll::Ready(())
                } else {
                    yielded = true;
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
        }
    }

    fn insert_page_or_get_existing(&self, lba: u64, page: Arc<CachePage>) -> Arc<CachePage> {
        let idx = self.shard_index(lba);
        let mut shard = self.shards[idx].lock();

        if let Some(existing) = shard.index.get(&lba) {
            cold_path();
            let existing = Arc::clone(&*existing);
            drop(shard);
            self.recycle_or_drop_page(page);
            return existing;
        }

        self.slot_lbas[page.slot].store(lba, Ordering::Release);
        let _ = shard.index.insert(lba, Arc::clone(&page));
        page
    }

    async fn read_extent_into_page(
        &self,
        lba: u64,
        page: &Arc<CachePage>,
        block_off: usize,
        len: usize,
    ) -> Result<(), CacheError<B::Error>> {
        if unlikely(len == 0) {
            cold_path();
            return Ok(());
        }

        let bits = PageStore::<B, BLOCK_SIZE>::granule_mask_for_range(block_off, len)?;
        let base = lba
            .checked_mul(BLOCK_SIZE as u64)
            .ok_or(CacheError::OffsetOverflow)?;

        {
            let _data_guard = match page.data_lock.try_write() {
                Some(guard) => guard,
                None => page.data_lock.write().await,
            };

            let mut missing = bits & !page.valid_mask.load(Ordering::Acquire);
            while let Some((granule_start, granule_count, run_bits)) =
                PageStore::<B, BLOCK_SIZE>::first_mask_run(missing)
            {
                let read_off = granule_start
                    .checked_mul(CACHE_GRANULE)
                    .ok_or(CacheError::OffsetOverflow)?;
                let read_len = granule_count
                    .checked_mul(CACHE_GRANULE)
                    .ok_or(CacheError::OffsetOverflow)?;
                let offset = base
                    .checked_add(read_off as u64)
                    .ok_or(CacheError::OffsetOverflow)?;
                let io_buf = self.create_cache_from_device_buffer_at(page, read_off, read_len)?;
                let mut req = Read::new(offset, read_len, false, Some(io_buf));
                self.backend
                    .read_request(&mut req)
                    .await
                    .map_err(CacheError::Backend)?;

                page.valid_mask.fetch_or(run_bits, Ordering::AcqRel);
                missing &= !run_bits;
            }
        }

        Ok(())
    }

    async fn ensure_page_range_valid(
        &self,
        lba: u64,
        page: &Arc<CachePage>,
        block_off: usize,
        len: usize,
    ) -> Result<(), CacheError<B::Error>> {
        let needed = PageStore::<B, BLOCK_SIZE>::granule_mask_for_range(block_off, len)?;
        let mut missing = needed & !page.valid_mask.load(Ordering::Acquire);

        while missing != 0 {
            let Some((granule_start, granule_count, bits)) =
                PageStore::<B, BLOCK_SIZE>::first_mask_run(missing)
            else {
                break;
            };

            let read_off = granule_start
                .checked_mul(CACHE_GRANULE)
                .ok_or(CacheError::OffsetOverflow)?;
            let read_len = granule_count
                .checked_mul(CACHE_GRANULE)
                .ok_or(CacheError::OffsetOverflow)?;

            self.read_extent_into_page(lba, page, read_off, read_len)
                .await?;

            missing = needed & !page.valid_mask.load(Ordering::Acquire);
            missing &= !bits;
        }

        Ok(())
    }

    async fn read_block_into_page(
        &self,
        lba: u64,
        page: &Arc<CachePage>,
    ) -> Result<usize, CacheError<B::Error>> {
        let bytes_read = {
            let _data_guard = match page.data_lock.try_write() {
                Some(guard) => guard,
                None => page.data_lock.write().await,
            };
            let io_buf = self.create_cache_from_device_buffer(page, BLOCK_SIZE)?;
            self.backend
                .read_phys_framed(lba, 1, io_buf)
                .await
                .map_err(CacheError::Backend)?
        };

        if unlikely(bytes_read > BLOCK_SIZE) {
            cold_path();
            return Err(CacheError::OffsetOverflow);
        }

        if unlikely(bytes_read < BLOCK_SIZE) {
            cold_path();
            let _data_guard = match page.data_lock.try_write() {
                Some(guard) => guard,
                None => page.data_lock.write().await,
            };
            unsafe {
                from_raw_parts_mut(self.page_ptr(page), BLOCK_SIZE)[bytes_read..].fill(0);
            }
        }

        page.valid_mask.store(
            PageStore::<B, BLOCK_SIZE>::full_granule_mask(),
            Ordering::Release,
        );
        Ok(bytes_read)
    }

    async fn write_block_from_direct_page(
        &self,
        lba: u64,
        page: &Arc<CachePage>,
        owner: u64,
    ) -> Result<(), CacheError<B::Error>> {
        let buffer = self.create_cache_to_device_buffer_at(page, 0, BLOCK_SIZE)?;
        self.write_buffer_to_backend(lba * BLOCK_SIZE as u64, buffer, owner)
            .await
    }

    fn take_direct_page(&self) -> Result<Arc<CachePage>, CacheError<B::Error>> {
        self.direct_page
            .lock()
            .take()
            .ok_or(CacheError::NoFreePages)
    }

    fn restore_direct_page(&self, page: Arc<CachePage>) {
        page.reset();
        *self.direct_page.lock() = Some(page);
    }

    async fn direct_read_at<D: ReadDestination + ?Sized>(
        &self,
        offset: u64,
        out: &mut D,
        output_offset: usize,
        len: usize,
    ) -> Result<(), CacheError<B::Error>> {
        if unlikely(len == 0) {
            cold_path();
            return Ok(());
        }

        let page = self.take_direct_page()?;
        let mut result = Ok(());
        let mut dst_pos = 0usize;
        let mut cur_off = offset;
        let bs_u64 = PageStore::<B, BLOCK_SIZE>::block_size_u64();

        while dst_pos < len {
            let lba = cur_off / bs_u64;
            let block_off = (cur_off % bs_u64) as usize;
            let take = min(BLOCK_SIZE - block_off, len - dst_pos);

            if let Err(err) = self.read_block_into_page(lba, &page).await {
                result = Err(err);
                break;
            }

            if let Err(err) = self
                .ensure_page_range_valid(lba, &page, block_off, take)
                .await
            {
                result = Err(err);
                break;
            }

            {
                let guard = match page.data_lock.try_read() {
                    Some(guard) => guard,
                    None => page.data_lock.read().await,
                };
                unsafe {
                    if let Err(error) = out.copy_from_slice(
                        output_offset + dst_pos,
                        &self.page_slice(&page, &guard)[block_off..block_off + take],
                    ) {
                        result = Err(CacheError::InvalidIoBuffer(error));
                        break;
                    }
                }
            }

            dst_pos += take;
            cur_off += take as u64;
        }

        self.restore_direct_page(page);
        result
    }

    async fn direct_write_at<'buffer>(
        &self,
        offset: u64,
        remaining: &mut Option<IoBuffer<'buffer, 'buffer, ToDevice>>,
        buffer_offset: &mut usize,
        len: usize,
        owner: u64,
    ) -> Result<(), CacheError<B::Error>> {
        if unlikely(len == 0) {
            cold_path();
            return Ok(());
        }
        let end = buffer_offset
            .checked_add(len)
            .ok_or(CacheError::OffsetOverflow)?;
        if unlikely(remaining.as_ref().is_none_or(|buffer| buffer.len() < end)) {
            cold_path();
            return Err(CacheError::InvalidConfig);
        }

        let page = self.take_direct_page()?;
        let mut result = Ok(());
        let mut written = 0usize;
        let mut cur_off = offset;
        let bs_u64 = PageStore::<B, BLOCK_SIZE>::block_size_u64();

        while written < len {
            let block_off = (cur_off % bs_u64) as usize;

            if block_off == 0 {
                let bytes_left = len - written;
                let direct_len = bytes_left - (bytes_left % BLOCK_SIZE);

                if direct_len != 0 {
                    let source = remaining.take().expect("direct write buffer disappeared");
                    let source = if *buffer_offset == 0 {
                        Some(source)
                    } else {
                        match source.split_at(*buffer_offset) {
                            Ok((prefix, source)) => {
                                drop(prefix);
                                *buffer_offset = 0;
                                Some(source)
                            }
                            Err((source, _)) => {
                                *remaining = Some(source);
                                None
                            }
                        }
                    };
                    let direct_buffer = match source {
                        Some(source) if source.len() == direct_len => Some(source),
                        Some(source) => match source.split_at(direct_len) {
                            Ok((direct_buffer, tail)) => {
                                *remaining = Some(tail);
                                Some(direct_buffer)
                            }
                            Err((source, _)) => {
                                *remaining = Some(source);
                                None
                            }
                        },
                        None => None,
                    };
                    if let Some(direct_buffer) = direct_buffer {
                        if let Err(err) = self
                            .write_buffer_to_backend(cur_off, direct_buffer, owner)
                            .await
                        {
                            result = Err(err);
                            break;
                        }
                        *buffer_offset = 0;
                        written += direct_len;
                        cur_off += direct_len as u64;
                        continue;
                    }
                }
            }

            let lba = cur_off / bs_u64;
            let take = min(BLOCK_SIZE - block_off, len - written);

            if block_off != 0 || take != BLOCK_SIZE {
                if let Err(err) = self.read_block_into_page(lba, &page).await {
                    result = Err(err);
                    break;
                }
            }

            {
                let _guard = match page.data_lock.try_write() {
                    Some(guard) => guard,
                    None => page.data_lock.write().await,
                };
                let destination = unsafe {
                    &mut from_raw_parts_mut(self.page_ptr(&page), BLOCK_SIZE)
                        [block_off..block_off + take]
                };
                if let Err(err) = remaining
                    .as_ref()
                    .expect("direct write buffer disappeared")
                    .copy_to_slice(*buffer_offset, destination)
                {
                    result = Err(CacheError::InvalidIoBuffer(err));
                    break;
                }
            }

            if let Err(err) = self.write_block_from_direct_page(lba, &page, owner).await {
                result = Err(err);
                break;
            }

            *buffer_offset += take;
            written += take;
            cur_off += take as u64;
        }

        self.restore_direct_page(page);
        result
    }
}

impl Writeback {
    async fn flush_oldest_dirty_reclaim_candidate<
        B: VolumeCacheBackend,
        const BLOCK_SIZE: usize,
    >(
        &self,
        cache: &VolumeCache<B, BLOCK_SIZE>,
        preferred_idx: usize,
    ) -> Result<bool, CacheError<B::Error>> {
        let Some((lba, page)) = cache.pages.oldest_dirty_reclaim_candidate(preferred_idx) else {
            return Ok(false);
        };

        let dirty = page.dirty_mask.load(Ordering::Acquire)
            & !page.writeback_mask.load(Ordering::Acquire)
            & PageStore::<B, BLOCK_SIZE>::full_granule_mask();
        let Some((granule_start, granule_count, bits)) =
            PageStore::<B, BLOCK_SIZE>::first_mask_run(dirty)
        else {
            return Ok(true);
        };

        let Some(prepared) =
            Writeback::prepare_flush_extent(lba, page, granule_start, granule_count, bits)
        else {
            return Ok(true);
        };

        let prepared = [prepared];
        let mut runs = mem::take(&mut self.flush_scratch.lock().runs);
        runs.clear();

        let mut lease = FlushRunScratchLease::new(&self.flush_scratch);
        let result = self
            .flush_prepared_pages_chained_with_runs(
                cache,
                &prepared,
                &mut runs,
                lease
                    .writes
                    .as_mut()
                    .expect("flush write scratch lease used after drop"),
            )
            .await;

        runs.clear();
        {
            let mut scratch = self.flush_scratch.lock();
            if scratch.runs.capacity() < runs.capacity() {
                scratch.runs = runs;
            }
        }

        drop(prepared);
        self.writeback_notifier.notify_all();
        result?;
        Ok(true)
    }

    fn prepare_flush_extent(
        lba: u64,
        page: Arc<CachePage>,
        granule_start: usize,
        granule_count: usize,
        bits: u64,
    ) -> Option<PreparedFlushExtent> {
        let data_guard = page.data_lock.try_read()?;
        if unlikely(page.dirty_mask.load(Ordering::Acquire) & bits == 0) {
            cold_path();
            return None;
        }

        let mut old = page.writeback_mask.load(Ordering::Acquire);
        loop {
            if unlikely(old & bits != 0) {
                cold_path();
                return None;
            }

            match page.writeback_mask.compare_exchange_weak(
                old,
                old | bits,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(cur) => old = cur,
            }
        }

        if unlikely(page.dirty_mask.load(Ordering::Acquire) & bits == 0) {
            cold_path();
            page.writeback_mask.fetch_and(!bits, Ordering::AcqRel);
            return None;
        }

        drop(data_guard);
        Some(PreparedFlushExtent {
            lba,
            slot: page.slot,
            page,
            granule_start,
            granule_count,
            bits,
        })
    }

    fn finish_prepared_flush_extents(&self, extents: &[PreparedFlushExtent], success: bool) {
        for prepared in extents {
            let page = &prepared.page;
            let mut state = page.dirty_lock.lock();
            if success {
                let old = page.dirty_mask.load(Ordering::Relaxed);
                let new = old & !prepared.bits;
                page.dirty_mask.store(new, Ordering::Release);
                for (_, bits) in &mut state.owners {
                    *bits &= !prepared.bits;
                }
                for (_, bits) in &mut state.extra_owners {
                    *bits &= !prepared.bits;
                }
                state.extra_owners.retain(|&(_, bits)| bits != 0);
                let mut completed = prepared.bits;
                while completed != 0 {
                    state.since[completed.trailing_zeros() as usize] = 0;
                    completed &= completed - 1;
                }
                if old != 0 && new == 0 {
                    self.dirty_pages.fetch_sub(1, Ordering::AcqRel);
                    self.dirty_slots[page.slot / 64]
                        .fetch_and(!(1u64 << (page.slot % 64)), Ordering::AcqRel);
                }
            }
            page.writeback_mask
                .fetch_and(!prepared.bits, Ordering::AcqRel);
        }
    }

    #[inline]
    fn prepared_extent_starts_new_extent<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        prepared: &[PreparedFlushExtent],
        lba: u64,
        slot: usize,
        granule_start: usize,
    ) -> bool {
        let Some(prev) = prepared.last() else {
            return true;
        };

        let prev_logical_end = prev
            .lba
            .saturating_mul(BLOCK_SIZE as u64)
            .saturating_add(((prev.granule_start + prev.granule_count) * CACHE_GRANULE) as u64);
        let cur_logical_start = lba
            .saturating_mul(BLOCK_SIZE as u64)
            .saturating_add((granule_start * CACHE_GRANULE) as u64);

        let prev_cache_end = PageStore::<B, BLOCK_SIZE>::page_offset(prev.slot)
            .saturating_add((prev.granule_start + prev.granule_count) * CACHE_GRANULE);
        let cur_cache_start = PageStore::<B, BLOCK_SIZE>::page_offset(slot)
            .saturating_add(granule_start * CACHE_GRANULE);

        prev_logical_end != cur_logical_start || prev_cache_end != cur_cache_start
    }

    fn collect_prepared_runs_into<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        pages: &[PreparedFlushExtent],
        runs: &mut Vec<PreparedRun>,
    ) -> Result<(), CacheError<B::Error>> {
        runs.clear();

        if pages.is_empty() {
            return Ok(());
        }

        if runs.capacity() < pages.len() {
            cold_path();
            return Err(CacheError::InsufficientResources);
        }

        let mut start = 0usize;
        let mut i = 1usize;

        while i <= pages.len() {
            let split = if i == pages.len() {
                true
            } else {
                Writeback::prepared_extent_starts_new_extent::<B, BLOCK_SIZE>(
                    &pages[..i],
                    pages[i].lba,
                    pages[i].slot,
                    pages[i].granule_start,
                )
            };

            if split {
                runs.push(PreparedRun { start, end: i });
                start = i;
            }

            i += 1;
        }

        Ok(())
    }

    fn extent_byte_len<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        pages: &[PreparedFlushExtent],
        extent: &PreparedRun,
    ) -> Result<usize, CacheError<B::Error>> {
        if unlikely(extent.start >= extent.end) {
            cold_path();
            return Ok(0);
        }

        let first = &pages[extent.start];
        let last = &pages[extent.end - 1];
        let start = PageStore::<B, BLOCK_SIZE>::page_offset(first.slot)
            .checked_add(first.granule_start * CACHE_GRANULE)
            .ok_or(CacheError::OffsetOverflow)?;
        let end = PageStore::<B, BLOCK_SIZE>::page_offset(last.slot)
            .checked_add((last.granule_start + last.granule_count) * CACHE_GRANULE)
            .ok_or(CacheError::OffsetOverflow)?;

        end.checked_sub(start).ok_or(CacheError::OffsetOverflow)
    }

    async fn write_cache_extents_chain_to_backend<
        B: VolumeCacheBackend,
        const BLOCK_SIZE: usize,
    >(
        &self,
        cache: &VolumeCache<B, BLOCK_SIZE>,
        pages: &[PreparedFlushExtent],
        extents: &[PreparedRun],
        writes: &mut [Option<Write<'static>>; MAX_WRITE_CHAIN],
    ) -> Result<(), CacheError<B::Error>> {
        if unlikely(extents.is_empty()) {
            cold_path();
            return Ok(());
        }

        debug_assert!(extents.len() <= FLUSH_WRITE_CHAIN);

        let first_extent = &extents[0];
        let first_page = &pages[first_extent.start];

        let first_block_off = first_page
            .granule_start
            .checked_mul(CACHE_GRANULE)
            .ok_or(CacheError::OffsetOverflow)?;

        let first_len = Writeback::extent_byte_len::<B, BLOCK_SIZE>(pages, first_extent)?;

        let first_offset = first_page
            .lba
            .checked_mul(BLOCK_SIZE as u64)
            .and_then(|base| base.checked_add(first_block_off as u64))
            .ok_or(CacheError::OffsetOverflow)?;

        let first_buffer = cache.pages.create_cache_to_device_buffer_at(
            &first_page.page,
            first_block_off,
            first_len,
        )?;

        let mut req = Write::new(first_offset, first_len, false, 0, Some(first_buffer));

        let mut initialized = 0usize;
        let mut result = Ok(());

        {
            let mut tail = &req as *const Write<'_>;

            let mut chain_idx = 1usize;
            while chain_idx < extents.len() {
                let extent = &extents[chain_idx];
                let first_page = &pages[extent.start];

                let block_off = match first_page.granule_start.checked_mul(CACHE_GRANULE) {
                    Some(block_off) => block_off,
                    None => {
                        result = Err(CacheError::OffsetOverflow);
                        break;
                    }
                };

                let byte_len = match Writeback::extent_byte_len::<B, BLOCK_SIZE>(pages, extent) {
                    Ok(byte_len) => byte_len,
                    Err(err) => {
                        result = Err(err);
                        break;
                    }
                };

                let offset = match first_page
                    .lba
                    .checked_mul(BLOCK_SIZE as u64)
                    .and_then(|base| base.checked_add(block_off as u64))
                {
                    Some(offset) => offset,
                    None => {
                        result = Err(CacheError::OffsetOverflow);
                        break;
                    }
                };

                let buffer = match cache.pages.create_cache_to_device_buffer_at(
                    &first_page.page,
                    block_off,
                    byte_len,
                ) {
                    Ok(buffer) => buffer,
                    Err(err) => {
                        result = Err(err);
                        break;
                    }
                };

                let write = Write::new(offset, byte_len, false, 0, Some(buffer));

                let write_static: Write<'static> = unsafe { transmute(write) };

                let slot = chain_idx - 1;
                writes[slot] = Some(write_static);
                initialized += 1;

                let curr_write_ptr = writes[slot].as_mut().expect("flush write slot disappeared")
                    as *mut Write<'static> as *mut Write<'_>;

                unsafe {
                    (*tail).append_next(curr_write_ptr);
                    tail = curr_write_ptr;
                }

                chain_idx += 1;
            }
        }

        if result.is_ok() {
            result = cache
                .pages
                .backend
                .write_request(&mut req)
                .await
                .map_err(CacheError::Backend);
        }

        drop(req);

        let mut i = 0usize;
        while i < initialized {
            writes[i] = None;
            i += 1;
        }

        result
    }

    fn for_each_dirty_page<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &VolumeCache<B, BLOCK_SIZE>,
        mut visit: impl FnMut(u64, &Arc<CachePage>),
    ) {
        if self.dirty_pages.load(Ordering::Acquire) == 0 {
            return;
        }

        for (word_index, word) in self.dirty_slots.iter().enumerate() {
            let mut slots = word.load(Ordering::Acquire);
            while slots != 0 {
                let slot = word_index * 64 + slots.trailing_zeros() as usize;
                slots &= slots - 1;
                let lba = cache.pages.slot_lbas[slot].load(Ordering::Acquire);
                let shard = cache.pages.shards[cache.pages.shard_index(lba)].lock();
                if let Some(page) = shard.index.peek(&lba) {
                    if page.slot == slot && page.dirty_mask.load(Ordering::Acquire) != 0 {
                        visit(lba, page);
                    }
                }
            }
        }
    }

    fn page_for_flush_key<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &VolumeCache<B, BLOCK_SIZE>,
        lba: u64,
        filter: &FlushFilter,
    ) -> Option<Arc<CachePage>> {
        let shard_idx = cache.pages.shard_index(lba);
        let shard = cache.pages.shards[shard_idx].lock();
        let page: &Arc<CachePage> = shard.index.peek(&lba)?;

        if likely(page.dirty_mask.load(Ordering::Acquire) != 0 && filter.matches(page)) {
            Some(Arc::clone(page))
        } else {
            cold_path();
            None
        }
    }

    fn prepare_flush_chain_from_keys<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &VolumeCache<B, BLOCK_SIZE>,
        filter: &FlushFilter,
        keys: &[u64],
        key_cursor: &mut usize,
        prepared: &mut Vec<PreparedFlushExtent>,
    ) -> Result<bool, CacheError<B::Error>> {
        prepared.clear();

        let mut extent_count = 0usize;
        let batch_limit = self.writeback_batch_blocks.min(prepared.capacity());

        while *key_cursor < keys.len() {
            let lba = keys[*key_cursor];

            let Some(page) = self.page_for_flush_key(cache, lba, filter) else {
                *key_cursor += 1;
                continue;
            };

            if keys.len() > batch_limit
                && !prepared.is_empty()
                && page.slot % batch_limit.max(1) == 0
            {
                return Ok(true);
            }

            let mut dirty = filter.mask(&page)
                & !page.writeback_mask.load(Ordering::Acquire)
                & PageStore::<B, BLOCK_SIZE>::full_granule_mask();

            while dirty != 0 {
                let Some((granule_start, granule_count, bits)) =
                    PageStore::<B, BLOCK_SIZE>::first_mask_run(dirty)
                else {
                    break;
                };

                let starts_new_extent = Writeback::prepared_extent_starts_new_extent::<B, BLOCK_SIZE>(
                    prepared,
                    lba,
                    page.slot,
                    granule_start,
                );

                if starts_new_extent && extent_count == FLUSH_WRITE_CHAIN {
                    return Ok(!prepared.is_empty());
                }

                if prepared.len() == batch_limit {
                    if prepared.is_empty() {
                        cold_path();
                        return Err(CacheError::InsufficientResources);
                    }

                    return Ok(true);
                }

                if let Some(prepared_extent) = Writeback::prepare_flush_extent(
                    lba,
                    Arc::clone(&page),
                    granule_start,
                    granule_count,
                    bits,
                ) {
                    if starts_new_extent {
                        extent_count += 1;
                    }

                    prepared.push(prepared_extent);
                }

                dirty &= !bits;
            }

            *key_cursor += 1;
        }

        Ok(!prepared.is_empty())
    }

    async fn flush_prepared_pages_chained_with_runs<
        B: VolumeCacheBackend,
        const BLOCK_SIZE: usize,
    >(
        &self,
        cache: &VolumeCache<B, BLOCK_SIZE>,
        pages: &[PreparedFlushExtent],
        logical_runs: &mut Vec<PreparedRun>,
        writes: &mut [Option<Write<'static>>; MAX_WRITE_CHAIN],
    ) -> Result<usize, CacheError<B::Error>> {
        if pages.is_empty() {
            return Ok(0);
        }

        if let Err(error) =
            Writeback::collect_prepared_runs_into::<B, BLOCK_SIZE>(pages, logical_runs)
        {
            self.finish_prepared_flush_extents(pages, false);
            return Err(error);
        }

        if unlikely(logical_runs.len() > FLUSH_WRITE_CHAIN) {
            cold_path();
            self.finish_prepared_flush_extents(pages, false);
            return Err(CacheError::InsufficientResources);
        }
        let status = self
            .write_cache_extents_chain_to_backend(cache, pages, logical_runs, writes)
            .await;

        match status {
            Ok(()) => {
                self.finish_prepared_flush_extents(pages, true);
                Ok(pages.len())
            }
            Err(err) => {
                cold_path();
                self.finish_prepared_flush_extents(pages, false);
                Err(err)
            }
        }
    }

    async fn flush_sorted_candidate_keys_batched<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &Arc<VolumeCache<B, BLOCK_SIZE>>,
        filter: &FlushFilter,
        keys: &[u64],
    ) -> Result<usize, CacheError<B::Error>> {
        if unlikely(keys.is_empty()) {
            cold_path();
            return Ok(0);
        }

        let mut registration = self.writeback_notifier.registration();
        let workers: Vec<FlushScratch> = poll_fn(|cx| {
            loop {
                let epoch = self.writeback_notifier.epoch();
                let mut workers = self.flush_workers.lock();
                if !workers.is_empty() {
                    let count = keys
                        .len()
                        .div_ceil(self.writeback_batch_blocks)
                        .min(workers.len());
                    return Poll::Ready(workers.drain(..count).collect());
                }
                drop(workers);
                if registration.register_if_unchanged(epoch, cx.waker()) {
                    return Poll::Pending;
                }
            }
        })
        .await;
        let mut candidates = Vec::with_capacity(if workers.len() == 1 {
            keys.len()
        } else {
            cache.cfg.capacity_blocks
        });
        candidates.extend_from_slice(keys);
        let key_cursor = Arc::new(Mutex::new((
            candidates,
            0usize,
            workers.len().saturating_mul(16),
        )));
        let completed = Arc::new(Mutex::new(Vec::with_capacity(workers.len())));
        let worker_count = workers.len();
        let mut rejected = Vec::new();
        for worker in workers {
            let mut lease = FlushWorkerLease {
                cache: Arc::clone(cache),
                worker: Some(worker),
                completed: Arc::clone(&completed),
                result: None,
            };
            let cache = Arc::clone(cache);
            let owner = cache.pages.backend.task_owner();
            let key_cursor = Arc::clone(&key_cursor);
            let filter = *filter;
            let task = async move {
                let worker = lease.worker.as_mut().expect("flush worker lease has no scratch");
                let mut total_flushed = 0usize;
                let mut result = Ok(());
                worker.prepared.clear();
                worker.runs.clear();
                let mut batch = 0usize;
                loop {
                    let observed_epoch = cache.writeback.writeback_notifier.epoch();
                    let has_chain = {
                        let mut state = key_cursor.lock();
                        let (keys, cursor, batches_left) = &mut *state;
                        if *batches_left == 0 {
                            break;
                        }
                        if keys.len() - *cursor < cache.writeback.writeback_batch_blocks {
                            keys.clear();
                            *cursor = 0;
                            cache.writeback.for_each_dirty_page(&cache, |lba, page| {
                                if filter.matches(page)
                                    && page.writeback_mask.load(Ordering::Acquire) == 0
                                {
                                    keys.push(lba);
                                }
                            });
                            keys.sort_unstable();
                        }
                        if keys.is_empty()
                            || (batch != 0 && keys.len() < cache.writeback.writeback_batch_blocks)
                        {
                            if matches!(
                                cache.writeback.filtered_writeback_state(&cache, &filter),
                                FilteredWritebackState::ActiveWriteback
                            ) {
                                None
                            } else {
                                break;
                            }
                        } else {
                            let prepared = cache.writeback.prepare_flush_chain_from_keys(
                                &cache,
                                &filter,
                                keys,
                                cursor,
                                &mut worker.prepared,
                            );
                            if matches!(prepared, Ok(true)) {
                                *batches_left -= 1;
                            }
                            Some(prepared)
                        }
                    };
                    let Some(has_chain) = has_chain else {
                        let mut registration = cache.writeback.writeback_notifier.registration();
                        poll_fn(|cx| {
                            if registration.register_if_unchanged(observed_epoch, cx.waker()) {
                                Poll::Pending
                            } else {
                                Poll::Ready(())
                            }
                        })
                        .await;
                        continue;
                    };
                    let has_chain = match has_chain {
                        Ok(has_chain) => has_chain,
                        Err(error) => {
                            cache
                                .writeback
                                .finish_prepared_flush_extents(&worker.prepared, false);
                            worker.prepared.clear();
                            result = Err(error);
                            break;
                        }
                    };
                    if !has_chain {
                        break;
                    }
                    batch += 1;
                    let flushed = cache
                        .writeback
                        .flush_prepared_pages_chained_with_runs(
                            &cache,
                            &worker.prepared,
                            &mut worker.runs,
                            worker
                                .writes
                                .as_mut()
                                .expect("flush worker has no request storage"),
                        )
                        .await;
                    worker.prepared.clear();
                    worker.runs.clear();
                    cache.writeback.writeback_notifier.notify_all();
                    match flushed {
                        Ok(count) => total_flushed += count,
                        Err(error) => {
                            result = Err(error);
                            break;
                        }
                    }
                }
                lease.result = Some(result.map(|()| total_flushed));
            };
            if worker_count == 1 {
                Box::pin(task).await;
                continue;
            }
            let pending = Arc::new(Mutex::new(Some(task)));
            let submitted = Arc::clone(&pending);
            if !spawn_cache_work(owner, async move {
                let task = submitted.lock().take().expect("flush worker already started");
                task.await;
            }) {
                let task = pending.lock().take().expect("rejected flush worker already started");
                rejected.push(Box::pin(task));
            }
        }
        for task in rejected {
            task.await;
        }
        let mut registration = self.writeback_notifier.registration();
        poll_fn(|cx| {
            loop {
                let epoch = self.writeback_notifier.epoch();
                if completed.lock().len() == worker_count {
                    return Poll::Ready(());
                }
                if registration.register_if_unchanged(epoch, cx.waker()) {
                    return Poll::Pending;
                }
            }
        }).await;
        let mut total_flushed = 0usize;
        let mut first_error = None;
        for result in completed.lock().drain(..) {
            match result {
                Ok(count) => total_flushed += count,
                Err(error) if first_error.is_none() => first_error = Some(error),
                Err(_) => {}
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(total_flushed),
        }
    }

    async fn flush_filtered_batched<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &Arc<VolumeCache<B, BLOCK_SIZE>>,
        filter: &FlushFilter,
    ) -> Result<(usize, usize), CacheError<B::Error>> {
        let mut keys = {
            let mut scratch = self.flush_scratch.lock();
            mem::take(&mut scratch.keys)
        };

        keys.clear();

        self.for_each_dirty_page(cache, |lba, page| {
            if filter.matches(page) {
                keys.push(lba);
            }
        });

        keys.sort_unstable();
        let matched = keys.len();

        let writebacks = self
            .flush_sorted_candidate_keys_batched(cache, filter, &keys)
            .await;

        keys.clear();

        {
            let mut scratch = self.flush_scratch.lock();

            if scratch.keys.capacity() < keys.capacity() {
                scratch.keys = keys;
            }
        }

        writebacks.map(|writebacks| (matched, writebacks))
    }

    fn filtered_writeback_state<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &VolumeCache<B, BLOCK_SIZE>,
        filter: &FlushFilter,
    ) -> FilteredWritebackState {
        let mut has_dirty = false;
        let mut has_active_writeback = false;
        self.for_each_dirty_page(cache, |_lba, page| {
            if filter.matches(page) {
                has_dirty = true;
                has_active_writeback |= page.writeback_mask.load(Ordering::Acquire) != 0;
            }
        });

        if has_active_writeback {
            FilteredWritebackState::ActiveWriteback
        } else if has_dirty {
            FilteredWritebackState::NeedsFlush
        } else {
            FilteredWritebackState::Clean
        }
    }

    fn wait_for_writeback_progress<
        'cache,
        'filter,
        B: VolumeCacheBackend,
        const BLOCK_SIZE: usize,
    >(
        &'cache self,
        cache: &'cache VolumeCache<B, BLOCK_SIZE>,
        filter: &'filter FlushFilter,
    ) -> WritebackProgressWait<'cache, 'filter, B, BLOCK_SIZE> {
        WritebackProgressWait {
            cache,
            filter,
            yielded: false,
            registration: self.writeback_notifier.registration(),
        }
    }

    async fn flush_internal_filtered<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &Arc<VolumeCache<B, BLOCK_SIZE>>,
        filter: &FlushFilter,
    ) -> Result<(usize, usize), CacheError<B::Error>> {
        cache.check_open()?;
        FlushSlotWait {
            cache,
            registration: self.writeback_notifier.registration(),
        }
        .await;

        let _flush_guard = FlushActiveGuard {
            active: &self.flush_active,
            notifier: &self.writeback_notifier,
        };

        let (matched, writebacks) = self.flush_filtered_batched(cache, filter).await?;

        Ok((matched, writebacks))
    }

    async fn flush_until_filtered_clean<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &Arc<VolumeCache<B, BLOCK_SIZE>>,
        filter: &FlushFilter,
    ) -> Result<(), CacheError<B::Error>> {
        let targets = mem::take(&mut self.flush_scratch.lock().targets);
        let mut snapshot = FlushSnapshotLease {
            scratch: &self.flush_scratch,
            targets,
            notifier: &self.writeback_notifier,
        };
        snapshot
            .targets
            .try_reserve_exact(cache.cfg.capacity_blocks)
            .map_err(|_| CacheError::InsufficientResources)?;
        self.for_each_dirty_page(cache, |_, page| {
            let state = page.dirty_lock.lock();
            let bits = match filter {
                FlushFilter::All => page.dirty_mask.load(Ordering::Acquire),
                FlushFilter::Owner(owner) => state
                    .owners
                    .iter()
                    .chain(state.extra_owners.iter())
                    .filter(|(id, _)| id == owner)
                    .fold(0, |mask, (_, bits)| mask | bits),
            };
            if bits != 0 {
                snapshot.targets.push((
                    Arc::clone(page),
                    bits,
                    page.generation.load(Ordering::Acquire),
                ));
            }
        });
        loop {
            snapshot.targets.retain_mut(|(page, bits, generation)| {
                let state = page.dirty_lock.lock();
                let mut pending = *bits;
                while pending != 0 {
                    let index = pending.trailing_zeros() as usize;
                    let since = state.since[index];
                    if since == 0 || since > *generation {
                        *bits &= !(1u64 << index);
                    }
                    pending &= pending - 1;
                }
                *bits != 0
            });
            if snapshot.targets.is_empty() {
                break;
            }
            let (_, writebacks) = self.flush_internal_filtered(cache, filter).await?;
            if writebacks == 0 {
                self.wait_for_writeback_progress(cache, filter).await;
            }
        }
        cache
            .pages
            .backend
            .flush_device()
            .await
            .map_err(CacheError::Backend)
    }

    async fn flush_internal_all<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &Arc<VolumeCache<B, BLOCK_SIZE>>,
    ) -> Result<(), CacheError<B::Error>> {
        self.flush_until_filtered_clean(cache, &FlushFilter::All)
            .await
    }

    async fn flush_internal_owner_to_backend<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &Arc<VolumeCache<B, BLOCK_SIZE>>,
        owner: u64,
    ) -> Result<(), CacheError<B::Error>> {
        self.flush_until_filtered_clean(cache, &FlushFilter::Owner(owner))
            .await
    }

    fn should_start_background_writeback<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &VolumeCache<B, BLOCK_SIZE>,
    ) -> bool {
        if unlikely(cache.closed.load(Ordering::Acquire)) {
            cold_path();
            return false;
        }

        let dirty = self.dirty_pages.load(Ordering::Acquire);
        dirty != 0 && dirty >= cache.cfg.dirty_high_watermark_blocks
    }

    fn report_background_writeback_error<B: VolumeCacheBackend>(error: &CacheError<B::Error>) {
        cold_path();
        // TODO: Find a better policy for asynchronous write-back failures.
        println!(
            "[volmgr] background cache write-back failed; affected pages remain dirty: {:?}",
            error
        );
    }

    async fn background_writeback_loop<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        &self,
        cache: &Arc<VolumeCache<B, BLOCK_SIZE>>,
        low_watermark: usize,
    ) -> Result<(), CacheError<B::Error>> {
        loop {
            if unlikely(cache.closed.load(Ordering::Acquire)) {
                cold_path();
                break;
            }

            let dirty_before = self.dirty_pages.load(Ordering::Acquire);
            if dirty_before <= low_watermark {
                break;
            }

            let (matched, writebacks) =
                match self.flush_internal_filtered(cache, &FlushFilter::All).await {
                    Ok(pass) => pass,
                    Err(err) => {
                        cold_path();
                        return Err(err);
                    }
                };

            let dirty_after = self.dirty_pages.load(Ordering::Acquire);

            if matched == 0 || writebacks == 0 || dirty_after >= dirty_before {
                break;
            }
        }

        Ok(())
    }

    fn maybe_start_background_writeback<B: VolumeCacheBackend, const BLOCK_SIZE: usize>(
        cache: &Arc<VolumeCache<B, BLOCK_SIZE>>,
        pressure_low_watermark: Option<usize>,
    ) {
        if likely(
            pressure_low_watermark.is_none()
                && !cache.writeback.should_start_background_writeback(&cache),
        ) {
            return;
        }

        if cache
            .writeback
            .background_writeback_active
            .swap(true, Ordering::AcqRel)
        {
            cold_path();
            return;
        }
        let low_watermark = pressure_low_watermark.unwrap_or(cache.cfg.dirty_low_watermark_blocks);
        let cache_for_task = Arc::clone(cache);

        let owner = cache_for_task.pages.backend.task_owner();
        if !spawn_cache_work(owner, async move {
            let writeback_succeeded = match cache_for_task
                .writeback
                .background_writeback_loop(&cache_for_task, low_watermark)
                .await
            {
                Ok(()) => true,
                Err(err) => {
                    Writeback::report_background_writeback_error::<B>(&err);
                    false
                }
            };
            cache_for_task
                .writeback
                .background_writeback_active
                .store(false, Ordering::Release);

            if writeback_succeeded
                && cache_for_task
                    .writeback
                    .should_start_background_writeback(&cache_for_task)
                && !cache_for_task
                    .writeback
                    .background_writeback_active
                    .swap(true, Ordering::AcqRel)
            {
                let cache_for_followup = Arc::clone(&cache_for_task);

                let owner = cache_for_followup.pages.backend.task_owner();
                if !spawn_cache_work(owner, async move {
                    if let Err(err) = cache_for_followup
                        .writeback
                        .background_writeback_loop(&cache_for_followup, low_watermark)
                        .await
                    {
                        Writeback::report_background_writeback_error::<B>(&err);
                    }
                    cache_for_followup
                        .writeback
                        .background_writeback_active
                        .store(false, Ordering::Release);
                }) {
                    cache_for_task.writeback.background_writeback_active.store(false, Ordering::Release);
                    cache_for_task.writeback.writeback_notifier.notify_all();
                }
            }
        }) {
            cache.writeback.background_writeback_active.store(false, Ordering::Release);
            cache.writeback.writeback_notifier.notify_all();
        }
    }
}
