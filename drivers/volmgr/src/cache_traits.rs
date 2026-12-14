use alloc::sync::Arc;
use kernel_api::device::DeviceObject;
use core::fmt::Debug;
use core::future::Future;
use kernel_api::kernel_types::dma::{FromDevice, IoBuffer, IoBufferBacking, IoBufferError};
use kernel_api::request::{Read, Write};

#[derive(Debug, Clone, Copy)]
pub struct CacheConfig {
    pub capacity_blocks: usize,
    pub shards: usize,
    pub flush_parallelism: usize,
    pub writeback_batch_bytes: usize,
    pub stream_reuse_bytes: Option<usize>,
    pub write_allocate: bool,
    pub read_allocate: bool,
    pub direct_io_on_no_free_pages: bool,
    pub dirty_high_watermark_blocks: usize,
    pub dirty_low_watermark_blocks: usize,
    pub dma_map_entire_cache: bool,
}

impl CacheConfig {
    pub const fn new(
        capacity_blocks: usize,
        dirty_high_watermark_percent: u8,
        dirty_low_watermark_percent: u8,
    ) -> Self {
        let high_percent = if dirty_high_watermark_percent > 100 {
            100usize
        } else {
            dirty_high_watermark_percent as usize
        };

        let low_percent = if dirty_low_watermark_percent > 100 {
            100usize
        } else {
            dirty_low_watermark_percent as usize
        };

        let high = if capacity_blocks == 0 || high_percent == 0 {
            0
        } else {
            capacity_blocks
                .saturating_mul(high_percent)
                .saturating_add(99)
                / 100
        };

        let mut low = capacity_blocks.saturating_mul(low_percent) / 100;

        if low > high {
            low = high;
        }

        Self {
            capacity_blocks,
            shards: 16,
            flush_parallelism: 2,
            writeback_batch_bytes: 4 * 1024 * 1024,
            stream_reuse_bytes: None,
            write_allocate: true,
            read_allocate: true,
            direct_io_on_no_free_pages: true,
            dirty_high_watermark_blocks: high,
            dirty_low_watermark_blocks: low,
            dma_map_entire_cache: true,
        }
    }
}

#[derive(Debug, Clone)]
pub enum CacheError<E> {
    Backend(E),
    InvalidConfig,
    OffsetOverflow,
    IncompleteTransfer,
    Closed,
    NoFreePages,
    InsufficientResources,
    InvalidIoBuffer(IoBufferError),
}

pub trait VolumeCacheBackend: Send + Sync + 'static {
    fn task_owner(&self) -> Option<Arc<DeviceObject>> { None }

    type Error: Send + Sync + Debug + 'static;

    /// Exclusive byte limit for requests to this volume.
    fn volume_len(&self) -> u64;

    fn read_request<'data>(
        &self,
        req: &mut [Read<'data>],
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn read_phys_framed<'a, 'buffer>(
        &'a self,
        lba: u64,
        blocks: usize,
        buffer: IoBuffer<'buffer, 'buffer, FromDevice>,
    ) -> impl Future<Output = Result<usize, Self::Error>> + Send;

    fn write_request<'data>(
        &self,
        req: &mut [Write<'data>],
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn flush_device<'a>(&'a self) -> impl Future<Output = Result<(), Self::Error>> + Send + 'a;

    fn dma_map_cache(
        &self,
        backing: &IoBufferBacking<'_>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send;
}
