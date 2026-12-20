use alloc::format;
use alloc::sync::Arc;
use core::hint::{cold_path, unlikely};
use core::sync::atomic::Ordering;
use crate::{check_blk_status, drain_queue_completions, map_request_buffer, wait_completion_hybrid};
use crate::blk::{
    BLK_MAX_DATA_SEGMENTS_PER_REQUEST, SubmitRequestError, VIRTIO_BLK_T_IN, VIRTIO_BLK_T_OUT,
};
use crate::dev_ext::{ChildExt, DevExt, DevExtInner, QueueState};
use crate::outstanding::{
    InFlight, Pending, PendingBlockOp, SlotBatch, SlotLease, SlotPool, SubmittedCompletion, VIRTIO_QUEUE_BATCH_LIMIT,
};
use crate::virtqueue::Virtqueue;
use kernel_api::request_handler;
use kernel_api::device::DeviceObject;
use kernel_api::error::{
    DriverErrorKind, FileErrorKind, KernelError, ResultErrorContext, error, error_with_message,
};
use kernel_api::kernel_types::dma::{FromDevice, IoBuffer, IoBufferAccess, IoBufferDmaSegment, ToDevice};
use kernel_api::kernel_types::io::{DeviceControlHandler, DeviceFlush, DeviceRead, DeviceWrite};
use kernel_api::pnp::DriverStep;
use kernel_api::request::{DeviceControl, Flush, Read, Write};
use kernel_api::runtime::{task_cancellation_guard, yield_once};

pub(crate) struct VirtioPdoIo;

impl DeviceRead for VirtioPdoIo {
    #[request_handler]
    async fn handler<'data>(
        pdo: &Arc<DeviceObject>,
        req: &mut [Read<'data>],
    ) -> Result<DriverStep, KernelError> {
        transfer_block_ops::<FromDevice>(pdo, req.iter_mut().map(|read| (read.offset, read.len, &mut read.buffer))).await
    }
}

impl DeviceWrite for VirtioPdoIo {
    #[request_handler]
    async fn handler<'data>(
        pdo: &Arc<DeviceObject>,
        req: &mut [Write<'data>],
    ) -> Result<DriverStep, KernelError> {
        transfer_block_ops::<ToDevice>(pdo, req.iter_mut().map(|write| (write.offset, write.len, &mut write.buffer))).await
    }
}

impl DeviceFlush for VirtioPdoIo {
    #[request_handler]
    async fn handler(
        pdo: &Arc<DeviceObject>,
        req: &mut Flush,
    ) -> Result<DriverStep, KernelError> {
        virtio_pdo_flush_impl(pdo, req).await
    }
}

impl DeviceControlHandler for VirtioPdoIo {
    #[request_handler]
    async fn handler<'data>(
        pdo: &Arc<DeviceObject>,
        req: &mut DeviceControl<'data>,
    ) -> Result<DriverStep, KernelError> {
        Err(error(
            DriverErrorKind::NotImplemented,
        ))
        //virtio_pdo_ioctl_impl(pdo, req).await
    }
}


fn get_parent_inner(
    pdo: &Arc<DeviceObject>,
) -> Result<(Arc<DeviceObject>, Arc<DevExtInner>), DriverErrorKind> {
    let cdx = pdo
        .try_devext::<ChildExt>()
        .map_err(|_| DriverErrorKind::NoSuchDevice)?;
    let parent = cdx
        .parent_device
        .upgrade()
        .ok_or(DriverErrorKind::NoSuchDevice)?;
    let dx = parent
        .try_devext::<DevExt>()
        .map_err(|_| DriverErrorKind::NoSuchDevice)?;
    let inner = dx
        .inner()
        .ok_or(DriverErrorKind::DeviceNotReady)?;

    Ok((parent, inner))
}

struct DmaSegmentByteWindow<I>
where
    I: Iterator<Item = IoBufferDmaSegment>,
{
    segments: I,
    skip_bytes: u64,
    remaining: u64,
}

impl<I> DmaSegmentByteWindow<I>
where
    I: Iterator<Item = IoBufferDmaSegment>,
{
    fn new(segments: I, byte_offset: usize, byte_len: usize) -> Self {
        Self {
            segments,
            skip_bytes: byte_offset as u64,
            remaining: byte_len as u64,
        }
    }
}

impl<I> Iterator for DmaSegmentByteWindow<I>
where
    I: Iterator<Item = IoBufferDmaSegment>,
{
    type Item = IoBufferDmaSegment;

    fn next(&mut self) -> Option<Self::Item> {
        while self.remaining != 0 {
            let seg = self.segments.next()?;
            let seg_len = seg.byte_len as u64;

            if seg_len == 0 {
                continue;
            }

            if self.skip_bytes >= seg_len {
                self.skip_bytes -= seg_len;
                continue;
            }

            let seg_offset = self.skip_bytes;
            self.skip_bytes = 0;

            let available = seg_len - seg_offset;
            let take = available.min(self.remaining);
            self.remaining -= take;

            return Some(IoBufferDmaSegment {
                dma_addr: seg.dma_addr + seg_offset,
                byte_len: take as u32,
                reserved: seg.reserved,
            });
        }

        None
    }
}

#[inline]
fn largest_sector_aligned_prefix(bytes_before: usize, seg_len: usize) -> Option<usize> {
    let rem = bytes_before & 0x1ff;

    if rem == 0 {
        let take = seg_len & !0x1ff;
        if take == 0 { None } else { Some(take) }
    } else {
        let first = 512 - rem;
        if seg_len < first {
            None
        } else {
            Some(first + ((seg_len - first) & !0x1ff))
        }
    }
}

fn next_indirect_chunk_len(
    segments: impl IntoIterator<Item = IoBufferDmaSegment>,
) -> Result<usize, DriverErrorKind> {
    let mut desc_count = 0usize;
    let mut bytes = 0usize;
    let mut best = 0usize;

    for seg in segments {
        if seg.byte_len == 0 {
            continue;
        }

        if desc_count == BLK_MAX_DATA_SEGMENTS_PER_REQUEST {
            break;
        }

        let seg_len = seg.byte_len as usize;
        desc_count += 1;

        if let Some(prefix) = largest_sector_aligned_prefix(bytes, seg_len) {
            best = bytes
                .checked_add(prefix)
                .ok_or(DriverErrorKind::InvalidParameter)?;
        }

        bytes = bytes
            .checked_add(seg_len)
            .ok_or(DriverErrorKind::InvalidParameter)?;

        if bytes.is_multiple_of(512) {
            best = bytes;
        }
    }

    if best == 0 {
        Err(DriverErrorKind::InvalidParameter)
    } else {
        Ok(best)
    }
}

#[derive(Clone, Copy)]
struct PendingBlockCursor {
    op_index: usize,
    byte_offset: usize,
    sector: u64,
}

impl PendingBlockCursor {
    fn new<D>(ops: &SlotBatch<'_, '_, Pending<D>>) -> Self
    where
        D: IoBufferAccess + 'static,
    {
        Self {
            op_index: 0,
            byte_offset: 0,
            sector: if ops.is_empty() { 0 } else { ops.get(0).sector },
        }
    }

    #[inline]
    fn done<D>(&self, ops: &SlotBatch<'_, '_, Pending<D>>) -> bool
    where
        D: IoBufferAccess + 'static,
    {
        self.op_index >= ops.len()
    }

    fn advance<D>(&mut self, ops: &SlotBatch<'_, '_, Pending<D>>, mut chunk_len: usize)
    where
        D: IoBufferAccess + 'static,
    {
        while chunk_len != 0 {
            let len = ops.get(self.op_index).len;
            let take = chunk_len.min(len - self.byte_offset);
            self.byte_offset += take;
            self.sector += (take as u64) >> 9;
            chunk_len -= take;

            if self.byte_offset == len {
                self.op_index += 1;
                self.byte_offset = 0;

                if self.op_index < ops.len() {
                    self.sector = ops.get(self.op_index).sector;
                }
            }
        }
    }
}

#[inline]
fn notify_queue(vq: &Virtqueue) {
    unsafe { vq.notify() };
}

async fn wait_for_pending_op_slot<'pool, 'data, D>(
    qs: &QueueState,
    pool: &'pool SlotPool<Pending<D>>,
) -> Result<SlotLease<'pool, 'data, Pending<D>>, KernelError>
where
    D: IoBufferAccess + 'static,
{
    loop {
        if qs.closed.load(Ordering::Acquire) { return Err(error(DriverErrorKind::DeviceRemoving)); }
        if let Some(lease) = pool.alloc() {
            return Ok(lease);
        }

        let drained = drain_queue_completions(qs);
        if unlikely(drained == 0) {
            yield_once().await;
        }
    }
}

async fn wait_submitted_batch<D: BlockDirection>(
    mut flight: InFlight<'_, '_, '_, D>,
) -> Result<(), KernelError> {
    let mut first_error = None;
    let operation = D::NAME;

    while let Some(submitted) = flight.completions.pop() {
        let submitted = flight.current.insert(submitted);
        let result =
            match wait_completion_hybrid(submitted.queue, &mut submitted.completion, submitted.byte_len).await {
                Ok(device_status) => check_blk_status(operation, device_status),
                Err(_) => Err(error_with_message(
                    DriverErrorKind::DeviceError,
                    format_args!(
                        "virtio-blk: {operation} failed: completion canceled before device status"
                    ),
                )),
            };

        flight.current.take();
        if first_error.is_none() {
            first_error = result.err();
        }
    }

    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

trait BlockDirection: IoBufferAccess + Sized + 'static {
    const REQUEST_TYPE: u32;
    const IS_WRITE: bool;
    const NAME: &'static str;
    fn pool(queue: &QueueState) -> &SlotPool<Pending<Self>>;
}

impl BlockDirection for FromDevice {
    const REQUEST_TYPE: u32 = VIRTIO_BLK_T_IN;
    const IS_WRITE: bool = false;
    const NAME: &'static str = "read";
    fn pool(queue: &QueueState) -> &SlotPool<Pending<Self>> { &queue.read_ops }
}

impl BlockDirection for ToDevice {
    const REQUEST_TYPE: u32 = VIRTIO_BLK_T_OUT;
    const IS_WRITE: bool = true;
    const NAME: &'static str = "write";
    fn pool(queue: &QueueState) -> &SlotPool<Pending<Self>> { &queue.write_ops }
}

async fn submit_block_ops_to_queue<D>(
    inner: &DevExtInner,
    qs: &QueueState,
    ops: &mut SlotBatch<'_, '_, Pending<D>>,
) -> Result<(), KernelError>
where
    D: BlockDirection,
{
    let operation = D::NAME;
    if ops.is_empty() {
        return Ok(());
    }

    let mut cursor = PendingBlockCursor::new(ops);
    let cancellation = task_cancellation_guard();

    while !cursor.done(ops) {
        if cancellation.is_cancelled() {
            return Err(error(DriverErrorKind::DeviceError));
        }
        let mut completions = SlotBatch::new(&qs.submitted_completions);
        let mut submitted_any = false;
        let mut queue_or_slot_pressure = false;

        {
            let mut vq = qs.queue.write();
            if qs.closed.load(Ordering::Acquire) { return Err(error(DriverErrorKind::DeviceRemoving)); }

            while !cursor.done(ops) && completions.len() < VIRTIO_QUEUE_BATCH_LIMIT {
                if vq.num_free == 0 {
                    queue_or_slot_pressure = true;
                    break;
                }

                let Some(mut submitted_slot) = qs.submitted_completions.alloc() else {
                    cold_path();
                    queue_or_slot_pressure = true;
                    break;
                };

                let (completion, handle) = match qs.completion_slots.alloc() {
                    Some(completion) => completion,
                    None => {
                        cold_path();
                        drop(submitted_slot);
                        queue_or_slot_pressure = true;
                        break;
                    }
                };

                let start = cursor.op_index;
                let byte_offset = cursor.byte_offset;
                let mut end = start + 1;
                let mut remaining = ops.get(start).len - byte_offset;
                while end < ops.len() {
                    let previous = ops.get(end - 1);
                    let next = ops.get(end);
                    if previous.sector.checked_add((previous.len as u64) >> 9)
                        != Some(next.sector)
                    {
                        break;
                    }
                    let Some(total) = remaining.checked_add(next.len) else {
                        break;
                    };
                    remaining = total;
                    end += 1;
                }
                let segments = || {
                    (start..end).flat_map(|index| {
                        let op = ops.get(index);
                        let offset = if index == start { byte_offset } else { 0 };
                        DmaSegmentByteWindow::new(
                            op.mapped_buffer.dma_segments(),
                            offset,
                            op.len - offset,
                        )
                    })
                };

                let chunk_len = match next_indirect_chunk_len(DmaSegmentByteWindow::new(
                    segments(),
                    0,
                    remaining,
                )) {
                    Ok(chunk_len) => chunk_len,
                    Err(status) => {
                        cold_path();
                        drop(completion);
                        drop(submitted_slot);

                        if submitted_any {
                            notify_queue(&vq);
                            drop(vq);

                            wait_submitted_batch(InFlight { inner, ops, completions, current: None }).await?;
                        }

                        return Err(error(status)).with_context(|| {
                                format!(
                                    "building virtio-blk {operation} descriptors at sector {} for {} bytes",
                                    cursor.sector,
                                    remaining
                                )
                            });
                    }
                };

                let segments = DmaSegmentByteWindow::new(segments(), 0, chunk_len);

                match qs
                    .arena
                    .submit_request(&mut vq, D::REQUEST_TYPE, cursor.sector, segments, D::IS_WRITE)
                {
                    Ok(head) => {
                        assert!(vq.completions[head as usize].replace(handle).is_none());
                        if qs.polling.load(Ordering::Acquire) { qs.wake_drain(); }
                        submitted_slot.write(SubmittedCompletion {
                            queue: qs,
                            completion,
                            byte_len: chunk_len,
                        });
                        completions.push(submitted_slot);

                        submitted_any = true;
                        cursor.advance(ops, chunk_len);

                        if vq.num_free == 0 {
                            queue_or_slot_pressure = true;
                            break;
                        }
                    }
                    Err(SubmitRequestError::QueueFull) => {
                        cold_path();
                        drop(completion);
                        drop(submitted_slot);
                        queue_or_slot_pressure = true;
                        break;
                    }
                    Err(SubmitRequestError::TooManyDataSegments) => {
                        cold_path();
                        drop(completion);
                        drop(submitted_slot);

                        if submitted_any {
                            notify_queue(&vq);
                            drop(vq);

                            wait_submitted_batch(InFlight { inner, ops, completions, current: None }).await?;
                        }

                        return Err(error_with_message(
                            DriverErrorKind::DeviceError,
                            format_args!(
                                "virtio-blk: {operation} request has too many DMA segments"
                            ),
                        ));
                    }
                }
            }

            if submitted_any || queue_or_slot_pressure {
                notify_queue(&vq);
            }
        }

        if !submitted_any {
            let drained = drain_queue_completions(qs);
            if unlikely(drained == 0) {
                yield_once().await;
            }
            continue;
        }

        wait_submitted_batch(InFlight { inner, ops, completions, current: None }).await?;
    }

    Ok(())
}

fn validate_common_block_io(offset: u64, len: usize) -> Result<(), DriverErrorKind> {
    if unlikely(len == 0) {
        return Ok(());
    }

    if unlikely((offset & 0x1ff) != 0 || (len & 0x1ff) != 0) {
        cold_path();
        return Err(DriverErrorKind::InvalidParameter);
    }

    Ok(())
}

async fn transfer_block_ops<'request, 'data: 'request, D: BlockDirection>(
    pdo: &Arc<DeviceObject>,
    transfers: impl Iterator<Item = (u64, usize, &'request mut Option<IoBuffer<'data, 'data, D>>)> + Send,
) -> Result<DriverStep, KernelError> {
    let operation = D::NAME;
    let (parent, inner) = get_parent_inner(pdo).map_err(error)
        .with_context(|| format!("locating the virtio block device for {operation}"))?;
    let _permit = inner.admit()?;
    if D::IS_WRITE && inner.read_only {
        return Err(error(FileErrorKind::AccessDenied));
    }
    let qs = inner.get_queue(inner.select_queue());
    let pool = D::pool(qs);
    let mut pending = SlotBatch::new(pool);

    for (offset, len, buffer) in transfers {
        if pending.is_full() {
            let result = submit_block_ops_to_queue(&inner, qs, &mut pending).await;
            pending.clear();
            result.with_context(|| format!("processing a virtio-blk {operation} request chain"))?;
        }
        if len == 0 { continue; }
        validate_common_block_io(offset, len).map_err(error)
            .with_context(|| format!("validating virtio-blk {operation} at offset {offset} with length {len}"))?;
        if buffer.as_ref().is_none_or(|buffer| buffer.len() < len) {
            return Err(error(DriverErrorKind::InvalidParameter).with_context(format!(
                "virtio-blk {operation} at offset {offset} requested {len} bytes without a sufficiently large buffer"
            )));
        }
        let mut lease = match pool.alloc() {
            Some(lease) => lease,
            None if !pending.is_empty() => {
                let result = submit_block_ops_to_queue(&inner, qs, &mut pending).await;
                pending.clear();
                result.with_context(|| format!("processing a virtio-blk {operation} request chain"))?;
                match pool.alloc() {
                    Some(lease) => lease,
                    None => wait_for_pending_op_slot(qs, pool).await?,
                }
            }
            None => wait_for_pending_op_slot(qs, pool).await?,
        };
        let buffer = buffer.take().ok_or_else(|| error(DriverErrorKind::InvalidParameter))?;
        let mapped_buffer = map_request_buffer(&parent, inner.dma_device, buffer).map_err(error)
            .with_context(|| format!("DMA-mapping virtio-blk {operation} at offset {offset} with length {len}"))?;
        lease.write(PendingBlockOp { sector: offset >> 9, len, mapped_buffer });
        pending.push(lease);
    }
    if !pending.is_empty() {
        submit_block_ops_to_queue(&inner, qs, &mut pending).await
            .with_context(|| format!("processing a virtio-blk {operation} request chain"))?;
    }
    Ok(DriverStep::Complete)
}

#[inline(always)]
pub(crate) async fn virtio_pdo_flush_impl(
    _pdo: &Arc<DeviceObject>,
    _req: &mut Flush,
) -> Result<DriverStep, KernelError> {
    // Device flushing is intentionally unimplemented. This deliberately completes
    // requests without issuing VIRTIO_BLK_T_FLUSH.
    Ok(DriverStep::Complete)
}
