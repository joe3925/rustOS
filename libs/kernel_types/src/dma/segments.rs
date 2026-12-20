use super::*;
use core::iter::FusedIterator;
use core::mem::take;

pub struct IoBufferRegion<'a> {
    virtual_addr: Option<usize>,
    frame_offset: usize,
    byte_len: usize,
    page_frames: &'a [PhysicalFrameExtent],
}

impl<'a> IoBufferRegion<'a> {
    pub fn virtual_address(&self) -> Option<usize> {
        self.virtual_addr
    }

    pub fn frame_offset(&self) -> usize {
        self.frame_offset
    }

    pub fn page_offset(&self) -> usize {
        self.frame_offset
    }

    pub fn len(&self) -> usize {
        self.byte_len
    }

    pub fn is_empty(&self) -> bool {
        self.byte_len == 0
    }

    pub fn page_frames(&self) -> &'a [PhysicalFrameExtent] {
        self.page_frames
    }
}

pub struct IoBufferRegionIter<'a> {
    extents: &'a [IoBufferExtent],
    frames: &'a [PhysicalFrameExtent],
    next_extent: usize,
    logical_cursor: usize,
    view_start: usize,
    view_end: usize,
}

impl<'a> IoBufferRegionIter<'a> {
    pub(super) fn new(
        extents: &'a [IoBufferExtent],
        frames: &'a [PhysicalFrameExtent],
        view_start: usize,
        view_len: usize,
    ) -> Self {
        Self {
            extents,
            frames,
            next_extent: 0,
            logical_cursor: 0,
            view_start,
            view_end: view_start.saturating_add(view_len),
        }
    }
}

impl<'a> Iterator for IoBufferRegionIter<'a> {
    type Item = IoBufferRegion<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.next_extent < self.extents.len() && self.logical_cursor < self.view_end {
            let extent = self.extents[self.next_extent];
            let extent_start = self.logical_cursor;
            let extent_end = extent_start.checked_add(extent.byte_len)?;
            self.logical_cursor = extent_end;
            self.next_extent += 1;

            let start = max(extent_start, self.view_start);
            let end = min(extent_end, self.view_end);
            if start >= end {
                continue;
            }

            let offset_in_extent = start - extent_start;
            let len = end - start;
            let (first_frame, frame_count, frame_offset) =
                extent_subrange_frames(extent, self.frames, offset_in_extent, len)?;
            let frame_end = first_frame.checked_add(frame_count)?;
            let virtual_addr = extent
                .virtual_addr
                .and_then(|addr| addr.checked_add(offset_in_extent));

            return Some(IoBufferRegion {
                virtual_addr,
                frame_offset,
                byte_len: len,
                page_frames: self.frames.get(first_frame..frame_end)?,
            });
        }

        None
    }
}

#[derive(Clone)]
pub struct IoBufferDmaSegmentIter<'a> {
    cursor: SegmentCursor<'a>,
    skip: usize,
    remaining: usize,
}

#[derive(Clone)]
enum SegmentCursor<'a> {
    Empty,
    Contiguous {
        dma_addr: u64,
        byte_len: usize,
    },
    FixedChunks {
        dma_addr: u64,
        chunk_len: u32,
        count: usize,
        index: usize,
    },
    PageChunks {
        iova_base: u64,
        page_offset: usize,
        page_size: usize,
        index: usize,
        remaining: usize,
    },
    ScatterGather {
        extents: &'a [IoBufferExtent],
        mapped_start: usize,
        mapped_end: usize,
        page_size: usize,
        extent_index: usize,
        logical_cursor: usize,
        iova_cursor: u64,
        page_index: usize,
        page_count: usize,
        page_offset: usize,
        remaining: usize,
    },
    Identity {
        extents: &'a [IoBufferExtent],
        frames: &'a [PhysicalFrameExtent],
        mapped_start: usize,
        mapped_end: usize,
        extent_index: usize,
        logical_cursor: usize,
        frame_index: usize,
        frame_end: usize,
        frame_offset: usize,
        remaining: usize,
    },
}

impl<'a> IoBufferDmaSegmentIter<'a> {
    pub(super) const fn empty() -> Self {
        Self {
            cursor: SegmentCursor::Empty,
            skip: 0,
            remaining: 0,
        }
    }

    pub(super) fn new(
        layout: IoBufferDmaMappingLayout,
        mapped_start: usize,
        mapped_len: usize,
        lease_start: usize,
        lease_len: usize,
        extents: &'a [IoBufferExtent],
        frames: &'a [PhysicalFrameExtent],
    ) -> Self {
        let mapped_end = mapped_start.saturating_add(mapped_len);
        let cursor = match layout {
            IoBufferDmaMappingLayout::None => SegmentCursor::Empty,
            IoBufferDmaMappingLayout::Contiguous { dma_addr, byte_len } => {
                SegmentCursor::Contiguous { dma_addr, byte_len }
            }
            IoBufferDmaMappingLayout::FixedChunks {
                dma_addr,
                chunk_len,
                count,
            } => SegmentCursor::FixedChunks {
                dma_addr,
                chunk_len,
                count,
                index: 0,
            },
            IoBufferDmaMappingLayout::PageChunks {
                iova_base,
                page_offset,
                byte_len,
                page_size,
            } => SegmentCursor::PageChunks {
                iova_base,
                page_offset,
                page_size,
                index: 0,
                remaining: byte_len,
            },
            IoBufferDmaMappingLayout::ScatterGather {
                iova_base,
                page_size,
            } => SegmentCursor::ScatterGather {
                extents,
                mapped_start,
                mapped_end,
                page_size,
                extent_index: 0,
                logical_cursor: 0,
                iova_cursor: iova_base,
                page_index: 0,
                page_count: 0,
                page_offset: 0,
                remaining: 0,
            },
            IoBufferDmaMappingLayout::IdentityExtents => SegmentCursor::Identity {
                extents,
                frames,
                mapped_start,
                mapped_end,
                extent_index: 0,
                logical_cursor: 0,
                frame_index: 0,
                frame_end: 0,
                frame_offset: 0,
                remaining: 0,
            },
        };
        Self {
            cursor,
            skip: lease_start.saturating_sub(mapped_start),
            remaining: lease_len,
        }
    }
}

impl<'a> Iterator for IoBufferDmaSegmentIter<'a> {
    type Item = IoBufferDmaSegment;

    fn next(&mut self) -> Option<Self::Item> {
        while self.remaining != 0 {
            let mut segment = self.next_uncropped()?;
            let segment_len = segment.byte_len as usize;

            if self.skip >= segment_len {
                self.skip -= segment_len;
                continue;
            }

            if self.skip != 0 {
                segment.dma_addr = segment.dma_addr.checked_add(self.skip as u64)?;
                segment.byte_len = segment.byte_len.checked_sub(self.skip as u32)?;
                self.skip = 0;
            }

            let take = min(segment.byte_len as usize, self.remaining);
            segment.byte_len = take as u32;
            self.remaining -= take;
            return Some(segment);
        }

        None
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        if self.remaining == 0 {
            return (0, Some(0));
        }

        let upper = match &self.cursor {
            SegmentCursor::Empty => Some(0),
            SegmentCursor::Contiguous { .. } => Some(1),
            SegmentCursor::FixedChunks { count, index, .. } => Some(count.saturating_sub(*index)),
            _ => None,
        };

        (0, upper)
    }
}

impl FusedIterator for IoBufferDmaSegmentIter<'_> {}

impl<'a> IoBufferDmaSegmentIter<'a> {
    fn next_uncropped(&mut self) -> Option<IoBufferDmaSegment> {
        match &mut self.cursor {
            SegmentCursor::Empty => None,
            SegmentCursor::Contiguous { dma_addr, byte_len } => {
                if *byte_len == 0 {
                    return None;
                }
                Some(IoBufferDmaSegment {
                    dma_addr: *dma_addr,
                    byte_len: take(byte_len) as u32,
                    reserved: 0,
                })
            }
            SegmentCursor::PageChunks {
                iova_base,
                page_offset,
                page_size,
                index,
                remaining,
            } => next_page_chunk_segment(*iova_base, *page_offset, *page_size, index, remaining),
            SegmentCursor::ScatterGather {
                extents,
                mapped_start,
                mapped_end,
                page_size,
                extent_index,
                logical_cursor,
                iova_cursor,
                page_index,
                page_count,
                page_offset,
                remaining,
            } => next_scatter_gather_segment(
                extents,
                *mapped_start,
                *mapped_end,
                *page_size,
                extent_index,
                logical_cursor,
                iova_cursor,
                page_index,
                page_count,
                page_offset,
                remaining,
            ),
            SegmentCursor::FixedChunks {
                dma_addr,
                chunk_len,
                count,
                index,
            } => {
                if *index >= *count {
                    return None;
                }
                let segment = IoBufferDmaSegment {
                    dma_addr: dma_addr.checked_add(*index as u64 * *chunk_len as u64)?,
                    byte_len: *chunk_len,
                    reserved: 0,
                };
                *index += 1;
                Some(segment)
            }
            SegmentCursor::Identity {
                extents,
                frames,
                mapped_start,
                mapped_end,
                extent_index,
                logical_cursor,
                frame_index,
                frame_end,
                frame_offset,
                remaining,
            } => next_identity_extent_segment_view(
                extents,
                frames,
                *mapped_start,
                *mapped_end,
                extent_index,
                logical_cursor,
                frame_index,
                frame_end,
                frame_offset,
                remaining,
            ),
        }
    }
}

fn extent_subrange_frames(
    extent: IoBufferExtent,
    frames: &[PhysicalFrameExtent],
    offset_in_extent: usize,
    len: usize,
) -> Option<(usize, usize, usize)> {
    let mut frame_index = extent.first_frame;
    let frame_end = extent.first_frame.checked_add(extent.frame_count)?;
    let mut frame_offset = extent.frame_offset.checked_add(offset_in_extent)?;

    while frame_index < frame_end {
        let frame_len = frames.get(frame_index)?.byte_len as usize;
        if frame_offset < frame_len {
            break;
        }
        frame_offset -= frame_len;
        frame_index += 1;
    }

    if frame_index >= frame_end {
        return None;
    }

    let first_frame = frame_index;
    let first_offset = frame_offset;
    let mut remaining = len;

    while frame_index < frame_end && remaining != 0 {
        let frame_len = frames.get(frame_index)?.byte_len as usize;
        let available = frame_len.saturating_sub(frame_offset);
        let take = min(available, remaining);
        remaining -= take;
        frame_index += 1;
        frame_offset = 0;
    }

    if remaining == 0 {
        Some((first_frame, frame_index - first_frame, first_offset))
    } else {
        None
    }
}

fn page_chunk_segment_count(page_offset: usize, byte_len: usize, page_size: usize) -> usize {
    if byte_len == 0 || page_size == 0 {
        0
    } else {
        page_offset.saturating_add(byte_len).div_ceil(page_size)
    }
}

fn next_page_chunk_segment(
    iova_base: u64,
    page_offset: usize,
    page_size: usize,
    index: &mut usize,
    remaining: &mut usize,
) -> Option<IoBufferDmaSegment> {
    if *remaining == 0 || page_size == 0 {
        return None;
    }

    let start_in_page = if *index == 0 { page_offset } else { 0 };
    if start_in_page >= page_size {
        return None;
    }

    let bytes = (*remaining)
        .min(page_size - start_in_page)
        .min(u32::MAX as usize);
    let dma_addr = iova_base.checked_add((*index * page_size + start_in_page) as u64)?;
    *remaining -= bytes;
    *index += 1;

    Some(IoBufferDmaSegment {
        dma_addr,
        byte_len: bytes as u32,
        reserved: 0,
    })
}

fn next_scatter_gather_segment(
    extents: &[IoBufferExtent],
    mapped_start: usize,
    mapped_end: usize,
    page_size: usize,
    extent_index: &mut usize,
    logical_cursor: &mut usize,
    iova_cursor: &mut u64,
    page_index: &mut usize,
    page_count: &mut usize,
    page_offset: &mut usize,
    remaining: &mut usize,
) -> Option<IoBufferDmaSegment> {
    if page_size == 0 {
        return None;
    }

    loop {
        if *remaining != 0 {
            let segment = next_page_chunk_segment(
                *iova_cursor,
                *page_offset,
                page_size,
                page_index,
                remaining,
            );
            if *remaining == 0 {
                let advance = (*page_count).checked_mul(page_size)? as u64;
                *iova_cursor = iova_cursor.checked_add(advance)?;
                *page_index = 0;
                *page_count = 0;
                *page_offset = 0;
            }
            return segment;
        }

        while *extent_index < extents.len() {
            let extent = extents[*extent_index];
            let extent_start = *logical_cursor;
            let extent_end = extent_start.checked_add(extent.byte_len)?;
            *extent_index += 1;
            *logical_cursor = extent_end;

            let start = max(extent_start, mapped_start);
            let end = min(extent_end, mapped_end);
            if start >= end {
                continue;
            }

            let offset_in_extent = start - extent_start;
            *page_offset = (extent.frame_offset + offset_in_extent) % page_size;
            *remaining = end - start;
            *page_count = page_chunk_segment_count(*page_offset, *remaining, page_size);
            *page_index = 0;
            break;
        }

        if *remaining == 0 {
            return None;
        }
    }
}

fn next_identity_extent_segment_view(
    extents: &[IoBufferExtent],
    frames: &[PhysicalFrameExtent],
    view_start: usize,
    view_end: usize,
    extent_index: &mut usize,
    logical_cursor: &mut usize,
    frame_index: &mut usize,
    frame_end: &mut usize,
    frame_offset: &mut usize,
    remaining: &mut usize,
) -> Option<IoBufferDmaSegment> {
    loop {
        if *remaining != 0 {
            return next_identity_segment_limited(
                frames,
                *frame_end,
                frame_index,
                frame_offset,
                remaining,
            );
        }

        while *extent_index < extents.len() {
            let extent = extents[*extent_index];
            let extent_start = *logical_cursor;
            let extent_end = extent_start.checked_add(extent.byte_len)?;
            *extent_index += 1;
            *logical_cursor = extent_end;

            let start = max(extent_start, view_start);
            let end = min(extent_end, view_end);
            if start >= end {
                continue;
            }

            let end_frame = extent.first_frame.checked_add(extent.frame_count)?;
            if end_frame > frames.len() {
                return None;
            }

            *frame_index = extent.first_frame;
            *frame_end = end_frame;
            *frame_offset = extent.frame_offset.checked_add(start - extent_start)?;
            *remaining = end - start;
            break;
        }

        if *remaining == 0 {
            return None;
        }
    }
}

fn next_identity_segment_limited(
    frames: &[PhysicalFrameExtent],
    frame_end: usize,
    frame_index: &mut usize,
    frame_offset: &mut usize,
    remaining: &mut usize,
) -> Option<IoBufferDmaSegment> {
    if *remaining == 0 {
        return None;
    }

    while *frame_index < frame_end && *frame_offset >= frames[*frame_index].byte_len as usize {
        *frame_offset -= frames[*frame_index].byte_len as usize;
        *frame_index += 1;
    }

    if *frame_index >= frame_end {
        return None;
    }

    let first = frames[*frame_index];
    let start_offset = *frame_offset;
    let dma_addr = first.phys_addr.checked_add(start_offset as u64)?;
    let first_available = first.byte_len as usize - start_offset;
    let mut byte_len = (*remaining).min(first_available).min(u32::MAX as usize);

    *remaining -= byte_len;

    if byte_len == first_available {
        *frame_index += 1;
        *frame_offset = 0;
    } else {
        *frame_offset += byte_len;
    }

    while *remaining > 0 && *frame_index < frame_end {
        let next = frames[*frame_index];
        let expected = dma_addr.checked_add(byte_len as u64)?;
        if next.phys_addr != expected {
            break;
        }

        let add_len = (*remaining).min(next.byte_len as usize);
        let merged_len = byte_len.checked_add(add_len)?;
        if merged_len > u32::MAX as usize {
            break;
        }

        byte_len = merged_len;
        *remaining -= add_len;
        *frame_index += 1;
    }

    Some(IoBufferDmaSegment {
        dma_addr,
        byte_len: byte_len as u32,
        reserved: 0,
    })
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaBufferRegion<'frames> {
    frame_offset: usize,
    byte_len: usize,
    frames: &'frames [PhysicalFrameExtent],
}

impl<'frames> DmaBufferRegion<'frames> {
    #[inline]
    pub const fn frame_offset(&self) -> usize {
        self.frame_offset
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.byte_len
    }

    #[inline]
    pub const fn page_frames(&self) -> &'frames [PhysicalFrameExtent] {
        self.frames
    }
    pub const fn is_empty(&self) -> bool {
        self.byte_len == 0
    }
}

pub struct DmaBufferView<'a> {
    pub direction: DmaDirection,
    storage: Option<&'a Arc<IoBufferStorage<dyn Send + Sync>>>,
    extents: &'a [IoBufferExtent],
    frames: &'a [PhysicalFrameExtent],
    start: usize,
    len: usize,
}

impl<'a> DmaBufferView<'a> {
    pub fn storage(&self) -> Option<Arc<IoBufferStorage<dyn Send + Sync>>> {
        self.storage.cloned()
    }

    pub(super) const fn from_iobuffer_parts(
        direction: DmaDirection,
        storage: Option<&'a Arc<IoBufferStorage<dyn Send + Sync>>>,
        extents: &'a [IoBufferExtent],
        frames: &'a [PhysicalFrameExtent],
        start: usize,
        len: usize,
    ) -> Self {
        Self {
            direction,
            storage,
            extents,
            frames,
            start,
            len,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn regions(&self) -> DmaBufferRegionIter<'a> {
        DmaBufferRegionIter {
            inner: IoBufferRegionIter::new(self.extents, self.frames, self.start, self.len),
        }
    }
}

pub struct DmaBufferRegionIter<'a> {
    inner: IoBufferRegionIter<'a>,
}

impl<'a> Iterator for DmaBufferRegionIter<'a> {
    type Item = DmaBufferRegion<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|region| DmaBufferRegion {
            frame_offset: region.frame_offset(),
            byte_len: region.len(),
            frames: region.page_frames(),
        })
    }
}
