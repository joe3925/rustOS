use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ptr::write_bytes;
use kernel_api::device::DeviceObject;
use kernel_api::dma::{dma_base_page_size, map_buffer};
use kernel_api::error::{DriverErrorKind, KernelError, error_with_message};
use kernel_api::kernel_types::dma::{
    Bidirectional, DmaMappingStrategy, IoBuffer, IoBufferBacking, IoBufferBackingConfig,
};
use kernel_api::memory::{
    KernelMapping, PageTableFlags, VirtAddr, allocate_auto_contiguous_kernel_mapping,
};

struct DmaChunk {
    byte_offset: usize,
    byte_len: usize,
    dma_addr: u64,
    _buffer: IoBuffer<'static, 'static, Bidirectional>,
}

pub struct ContiguousDmaRegion {
    mapping: Arc<KernelMapping>,
    mapped_bytes: usize,
    chunks: Vec<DmaChunk>,
}

impl ContiguousDmaRegion {
    pub fn new(
        device: &Arc<DeviceObject>,
        mapped_bytes: usize,
        chunk_multiple: usize,
    ) -> Result<Self, KernelError> {
        let page_size = dma_base_page_size();
        let alloc_bytes = mapped_bytes.div_ceil(page_size) * page_size;

        Self::new_with_alloc(device, mapped_bytes, alloc_bytes, chunk_multiple)
    }

    pub fn new_with_alloc(
        device: &Arc<DeviceObject>,
        mapped_bytes: usize,
        alloc_bytes: usize,
        chunk_multiple: usize,
    ) -> Result<Self, KernelError> {
        if mapped_bytes == 0 || mapped_bytes > alloc_bytes {
            return Err(error_with_message(
                DriverErrorKind::InvalidParameter,
                format_args!(
                    "invalid virtio DMA region sizes: mapped_bytes={mapped_bytes:#x}, alloc_bytes={alloc_bytes:#x}"
                ),
            ));
        }

        let chunk_multiple = chunk_multiple.max(1);
        let max_segment_bytes = u32::MAX as usize;

        if chunk_multiple > max_segment_bytes {
            return Err(error_with_message(
                DriverErrorKind::InvalidParameter,
                format_args!(
                    "virtio DMA chunk multiple {chunk_multiple:#x} exceeds maximum segment size {max_segment_bytes:#x}"
                ),
            ));
        }

        let max_chunk_bytes = (max_segment_bytes / chunk_multiple) * chunk_multiple;
        if max_chunk_bytes == 0 {
            return Err(error_with_message(
                DriverErrorKind::InvalidParameter,
                format_args!(
                    "virtio DMA chunk multiple {chunk_multiple:#x} produced a zero maximum chunk size"
                ),
            ));
        }

        let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;

        let mapping = allocate_auto_contiguous_kernel_mapping(
            alloc_bytes as u64,
            flags,
        )
        .map_err(|error| {
            error_with_message(
                DriverErrorKind::InsufficientResources,
                format_args!(
                    "virtio DMA kernel allocation failed: bytes={alloc_bytes:#x}, error={error:?}"
                ),
            )
        })?;
        let base_va = mapping.address();

        unsafe {
            write_bytes(base_va.as_u64() as *mut u8, 0, alloc_bytes);
        }

        let mut region = Self {
            mapping: Arc::new(mapping),
            mapped_bytes,
            chunks: Vec::new(),
        };

        let mut byte_offset = 0usize;

        while byte_offset < mapped_bytes {
            let remaining = mapped_bytes - byte_offset;
            let mut byte_len = remaining.min(max_chunk_bytes);

            if remaining > max_chunk_bytes && chunk_multiple > 1 {
                byte_len -= byte_len % chunk_multiple;

                if byte_len == 0 {

                    return Err(error_with_message(
                        DriverErrorKind::InvalidParameter,
                        format_args!(
                            "virtio DMA chunk calculation produced zero length: remaining={remaining:#x}, chunk_multiple={chunk_multiple:#x}"
                        ),
                    ));
                }
            }

            let backing = unsafe {
                IoBufferBacking::from_mapping(
                    region.mapping.clone(), byte_offset, byte_len,
                    IoBufferBackingConfig::worst_case_for_len(byte_len),
                )
            }.map_err(|error| error_with_message(
                DriverErrorKind::InsufficientResources,
                format_args!("virtio DMA backing creation failed at {byte_offset:#x}: {error:?}"),
            ))?;
            let buffer = match backing.lease_bidirectional(0, byte_len) {
                Ok(buffer) => buffer,
                Err(error) => {
                    return Err(error_with_message(
                        DriverErrorKind::InsufficientResources,
                        format_args!(
                            "virtio DMA buffer creation failed: offset={byte_offset:#x}, bytes={byte_len:#x}, error={error:?}"
                        ),
                    ));
                }
            };

            let mapped = match map_buffer(device, buffer, DmaMappingStrategy::SingleContiguous)
            {
                Ok(mapped) => mapped,
                Err((buffer, error)) => {
                    drop(buffer);
                    return Err(error_with_message(
                        DriverErrorKind::InsufficientResources,
                        format_args!(
                            "virtio DMA mapping failed: offset={byte_offset:#x}, bytes={byte_len:#x}, error={error:?}"
                        ),
                    ));
                }
            };

            let mut segments = mapped.dma_segments();

            let Some(segment) = segments.next() else {
                drop(mapped);
                return Err(error_with_message(
                    DriverErrorKind::Unsuccessful,
                    format_args!(
                        "virtio DMA mapping returned no segments: offset={byte_offset:#x}, bytes={byte_len:#x}"
                    ),
                ));
            };

            if segments.next().is_some() {
                drop(mapped);
                return Err(error_with_message(
                    DriverErrorKind::Unsuccessful,
                    format_args!(
                        "virtio DMA SingleContiguous mapping returned multiple segments: offset={byte_offset:#x}, bytes={byte_len:#x}"
                    ),
                ));
            }

            if segment.byte_len as usize != byte_len {
                let segment_len = segment.byte_len;

                drop(mapped);
                return Err(error_with_message(
                    DriverErrorKind::Unsuccessful,
                    format_args!(
                        "virtio DMA segment length mismatch: expected={byte_len:#x}, actual={segment_len:#x}, offset={byte_offset:#x}"
                    ),
                ));
            }

            region.chunks.push(DmaChunk {
                byte_offset,
                byte_len,
                dma_addr: segment.dma_addr,
                _buffer: mapped,
            });

            byte_offset += byte_len;
        }

        Ok(region)
    }

    #[inline]
    pub fn base_va(&self) -> VirtAddr {
        self.mapping.address()
    }

    #[inline]
    pub fn as_ptr<T>(&self) -> *mut T {
        self.base_va().as_u64() as *mut T
    }

    pub fn dma_addr_at(&self, byte_offset: usize) -> Option<u64> {
        if byte_offset >= self.mapped_bytes {
            return None;
        }

        self.chunks.iter().find_map(|chunk| {
            let chunk_end = chunk.byte_offset.checked_add(chunk.byte_len)?;

            if byte_offset < chunk.byte_offset || byte_offset >= chunk_end {
                return None;
            }

            Some(chunk.dma_addr + (byte_offset - chunk.byte_offset) as u64)
        })
    }
}
