use crate::volume::METADATA_OWNER_ID;
use alloc::boxed::Box;
use alloc::format;
use alloc::sync::Arc;
use core::cmp::min;
use core::hint::{cold_path, unlikely};
use core::num::NonZeroU32;
use core::slice;
use fatfs::{IoBase, IoError, IoKind, Read, ReadIoBuffer, Seek, SeekFrom, Write, WriteIoBuffer};
use kernel_api::error::{DriverErrorKind, KernelError, ResultErrorContext, error};
use kernel_api::kernel_types::dma::{
    FromDevice, IoBuffer, IoBufferAccess, IoBufferBacking, IoBufferBackingConfig, ToDevice,
};
use kernel_api::kernel_types::io::IoTarget;
use kernel_api::kernel_types::storage::PartitionGeometry;
use kernel_api::pnp::io::send_down_stack;
use kernel_api::request;

#[derive(Clone, Debug)]
pub struct FatIoError(pub KernelError, usize);

impl From<KernelError> for FatIoError {
    fn from(error: KernelError) -> Self {
        Self(error, 0)
    }
}

impl IoError for FatIoError {
    fn transferred(&self) -> usize {
        self.1
    }

    fn is_interrupted(&self) -> bool {
        false
    }

    fn new_unexpected_eof_error() -> Self {
        Self::from(
            error(DriverErrorKind::DeviceError)
                .with_context("unexpected end of the FAT32 block device"),
        )
    }

    fn new_write_zero_error() -> Self {
        Self::from(
            error(DriverErrorKind::DeviceError)
                .with_context("the FAT32 block device completed a zero-length write"),
        )
    }
}

pub struct BlockDev {
    volume: IoTarget,
    capacity_bytes: u64,
    pos: u64,
    scratch_backing: Arc<IoBufferBacking<'static>>,
    pub(crate) owner: u64,
}

impl IoBase for BlockDev {
    type Error = FatIoError;
}

fn clip_iobuffer<'buffer, Access: IoBufferAccess>(
    buffer: IoBuffer<'buffer, 'buffer, Access>,
    len: usize,
    context: &'static str,
) -> Result<IoBuffer<'buffer, 'buffer, Access>, FatIoError> {
    if len == buffer.len() {
        Ok(buffer)
    } else {
        buffer.split_at(len).map(|parts| parts.0).map_err(|_| {
            FatIoError::from(error(DriverErrorKind::InvalidParameter).with_context(context))
        })
    }
}

impl BlockDev {
    pub fn new(
        volume: IoTarget,
        sector_size: u16,
        total_sectors: u64,
        owner: u64,
    ) -> Result<Self, KernelError> {
        let capacity_bytes = PartitionGeometry::from_blocks(
            0,
            total_sectors,
            NonZeroU32::new(u32::from(sector_size))
                .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?,
        )
        .ok_or_else(|| error(DriverErrorKind::InvalidParameter))?
        .len_bytes();
        let scratch_backing = match IoBufferBacking::from_bytes(
            Box::new([0u8; 512]),
            IoBufferBackingConfig {
                lease_capacity: 1,
                ..IoBufferBackingConfig::default()
            },
        ) {
            Ok(backing) => backing,
            Err(_) => {
                return Err(error(DriverErrorKind::InsufficientResources)
                    .with_context("creating the FAT32 scratch backing"));
            }
        };
        Ok(Self {
            volume,
            capacity_bytes,
            pos: 0,
            scratch_backing,
            owner,
        })
    }

    #[inline]
    fn capacity_bytes(&self) -> u64 {
        self.capacity_bytes
    }

    async fn send_read(
        &mut self,
        offset: u64,
        dst: &mut [u8],
        _kind: IoKind,
    ) -> Result<(), KernelError> {
        let backing = &self.scratch_backing;
        for (index, chunk) in dst.chunks_mut(backing.len()).enumerate() {
            let len = chunk.len();
            let offset = offset + (index * backing.len()) as u64;
            let buffer = backing.lease_from_device(0, backing.len()).map_err(|_| {
                error(DriverErrorKind::InsufficientResources)
                    .with_context("leasing the FAT32 read scratch buffer")
            })?;
            let mut req = request::Read::new(offset, len, false, Some(buffer));
            send_down_stack(&self.volume, slice::from_mut(&mut req))
                .await
                .with_context(|| {
                    format!("reading FAT32 volume at offset {offset} for {len} bytes")
                })?;
            let completed = req.len;
            drop(req);
            if completed != len {
                return Err(error(DriverErrorKind::DeviceError)
                    .with_context("the FAT32 scratch read completed with an incorrect length"));
            }
            backing
                .create_to_device(0, backing.len())
                .and_then(|read| read.copy_to_slice(0, chunk))
                .map_err(|_| {
                    error(DriverErrorKind::DeviceError)
                        .with_context("copying the FAT32 read scratch buffer")
                })?;
        }
        Ok(())
    }

    async fn send_read_iobuffer<'buffer>(
        &mut self,
        offset: u64,
        buffer: IoBuffer<'buffer, 'buffer, FromDevice>,
    ) -> Result<usize, FatIoError> {
        let len = buffer.len();
        let mut req = request::Read::new(offset, len, false, Some(buffer));
        let result = send_down_stack(&self.volume, slice::from_mut(&mut req)).await;
        let completed = req.len;
        result
            .map(|_| completed)
            .with_context(|| format!("reading FAT32 I/O buffer at offset {offset} for {len} bytes"))
            .map_err(|error| FatIoError(error, req.transferred))
    }

    async fn send_write_immut(
        &mut self,
        offset: u64,
        src: &[u8],
        kind: IoKind,
    ) -> Result<(), KernelError> {
        let owner = if kind == IoKind::Data {
            self.owner
        } else {
            METADATA_OWNER_ID
        };
        let backing = &self.scratch_backing;
        for (index, chunk) in src.chunks(backing.len()).enumerate() {
            let len = chunk.len();
            let offset = offset + (index * backing.len()) as u64;
            let mut edit = backing
                .create_bidirectional(0, backing.len())
                .map_err(|_| {
                    error(DriverErrorKind::InsufficientResources)
                        .with_context("leasing the FAT32 write scratch buffer")
                })?;
            edit.copy_from_slice(0, chunk).map_err(|_| {
                error(DriverErrorKind::InvalidParameter)
                    .with_context("copying the FAT32 write scratch buffer")
            })?;
            drop(edit);
            let buffer = backing.lease_to_device(0, backing.len()).map_err(|_| {
                error(DriverErrorKind::InsufficientResources)
                    .with_context("leasing the prepared FAT32 write scratch buffer")
            })?;
            let mut req = request::Write::new(offset, len, false, owner, Some(buffer));
            send_down_stack(&self.volume, slice::from_mut(&mut req))
                .await
                .with_context(|| {
                    format!("writing FAT32 volume at offset {offset} for {len} bytes")
                })?;
            if req.len != len {
                return Err(error(DriverErrorKind::DeviceError)
                    .with_context("the FAT32 scratch write completed with an incorrect length"));
            }
        }
        Ok(())
    }

    async fn send_write_iobuffer<'buffer>(
        &mut self,
        offset: u64,
        buffer: IoBuffer<'buffer, 'buffer, ToDevice>,
        kind: IoKind,
    ) -> Result<usize, FatIoError> {
        let len = buffer.len();
        let mut req = request::Write::new(
            offset,
            len,
            false,
            if kind == IoKind::Data {
                self.owner
            } else {
                METADATA_OWNER_ID
            },
            Some(buffer),
        );
        let result = send_down_stack(&self.volume, slice::from_mut(&mut req)).await;
        let completed = req.len;
        result
            .map(|_| completed)
            .with_context(|| format!("writing FAT32 I/O buffer at offset {offset} for {len} bytes"))
            .map_err(|error| FatIoError(error, req.transferred))
    }
}

impl Read for BlockDev {
    async fn read<'a>(&'a mut self, buf: &'a mut [u8], kind: IoKind) -> Result<usize, Self::Error> {
        async {
            if unlikely(buf.is_empty()) {
                cold_path();
                return Ok(0);
            }

            let cap_bytes = self.capacity_bytes();
            if unlikely(self.pos >= cap_bytes) {
                cold_path();
                return Ok(0);
            }

            let len = min(buf.len(), (cap_bytes - self.pos) as usize);
            self.send_read(self.pos, &mut buf[..len], kind).await?;
            self.pos += len as u64;

            Ok::<_, KernelError>(len)
        }
        .await
        .map_err(FatIoError::from)
    }
}

impl Write for BlockDev {
    async fn write<'a>(&'a mut self, buf: &'a [u8], kind: IoKind) -> Result<usize, Self::Error> {
        async {
            if unlikely(buf.is_empty()) {
                cold_path();
                return Ok(0);
            }

            let cap_bytes = self.capacity_bytes();
            if unlikely(self.pos >= cap_bytes) {
                cold_path();
                return Err(
                    error(DriverErrorKind::InvalidParameter).with_context(format!(
                        "writing FAT32 volume at offset {} for {} bytes with capacity {cap_bytes}",
                        self.pos,
                        buf.len()
                    )),
                );
            }

            let len = min(buf.len(), cap_bytes.saturating_sub(self.pos) as usize);
            self.send_write_immut(self.pos, &buf[..len], kind).await?;
            self.pos += len as u64;

            Ok::<_, KernelError>(len)
        }
        .await
        .map_err(FatIoError::from)
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl ReadIoBuffer for BlockDev {
    async fn read_iobuffer<'a, 'buffer>(
        &'a mut self,
        buffer: IoBuffer<'buffer, 'buffer, FromDevice>,
        kind: IoKind,
    ) -> Result<usize, Self::Error> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let cap_bytes = self.capacity_bytes();
        if self.pos >= cap_bytes {
            return Ok(0);
        }
        let len = min(buffer.len(), (cap_bytes - self.pos) as usize);
        let buffer = clip_iobuffer(buffer, len, "splitting a FAT32 read I/O buffer")?;
        let result = self.send_read_iobuffer(self.pos, buffer).await;
        self.pos += result
            .as_ref()
            .map_or_else(|error| error.transferred(), |&bytes| bytes) as u64;
        let _ = kind;
        result
    }
}

impl WriteIoBuffer for BlockDev {
    async fn write_iobuffer<'a, 'buffer>(
        &'a mut self,
        buffer: IoBuffer<'buffer, 'buffer, ToDevice>,
        kind: IoKind,
    ) -> Result<usize, Self::Error> {
        if buffer.is_empty() {
            return Ok(0);
        }
        let cap_bytes = self.capacity_bytes();
        if self.pos >= cap_bytes {
            return Err(FatIoError::from(
                error(DriverErrorKind::InvalidParameter).with_context(format!(
                    "writing FAT32 I/O buffer at offset {} for {} bytes with capacity {cap_bytes}",
                    self.pos,
                    buffer.len()
                )),
            ));
        }
        let len = min(buffer.len(), (cap_bytes - self.pos) as usize);
        let buffer = clip_iobuffer(buffer, len, "splitting a FAT32 write I/O buffer")?;
        let result = self.send_write_iobuffer(self.pos, buffer, kind).await;
        self.pos += result
            .as_ref()
            .map_or_else(|error| error.transferred(), |&bytes| bytes) as u64;
        result
    }

    async fn write_iobuffer_batch<'a, 'buffer>(
        &'a mut self,
        requests: &'a mut [request::Write<'buffer>],
        kind: IoKind,
    ) -> Result<(), Self::Error> {
        let capacity = self.capacity_bytes();
        let owner = if kind == IoKind::Data {
            self.owner
        } else {
            METADATA_OWNER_ID
        };
        let mut end = self.pos;
        for request in requests.iter_mut() {
            end = request
                .offset
                .checked_add(request.len as u64)
                .ok_or_else(|| {
                    FatIoError::from(
                        error(DriverErrorKind::InvalidParameter)
                            .with_context("calculating the end of a FAT32 write batch entry"),
                    )
                })?;
            if end > capacity
                || request.no_buffer
                || request
                    .buffer
                    .as_ref()
                    .is_none_or(|buffer| buffer.len() < request.len)
            {
                return Err(FatIoError::from(
                    error(DriverErrorKind::InvalidParameter)
                        .with_context("validating a FAT32 write batch entry"),
                ));
            }
            request.owner = owner;
        }
        send_down_stack(&self.volume, requests)
            .await
            .with_context(|| "writing a FAT32 I/O buffer batch")
            .map_err(FatIoError::from)?;
        self.pos = end;
        Ok(())
    }
}

impl Seek for BlockDev {
    fn seek(&mut self, pos: SeekFrom) -> Result<u64, Self::Error> {
        let cap = self.capacity_bytes();

        let new = match pos {
            SeekFrom::Start(o) => o,
            SeekFrom::End(off) => {
                let base = cap as i128 + off as i128;
                if unlikely(base < 0) {
                    cold_path();
                    return Err(FatIoError::from(
                        error(DriverErrorKind::InvalidParameter)
                            .with_context("seeking before the start of a FAT32 volume"),
                    ));
                }
                base as u64
            }
            SeekFrom::Current(off) => {
                let base = self.pos as i128 + off as i128;
                if unlikely(base < 0) {
                    cold_path();
                    return Err(FatIoError::from(
                        error(DriverErrorKind::InvalidParameter)
                            .with_context("seeking before the current FAT32 position"),
                    ));
                }
                base as u64
            }
        };

        if unlikely(new > cap) {
            cold_path();
            return Err(FatIoError::from(
                error(DriverErrorKind::InvalidParameter).with_context(format!(
                    "seeking to FAT32 offset {new} beyond capacity {cap}"
                )),
            ));
        }

        self.pos = new;
        Ok(self.pos)
    }
}
