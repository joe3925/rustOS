use super::backing::{BackingMemory, BackingPtr, LeaseHandle};
use super::construction::{
    checked_slice, checked_slice_mut, describe_virtual_buffer_to_frames,
    validate_dma_mapping_layout,
};
use super::*;
use core::any::type_name;
use core::hint::cold_path;
use core::ops::Deref;
use fmt::{Debug, Formatter};
use ptr::{copy_nonoverlapping, read};

#[repr(C)]
pub struct OwnedIoBuffer<Access: IoBufferAccess> {
    backing: BackingPtr,
    lease: LeaseHandle,
    offset: usize,
    len: usize,
    access: PhantomData<fn() -> Access>,
}

impl<Access: IoBufferAccess> OwnedIoBuffer<Access> {
    pub fn into_buffer(self) -> IoBuffer<'static, 'static, Access> {
        let this = ManuallyDrop::new(self);
        unsafe { IoBuffer::new_owned(this.backing, read(&this.lease), this.offset, this.len) }
    }
}

impl<Access: IoBufferAccess> Drop for OwnedIoBuffer<Access> {
    fn drop(&mut self) {
        unsafe { self.backing.release(&self.lease, self.offset) };
    }
}

pub struct IoBuffer<'backing, 'data, Access: IoBufferAccess> {
    source: IoBufferSource<'backing, 'data, Access>,
    offset: usize,
    len: usize,
    _access: PhantomData<fn() -> Access>,
}

// Keep the backing pointer before the lease in the Backing payload. With three
// variants, repr(Rust) reordered these fields and generated overlapping stack
// copies on the create/drop hot path (nightly-2026-11-01).
#[repr(C, usize)]
enum IoBufferSource<'backing, 'data, Access: IoBufferAccess> {
    Backing {
        backing: LeaseBacking<'backing, 'data>,
        lease: LeaseHandle,
    },
    Factory {
        anchor: &'backing IoBuffer<'backing, 'data, Access>,
        mapping: FactoryDmaMapping<'backing, 'data>,
    },
    Virt(VirtIoBuffer),
}

#[derive(Clone, Copy)]
enum LeaseBacking<'backing, 'data> {
    Borrowed(&'backing IoBufferBacking<'data>),
    Owned(BackingPtr),
}

impl<'data> Deref for LeaseBacking<'_, 'data> {
    type Target = IoBufferBacking<'data>;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Borrowed(backing) => backing,
            Self::Owned(backing) => backing,
        }
    }
}

#[derive(Clone, Copy)]
enum FactoryDmaMapping<'backing, 'data> {
    Inherited,
    Unmapped,
    // Cache the backing resolved when mapping. This avoids walking the anchor
    // in cleanup and keeps Drop small enough to inline on the virtual hot path.
    // The extra reference fits within IoBufferSource's existing Backing payload.
    Owned {
        backing: &'backing IoBufferBacking<'data>,
        record: usize,
    },
}

pub struct IoBufferToDeviceFactory<'backing, 'data> {
    anchor: IoBuffer<'backing, 'data, ToDevice>,
}

impl<'backing, 'data> IoBufferToDeviceFactory<'backing, 'data> {
    pub fn create<'guard>(
        &'guard self,
        offset: usize,
        len: usize,
    ) -> Result<IoBuffer<'guard, 'guard, ToDevice>, IoBufferError>
    where
        'data: 'guard,
    {
        let end = offset
            .checked_add(len)
            .ok_or(IoBufferError::LengthOverflow)?;
        if end > self.anchor.len {
            return Err(IoBufferError::InvalidRange);
        }
        let offset = self
            .anchor
            .offset
            .checked_add(offset)
            .ok_or(IoBufferError::LengthOverflow)?;
        Ok(IoBuffer {
            source: IoBufferSource::Factory {
                anchor: &self.anchor,
                mapping: FactoryDmaMapping::Inherited,
            },
            offset,
            len,
            _access: PhantomData,
        })
    }
}

impl<'data> IoBufferBacking<'data> {
    pub fn create_to_device_factory<'backing>(
        &'backing self,
        offset: usize,
        len: usize,
    ) -> Result<IoBufferToDeviceFactory<'backing, 'backing>, IoBufferError>
    where
        'data: 'backing,
    {
        self.create_to_device(offset, len)?.into_to_device_factory()
    }
}

struct VirtIoBuffer {
    virt_base: usize,
    details: Option<Box<VirtDetails>>,
}

struct VirtDetails {
    dma: Option<VirtDma>,
    phys: VirtPhys,
}

struct VirtPhys {
    extents: [IoBufferExtent; 1],
    frames: Vec<PhysicalFrameExtent>,
}

struct VirtDma {
    mapped_start: usize,
    mapped_len: usize,
    mapping: Option<DmaMappedBuffer>,
}

impl Drop for VirtDma {
    fn drop(&mut self) {
        if let Some(ctx) = self.mapping.take() {
            let _ = ctx.unmap();
        }
    }
}

impl VirtIoBuffer {
    fn ensure_phys_described(&mut self, len: usize) -> Result<&mut VirtDetails, IoBufferError> {
        if self.details.is_none() {
            let mut frames = Vec::new();
            let (frame_count, frame_offset) =
                describe_virtual_buffer_to_frames(self.virt_base, len, &mut frames)?;
            let extents = [unsafe {
                IoBufferExtent::new(Some(self.virt_base), frame_offset, len, 0, frame_count)
            }];
            self.details = Some(
                Box::try_new(VirtDetails {
                    phys: VirtPhys { extents, frames },
                    dma: None,
                })
                .map_err(|_| IoBufferError::AllocationFailed)?,
            );
        }
        Ok(self
            .details
            .as_deref_mut()
            .expect("virtual physical description initialized"))
    }
}

fn crop_virt_phys(phys: &VirtPhys, start: usize, len: usize) -> VirtPhys {
    let mut extents = [unsafe { IoBufferExtent::new(None, 0, 0, 0, 0) }];
    let mut frames = Vec::new();

    if let Some(region) = IoBufferRegionIter::new(&phys.extents, &phys.frames, start, len).next() {
        frames.extend_from_slice(region.page_frames());
        extents[0] = unsafe {
            IoBufferExtent::new(
                region.virtual_address(),
                region.frame_offset(),
                region.len(),
                0,
                region.page_frames().len(),
            )
        };
    }

    VirtPhys { extents, frames }
}

fn split_virt_phys(
    phys: VirtPhys,
    start: usize,
    left_len: usize,
    right_len: usize,
) -> (Option<VirtPhys>, Option<VirtPhys>) {
    if left_len == 0 && start == 0 {
        return (
            Some(VirtPhys {
                extents: [unsafe { IoBufferExtent::new(None, 0, 0, 0, 0) }],
                frames: Vec::new(),
            }),
            Some(phys),
        );
    }
    if right_len == 0 && start == 0 {
        return (
            Some(phys),
            Some(VirtPhys {
                extents: [unsafe { IoBufferExtent::new(None, 0, 0, 0, 0) }],
                frames: Vec::new(),
            }),
        );
    }

    (
        Some(crop_virt_phys(&phys, start, left_len)),
        Some(crop_virt_phys(&phys, start + left_len, right_len)),
    )
}

impl<'backing, 'data, Access: IoBufferAccess> IoBuffer<'backing, 'data, Access> {
    pub(super) fn new(
        backing: &'backing IoBufferBacking<'data>,
        lease: LeaseHandle,
        offset: usize,
        len: usize,
    ) -> Self {
        Self {
            source: IoBufferSource::Backing { backing: LeaseBacking::Borrowed(backing), lease },
            offset,
            len,
            _access: PhantomData,
        }
    }

    pub(super) fn new_owned(
        backing: BackingPtr,
        lease: LeaseHandle,
        offset: usize,
        len: usize,
    ) -> Self {
        Self {
            source: IoBufferSource::Backing { backing: LeaseBacking::Owned(backing), lease },
            offset,
            len,
            _access: PhantomData,
        }
    }

    pub fn try_into_owned(self) -> Result<IoBuffer<'static, 'static, Access>, Self> {
        self.into_owned_lease().map(OwnedIoBuffer::into_buffer)
    }

    pub fn into_owned_lease(self) -> Result<OwnedIoBuffer<Access>, Self> {
        let this = ManuallyDrop::new(self);
        match &this.source {
            IoBufferSource::Backing { backing: LeaseBacking::Owned(backing), lease }
                if backing.storage.is_some() =>
            {
                Ok(OwnedIoBuffer {
                    backing: *backing,
                    lease: unsafe { read(lease) },
                    offset: this.offset,
                    len: this.len,
                    access: PhantomData,
                })
            }
            _ => Err(ManuallyDrop::into_inner(this)),
        }
    }

    pub fn backing(&self) -> Option<&IoBufferBacking<'data>> {
        match &self.source {
            IoBufferSource::Backing { backing, .. } => Some(backing),
            IoBufferSource::Factory { anchor, .. } => anchor.backing(),
            IoBufferSource::Virt(_) => None,
        }
    }

    pub fn offset(&self) -> usize {
        self.offset
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }

    pub fn view_mut(&mut self, offset: usize, len: usize) -> Result<IoBuffer<'_, '_, Access>, IoBufferError> {
        let end = offset.checked_add(len).ok_or(IoBufferError::LengthOverflow)?;
        if end > self.len {
            return Err(IoBufferError::InvalidRange);
        }
        if let IoBufferSource::Virt(virt) = &self.source {
            if virt.details.as_ref().is_some_and(|details| details.dma.is_some()) {
                return Err(IoBufferError::InvalidBackingKind);
            }
            let base = virt.virt_base.checked_add(offset).ok_or(IoBufferError::LengthOverflow)?;
            let phys = virt.details.as_ref().map(|details| crop_virt_phys(&details.phys, offset, len));
            return Ok(IoBuffer::from_virt_parts(base, len, phys));
        }
        Ok(IoBuffer {
            source: IoBufferSource::Factory {
                anchor: self,
                mapping: FactoryDmaMapping::Inherited,
            },
            offset: self.offset.checked_add(offset).ok_or(IoBufferError::LengthOverflow)?,
            len,
            _access: PhantomData,
        })
    }

    #[inline(always)]
    pub fn split_at(self, mid: usize) -> Result<(Self, Self), (Self, IoBufferError)> {
        if mid > self.len {
            return Err((self, IoBufferError::InvalidRange));
        }
        if let IoBufferSource::Virt(virt) = &self.source {
            if virt
                .details
                .as_ref()
                .is_some_and(|details| details.dma.is_some())
            {
                return Err((self, IoBufferError::InvalidBackingKind));
            }
            if virt.virt_base.checked_add(mid).is_none() {
                return Err((self, IoBufferError::LengthOverflow));
            }
        }
        let this = ManuallyDrop::new(self);
        match &this.source {
            IoBufferSource::Backing { backing, lease } => {
                let (left, right) = match backing.split_lease(lease, this.offset, mid) {
                    Ok(parts) => parts,
                    Err(err) => return Err((ManuallyDrop::into_inner(this), err)),
                };
                Ok((
                    Self {
                        source: IoBufferSource::Backing { backing: *backing, lease: left },
                        offset: this.offset,
                        len: mid,
                        _access: PhantomData,
                    },
                    Self {
                        source: IoBufferSource::Backing { backing: *backing, lease: right },
                        offset: this.offset + mid,
                        len: this.len - mid,
                        _access: PhantomData,
                    },
                ))
            }
            IoBufferSource::Factory { anchor, mapping } => {
                if let FactoryDmaMapping::Owned { backing, record } = mapping {
                    match backing.retain_dma_record(*record) {
                        Ok(retained) => {
                            retained.into_lease();
                        }
                        Err(err) => return Err((ManuallyDrop::into_inner(this), err)),
                    }
                }
                Ok((
                    Self {
                        source: IoBufferSource::Factory {
                            anchor,
                            mapping: *mapping,
                        },
                        offset: this.offset,
                        len: mid,
                        _access: PhantomData,
                    },
                    Self {
                        source: IoBufferSource::Factory {
                            anchor,
                            mapping: *mapping,
                        },
                        offset: this.offset + mid,
                        len: this.len - mid,
                        _access: PhantomData,
                    },
                ))
            }
            IoBufferSource::Virt(_) => {
                let source = unsafe { read(&this.source) };
                let IoBufferSource::Virt(virt) = source else {
                    unreachable!()
                };
                let right_len = this.len - mid;
                let right_base = virt.virt_base + mid;
                let left_base = virt.virt_base;
                let (left_phys, right_phys) = match virt.details {
                    Some(details) => split_virt_phys(details.phys, 0, mid, right_len),
                    None => (None, None),
                };
                Ok((
                    Self::from_virt_parts(left_base, mid, left_phys),
                    Self::from_virt_parts(right_base, right_len, right_phys),
                ))
            }
        }
    }

    fn from_virt_parts(virt_base: usize, len: usize, phys: Option<VirtPhys>) -> Self {
        Self {
            source: IoBufferSource::Virt(VirtIoBuffer {
                virt_base,
                details: phys.map(|phys| Box::new(VirtDetails { phys, dma: None })),
            }),
            offset: 0,
            len,
            _access: PhantomData,
        }
    }

    /// Ensures that the buffer has the physical description required for device I/O.
    /// Backing-based buffers are physically described when their backing is created.
    pub fn ensure_phys_described(&mut self) -> Result<(), IoBufferError> {
        match &mut self.source {
            IoBufferSource::Backing { .. } | IoBufferSource::Factory { .. } => Ok(()),
            IoBufferSource::Virt(virt) => virt.ensure_phys_described(self.len).map(|_| ()),
        }
    }

    /// Returns a side-effect-free DMA view of an already physically described buffer.
    pub fn dma_buffer_view(&self) -> Result<DmaBufferView<'_>, IoBufferError> {
        if let Some(backing) = self.backing() {
            backing.ensure_available()?;
            return Ok(DmaBufferView::from_iobuffer_parts(
                Access::DIRECTION,
                backing.storage.as_ref(),
                &backing.extents,
                &backing.frames,
                self.offset,
                self.len,
            ));
        }
        match &self.source {
            IoBufferSource::Backing { .. } | IoBufferSource::Factory { .. } => unreachable!(),
            IoBufferSource::Virt(virt) => {
                let phys = &virt
                    .details
                    .as_ref()
                    .ok_or(IoBufferError::PhysicalDescriptionMissing)?
                    .phys;
                Ok(DmaBufferView::from_iobuffer_parts(
                    Access::DIRECTION,
                    None,
                    &phys.extents,
                    &phys.frames,
                    0,
                    self.len,
                ))
            }
        }
    }
    pub fn regions(&self) -> IoBufferRegionIter<'_> {
        if let Some(backing) = self.backing() {
            if backing.ensure_available().is_err() {
                return IoBufferRegionIter::new(&[], &[], 0, 0);
            }
            return IoBufferRegionIter::new(
                &backing.extents,
                &backing.frames,
                self.offset,
                self.len,
            );
        }
        match &self.source {
            IoBufferSource::Backing { .. } | IoBufferSource::Factory { .. } => unreachable!(),
            IoBufferSource::Virt(virt) => match &virt.details {
                Some(details) => IoBufferRegionIter::new(
                    &details.phys.extents,
                    &details.phys.frames,
                    self.offset,
                    self.len,
                ),
                None => IoBufferRegionIter::new(&[], &[], 0, 0),
            },
        }
    }
}

impl<'backing, 'data> IoBuffer<'backing, 'data, ToDevice> {
    pub fn into_to_device_factory(
        self,
    ) -> Result<IoBufferToDeviceFactory<'backing, 'data>, IoBufferError> {
        if !matches!(self.source, IoBufferSource::Backing { .. }) {
            return Err(IoBufferError::InvalidBackingKind);
        }
        Ok(IoBufferToDeviceFactory { anchor: self })
    }

    /// The caller must keep the virtual range valid for the lifetime of the request.
    pub unsafe fn from_virt_to_device(virt_base: usize, len: usize) -> Self {
        Self::from_virt_parts(virt_base, len, None)
    }
}

impl<'backing, 'data> IoBuffer<'backing, 'data, FromDevice> {
    /// The caller must keep the virtual range valid for the lifetime of the request.
    pub unsafe fn from_virt_from_device(virt_base: usize, len: usize) -> Self {
        Self::from_virt_parts(virt_base, len, None)
    }
}

impl<'backing, 'data> IoBuffer<'backing, 'data, Bidirectional> {
    /// The caller must keep the virtual range valid for the lifetime of the request.
    pub unsafe fn from_virt_bidirectional(virt_base: usize, len: usize) -> Self {
        Self::from_virt_parts(virt_base, len, None)
    }
}

impl<'backing, 'data, Access: IoBufferAccess> IoBuffer<'backing, 'data, Access> {
    fn visit_cpu_chunks(
        &self,
        offset: usize,
        len: usize,
        mut visit: impl FnMut(*mut u8, usize, usize),
    ) -> Result<(), IoBufferError> {
        let mut skip = offset;
        let mut copied = 0usize;
        for region in self.regions() {
            if copied == len {
                break;
            }
            if skip >= region.len() {
                skip -= region.len();
                continue;
            }
            let take = min(region.len() - skip, len - copied);
            if let Some(address) = region.virtual_address() {
                visit((address + skip) as *mut u8, copied, take);
            } else if region
                .page_frames()
                .iter()
                .any(|frame| frame.cpu_address().as_u64() == 0)
                || !visit_frame_chunks(
                    region.page_frames(),
                    region.frame_offset() + skip,
                    take,
                    |address, done, count| visit(address as *mut u8, copied + done, count),
                )
            {
                return Err(IoBufferError::InvalidBackingKind);
            }
            copied += take;
            skip = 0;
        }
        if copied == len {
            Ok(())
        } else {
            Err(IoBufferError::InvalidBackingKind)
        }
    }

    pub fn try_as_slice(&self) -> Option<&[u8]> {
        if let Some(backing) = self.backing() {
            backing.ensure_available().ok()?;
            return match backing.memory {
                BackingMemory::SingleRead { ptr, len, .. }
                | BackingMemory::SingleWrite { ptr, len, .. } => unsafe {
                    checked_slice(ptr as *const u8, len, self.offset, self.len)
                },
                _ => None,
            };
        }
        match &self.source {
            IoBufferSource::Virt(virt) => unsafe {
                checked_slice(virt.virt_base as *const u8, self.len, 0, self.len)
            },
            IoBufferSource::Backing { .. } | IoBufferSource::Factory { .. } => unreachable!(),
        }
    }

    /// Returns whether every byte in this lease has a kernel CPU address.
    ///
    /// This is independent of DMA mapping. Physical-only buffers may still be
    /// suitable for direct device I/O even when this returns `false`.
    pub fn is_cpu_accessible(&self) -> bool {
        let Some(backing) = self.backing() else { return true; };
        if backing.ensure_available().is_err() {
            return false;
        }
        if !matches!(backing.memory, BackingMemory::None) {
            return true;
        }
        self.regions().all(|region| {
            region.virtual_address().is_some()
                || region
                    .page_frames()
                    .iter()
                    .all(|frame| frame.cpu_address().as_u64() != 0)
        })
    }

    /// Copies a logical range from this buffer into a contiguous CPU buffer.
    pub fn copy_to_slice(&self, offset: usize, dst: &mut [u8]) -> Result<(), IoBufferError> {
        let end = offset
            .checked_add(dst.len())
            .ok_or(IoBufferError::LengthOverflow)?;
        if end > self.len() {
            return Err(IoBufferError::InvalidRange);
        }

        if dst.is_empty() {
            return Ok(());
        }
        let source = if let Some(backing) = self.backing() {
            backing.ensure_available()?;
            match backing.memory {
                BackingMemory::SingleRead { ptr, .. }
                | BackingMemory::SingleWrite { ptr, .. }
                | BackingMemory::Pinned { ptr, .. } => Some(ptr + self.offset),
                _ => None,
            }
        } else {
            let IoBufferSource::Virt(virt) = &self.source else { unreachable!() };
            Some(virt.virt_base)
        };
        if let Some(source) = source {
            unsafe { copy_nonoverlapping((source + offset) as *const u8, dst.as_mut_ptr(), dst.len()) };
            return Ok(());
        }

        self.visit_cpu_chunks(offset, dst.len(), |address, copied, count| unsafe {
            copy_nonoverlapping(address as *const u8, dst.as_mut_ptr().add(copied), count);
        })
    }
}

pub struct ContiguousIoWriter<'a> {
    base: usize,
    len: usize,
    storage: Option<&'a IoBufferStorage<dyn Send + Sync>>,
}

impl ContiguousIoWriter<'_> {
    #[inline]
    pub fn copy_from_slice(&mut self, offset: usize, src: &[u8]) -> Result<(), IoBufferError> {
        let end = offset.checked_add(src.len()).ok_or(IoBufferError::LengthOverflow)?;
        if end > self.len {
            return Err(IoBufferError::InvalidRange);
        }
        if self.storage.is_some_and(IoBufferStorage::is_quarantined) {
            return Err(IoBufferError::DmaCleanupRetained);
        }
        if !src.is_empty() {
            unsafe { copy_nonoverlapping(src.as_ptr(), (self.base + offset) as *mut u8, src.len()) };
        }
        Ok(())
    }
}

impl<'backing, 'data, Access: WritableIoBufferAccess> IoBuffer<'backing, 'data, Access> {
    pub fn try_as_mut_slice(&mut self) -> Option<&mut [u8]> {
        if let Some(backing) = self.backing() {
            backing.ensure_available().ok()?;
            return match backing.memory {
                BackingMemory::SingleWrite { ptr, len, .. } => unsafe {
                    checked_slice_mut(ptr as *mut u8, len, self.offset, self.len)
                },
                _ => None,
            };
        }
        match &self.source {
            IoBufferSource::Virt(virt) => unsafe {
                checked_slice_mut(virt.virt_base as *mut u8, self.len, 0, self.len)
            },
            IoBufferSource::Backing { .. } | IoBufferSource::Factory { .. } => unreachable!(),
        }
    }

    #[inline]
    pub fn contiguous_writer(&mut self) -> Result<Option<ContiguousIoWriter<'_>>, IoBufferError> {
        let (base, storage) = if let Some(backing) = self.backing() {
            let ptr = match backing.memory {
                BackingMemory::SingleWrite { ptr, .. }
                | BackingMemory::Pinned { ptr, writable: true } => ptr,
                BackingMemory::SegmentedWrite(_) | BackingMemory::None => return Ok(None),
                _ => return Err(IoBufferError::InvalidBackingKind),
            };
            (ptr + self.offset, backing.storage.as_deref())
        } else {
            let IoBufferSource::Virt(virt) = &self.source else { unreachable!() };
            (virt.virt_base, None)
        };
        Ok(Some(ContiguousIoWriter { base, len: self.len, storage }))
    }

    /// Copies a contiguous CPU buffer into a logical range of this buffer.
    pub fn copy_from_slice(&mut self, offset: usize, src: &[u8]) -> Result<(), IoBufferError> {
        if src.is_empty() && offset <= self.len {
            return Ok(());
        }
        if let Some(mut dst) = self.contiguous_writer()? {
            return dst.copy_from_slice(offset, src);
        }
        let end = offset.checked_add(src.len()).ok_or(IoBufferError::LengthOverflow)?;
        if end > self.len {
            return Err(IoBufferError::InvalidRange);
        }
        self.visit_cpu_chunks(offset, src.len(), |address, copied, count| unsafe {
            copy_nonoverlapping(src.as_ptr().add(copied), address, count);
        })
    }
}

impl<'backing, 'data, Access: IoBufferAccess> IoBuffer<'backing, 'data, Access> {
    pub fn apply_dma_mapping(
        mut self,
        mapped: DmaMappedBuffer,
    ) -> Result<Self, (Self, IoBufferError, DmaMappedBuffer)> {
        match &mut self.source {
            IoBufferSource::Factory { anchor, mapping } => {
                let backing = (*anchor).backing().unwrap();
                let record = match backing.allocate_dma_record(self.offset, self.len, mapped) {
                    Ok(record) => record,
                    Err((err, mapped)) => return Err((self, err, mapped)),
                };
                if let FactoryDmaMapping::Owned { backing, record: old } = *mapping {
                    if let Err(err) = backing.release_dma_record(old) {
                        *mapping = FactoryDmaMapping::Unmapped;
                        let mapped = record.recover_mapping();
                        return Err((self, err, mapped));
                    }
                }
                *mapping = FactoryDmaMapping::Owned { backing, record: record.into_lease() };
            }
            IoBufferSource::Virt(virt) => {
                if virt.details.as_ref().is_some_and(|details| details.dma.is_some()) {
                    return Err((self, IoBufferError::InvalidBackingKind, mapped));
                }
                let details = match virt.ensure_phys_described(self.len) {
                    Ok(details) => details,
                    Err(err) => return Err((self, err, mapped)),
                };
                if let Err(err) = validate_dma_mapping_layout(&mapped.layout()) {
                    return Err((self, err, mapped));
                }
                details.dma = Some(VirtDma {
                    mapped_start: self.offset,
                    mapped_len: self.len,
                    mapping: Some(mapped),
                });
            }
            IoBufferSource::Backing { backing, lease } => {
                let result = backing.allocate_dma_record(self.offset, self.len, mapped)
                    .and_then(|record| match backing.replace_dma_record(lease, Some(&record)) {
                        Ok(()) => Ok(record.into_lease()),
                        Err(err) => Err((err, record.recover_mapping())),
                    });
                if let Err((err, mapped)) = result {
                    return Err((self, err, mapped));
                }
            }
        }
        Ok(self)
    }

    pub fn remove_dma_mapping(mut self) -> Result<Self, (Self, IoBufferError)> {
        let result = match &mut self.source {
            IoBufferSource::Factory { anchor, mapping } => {
                let result = match *mapping {
                    FactoryDmaMapping::Inherited if !anchor.is_dma_mapped() => {
                        return Err((self, IoBufferError::DmaMappingNotFound));
                    }
                    FactoryDmaMapping::Unmapped => {
                        return Err((self, IoBufferError::DmaMappingNotFound));
                    }
                    FactoryDmaMapping::Owned { backing, record } => backing.release_dma_record(record),
                    FactoryDmaMapping::Inherited => Ok(()),
                };
                *mapping = FactoryDmaMapping::Unmapped;
                result
            }
            IoBufferSource::Virt(virt) => {
                let Some(mut dma) = virt.details.as_mut().and_then(|details| details.dma.take()) else {
                    return Err((self, IoBufferError::DmaMappingNotFound));
                };
                dma.mapping.take().unwrap().unmap().map_err(|_| IoBufferError::DmaCleanupRetained)
            }
            IoBufferSource::Backing { backing, lease } => {
                backing.replace_dma_record(lease, None)
            }
        };
        match result {
            Ok(()) => Ok(self),
            Err(err) => Err((self, err)),
        }
    }

    fn dma_mapping_snapshot(
        &self,
    ) -> Result<Option<(usize, usize, IoBufferDmaMappingLayout, DmaDeviceHandle)>, IoBufferError> {
        if let Some(backing) = self.backing() {
            backing.ensure_available()?;
        }
        match &self.source {
            IoBufferSource::Backing { backing, lease } => backing.dma_record_snapshot_for_lease(lease),
            IoBufferSource::Factory { anchor, mapping } => match mapping {
                FactoryDmaMapping::Inherited => anchor.dma_mapping_snapshot(),
                FactoryDmaMapping::Unmapped => Ok(None),
                FactoryDmaMapping::Owned { backing, record } => {
                    backing.dma_record_snapshot(*record).map(Some)
                }
            },
            IoBufferSource::Virt(virt) => Ok(virt
                .details
                .as_ref()
                .and_then(|details| details.dma.as_ref())
                .map(|dma| {
                    let mapping = dma.mapping.as_ref().unwrap();
                    (dma.mapped_start, dma.mapped_len, mapping.layout(),
                        DmaDeviceHandle(Arc::as_ptr(&mapping.mapped_by) as u64))
                })),
        }
    }

    pub fn is_dma_mapped(&self) -> bool {
        self.dma_mapping_snapshot()
            .is_ok_and(|mapping| mapping.is_some())
    }

    pub fn mapped_device(&self) -> Option<DmaDeviceHandle> {
        self.dma_mapping_snapshot().ok().flatten().map(|mapping| mapping.3)
    }

    pub fn dma_segments(&self) -> IoBufferDmaSegmentIter<'_> {
        if let Some(backing) = self.backing() {
            let Ok(Some((mapped_start, mapped_len, layout, _))) = self.dma_mapping_snapshot() else {
                return IoBufferDmaSegmentIter::empty();
            };
            return IoBufferDmaSegmentIter::new(
                layout,
                mapped_start,
                mapped_len,
                self.offset,
                self.len,
                &backing.extents,
                &backing.frames,
            );
        }
        match &self.source {
            IoBufferSource::Backing { .. } | IoBufferSource::Factory { .. } => unreachable!(),
            IoBufferSource::Virt(virt) => {
                let Some(details) = &virt.details else {
                    return IoBufferDmaSegmentIter::empty();
                };
                let phys = &details.phys;
                match &details.dma {
                    Some(dma) => IoBufferDmaSegmentIter::new(
                        dma.mapping.as_ref().unwrap().layout(),
                        dma.mapped_start,
                        dma.mapped_len,
                        self.offset,
                        self.len,
                        &phys.extents,
                        &phys.frames,
                    ),
                    None => IoBufferDmaSegmentIter::empty(),
                }
            }
        }
    }
}

impl<'backing, 'data, Access: IoBufferAccess> Drop for IoBuffer<'backing, 'data, Access> {
    fn drop(&mut self) {
        match &mut self.source {
            IoBufferSource::Virt(virt) => {
                if let Some(details) = virt.details.take() {
                    cold_path();
                    drop(details);
                }
            }
            IoBufferSource::Backing { backing: LeaseBacking::Borrowed(backing), lease } => {
                IoBufferBacking::release_lease(*backing, lease, self.offset);
            }
            IoBufferSource::Backing { backing: LeaseBacking::Owned(backing), lease } => {
                unsafe { backing.release(lease, self.offset) };
            }
            IoBufferSource::Factory { mapping: FactoryDmaMapping::Owned { backing, record }, .. } => {
                let _ = backing.release_dma_record(*record);
            }
            IoBufferSource::Factory { .. } => {}
        }
    }
}

impl<'backing, 'data, Access: IoBufferAccess> Debug for IoBuffer<'backing, 'data, Access> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let (source, phys_described) = match &self.source {
            IoBufferSource::Backing { .. } => ("Backing", true),
            IoBufferSource::Factory { .. } => ("Factory", true),
            IoBufferSource::Virt(virt) => ("Virt", virt.details.is_some()),
        };
        f.debug_struct("IoBuffer")
            .field("source", &source)
            .field("access", &type_name::<Access>())
            .field("offset", &self.offset())
            .field("len", &self.len())
            .field("phys_described", &phys_described)
            .field("dma_mapped", &self.is_dma_mapped())
            .finish()
    }
}

fn visit_frame_chunks(
    frames: &[PhysicalFrameExtent],
    buffer_offset: usize,
    len: usize,
    mut visit: impl FnMut(u64, usize, usize),
) -> bool {
    let mut done = 0usize;
    let mut remaining = len;
    let mut current_offset = buffer_offset;

    for frame in frames {
        if remaining == 0 {
            break;
        }

        let frame_len = frame.byte_len as usize;
        if current_offset >= frame_len {
            current_offset -= frame_len;
            continue;
        }

        let n = min(frame_len - current_offset, remaining);
        visit(
            frame.cpu_address().as_u64() + current_offset as u64,
            done,
            n,
        );
        done += n;
        remaining -= n;
        current_offset = 0;
    }

    remaining == 0
}
