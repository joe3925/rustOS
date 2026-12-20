extern crate alloc;

use core::arch::asm;
use core::marker::PhantomData;
use core::ptr::NonNull;

use aarch64_cpu::asm::barrier::{ISH, ISHST, SY, dsb, isb};
use aarch64_cpu::registers::{MAIR_EL1, TCR_EL1, TCR2_EL1, TTBR1_EL1};
use aarch64_vmsa::address::{ArmTranslationGranule, GranuleKind, Level, TranslationGranule};
use aarch64_vmsa::arch::VmsaFeatures;
use aarch64_vmsa::attrs::{
    AllocationHints, CachePolicy, Cacheability, DataRights, DeviceMemoryType, DirtyBitManagement,
    DirtyControl, MemoryAttributes, MemoryTransience, SemanticLeafAttrs, SemanticTableAttrs,
    SemanticVmsa64Stage1LeafControls, SemanticVmsa64Stage1TableControls, Shareability,
    SoftwareMetadata, Stage1MemoryConfig, Stage1PermissionConfig, Stage1Permissions,
    TwoPrivilegeTableRestrictions,
};
use aarch64_vmsa::config::format::{NativeEndian, Vmsa64 as GenericVmsa64, Vmsa64Lpa2, Vmsa128};
use aarch64_vmsa::config::regime::NonSecureEl1Stage1;
use aarch64_vmsa::descriptor::{DescriptorFormat, HasLayout, SupportsLiveDescriptorIo};
use aarch64_vmsa::mapper::{Mapper, MapperInvalidation, Offline};
use aarch64_vmsa::table::{
    RootTable, RootTableGeometry, TableAccess, TableAccessLocation, TableAccessMut, TableAddr,
    TableAllocLayout, TableFrameProvider, TableGeometry, TableReclaim, TableShape,
    TranslationTable, TranslationTableMut,
};
use aarch64_vmsa::translation::{Stage1, WalkOutputAddr, from_canonical};
use tock_registers::interfaces::{Readable, Writeable};
use uefi::boot::{self, AllocateType};
use uefi::mem::memory_map::MemoryType;

use crate::SegmentPerms;

pub type Vmsa64 = GenericVmsa64<NativeEndian>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapperError {
    NullTable,
    NoMemory,
    InvalidGeometry,
    InvalidInputAddress,
    UnsupportedPhysicalAddressWidth(u8),
    UnsupportedDescriptorFormat,
}

#[derive(Clone, Copy)]
pub enum MappingKind {
    Normal,
    WriteCombining,
    Device,
}

pub struct IdentityTableAccess<F: DescriptorFormat, G: TranslationGranule>(PhantomData<(F, G)>);

pub struct OffsetTableAccess {
    offset: u64,
    len: u64,
}

impl OffsetTableAccess {
    pub const fn new(offset: u64, len: u64) -> Self {
        Self { offset, len }
    }

    fn pointer<F: DescriptorFormat, G: TranslationGranule>(
        &self,
        location: TableAccessLocation<'_, F, G>,
    ) -> Result<NonNull<F::Raw>, MapperError> {
        let bytes = location
            .shape()
            .alloc_layout()
            .map_err(|_| MapperError::InvalidGeometry)?
            .bytes();
        let end = location
            .addr()
            .raw()
            .checked_add(bytes)
            .ok_or(MapperError::InvalidGeometry)?;
        if end > self.len {
            return Err(MapperError::InvalidGeometry);
        }
        let address = self
            .offset
            .checked_add(location.addr().raw())
            .ok_or(MapperError::InvalidGeometry)?;
        NonNull::new(address as *mut F::Raw).ok_or(MapperError::NullTable)
    }
}

unsafe impl<F: DescriptorFormat, G: TranslationGranule> TableAccess<F, G> for OffsetTableAccess {
    type Error = MapperError;

    fn table_at<'a>(
        &'a self,
        location: TableAccessLocation<'a, F, G>,
    ) -> Result<TranslationTable<'a, F, G>, Self::Error> {
        let pointer = self.pointer(location)?;
        Ok(unsafe { TranslationTable::from_raw_parts(pointer, location.shape()) })
    }
}

unsafe impl<F: DescriptorFormat, G: TranslationGranule> TableAccessMut<F, G> for OffsetTableAccess {
    fn table_at_mut<'a>(
        &'a mut self,
        location: TableAccessLocation<'a, F, G>,
    ) -> Result<TranslationTableMut<'a, F, G>, Self::Error> {
        let pointer = self.pointer(location)?;
        Ok(unsafe { TranslationTableMut::from_raw_parts(pointer, location.shape()) })
    }
}

impl<F: DescriptorFormat, G: TranslationGranule> IdentityTableAccess<F, G> {
    pub const fn new() -> Self {
        Self(PhantomData)
    }
}

unsafe impl<F: DescriptorFormat, G: TranslationGranule> TableAccess<F, G>
    for IdentityTableAccess<F, G>
{
    type Error = MapperError;

    fn table_at<'a>(
        &'a self,
        location: TableAccessLocation<'a, F, G>,
    ) -> Result<TranslationTable<'a, F, G>, Self::Error> {
        let ptr =
            NonNull::new(location.addr().raw() as *mut F::Raw).ok_or(MapperError::NullTable)?;
        Ok(unsafe { TranslationTable::from_raw_parts(ptr, location.shape()) })
    }
}

unsafe impl<F: DescriptorFormat, G: TranslationGranule> TableAccessMut<F, G>
    for IdentityTableAccess<F, G>
{
    fn table_at_mut<'a>(
        &'a mut self,
        location: TableAccessLocation<'a, F, G>,
    ) -> Result<TranslationTableMut<'a, F, G>, Self::Error> {
        let ptr =
            NonNull::new(location.addr().raw() as *mut F::Raw).ok_or(MapperError::NullTable)?;
        Ok(unsafe { TranslationTableMut::from_raw_parts(ptr, location.shape()) })
    }
}

pub struct UefiTablePool<G: TranslationGranule> {
    _granule: PhantomData<G>,
}

pub struct UnavailableTableProvider;

unsafe impl<G: TranslationGranule> TableFrameProvider<G> for UnavailableTableProvider {
    type Error = MapperError;

    fn allocate_zeroed_table(
        &mut self,
        _layout: TableAllocLayout,
    ) -> Result<TableAddr<G>, Self::Error> {
        Err(MapperError::NoMemory)
    }

    fn reclaim_table(&mut self, _reclaim: TableReclaim<G>) -> Result<(), Self::Error> {
        Err(MapperError::NoMemory)
    }
}

impl<G: TranslationGranule> UefiTablePool<G> {
    pub const fn new() -> Self {
        Self {
            _granule: PhantomData,
        }
    }
}

unsafe impl<G: TranslationGranule> TableFrameProvider<G> for UefiTablePool<G> {
    type Error = MapperError;

    fn allocate_zeroed_table(
        &mut self,
        layout: TableAllocLayout,
    ) -> Result<TableAddr<G>, Self::Error> {
        let allocation_bytes = (layout.bytes() as usize)
            .checked_add(layout.align() as usize - 1)
            .ok_or(MapperError::NoMemory)?;
        let pages = allocation_bytes.div_ceil(boot::PAGE_SIZE);
        let allocation =
            boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, pages)
                .map_err(|_| MapperError::NoMemory)?;
        let allocation_base = allocation.as_ptr() as u64;
        let base = allocation_base
            .checked_add(layout.align() - 1)
            .ok_or(MapperError::NoMemory)?
            & !(layout.align() - 1);
        unsafe {
            core::ptr::write_bytes(base as *mut u8, 0, layout.bytes() as usize);
        }
        TableAddr::new(base).map_err(|_| MapperError::InvalidGeometry)
    }

    fn reclaim_table(&mut self, _reclaim: TableReclaim<G>) -> Result<(), Self::Error> {
        Ok(())
    }
}

pub struct MappingPrimitive<F, G, A, P, M>
where
    F: DescriptorFormat + HasLayout<Stage1, G>,
    G: TranslationGranule,
{
    inner: Mapper<F, NonSecureEl1Stage1, G, A, P, M>,
}

impl<F, G, A, P, M> core::ops::Deref for MappingPrimitive<F, G, A, P, M>
where
    F: DescriptorFormat + HasLayout<Stage1, G>,
    G: TranslationGranule,
{
    type Target = Mapper<F, NonSecureEl1Stage1, G, A, P, M>;
    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<F, G, A, P, M> core::ops::DerefMut for MappingPrimitive<F, G, A, P, M>
where
    F: DescriptorFormat + HasLayout<Stage1, G>,
    G: TranslationGranule,
{
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.inner
    }
}

impl<F, G, A, P> MappingPrimitive<F, G, A, P, Offline>
where
    F: DescriptorFormat
        + HasLayout<<NonSecureEl1Stage1 as aarch64_vmsa::regime::TranslationRegime>::Stage, G>,
    G: TranslationGranule,
    A: TableAccessMut<F, G>,
    P: TableFrameProvider<G>,
{
    pub fn create_offline(
        root: RootTable<F, NonSecureEl1Stage1, G>,
        access: A,
        frames: P,
    ) -> Result<Self, aarch64_vmsa::mapper::MapperError<A::Error, P::Error>> {
        Mapper::new_offline(root, access, frames).map(|inner| Self { inner })
    }

    pub fn into_parts(self) -> (RootTable<F, NonSecureEl1Stage1, G>, A, P) {
        self.inner.into_parts()
    }
}

pub struct BootPlanner<F, G, C = BootConfig>
where
    F: DescriptorFormat + HasLayout<Stage1, G>,
    G: ArmTranslationGranule,
{
    mapper: MappingPrimitive<F, G, IdentityTableAccess<F, G>, UefiTablePool<G>, Offline>,
    config: C,
}

mod install_format_private {
    pub trait Sealed {}
}

pub trait InstallableDescriptorFormat: DescriptorFormat + install_format_private::Sealed {
    const USES_D128: bool;
    fn configure_tcr(tcr: &mut u64);
}

impl install_format_private::Sealed for Vmsa64 {}
impl InstallableDescriptorFormat for Vmsa64 {
    const USES_D128: bool = false;
    fn configure_tcr(tcr: &mut u64) {
        *tcr &= !(1 << 59);
    }
}

impl install_format_private::Sealed for Vmsa64Lpa2 {}
impl InstallableDescriptorFormat for Vmsa64Lpa2 {
    const USES_D128: bool = false;
    fn configure_tcr(tcr: &mut u64) {
        *tcr |= 1 << 59;
    }
}

impl install_format_private::Sealed for Vmsa128 {}
impl InstallableDescriptorFormat for Vmsa128 {
    const USES_D128: bool = true;
    fn configure_tcr(tcr: &mut u64) {
        *tcr &= !(1 << 59);
    }
}

impl<F, G, C> BootPlanner<F, G, C>
where
    F: DescriptorFormat
        + HasLayout<<NonSecureEl1Stage1 as aarch64_vmsa::regime::TranslationRegime>::Stage, G>,
    G: TranslationGranule,
{
    pub fn new(config: C, input_addr_bits: u8, output_addr_bits: u8) -> Result<Self, MapperError> {
        let mut pool = UefiTablePool::<G>::new();
        let level = TableGeometry::<F, G>::root_level_for_addr_bits(input_addr_bits);
        let shape = TableShape::<F, G>::new(level, 1).map_err(|_| MapperError::InvalidGeometry)?;
        let addr = pool.allocate_zeroed_table(
            shape
                .alloc_layout()
                .map_err(|_| MapperError::InvalidGeometry)?,
        )?;
        let geometry = RootTableGeometry::<F, G>::new(addr, input_addr_bits, output_addr_bits)
            .map_err(|_| MapperError::InvalidGeometry)?;
        let root = RootTable::from_geometry(geometry);
        let mapper = MappingPrimitive::create_offline(root, IdentityTableAccess::new(), pool)
            .map_err(|_| MapperError::InvalidGeometry)?;
        Ok(Self { mapper, config })
    }

    pub const fn root(&self) -> RootTable<F, NonSecureEl1Stage1, G> {
        self.mapper.inner.root()
    }

    pub fn mapping_parts_mut(
        &mut self,
    ) -> (
        &mut MappingPrimitive<F, G, IdentityTableAccess<F, G>, UefiTablePool<G>, Offline>,
        &C,
    ) {
        (&mut self.mapper, &self.config)
    }

    pub unsafe fn install<A, P, I>(
        self,
        new_access: A,
        new_frames: P,
        invalidation: I,
    ) -> Result<(), MapperError>
    where
        F: SupportsLiveDescriptorIo + InstallableDescriptorFormat,
        A: TableAccessMut<F, G>,
        P: TableFrameProvider<G>,
        I: MapperInvalidation<F, NonSecureEl1Stage1, G>,
        C: BootTranslationConfig,
    {
        let features = VmsaFeatures::current();
        if !features.verify(F::REQUIRED_FEATURES) {
            return Err(MapperError::UnsupportedDescriptorFormat);
        }
        let (root, _, frames) = self.mapper.into_parts();
        core::mem::forget(frames);
        let ips = match root.output_addr_bits() {
            32 => 0,
            36 => 1,
            40 => 2,
            42 => 3,
            44 => 4,
            48 => 5,
            52 => 6,
            bits => return Err(MapperError::UnsupportedPhysicalAddressWidth(bits)),
        };
        let tg1 = match G::KIND {
            GranuleKind::Size4KiB => 2,
            GranuleKind::Size16KiB => 1,
            GranuleKind::Size64KiB => 3,
        };
        let mut tcr = TCR_EL1.get();
        const TTBR1_MASK: u64 = (0x7 << 32)
            | (1 << 38)
            | (1 << 42)
            | (1 << 51)
            | (1 << 54)
            | (1 << 56)
            | (1 << 57)
            | (0x3 << 30)
            | (0x3 << 28)
            | (0x3 << 26)
            | (0x3 << 24)
            | (1 << 23)
            | (0x3f << 16);
        tcr = (tcr & !TTBR1_MASK)
            | ((ips as u64) << 32)
            | ((tg1 as u64) << 30)
            | ((self.config.table_walk_shareability() as u64) << 28)
            | ((self.config.table_walk_outer_cacheability() as u64) << 26)
            | ((self.config.table_walk_inner_cacheability() as u64) << 24)
            | (1 << 22)
            | ((64u64 - root.addr_bits() as u64) << 16);
        F::configure_tcr(&mut tcr);
        let tcr2 = F::USES_D128.then(|| TCR2_EL1.get() | (1 << 5));
        dsb(ISHST);
        unsafe {
            asm!("tlbi vmalle1", options(nostack, preserves_flags));
        }
        dsb(ISH);
        isb(SY);
        MAIR_EL1.set(self.config.mair());
        if let Some(tcr2) = tcr2 {
            TCR2_EL1.set(tcr2);
        }
        TCR_EL1.set(tcr);
        TTBR1_EL1.set(root.addr().raw() | (1 << 48));
        isb(SY);
        core::mem::forget(new_access);
        core::mem::forget(new_frames);
        core::mem::forget(invalidation);
        Ok(())
    }
}

pub struct BootMapperInvalidation;
unsafe impl<G: TranslationGranule> MapperInvalidation<Vmsa64, NonSecureEl1Stage1, G>
    for BootMapperInvalidation
{
    fn leaf_inserted(&mut self, _: TableAccessLocation<Vmsa64, G>, _: usize, _: u64, _: u64) {}
    fn leaf_removed(&mut self, _: TableAccessLocation<Vmsa64, G>, _: usize, _: u64) {}
    fn table_descriptor_inserted(
        &mut self,
        _: TableAccessLocation<Vmsa64, G>,
        _: usize,
        _: u64,
        _: u64,
    ) {
    }
    fn table_descriptor_removed(&mut self, _: TableAccessLocation<Vmsa64, G>, _: usize, _: u64) {}
    fn before_table_frame_reclaim(&mut self, _: TableAddr<G>, _: TableAllocLayout) {}
    fn synchronize(&mut self) {
        dsb(ISHST);
        unsafe {
            asm!("tlbi vmalle1", options(nostack, preserves_flags));
        }
        dsb(ISH);
        isb(SY);
    }
}

pub trait BootTranslationConfig: Stage1MemoryConfig {
    fn table_walk_shareability(&self) -> u8;
    fn table_walk_outer_cacheability(&self) -> u8;
    fn table_walk_inner_cacheability(&self) -> u8;
}

pub struct BootConfig {
    pub mair: u64,
    pub table_walk_shareability: u8,
    pub table_walk_outer_cacheability: u8,
    pub table_walk_inner_cacheability: u8,
}
impl Default for BootConfig {
    fn default() -> Self {
        Self {
            mair: MAIR_EL1.get(),
            table_walk_shareability: 0b11,
            table_walk_outer_cacheability: 0b01,
            table_walk_inner_cacheability: 0b01,
        }
    }
}
impl Stage1MemoryConfig for BootConfig {
    fn mair(&self) -> u64 {
        self.mair
    }
}
impl Stage1PermissionConfig for BootConfig {}
impl BootTranslationConfig for BootConfig {
    fn table_walk_shareability(&self) -> u8 {
        self.table_walk_shareability & 0b11
    }
    fn table_walk_outer_cacheability(&self) -> u8 {
        self.table_walk_outer_cacheability & 0b11
    }
    fn table_walk_inner_cacheability(&self) -> u8 {
        self.table_walk_inner_cacheability & 0b11
    }
}

impl<G, A, P> MappingPrimitive<Vmsa64, G, A, P, Offline>
where
    G: TranslationGranule,
    A: TableAccessMut<Vmsa64, G>,
    P: TableFrameProvider<G>,
    Vmsa64: HasLayout<<NonSecureEl1Stage1 as aarch64_vmsa::regime::TranslationRegime>::Stage, G>,
{
    pub fn map_kernel_range<C>(
        &mut self,
        config: &C,
        virt_start: u64,
        phys_start: u64,
        byte_len: u64,
        perms: SegmentPerms,
        kind: MappingKind,
    ) -> Result<(), MapperError>
    where
        C: Stage1MemoryConfig + Stage1PermissionConfig,
        A::Error: core::fmt::Debug,
        P::Error: core::fmt::Debug,
    {
        assert_eq!(virt_start % G::SIZE, 0);
        assert_eq!(phys_start % G::SIZE, 0);
        assert_eq!(byte_len % G::SIZE, 0);
        let wb = Cacheability::Cacheable {
            policy: CachePolicy::WriteBack,
            transience: MemoryTransience::NonTransient,
            allocation: AllocationHints::ReadWriteAllocate,
        };
        let leaf = SemanticLeafAttrs::<Vmsa64, NonSecureEl1Stage1> {
            memory: match kind {
                MappingKind::Normal => MemoryAttributes::Normal {
                    inner: wb,
                    outer: wb,
                },
                MappingKind::WriteCombining => MemoryAttributes::Normal {
                    inner: Cacheability::NonCacheable,
                    outer: Cacheability::NonCacheable,
                },
                MappingKind::Device => {
                    MemoryAttributes::Device(DeviceMemoryType::NonGatheringNonReorderingNoEarlyAck)
                }
            },
            permissions: Stage1Permissions::new(
                if perms.write {
                    DataRights::ReadWrite
                } else {
                    DataRights::Read
                },
                DataRights::None,
                perms.execute,
                false,
                false,
                false,
            ),
            pas: (),
            controls: SemanticVmsa64Stage1LeafControls {
                shareability: match kind {
                    MappingKind::Normal | MappingKind::WriteCombining => {
                        Shareability::InnerShareable
                    }
                    MappingKind::Device => Shareability::OuterShareable,
                },
                access_flag: true,
                global: true,
                dirty: DirtyControl::Direct(DirtyBitManagement::SoftwareManaged),
                contiguous: false,
                guarded: false,
                software: SoftwareMetadata::new(0),
            },
        };
        let table = SemanticTableAttrs::<Vmsa64, NonSecureEl1Stage1> {
            restrictions: TwoPrivilegeTableRestrictions {
                privileged_data_limit: DataRights::ReadWrite,
                unprivileged_data_limit: DataRights::ReadWrite,
                privileged_execute_limit: true,
                unprivileged_execute_limit: false,
            },
            pas: (),
            controls: SemanticVmsa64Stage1TableControls {
                access_flag: true,
                software: SoftwareMetadata::new(0),
            },
        };
        let mut off = 0;
        while off < byte_len {
            let input = from_canonical(virt_start + off, self.inner.root().addr_bits())
                .map_err(|_| MapperError::InvalidInputAddress)?;
            self.inner
                .map_semantic_leaf(
                    config,
                    input,
                    WalkOutputAddr::new(phys_start + off),
                    F_L3,
                    leaf,
                    table,
                )
                .map_err(|error| {
                    uefi::println!("AArch64 mapping error: {error:?}");
                    MapperError::InvalidGeometry
                })?;
            off += G::SIZE;
        }
        Ok(())
    }
}

const F_L3: Level = Level::L3;
