use super::amd::AmdViBackend;
use super::domain::{IommuDomain, IommuError};
use super::intel::IntelVtdBackend;
use super::page_table;
use super::page_table::{X86IommuPageTableFormat, init_table_arena};
use crate::drivers::ACPI::ACPIImpl;
use crate::memory::device_mmu::firmware::{Record, RecordHeader, Records};
use crate::memory::device_mmu::{
    DeviceMmuAttachment, DeviceMmuBackend, DeviceMmuBackendInfo, DeviceMmuCapabilities,
    DeviceMmuDeviceIdentity, DeviceMmuDiscoveryError, DeviceMmuDiscoveryResult, DeviceMmuDomain,
    DeviceMmuDomainInfo, DeviceMmuError, DeviceMmuMapPermissions, DeviceMmuResult,
};
use crate::memory::paging::map::{
    allocate_auto_contiguous_kernel_mapping, allocate_auto_kernel_mapping, kernel_virt_to_phys,
};
use acpi::sdt::{SdtHeader, Signature};
use acpi::{AcpiTable, AcpiTables, Handler, PhysicalMapping};
use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::size_of;
use core::ptr::{read_unaligned, write_bytes};
use core::slice::from_raw_parts;
use kernel_types::dma::{
    DMA_IOMMU_VENDOR_AMD_IVRS, DMA_IOMMU_VENDOR_INTEL_DMAR, DeviceMmuPlatformDeviceIdentity,
    DmaPciDeviceIdentity,
};
use kernel_types::memory::KernelMapping;
use raw_cpuid::CpuId;
use spin::Mutex;
use x86_64::structures::paging::PageTableFlags;
use x86_64::{PhysAddr, VirtAddr};

pub use super::domain::X86_IOVA_START;

const PAGE_SIZE: usize = 4096;
const X86_IOMMU_PAGE_SIZES: &[u64] = &[PAGE_SIZE as u64];
const X86_IOMMU_SUPERPAGE_SIZES: &[u64] = &[2 * 1024 * 1024, 1024 * 1024 * 1024];

fn x86_iommu_capabilities() -> DeviceMmuCapabilities {
    DeviceMmuCapabilities {
        supported_page_sizes: X86_IOMMU_PAGE_SIZES,
        supported_superpage_sizes: X86_IOMMU_SUPERPAGE_SIZES,
        input_address_bits: 48,
        output_address_bits: 48,
        page_table_alignment: PAGE_SIZE as u64,
        invalidation_granularity: PAGE_SIZE as u64,
        segment_boundary: 0,
        device_page_sizes_match_cpu_page_sizes: true,
        supports_range_invalidation: false,
        supports_domain_invalidation: true,
        reserved: 0,
    }
}

pub(crate) fn alloc_zeroed_pages(num_pages: usize) -> Result<KernelMapping, IommuError> {
    let size = (num_pages * PAGE_SIZE) as u64;
    let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
    let mapping =
        allocate_auto_kernel_mapping(size, flags.into()).map_err(|_| IommuError::NoBackingFrame)?;

    unsafe {
        write_bytes(mapping.address().as_mut_ptr::<u8>(), 0, size as usize);
    }

    Ok(mapping)
}

pub(crate) fn alloc_zeroed_pages_contiguous(
    num_pages: usize,
) -> Result<(PhysAddr, KernelMapping), IommuError> {
    let size = (num_pages * PAGE_SIZE) as u64;
    let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE;
    let mapping = allocate_auto_contiguous_kernel_mapping(size, flags.into())
        .map_err(|_| IommuError::NoBackingFrame)?;

    unsafe {
        write_bytes(mapping.address().as_mut_ptr::<u8>(), 0, size as usize);
    }

    let (_, phys) = kernel_virt_to_phys(mapping.address()).ok_or(IommuError::NoBackingFrame)?;
    Ok((phys.into(), mapping))
}

pub enum X86DeviceMmu {
    Intel {
        backend: IntelVtdBackend,
        domains: Mutex<X86DomainTable>,
    },
    Amd {
        backend: AmdViBackend,
        domains: Mutex<X86DomainTable>,
    },
}

struct X86DomainTable {
    next_domain_handle: u64,
    domains: BTreeMap<u64, Arc<IommuDomain>>,
}

impl X86DomainTable {
    fn new() -> Self {
        Self {
            next_domain_handle: 1,
            domains: BTreeMap::new(),
        }
    }

    fn insert(&mut self, domain: IommuDomain) -> (u64, Arc<IommuDomain>) {
        let handle = self.next_domain_handle;
        self.next_domain_handle = self.next_domain_handle.wrapping_add(1).max(1);

        let domain = Arc::new(domain);
        self.domains.insert(handle, domain.clone());

        (handle, domain)
    }

    fn get(&self, domain: &DeviceMmuDomain) -> DeviceMmuResult<Arc<IommuDomain>> {
        self.domains
            .get(&domain.domain_id())
            .cloned()
            .ok_or(DeviceMmuError::InvalidDomain)
    }

    fn remove(&mut self, domain: &DeviceMmuDomain) -> Option<Arc<IommuDomain>> {
        self.domains.remove(&domain.domain_id())
    }
}

impl X86DeviceMmu {
    pub fn try_init_from_acpi(
        tables: &AcpiTables<ACPIImpl>,
    ) -> DeviceMmuDiscoveryResult<Option<Self>> {
        let Some(info) = try_discover_x86_iommu_from_acpi(tables)? else {
            return Ok(None);
        };
        Self::init_from_info(info).map(Some).map_err(Into::into)
    }

    pub fn init_from_info(info: X86PlatformIommuInfo) -> DeviceMmuResult<Self> {
        init_table_arena()?;

        match info {
            X86PlatformIommuInfo::Intel(info) => {
                let backend = IntelVtdBackend::init(&info)?;
                Ok(Self::Intel {
                    backend,
                    domains: Mutex::new(X86DomainTable::new()),
                })
            }
            X86PlatformIommuInfo::Amd(info) => {
                let backend = AmdViBackend::init(&info)?;
                Ok(Self::Amd {
                    backend,
                    domains: Mutex::new(X86DomainTable::new()),
                })
            }
        }
    }

    fn create_pci_domain(
        &self,
        identity: DmaPciDeviceIdentity,
    ) -> DeviceMmuResult<DeviceMmuDomainInfo> {
        let (raw, domains) = match self {
            Self::Intel { backend, domains } => (backend.create_domain(identity)?, domains),
            Self::Amd { backend, domains } => (backend.create_domain(identity)?, domains),
        };
        let (handle, raw) = domains.lock().insert(raw);
        Ok(domain_info_from_raw(handle, &raw))
    }

    fn create_platform_domain(
        &self,
        identity: DeviceMmuPlatformDeviceIdentity,
    ) -> DeviceMmuResult<DeviceMmuDomainInfo> {
        validate_platform_translation_ids(identity)?;

        let (raw, domains) = match self {
            Self::Intel { backend, domains } => {
                (backend.create_platform_domain(identity)?, domains)
            }
            Self::Amd { backend, domains } => (backend.create_platform_domain(identity)?, domains),
        };
        let (handle, raw) = domains.lock().insert(raw);
        Ok(domain_info_from_raw(handle, &raw))
    }

    fn raw_domain(&self, domain: &DeviceMmuDomain) -> DeviceMmuResult<Arc<IommuDomain>> {
        match self {
            Self::Intel { domains, .. } | Self::Amd { domains, .. } => domains.lock().get(domain),
        }
    }

    fn remove_raw_domain(&self, domain: &DeviceMmuDomain) -> Option<Arc<IommuDomain>> {
        match self {
            Self::Intel { domains, .. } | Self::Amd { domains, .. } => {
                domains.lock().remove(domain)
            }
        }
    }

    fn map_pfns(
        &self,
        raw: &IommuDomain,
        iova: u64,
        phys: u64,
        len: u64,
        permissions: DeviceMmuMapPermissions,
    ) -> DeviceMmuResult<()> {
        if (iova & ((PAGE_SIZE as u64) - 1)) != 0
            || (phys & ((PAGE_SIZE as u64) - 1)) != 0
            || (len & ((PAGE_SIZE as u64) - 1)) != 0
        {
            return Err(DeviceMmuError::InvalidRange);
        }

        let format = match self {
            Self::Intel { .. } => X86IommuPageTableFormat::Intel {
                levels: raw.page_table_levels,
            },
            Self::Amd { .. } => X86IommuPageTableFormat::Amd,
        };

        page_table::map_range(raw.root_phys, iova, phys, len, permissions, format)
    }
}

impl DeviceMmuBackend for X86DeviceMmu {
    fn service_faults(&self) {
        match self {
            Self::Intel { backend, .. } => backend.service_faults(),
            Self::Amd { backend, .. } => backend.service_faults(),
        }
    }

    fn info(&self) -> DeviceMmuBackendInfo {
        match self {
            Self::Intel { .. } => DeviceMmuBackendInfo {
                public_vendor_code: DMA_IOMMU_VENDOR_INTEL_DMAR,
                name: "x86 Intel VT-d",
                capabilities: x86_iommu_capabilities(),
            },
            Self::Amd { .. } => DeviceMmuBackendInfo {
                public_vendor_code: DMA_IOMMU_VENDOR_AMD_IVRS,
                name: "x86 AMD-Vi",
                capabilities: x86_iommu_capabilities(),
            },
        }
    }

    fn create_domain(
        &self,
        identity: DeviceMmuDeviceIdentity,
    ) -> DeviceMmuResult<DeviceMmuDomainInfo> {
        match identity {
            DeviceMmuDeviceIdentity::Pci(identity) => self.create_pci_domain(identity),
            DeviceMmuDeviceIdentity::Platform(identity) => self.create_platform_domain(identity),
        }
    }

    fn destroy_domain(&self, domain: &DeviceMmuDomain) -> DeviceMmuResult<()> {
        let raw = self.raw_domain(domain)?;
        match self {
            Self::Intel { backend, .. } => backend.detach(&raw)?,
            Self::Amd { backend, .. } => backend.detach(&raw)?,
        }
        self.remove_raw_domain(domain);
        Ok(())
    }

    fn attach_device(
        &self,
        domain: &DeviceMmuDomain,
        identity: DeviceMmuDeviceIdentity,
    ) -> DeviceMmuResult<DeviceMmuAttachment> {
        let raw = self.raw_domain(domain)?;

        match identity {
            DeviceMmuDeviceIdentity::Pci(pci) => {
                match self {
                    Self::Intel { backend, .. } => backend.attach(&raw)?,
                    Self::Amd { backend, .. } => backend.attach(&raw)?,
                }

                Ok(DeviceMmuAttachment {
                    attachment_id: pci.requester_id as u64,
                    domain_id: domain.domain_id(),
                    translation_unit_index: raw.remapper_index,
                    reserved: 0,
                })
            }
            DeviceMmuDeviceIdentity::Platform(platform) => {
                validate_platform_translation_ids(platform)?;

                match self {
                    Self::Intel { backend, .. } => backend.attach_platform(&raw, platform)?,
                    Self::Amd { backend, .. } => backend.attach_platform(&raw, platform)?,
                }

                Ok(DeviceMmuAttachment {
                    attachment_id: platform_attachment_id(platform),
                    domain_id: domain.domain_id(),
                    translation_unit_index: raw.remapper_index,
                    reserved: 0,
                })
            }
        }
    }

    fn detach_device(&self, domain: &DeviceMmuDomain, attachment: DeviceMmuAttachment) -> DeviceMmuResult<()> {
        if attachment.domain_id != domain.domain_id() { return Err(DeviceMmuError::InvalidDomain); }
        let raw = self.raw_domain(domain)?;
        match self {
            Self::Intel { backend, .. } => backend.detach(&raw),
            Self::Amd { backend, .. } => backend.detach(&raw),
        }
    }

    fn map_range(
        &self,
        domain: &DeviceMmuDomain,
        iova: u64,
        phys: u64,
        len: u64,
        permissions: DeviceMmuMapPermissions,
    ) -> DeviceMmuResult<()> {
        let raw = self.raw_domain(domain)?;
        self.map_pfns(&raw, iova, phys, len, permissions)
    }

    fn unmap_range(
        &self,
        domain: &DeviceMmuDomain,
        iova: u64,
        page_count: u32,
    ) -> DeviceMmuResult<()> {
        let raw = self.raw_domain(domain)?;

        match self {
            Self::Intel { backend, .. } => backend.unmap_pages(&raw, iova, page_count),
            Self::Amd { backend, .. } => backend.unmap_pages(&raw, iova, page_count),
        }
    }

    fn invalidate_range(
        &self,
        domain: &DeviceMmuDomain,
        iova: u64,
        len: u64,
    ) -> DeviceMmuResult<()> {
        let raw = self.raw_domain(domain)?;

        match self {
            Self::Intel { backend, .. } => backend.invalidate(&raw, iova, len)?,
            Self::Amd { backend, .. } => backend.invalidate(&raw, iova, len)?,
        }

        Ok(())
    }

    fn invalidate_domain(&self, domain: &DeviceMmuDomain) -> DeviceMmuResult<()> {
        let raw = self.raw_domain(domain)?;

        match self {
            Self::Intel { backend, .. } => backend.invalidate(&raw, 0, 0)?,
            Self::Amd { backend, .. } => backend.invalidate(&raw, 0, 0)?,
        }

        Ok(())
    }
}

fn domain_info_from_raw(handle: u64, raw: &IommuDomain) -> DeviceMmuDomainInfo {
    DeviceMmuDomainInfo {
        domain_id: handle,
        translation_unit_index: raw.remapper_index,
        iova_start: raw.iova_start,
        iova_end: raw.iova_end,
        capabilities: x86_iommu_capabilities(),
    }
}

fn validate_platform_translation_ids(
    identity: DeviceMmuPlatformDeviceIdentity,
) -> DeviceMmuResult<()> {
    if identity.iommu_id_count == 0 {
        return Err(DeviceMmuError::InvalidDevice);
    }

    let Some(last) = identity
        .iommu_id_base
        .checked_add(identity.iommu_id_count - 1)
    else {
        return Err(DeviceMmuError::InvalidDevice);
    };

    if last > u16::MAX as u32 {
        return Err(DeviceMmuError::InvalidDevice);
    }

    Ok(())
}

fn platform_attachment_id(identity: DeviceMmuPlatformDeviceIdentity) -> u64 {
    ((identity.iommu_id_base as u64) << 32) | identity.iommu_id_count as u64
}

#[derive(Debug)]
pub enum X86PlatformIommuInfo {
    Intel(IntelPlatformIommuInfo),
    Amd(AmdPlatformIommuInfo),
}

#[derive(Debug)]
pub struct IntelPlatformIommuInfo {
    pub host_address_width: u8,
    pub flags: u8,
    pub remapper_units: Vec<IntelRemapperUnit>,
    pub reserved_regions: Vec<IntelReservedRegion>,
}

#[derive(Debug)]
pub struct IntelRemapperUnit {
    pub segment: u16,
    pub register_base: u64,
    pub flags: u8,
    pub include_all: bool,
    pub proximity_domain: Option<u32>,
    pub device_scopes: Vec<IntelDeviceScope>,
    pub platform_routes: Vec<X86PlatformDeviceRoute>,
}

#[derive(Debug, Clone)]
pub struct IntelReservedRegion {
    pub segment: u16,
    pub base_address: u64,
    pub limit_address: u64,
    pub allow_all: bool,
    pub device_scopes: Vec<IntelDeviceScope>,
}

#[derive(Debug, Clone)]
pub struct IntelDeviceScope {
    pub scope_type: u8,
    pub enumeration_id: u8,
    pub start_bus: u8,
    pub path: Vec<IntelPciPath>,
}

#[derive(Debug, Clone, Copy)]
pub struct IntelPciPath {
    pub device: u8,
    pub function: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X86PlatformDeviceRoute {
    pub firmware_node: u64,
    pub translation_id_base: u32,
    pub translation_id_count: u32,
    pub flags: u32,
}

pub const X86_PLATFORM_ROUTE_FLAG_INTEL_DMAR_SCOPE: u32 = 1 << 0;
pub const X86_PLATFORM_ROUTE_FLAG_AMD_IVRS_SPECIAL: u32 = 1 << 1;
pub const X86_PLATFORM_ROUTE_FLAG_AMD_IVRS_ACPI_HID: u32 = 1 << 2;

pub fn x86_intel_dmar_firmware_node(
    scope_type: u8,
    enumeration_id: u8,
    start_bus: u8,
    requester_id: u16,
) -> u64 {
    (1u64 << 56)
        | ((scope_type as u64) << 48)
        | ((enumeration_id as u64) << 40)
        | ((start_bus as u64) << 32)
        | requester_id as u64
}

pub fn x86_amd_special_firmware_node(variety: u8, handle: u8) -> u64 {
    (2u64 << 56) | ((variety as u64) << 48) | ((handle as u64) << 40)
}

pub fn x86_amd_acpi_hid_firmware_node(
    hardware_id: u64,
    compatible_id: u64,
    uid_type: u8,
    uid_length: u8,
) -> u64 {
    let mut hash = fnv1a64_init();
    hash = fnv1a64_u8(hash, 3);
    hash = fnv1a64_u64(hash, hardware_id);
    hash = fnv1a64_u64(hash, compatible_id);
    hash = fnv1a64_u8(hash, uid_type);
    fnv1a64_u8(hash, uid_length)
}

#[derive(Debug)]
pub struct AmdPlatformIommuInfo {
    pub ivinfo_raw: u32,
    pub efr_supported: bool,
    pub dma_guard_opt_in: bool,
    pub guest_virtual_address_size: u8,
    pub physical_address_size: u8,
    pub virtual_address_size: u8,
    pub ht_ats_reserved: bool,
    pub remapper_units: Vec<AmdRemapperUnit>,
    pub reserved_regions: Vec<AmdReservedRegion>,
}

#[derive(Debug)]
pub struct AmdRemapperUnit {
    pub block_type: u8,
    pub flags: u8,
    pub device_id: u16,
    pub capability_offset: u16,
    pub register_base: u64,
    pub segment: u16,
    pub unit_info: u16,
    pub feature_reporting: u32,
    pub efr_image: Option<u64>,
    pub device_entries: Vec<AmdIvhdDeviceEntry>,
    pub platform_routes: Vec<X86PlatformDeviceRoute>,
}

#[derive(Debug)]
pub struct AmdReservedRegion {
    pub block_type: u8,
    pub flags: u8,
    pub segment: u16,
    pub requester_id_start: Option<u16>,
    pub requester_id_end: Option<u16>,
    pub applies_to_all: bool,
    pub base_address: u64,
    pub limit_address: u64,
}

#[derive(Debug, Clone)]
pub enum AmdIvhdDeviceEntry {
    Pad4,
    All {
        settings: u8,
    },
    Select {
        requester_id: u16,
        settings: u8,
    },
    StartRange {
        requester_id: u16,
        settings: u8,
    },
    EndRange {
        requester_id: u16,
        settings: u8,
    },
    Pad8,
    AliasSelect {
        requester_id: u16,
        settings: u8,
        used_id: u16,
    },
    AliasStartRange {
        requester_id: u16,
        settings: u8,
        used_id: u16,
    },
    ExtSelect {
        requester_id: u16,
        settings: u8,
        extended_data: u32,
    },
    ExtStartRange {
        requester_id: u16,
        settings: u8,
        extended_data: u32,
    },
    Special {
        requester_id: u16,
        settings: u8,
        handle: u8,
        used_id: u16,
        variety: u8,
    },
    AcpiHid {
        requester_id: u16,
        settings: u8,
        hardware_id: u64,
        compatible_id: u64,
        uid_type: u8,
        uid_length: u8,
    },
    Unknown {
        entry_type: u8,
        raw: Vec<u8>,
    },
}

pub fn try_discover_x86_iommu_from_acpi(
    tables: &AcpiTables<ACPIImpl>,
) -> DeviceMmuDiscoveryResult<Option<X86PlatformIommuInfo>> {
    let intel = || {
        tables
            .find_table::<DmarTable>()
            .map(parse_intel_dmar)
            .transpose()
    };
    let amd = || {
        tables
            .find_table::<IvrsTable>()
            .map(parse_amd_ivrs)
            .transpose()
    };
    match detect_boot_iommu_vendor() {
        BootIommuVendor::Amd => {
            if let Some(info) = amd()? {
                return Ok(Some(X86PlatformIommuInfo::Amd(info)));
            }
            Ok(intel()?.map(X86PlatformIommuInfo::Intel))
        }
        BootIommuVendor::Intel | BootIommuVendor::Unknown => {
            if let Some(info) = intel()? {
                return Ok(Some(X86PlatformIommuInfo::Intel(info)));
            }
            Ok(amd()?.map(X86PlatformIommuInfo::Amd))
        }
    }
}

fn parse_intel_dmar(
    table: PhysicalMapping<ACPIImpl, DmarTable>,
) -> DeviceMmuDiscoveryResult<IntelPlatformIommuInfo> {
    let bytes = table_bytes(&table);
    let payload = bytes
        .get(size_of::<DmarTable>()..)
        .ok_or(DeviceMmuDiscoveryError::MalformedFirmware)?;

    let host_address_width = table.width;
    let flags = table.flags;
    let mut remapper_units = Vec::new();
    let mut reserved_regions = Vec::new();
    let mut affinities = Vec::new();

    for subtable in Records::<DmarSubtableHeader>::new(payload) {
        let Record { header, bytes: subtable, .. } = subtable?;
        let length = subtable.len();

        match header.subtable_type {
            DMAR_TYPE_HARDWARE_UNIT => {
                if length < size_of::<DmarHardwareUnit>() {
                    return Err(DeviceMmuDiscoveryError::MalformedFirmware);
                }

                let unit = unsafe { read_packed::<DmarHardwareUnit>(subtable, 0) }?;
                let scopes = parse_intel_device_scopes(&subtable[size_of::<DmarHardwareUnit>()..])?;
                let platform_routes = build_intel_platform_routes(&scopes);

                remapper_units.push(IntelRemapperUnit {
                    segment: unit.segment,
                    register_base: unit.address,
                    flags: unit.flags,
                    include_all: (unit.flags & DMAR_INCLUDE_ALL) != 0,
                    proximity_domain: None,
                    device_scopes: scopes,
                    platform_routes,
                });
            }
            DMAR_TYPE_RESERVED_MEMORY => {
                if length < size_of::<DmarReservedMemory>() {
                    return Err(DeviceMmuDiscoveryError::MalformedFirmware);
                }

                let reserved = unsafe { read_packed::<DmarReservedMemory>(subtable, 0) }?;
                let scopes =
                    parse_intel_device_scopes(&subtable[size_of::<DmarReservedMemory>()..])?;

                if reserved.end_address < reserved.base_address {
                    return Err(DeviceMmuDiscoveryError::MalformedFirmware);
                }

                reserved_regions.push(IntelReservedRegion {
                    segment: reserved.segment,
                    base_address: reserved.base_address,
                    limit_address: reserved.end_address,
                    allow_all: (reserved.flags & DMAR_ALLOW_ALL) != 0,
                    device_scopes: scopes,
                });
            }
            DMAR_TYPE_HARDWARE_AFFINITY => {
                if length < size_of::<DmarHardwareAffinity>() {
                    return Err(DeviceMmuDiscoveryError::MalformedFirmware);
                }

                let affinity = unsafe { read_packed::<DmarHardwareAffinity>(subtable, 0) }?;
                affinities.push((affinity.base_address, affinity.proximity_domain));
            }
            _ => {}
        }
    }

    if remapper_units.is_empty() {
        return Err(DeviceMmuDiscoveryError::MalformedFirmware);
    }

    for unit in remapper_units.iter_mut() {
        if let Some((_, proximity_domain)) = affinities
            .iter()
            .find(|(base, _)| *base == unit.register_base)
        {
            unit.proximity_domain = Some(*proximity_domain);
        }
    }

    Ok(IntelPlatformIommuInfo {
        host_address_width,
        flags,
        remapper_units,
        reserved_regions,
    })
}

fn parse_amd_ivrs(
    table: PhysicalMapping<ACPIImpl, IvrsTable>,
) -> DeviceMmuDiscoveryResult<AmdPlatformIommuInfo> {
    let bytes = table_bytes(&table);
    let payload = bytes
        .get(size_of::<IvrsTable>()..)
        .ok_or(DeviceMmuDiscoveryError::MalformedFirmware)?;

    let info = table.info;
    let target_ivhd_type = select_amd_ivhd_type(payload)?;
    let mut remapper_units = Vec::new();
    let mut reserved_regions = Vec::new();

    for block in Records::<IvrsHeader>::new(payload) {
        let Record { header, bytes: block, .. } = block?;
        let length = block.len();

        match header.block_type {
            IVRS_TYPE_HARDWARE_10 | IVRS_TYPE_HARDWARE_11 | IVRS_TYPE_HARDWARE_40 => {
                if header.block_type != target_ivhd_type {
                    continue;
                }

                if length < IVRS_HARDWARE_MIN_LENGTH {
                    return Err(DeviceMmuDiscoveryError::MalformedFirmware);
                }

                let capability_offset = read_u16(block, 6)?;
                let register_base = read_u64(block, 8)?;
                let segment = read_u16(block, 16)?;
                let unit_info = read_u16(block, 18)?;
                let feature_reporting = if length >= 24 {
                    read_u32(block, 20)?
                } else {
                    0
                };

                if (feature_reporting & IVHD_ATTR_HATDIS) != 0 {
                    return Err(DeviceMmuDiscoveryError::Unsupported);
                }

                let (efr_image, device_entries_offset) =
                    if header.block_type == IVRS_TYPE_HARDWARE_10 {
                        (None, 24usize)
                    } else {
                        if length < 40 {
                            return Err(DeviceMmuDiscoveryError::MalformedFirmware);
                        }

                        (Some(read_u64(block, 24)?), 40usize)
                    };

                let device_entries = parse_amd_device_entries(
                    block
                        .get(device_entries_offset..)
                        .ok_or(DeviceMmuDiscoveryError::MalformedFirmware)?,
                )?;

                let platform_routes = build_amd_platform_routes(&device_entries);

                remapper_units.push(AmdRemapperUnit {
                    block_type: header.block_type,
                    flags: header.flags,
                    device_id: header.device_id,
                    capability_offset,
                    register_base,
                    segment,
                    unit_info,
                    feature_reporting,
                    efr_image,
                    device_entries,
                    platform_routes,
                });
            }
            IVRS_TYPE_MEMORY_ALL | IVRS_TYPE_MEMORY_SPECIFIED | IVRS_TYPE_MEMORY_RANGE => {
                if length < size_of::<IvrsMemoryBlock>() {
                    return Err(DeviceMmuDiscoveryError::MalformedFirmware);
                }

                let memory = unsafe { read_packed::<IvrsMemoryBlock>(block, 0) }?;

                if memory.memory_length == 0 {
                    return Err(DeviceMmuDiscoveryError::MalformedFirmware);
                }

                let limit_address = memory
                    .start_address
                    .checked_add(memory.memory_length - 1)
                    .ok_or(DeviceMmuDiscoveryError::MalformedFirmware)?;

                let (applies_to_all, requester_id_start, requester_id_end) = match header.block_type
                {
                    IVRS_TYPE_MEMORY_ALL => (true, None, None),
                    IVRS_TYPE_MEMORY_SPECIFIED => {
                        (false, Some(header.device_id), Some(header.device_id))
                    }
                    IVRS_TYPE_MEMORY_RANGE => {
                        (false, Some(header.device_id), Some(memory.aux_data))
                    }
                    _ => unreachable!(),
                };

                reserved_regions.push(AmdReservedRegion {
                    block_type: header.block_type,
                    flags: header.flags,
                    segment: 0,
                    requester_id_start,
                    requester_id_end,
                    applies_to_all,
                    base_address: memory.start_address,
                    limit_address,
                });
            }
            _ => {}
        }
    }

    if remapper_units.is_empty() {
        return Err(DeviceMmuDiscoveryError::MalformedFirmware);
    }

    Ok(AmdPlatformIommuInfo {
        ivinfo_raw: info,
        efr_supported: (info & 0x1) != 0,
        dma_guard_opt_in: (info & 0x2) != 0,
        guest_virtual_address_size: ((info >> 5) & 0x7) as u8,
        physical_address_size: ((info >> 8) & 0x7f) as u8,
        virtual_address_size: ((info >> 15) & 0x7f) as u8,
        ht_ats_reserved: (info & (1 << 22)) != 0,
        remapper_units,
        reserved_regions,
    })
}

fn select_amd_ivhd_type(payload: &[u8]) -> DeviceMmuDiscoveryResult<u8> {
    let mut target_device_id = None;
    let mut target_ivhd_type = None;

    for block in Records::<IvrsHeader>::new(payload) {
        let header = block?.header;

        match header.block_type {
            IVRS_TYPE_HARDWARE_10 | IVRS_TYPE_HARDWARE_11 | IVRS_TYPE_HARDWARE_40 => {
                let device_id = *target_device_id.get_or_insert(header.device_id);

                if header.device_id == device_id {
                    target_ivhd_type = Some(match target_ivhd_type {
                        Some(existing) if existing > header.block_type => existing,
                        _ => header.block_type,
                    });
                }
            }
            _ => {}
        }
    }

    Ok(target_ivhd_type.unwrap_or(IVRS_TYPE_HARDWARE_10))
}

fn build_intel_platform_routes(scopes: &[IntelDeviceScope]) -> Vec<X86PlatformDeviceRoute> {
    let mut routes = Vec::new();

    for scope in scopes {
        if !intel_scope_is_platform(scope.scope_type) {
            continue;
        }

        let Some(requester_id) = intel_scope_requester_id(scope) else {
            continue;
        };

        routes.push(X86PlatformDeviceRoute {
            firmware_node: x86_intel_dmar_firmware_node(
                scope.scope_type,
                scope.enumeration_id,
                scope.start_bus,
                requester_id,
            ),
            translation_id_base: requester_id as u32,
            translation_id_count: 1,
            flags: X86_PLATFORM_ROUTE_FLAG_INTEL_DMAR_SCOPE,
        });
    }

    routes
}

fn intel_scope_is_platform(scope_type: u8) -> bool {
    !matches!(
        scope_type,
        DMAR_SCOPE_PCI_ENDPOINT | DMAR_SCOPE_PCI_SUB_HIERARCHY
    )
}

fn intel_scope_requester_id(scope: &IntelDeviceScope) -> Option<u16> {
    let last = scope.path.last()?;
    Some(((scope.start_bus as u16) << 8) | ((last.device as u16) << 3) | last.function as u16)
}

fn build_amd_platform_routes(entries: &[AmdIvhdDeviceEntry]) -> Vec<X86PlatformDeviceRoute> {
    let mut routes = Vec::new();

    for entry in entries {
        match entry {
            AmdIvhdDeviceEntry::Special {
                requester_id,
                handle,
                variety,
                ..
            } => routes.push(X86PlatformDeviceRoute {
                firmware_node: x86_amd_special_firmware_node(*variety, *handle),
                translation_id_base: *requester_id as u32,
                translation_id_count: 1,
                flags: X86_PLATFORM_ROUTE_FLAG_AMD_IVRS_SPECIAL,
            }),
            AmdIvhdDeviceEntry::AcpiHid {
                requester_id,
                hardware_id,
                compatible_id,
                uid_type,
                uid_length,
                ..
            } => routes.push(X86PlatformDeviceRoute {
                firmware_node: x86_amd_acpi_hid_firmware_node(
                    *hardware_id,
                    *compatible_id,
                    *uid_type,
                    *uid_length,
                ),
                translation_id_base: *requester_id as u32,
                translation_id_count: 1,
                flags: X86_PLATFORM_ROUTE_FLAG_AMD_IVRS_ACPI_HID,
            }),
            _ => {}
        }
    }

    routes
}

fn fnv1a64_init() -> u64 {
    0xcbf29ce484222325
}

fn fnv1a64_u8(hash: u64, value: u8) -> u64 {
    (hash ^ value as u64).wrapping_mul(0x100000001b3)
}

fn fnv1a64_u64(mut hash: u64, value: u64) -> u64 {
    for byte in value.to_le_bytes() {
        hash = fnv1a64_u8(hash, byte);
    }

    hash
}

fn parse_intel_device_scopes(bytes: &[u8]) -> DeviceMmuDiscoveryResult<Vec<IntelDeviceScope>> {
    let mut scopes = Vec::new();

    for scope in Records::<DmarDeviceScopeHeader>::new(bytes) {
        let Record { header, bytes: scope, .. } = scope?;
        let path_bytes = &scope[size_of::<DmarDeviceScopeHeader>()..];

        if (path_bytes.len() % size_of::<DmarPciPath>()) != 0 {
            return Err(DeviceMmuDiscoveryError::MalformedFirmware);
        }

        let mut path = Vec::with_capacity(path_bytes.len() / size_of::<DmarPciPath>());
        let mut path_offset = 0usize;

        while path_offset < path_bytes.len() {
            let step = unsafe { read_packed::<DmarPciPath>(path_bytes, path_offset) }?;
            path.push(IntelPciPath {
                device: step.device,
                function: step.function,
            });
            path_offset += size_of::<DmarPciPath>();
        }

        scopes.push(IntelDeviceScope {
            scope_type: header.entry_type,
            enumeration_id: header.enumeration_id,
            start_bus: header.bus,
            path,
        });
    }

    Ok(scopes)
}

fn parse_amd_device_entries(bytes: &[u8]) -> DeviceMmuDiscoveryResult<Vec<AmdIvhdDeviceEntry>> {
    let mut entries = Vec::new();

    for record in Records::<AmdIvhdDeviceHeader>::new(bytes) {
        let Record { header, bytes, .. } = record?;
        let AmdIvhdDeviceHeader { entry_type, requester_id, settings } = header;

        let entry = match entry_type {
            IVRS_DEVICE_PAD4 => AmdIvhdDeviceEntry::Pad4,
            IVRS_DEVICE_ALL => AmdIvhdDeviceEntry::All { settings },
            IVRS_DEVICE_SELECT => AmdIvhdDeviceEntry::Select {
                requester_id,
                settings,
            },
            IVRS_DEVICE_START_RANGE => AmdIvhdDeviceEntry::StartRange {
                requester_id,
                settings,
            },
            IVRS_DEVICE_END_RANGE => AmdIvhdDeviceEntry::EndRange {
                requester_id,
                settings,
            },
            IVRS_DEVICE_PAD8 => AmdIvhdDeviceEntry::Pad8,
            IVRS_DEVICE_ALIAS_SELECT => AmdIvhdDeviceEntry::AliasSelect {
                requester_id,
                settings,
                used_id: read_u16(bytes, 5)?,
            },
            IVRS_DEVICE_ALIAS_START_RANGE => AmdIvhdDeviceEntry::AliasStartRange {
                requester_id,
                settings,
                used_id: read_u16(bytes, 5)?,
            },
            IVRS_DEVICE_EXT_SELECT => AmdIvhdDeviceEntry::ExtSelect {
                requester_id,
                settings,
                extended_data: read_u32(bytes, 4)?,
            },
            IVRS_DEVICE_EXT_START_RANGE => AmdIvhdDeviceEntry::ExtStartRange {
                requester_id,
                settings,
                extended_data: read_u32(bytes, 4)?,
            },
            IVRS_DEVICE_SPECIAL => AmdIvhdDeviceEntry::Special {
                requester_id,
                settings,
                handle: bytes[4],
                used_id: read_u16(bytes, 5)?,
                variety: bytes[7],
            },
            IVRS_DEVICE_ACPI_HID => AmdIvhdDeviceEntry::AcpiHid {
                requester_id,
                settings,
                hardware_id: read_u64(bytes, 4)?,
                compatible_id: read_u64(bytes, 12)?,
                uid_type: bytes[20],
                uid_length: bytes[21],
            },
            _ => AmdIvhdDeviceEntry::Unknown {
                entry_type,
                raw: bytes.to_vec(),
            },
        };

        entries.push(entry);
    }

    Ok(entries)
}

fn table_bytes<'a, H: Handler, T>(table: &'a PhysicalMapping<H, T>) -> &'a [u8] {
    unsafe {
        from_raw_parts(
            table.virtual_start.as_ptr().cast::<u8>(),
            table.region_length,
        )
    }
}

unsafe fn read_packed<T: Copy>(bytes: &[u8], offset: usize) -> DeviceMmuDiscoveryResult<T> {
    let end = offset
        .checked_add(size_of::<T>())
        .ok_or(DeviceMmuDiscoveryError::MalformedFirmware)?;
    let bytes = bytes
        .get(offset..end)
        .ok_or(DeviceMmuDiscoveryError::MalformedFirmware)?;
    Ok(unsafe { read_unaligned(bytes.as_ptr().cast::<T>()) })
}

fn read_u16(bytes: &[u8], offset: usize) -> DeviceMmuDiscoveryResult<u16> {
    let end = offset
        .checked_add(2)
        .ok_or(DeviceMmuDiscoveryError::MalformedFirmware)?;
    let bytes = bytes
        .get(offset..end)
        .ok_or(DeviceMmuDiscoveryError::MalformedFirmware)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(bytes: &[u8], offset: usize) -> DeviceMmuDiscoveryResult<u32> {
    let end = offset
        .checked_add(4)
        .ok_or(DeviceMmuDiscoveryError::MalformedFirmware)?;
    let bytes = bytes
        .get(offset..end)
        .ok_or(DeviceMmuDiscoveryError::MalformedFirmware)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(bytes: &[u8], offset: usize) -> DeviceMmuDiscoveryResult<u64> {
    let end = offset
        .checked_add(8)
        .ok_or(DeviceMmuDiscoveryError::MalformedFirmware)?;
    let bytes = bytes
        .get(offset..end)
        .ok_or(DeviceMmuDiscoveryError::MalformedFirmware)?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn detect_boot_iommu_vendor() -> BootIommuVendor {
    let cpuid = CpuId::new();

    let Some(vendor) = cpuid.get_vendor_info() else {
        return BootIommuVendor::Unknown;
    };

    match vendor.as_str() {
        "GenuineIntel" => BootIommuVendor::Intel,
        "AuthenticAMD" => BootIommuVendor::Amd,
        _ => BootIommuVendor::Unknown,
    }
}

enum BootIommuVendor {
    Intel,
    Amd,
    Unknown,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct DmarTable {
    header: SdtHeader,
    width: u8,
    flags: u8,
    reserved: [u8; 10],
}

unsafe impl AcpiTable for DmarTable {
    const SIGNATURE: Signature = Signature::DMAR;

    fn header(&self) -> &SdtHeader {
        &self.header
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct DmarSubtableHeader {
    subtable_type: u16,
    length: u16,
}

impl RecordHeader for DmarSubtableHeader {
    const SIZE: usize = size_of::<Self>();

    fn decode(bytes: &[u8]) -> (Self, usize) {
        let header = Self {
            subtable_type: u16::from_le_bytes([bytes[0], bytes[1]]),
            length: u16::from_le_bytes([bytes[2], bytes[3]]),
        };
        (header, header.length as usize)
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct DmarHardwareUnit {
    header: DmarSubtableHeader,
    flags: u8,
    reserved: u8,
    segment: u16,
    address: u64,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct DmarReservedMemory {
    header: DmarSubtableHeader,
    flags: u16,
    segment: u16,
    base_address: u64,
    end_address: u64,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct DmarHardwareAffinity {
    header: DmarSubtableHeader,
    reserved: u32,
    base_address: u64,
    proximity_domain: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct DmarDeviceScopeHeader {
    entry_type: u8,
    length: u8,
    reserved: u16,
    enumeration_id: u8,
    bus: u8,
}

impl RecordHeader for DmarDeviceScopeHeader {
    const SIZE: usize = size_of::<Self>();

    fn decode(bytes: &[u8]) -> (Self, usize) {
        let header = Self {
            entry_type: bytes[0],
            length: bytes[1],
            reserved: u16::from_le_bytes([bytes[2], bytes[3]]),
            enumeration_id: bytes[4],
            bus: bytes[5],
        };
        (header, header.length as usize)
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct DmarPciPath {
    device: u8,
    function: u8,
}

const DMAR_TYPE_HARDWARE_UNIT: u16 = 0;
const DMAR_TYPE_RESERVED_MEMORY: u16 = 1;
const DMAR_TYPE_HARDWARE_AFFINITY: u16 = 3;
const DMAR_INCLUDE_ALL: u8 = 1;
const DMAR_ALLOW_ALL: u16 = 1;
const DMAR_SCOPE_PCI_ENDPOINT: u8 = 0x01;
const DMAR_SCOPE_PCI_SUB_HIERARCHY: u8 = 0x02;

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IvrsTable {
    header: SdtHeader,
    info: u32,
    reserved: u64,
}

unsafe impl AcpiTable for IvrsTable {
    const SIGNATURE: Signature = Signature::IVRS;

    fn header(&self) -> &SdtHeader {
        &self.header
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IvrsHeader {
    block_type: u8,
    flags: u8,
    length: u16,
    device_id: u16,
}

impl RecordHeader for IvrsHeader {
    const SIZE: usize = size_of::<Self>();

    fn decode(bytes: &[u8]) -> (Self, usize) {
        let header = Self {
            block_type: bytes[0],
            flags: bytes[1],
            length: u16::from_le_bytes([bytes[2], bytes[3]]),
            device_id: u16::from_le_bytes([bytes[4], bytes[5]]),
        };
        (header, header.length as usize)
    }
}

struct AmdIvhdDeviceHeader {
    entry_type: u8,
    requester_id: u16,
    settings: u8,
}

impl RecordHeader for AmdIvhdDeviceHeader {
    const SIZE: usize = IVRS_DEVICE_ENTRY_MIN_LENGTH;

    fn decode(bytes: &[u8]) -> (Self, usize) {
        let entry_type = bytes[0];
        let length = match entry_type {
            IVRS_DEVICE_ACPI_HID => 32,
            _ => 4usize << (entry_type >> 6),
        };
        (
            Self {
                entry_type,
                requester_id: u16::from_le_bytes([bytes[1], bytes[2]]),
                settings: bytes[3],
            },
            length,
        )
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IvrsMemoryBlock {
    header: IvrsHeader,
    aux_data: u16,
    reserved: u64,
    start_address: u64,
    memory_length: u64,
}

const IVRS_HARDWARE_MIN_LENGTH: usize = 20;
const IVRS_DEVICE_ENTRY_MIN_LENGTH: usize = 4;

const IVRS_TYPE_HARDWARE_10: u8 = 0x10;
const IVRS_TYPE_HARDWARE_11: u8 = 0x11;
const IVRS_TYPE_HARDWARE_40: u8 = 0x40;
const IVRS_TYPE_MEMORY_ALL: u8 = 0x20;
const IVRS_TYPE_MEMORY_SPECIFIED: u8 = 0x21;
const IVRS_TYPE_MEMORY_RANGE: u8 = 0x22;

const IVHD_ATTR_HATDIS: u32 = 1 << 0;

const IVRS_DEVICE_PAD4: u8 = 0x00;
const IVRS_DEVICE_ALL: u8 = 0x01;
const IVRS_DEVICE_SELECT: u8 = 0x02;
const IVRS_DEVICE_START_RANGE: u8 = 0x03;
const IVRS_DEVICE_END_RANGE: u8 = 0x04;
const IVRS_DEVICE_PAD8: u8 = 0x40;
const IVRS_DEVICE_ALIAS_SELECT: u8 = 0x42;
const IVRS_DEVICE_ALIAS_START_RANGE: u8 = 0x43;
const IVRS_DEVICE_EXT_SELECT: u8 = 0x46;
const IVRS_DEVICE_EXT_START_RANGE: u8 = 0x47;
const IVRS_DEVICE_SPECIAL: u8 = 0x48;
const IVRS_DEVICE_ACPI_HID: u8 = 0xF0;
