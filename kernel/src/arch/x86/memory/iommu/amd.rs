//! AMD-Vi (IOMMU) backend.
//!
//! Register layout and command formats follow AMD I/O Virtualization
//! Technology (IOMMU) specification 48882.

use alloc::vec::Vec;
use core::hint::spin_loop;
use core::sync::atomic::{fence, Ordering};
use core::ptr::{read_volatile, write_volatile};
use crate::println;
use crate::memory::dma::faults;
use kernel_types::pnp::{DeviceFaultClass, IommuFaultRecord};
use crate::memory::paging::mmio::map_physical_pages;
use kernel_types::dma::{DeviceMmuPlatformDeviceIdentity, DmaPciDeviceIdentity};
use kernel_types::memory::{KernelMapping, PhysicalMappingCache};
use spin::Mutex;
use super::{platform_route_matches, platform_translation_id_end};
use super::backend::{
    AmdIvhdDeviceEntry, AmdPlatformIommuInfo, X86PlatformDeviceRoute, alloc_zeroed_pages_contiguous,
};
use super::domain::{IommuDomain, IommuError};
use super::page_table::{
    AMD_IR, AMD_IW, PTE_ADDR_MASK, PTE_P, X86IommuPageTableFormat, alloc_root_table, unmap_range,
};
use x86_64::PhysAddr;
use x86_64::instructions::port::Port;

const DEV_TAB_BAR: usize = 0x0000;
const CMD_BUF_BAR: usize = 0x0008;
const EVT_LOG_BAR: usize = 0x0010;
const CONTROL_REG: usize = 0x0018;
const CMD_HEAD: usize = 0x2000;
const CMD_TAIL: usize = 0x2008;
const EVT_HEAD: usize = 0x2010;
const EVT_TAIL: usize = 0x2018;
const STATUS_REG: usize = 0x2020;
const EXT_FEATURE_REG: usize = 0x0030;

const CTRL_IOMMU_EN: u64 = 1 << 0;
const CTRL_EVT_LOG_EN: u64 = 1 << 2;
const CTRL_COM_WAIT_INT_EN: u64 = 1 << 4;
const CTRL_CMD_BUF_EN: u64 = 1 << 12;
const CTRL_COMMON: u64 = CTRL_CMD_BUF_EN | CTRL_COM_WAIT_INT_EN | CTRL_EVT_LOG_EN | CTRL_IOMMU_EN;

const STATUS_EVENT_OVERFLOW: u64 = 1 << 0;
const STATUS_EVENT_LOG_INT: u64 = 1 << 1;
const STATUS_COM_WAIT_INT: u64 = 1 << 2;
const STATUS_EVENT_LOG_RUN: u64 = 1 << 3;
const STATUS_CMD_BUF_RUN: u64 = 1 << 4;

const DEV_TABLE_PAGES: usize = 512;
const CMD_ENTRY_COUNT: u32 = 256;
const CMD_ENTRY_SIZE: usize = 16;
const EVT_ENTRY_COUNT: u32 = 256;
const EVT_ENTRY_SIZE: usize = 16;
const CMD_POLL_LIMIT: usize = 1_000_000;

pub struct AmdViBackend {
    inner: Mutex<AmdInner>,
}

struct AmdInner {
    units: Vec<AmdUnit>,
}

struct AmdUnit {
    index: u32,
    register_mapping: KernelMapping,
    dev_table_mapping: KernelMapping,
    cmd_buf_mapping: KernelMapping,
    evt_log_mapping: KernelMapping,
    register_base: u64,
    reg_base_va: *mut u8,
    dev_table_va: *mut u64,
    cmd_buf_va: *mut u8,
    evt_log_va: *mut u8,
    cmd_tail: u32,
    evt_head: u32,
    skip_guest_event: bool,
    iova_end: u64,
    segment: u16,
    device_entries: Vec<AmdIvhdDeviceEntry>,
    platform_routes: Vec<X86PlatformDeviceRoute>,
    next_domain_id: u32,
}

unsafe impl Send for AmdInner {}
unsafe impl Sync for AmdInner {}

impl AmdViBackend {
    pub fn service_faults(&self) {
        let Some(mut inner) = self.inner.try_lock() else { return; };
        for unit in &mut inner.units { drain_event_log(unit); }
    }

    pub fn init(info: &AmdPlatformIommuInfo) -> Result<Self, IommuError> {
        let mut units = Vec::with_capacity(info.remapper_units.len());
        let iova_end = calc_iova_end(info.virtual_address_size);

        for unit in &info.remapper_units {
            if unit.segment == 0 {
                let config_address = 0x8000_0000u32
                    | ((unit.device_id as u32) << 8)
                    | unit.capability_offset as u32;
                unsafe {
                    let mut address = Port::<u32>::new(0xcf8);
                    let mut data = Port::<u32>::new(0xcfc);
                    address.write(config_address + 8);
                    data.write((unit.register_base >> 32) as u32);
                    address.write(config_address + 4);
                    data.write((unit.register_base as u32 & 0xffff_c000) | 1);
                }
            }

            let register_mapping = map_physical_pages(
                PhysAddr::new(unit.register_base).into(),
                0x3000,
                PhysicalMappingCache::Uncached,
            )
            .map_err(|_| IommuError::HardwareError)?;
            let reg_va = register_mapping.address().as_mut_ptr::<u8>();
            let ext_features = unsafe { read_reg64(reg_va, EXT_FEATURE_REG) };

            let (dev_table_phys, dev_table_mapping) = alloc_zeroed_pages_contiguous(DEV_TABLE_PAGES)?;
            let (cmd_buf_phys, cmd_buf_mapping) = alloc_zeroed_pages_contiguous(1)?;
            let (evt_log_phys, evt_log_mapping) = alloc_zeroed_pages_contiguous(1)?;

            unsafe {
                write_reg64(reg_va, DEV_TAB_BAR, dev_table_phys.as_u64() | 511);
                write_reg64(reg_va, CMD_BUF_BAR, cmd_buf_phys.as_u64() | (8u64 << 56));
                write_reg64(reg_va, EVT_LOG_BAR, evt_log_phys.as_u64() | (8u64 << 56));

                write_reg64(reg_va, CONTROL_REG, CTRL_CMD_BUF_EN | CTRL_COM_WAIT_INT_EN);
                let _ = read_reg64(reg_va, CONTROL_REG);
                write_reg64(
                    reg_va,
                    CONTROL_REG,
                    CTRL_CMD_BUF_EN | CTRL_COM_WAIT_INT_EN | CTRL_EVT_LOG_EN,
                );
                write_reg64(reg_va, CONTROL_REG, CTRL_COMMON);
            }

            let status = unsafe { read_reg64(reg_va, STATUS_REG) };
            if (status & (STATUS_CMD_BUF_RUN | STATUS_EVENT_LOG_RUN))
                != (STATUS_CMD_BUF_RUN | STATUS_EVENT_LOG_RUN)
            {
                return Err(IommuError::HardwareError);
            }

            println!(
                "iommu: AMD-Vi up at {:#x}, segment={}, status={:#x}, ext_features={:#x}, va_bits={}",
                unit.register_base, unit.segment, status, ext_features, info.virtual_address_size
            );

            units.push(AmdUnit {
                index: units.len() as u32,
                register_mapping,
                dev_table_va: dev_table_mapping.address().as_mut_ptr::<u64>(),
                cmd_buf_va: cmd_buf_mapping.address().as_mut_ptr::<u8>(),
                evt_log_va: evt_log_mapping.address().as_mut_ptr::<u8>(),
                dev_table_mapping,
                cmd_buf_mapping,
                evt_log_mapping,
                register_base: unit.register_base,
                reg_base_va: reg_va,
                cmd_tail: 0,
                evt_head: 0,
                skip_guest_event: false,
                iova_end,
                segment: unit.segment,
                device_entries: unit.device_entries.clone(),
                platform_routes: unit.platform_routes.clone(),
                next_domain_id: 1,
            });
        }

        if units.is_empty() {
            return Err(IommuError::Unsupported);
        }

        Ok(Self {
            inner: Mutex::new(AmdInner { units }),
        })
    }

    pub fn create_domain(&self, identity: DmaPciDeviceIdentity) -> Result<IommuDomain, IommuError> {
        let (unit_index, domain_id, iova_end) = {
            let mut inner = self.inner.lock();
            let unit_index = inner.select_unit_index(identity.segment, identity.requester_id)?;
            let unit = &mut inner.units[unit_index];
            let domain_id = allocate_domain_id(unit)?;
            (unit_index, domain_id, unit.iova_end)
        };

        let root_phys = alloc_root_table()?;
        Ok(IommuDomain::new(
            root_phys,
            domain_id,
            identity.segment,
            identity.requester_id,
            unit_index as u32,
            iova_end,
            4,
        ))
    }

    pub fn create_platform_domain(
        &self,
        identity: DeviceMmuPlatformDeviceIdentity,
    ) -> Result<IommuDomain, IommuError> {
        let (unit_index, segment, source_id, domain_id, iova_end) = {
            let mut inner = self.inner.lock();
            let (unit_index, source_id) = inner.select_platform_route(identity)?;
            let unit = &mut inner.units[unit_index];
            let domain_id = allocate_domain_id(unit)?;
            (
                unit_index,
                unit.segment,
                source_id,
                domain_id,
                unit.iova_end,
            )
        };

        let root_phys = alloc_root_table()?;
        Ok(IommuDomain::new(
            root_phys,
            domain_id,
            segment,
            source_id,
            unit_index as u32,
            iova_end,
            4,
        ))
    }

    pub fn attach(&self, domain: &IommuDomain) -> Result<(), IommuError> {
        let mut inner = self.inner.lock();
        let unit = inner
            .units
            .get_mut(domain.remapper_index as usize)
            .ok_or(IommuError::HardwareError)?;
        if unit.segment != domain.segment {
            return Err(IommuError::HardwareError);
        }

        attach_source_id(unit, domain, domain.requester_id)
    }

    pub fn attach_platform(
        &self,
        domain: &IommuDomain,
        identity: DeviceMmuPlatformDeviceIdentity,
    ) -> Result<(), IommuError> {
        let mut inner = self.inner.lock();
        let unit = inner
            .units
            .get_mut(domain.remapper_index as usize)
            .ok_or(IommuError::HardwareError)?;
        if unit.segment != domain.segment || !unit_has_platform_route(unit, identity) {
            return Err(IommuError::Unsupported);
        }

        let end = platform_translation_id_end(identity)?;
        for source_id in identity.iommu_id_base..end {
            attach_source_id(unit, domain, source_id as u16)?;
        }

        Ok(())
    }

    #[inline]
    pub fn unmap_pages(
        &self,
        domain: &IommuDomain,
        iova: u64,
        page_count: u32,
    ) -> Result<(), IommuError> {
        let result = unmap_range(
            domain.root_phys,
            iova,
            page_count as u64 * 4096,
            X86IommuPageTableFormat::Amd,
        );

        let mut inner = self.inner.lock();
        let Some(unit) = inner.units.get_mut(domain.remapper_index as usize) else {
            return Err(IommuError::HardwareError);
        };
        if let Err(err) = submit_serialized(unit, &[invalidate_pages_cmd(domain.domain_id)]) {
            println!(
                "iommu: AMD-Vi invalidate failed after unmap for segment {} requester {:#06x}: {:?}",
                domain.segment, domain.requester_id, err
            );
            return Err(err);
        }
        result
    }

    pub fn detach(&self, domain: &IommuDomain) -> Result<(), IommuError> {
        let mut inner = self.inner.lock();
        let unit = inner.units.get_mut(domain.remapper_index as usize).ok_or(IommuError::InvalidDomain)?;
        if unit.segment != domain.segment { return Err(IommuError::InvalidDomain); }
        for requester in 0..=u16::MAX {
            let entry = unsafe { unit.dev_table_va.add(requester as usize * 4) };
            let first = unsafe { entry.read_volatile() };
            let second = unsafe { entry.add(1).read_volatile() };
            if first & PTE_P != 0 && second as u16 == domain.domain_id {
                unsafe { entry.write_volatile(first & !(AMD_IR | AMD_IW)); }
                submit_serialized(unit, &[invalidate_dte_cmd(requester)])?;
            }
        }
        submit_serialized(unit, &[invalidate_pages_cmd(domain.domain_id)])
    }

    pub fn invalidate(&self, domain: &IommuDomain, _iova: u64, _len: u64) -> Result<(), IommuError> {
        let mut inner = self.inner.lock();
        let unit = inner.units.get_mut(domain.remapper_index as usize).ok_or(IommuError::InvalidDomain)?;
        submit_serialized(unit, &[invalidate_pages_cmd(domain.domain_id)])
    }

}

impl AmdInner {
    fn select_unit_index(&self, segment: u16, requester_id: u16) -> Result<usize, IommuError> {
        let mut segment_matches = 0usize;
        let mut only_segment_match = None;
        let mut routed_matches = 0usize;
        let mut routed_match = None;

        for (idx, unit) in self.units.iter().enumerate() {
            if unit.segment != segment {
                continue;
            }

            segment_matches += 1;
            only_segment_match = Some(idx);

            if unit_matches_requester_id(unit, requester_id) {
                routed_matches += 1;
                routed_match = Some(idx);
            }
        }

        if routed_matches == 1 {
            return Ok(routed_match.expect("missing AMD-Vi routed match"));
        }
        if segment_matches == 1 {
            return Ok(only_segment_match.expect("missing AMD-Vi segment match"));
        }

        Err(IommuError::Unsupported)
    }

    fn select_platform_route(
        &self,
        identity: DeviceMmuPlatformDeviceIdentity,
    ) -> Result<(usize, u16), IommuError> {
        super::select_platform_route(
            self.units.iter().enumerate().flat_map(|(index, unit)| {
                unit.platform_routes.iter().map(move |route| (index, route))
            }),
            identity,
        )
    }
}

fn calc_iova_end(va_bits: u8) -> u64 {
    let width = match va_bits {
        33..=48 => va_bits as u32,
        49..=63 => 48,
        _ => 48,
    };
    1u64 << width
}

fn allocate_domain_id(unit: &mut AmdUnit) -> Result<u16, IommuError> {
    if unit.next_domain_id >= (u16::MAX as u32) {
        return Err(IommuError::HardwareError);
    }

    let domain_id = unit.next_domain_id as u16;
    unit.next_domain_id += 1;
    Ok(domain_id)
}

fn attach_source_id(
    unit: &mut AmdUnit,
    domain: &IommuDomain,
    source_id: u16,
) -> Result<(), IommuError> {
    let dte_requester_id =
        resolve_requester_id_alias(unit, source_id).ok_or(IommuError::Unsupported)?;
    write_dte(unit.dev_table_va, dte_requester_id, domain);
    let commands = [
        invalidate_dte_cmd(dte_requester_id),
        invalidate_pages_cmd(domain.domain_id),
    ];
    submit_serialized(unit, &commands)
}

fn unit_has_platform_route(unit: &AmdUnit, identity: DeviceMmuPlatformDeviceIdentity) -> bool {
    unit.platform_routes
        .iter()
        .any(|route| platform_route_matches(route, identity))
}

fn write_dte(dev_table_va: *mut u64, requester_id: u16, domain: &IommuDomain) {
    let idx = requester_id as usize * 4;
    let qw0 = PTE_P | (1 << 1) | (4u64 << 9) | (domain.root_phys & PTE_ADDR_MASK) | AMD_IR | AMD_IW;
    let qw1 = domain.domain_id as u64;
    unsafe {
        dev_table_va.add(idx + 1).write_volatile(qw1);
        dev_table_va.add(idx + 2).write_volatile(0);
        dev_table_va.add(idx + 3).write_volatile(0);
        dev_table_va.add(idx).write_volatile(qw0);
    }
}

#[inline]
fn invalidate_dte_cmd(requester_id: u16) -> (u64, u64) {
    ((0x2u64 << 60) | (requester_id as u64), 0)
}

#[inline]
fn invalidate_pages_cmd(domain_id: u16) -> (u64, u64) {
    let word0 = (0x3u64 << 60) | ((domain_id as u64) << 32);
    let word1 = 0x7fff_ffff_ffff_f003u64;
    (word0, word1)
}

#[inline]
fn completion_wait_cmd() -> (u64, u64) {
    ((0x1u64 << 60) | (1 << 2) | (1 << 1), 0)
}

fn submit_serialized(unit: &mut AmdUnit, commands: &[(u64, u64)]) -> Result<(), IommuError> {
    let required = commands.len() as u32 + 1;
    wait_for_command_slots(unit, required)?;
    clear_status_bits(unit.reg_base_va, STATUS_COM_WAIT_INT);

    for &(word0, word1) in commands {
        queue_command(unit, word0, word1);
    }
    let (wait0, wait1) = completion_wait_cmd();
    queue_command(unit, wait0, wait1);

    unsafe {
        write_reg64(
            unit.reg_base_va,
            CMD_TAIL,
            (unit.cmd_tail as u64) * CMD_ENTRY_SIZE as u64,
        );
    }

    wait_for_completion(unit)
}

fn wait_for_command_slots(unit: &mut AmdUnit, required: u32) -> Result<(), IommuError> {
    for _ in 0..CMD_POLL_LIMIT {
        let status = unsafe { read_reg64(unit.reg_base_va, STATUS_REG) };
        if (status & STATUS_CMD_BUF_RUN) == 0 {
            recover_command_path(unit);
            return Err(IommuError::HardwareError);
        }

        let head = command_head_slot(unit);
        let free = if head <= unit.cmd_tail {
            CMD_ENTRY_COUNT - (unit.cmd_tail - head) - 1
        } else {
            head - unit.cmd_tail - 1
        };
        if free >= required {
            return Ok(());
        }

        spin_loop();
    }

    recover_command_path(unit);
    Err(IommuError::HardwareError)
}

fn wait_for_completion(unit: &mut AmdUnit) -> Result<(), IommuError> {
    for _ in 0..CMD_POLL_LIMIT {
        let status = unsafe { read_reg64(unit.reg_base_va, STATUS_REG) };
        if (status & STATUS_COM_WAIT_INT) != 0 {
            clear_status_bits(unit.reg_base_va, STATUS_COM_WAIT_INT);
            return Ok(());
        }
        if (status & STATUS_CMD_BUF_RUN) == 0 {
            recover_command_path(unit);
            return Err(IommuError::HardwareError);
        }
        spin_loop();
    }

    recover_command_path(unit);
    Err(IommuError::HardwareError)
}

fn recover_command_path(unit: &mut AmdUnit) {
    drain_event_log(unit);
    let (status, head, tail) = unsafe {
        (read_reg64(unit.reg_base_va, STATUS_REG), read_reg64(unit.reg_base_va, CMD_HEAD), read_reg64(unit.reg_base_va, CMD_TAIL))
    };
    faults::report(unit.index, None, DeviceFaultClass::CommandQueue,
        IommuFaultRecord::AmdCommand { status, head, tail });
}

fn drain_event_log(unit: &mut AmdUnit) {
    let status = unsafe { read_reg64(unit.reg_base_va, STATUS_REG) };
    if status & STATUS_EVENT_OVERFLOW != 0 {
        faults::report(unit.index, None, DeviceFaultClass::QueueOverflow,
            IommuFaultRecord::QueueOverflow { register: STATUS_REG as u64, producer: status, consumer: unit.evt_head as u64 });
    }
    let features = unsafe { read_reg64(unit.reg_base_va, EXT_FEATURE_REG) };
    if features & (1 << 8) != 0 {
        let hardware_status = unsafe { read_reg64(unit.reg_base_va, 0x50) };
        if hardware_status & 1 != 0 {
            let words = unsafe { [read_reg64(unit.reg_base_va, 0x40), read_reg64(unit.reg_base_va, 0x48)] };
            faults::report(unit.index, None, DeviceFaultClass::Hardware,
                IommuFaultRecord::AmdHardware { words, status: hardware_status });
            unsafe { write_reg64(unit.reg_base_va, 0x50, hardware_status & 3); }
        }
    }
    let tail = unsafe { read_reg64(unit.reg_base_va, EVT_TAIL) };
    fence(Ordering::Acquire);
    let tail_slot = ((tail / EVT_ENTRY_SIZE as u64) % EVT_ENTRY_COUNT as u64) as u32;

    while unit.evt_head != tail_slot {
        let offset = unit.evt_head as usize * EVT_ENTRY_SIZE;
        let (word0, word1) = unsafe {
            let entry = unit.evt_log_va.add(offset) as *const u64;
            (entry.read_volatile(), entry.add(1).read_volatile())
        };
        if unit.skip_guest_event {
            unit.skip_guest_event = false;
            unit.evt_head = (unit.evt_head + 1) % EVT_ENTRY_COUNT;
            continue;
        }
        let kind = (word0 >> 60) as u8;
        if kind == 0x0a {
            unit.evt_head = (unit.evt_head + 1) % EVT_ENTRY_COUNT;
            continue;
        }
        let class = match kind {
            1 | 8 => DeviceFaultClass::Configuration,
            2 if word0 & (1 << 51) != 0 => DeviceFaultClass::InterruptRemapping,
            2 if word0 & ((1 << 52) | (1 << 55)) == ((1 << 52) | (1 << 55)) => DeviceFaultClass::Configuration,
            2 if word0 & ((1 << 52) | (1 << 54)) == ((1 << 52) | (1 << 54)) => DeviceFaultClass::Permission,
            2 => DeviceFaultClass::Translation,
            3 | 4 | 0x0c | 0x0e => DeviceFaultClass::Hardware,
            5 | 6 | 7 | 0x0b => DeviceFaultClass::CommandQueue,
            9 => DeviceFaultClass::PageRequest,
            0x0d => DeviceFaultClass::Permission,
            _ => DeviceFaultClass::Unknown,
        };
        unit.skip_guest_event = kind == 0x0b;
        let requester = if matches!(kind, 1 | 2 | 8 | 0x0d) {
            Some((word0 & 0xffff) as u32)
        } else { None };
        faults::report(unit.index, requester, class,
            IommuFaultRecord::Amd { code: kind, words: [word0, word1], status });
        unit.evt_head = (unit.evt_head + 1) % EVT_ENTRY_COUNT;
    }

    fence(Ordering::Release);
    unsafe {
        write_reg64(
            unit.reg_base_va,
            EVT_HEAD,
            (unit.evt_head as u64) * EVT_ENTRY_SIZE as u64,
        );
    }
    clear_status_bits(unit.reg_base_va, status & STATUS_EVENT_LOG_INT);
    if status & STATUS_EVENT_OVERFLOW != 0 && status & STATUS_EVENT_LOG_RUN == 0 {
        unsafe {
            let control = read_reg64(unit.reg_base_va, CONTROL_REG);
            write_reg64(unit.reg_base_va, CONTROL_REG, control & !CTRL_EVT_LOG_EN);
            write_reg64(unit.reg_base_va, EVT_HEAD, 0);
            write_reg64(unit.reg_base_va, EVT_TAIL, 0);
            unit.evt_head = 0;
            unit.skip_guest_event = false;
            clear_status_bits(unit.reg_base_va, STATUS_EVENT_OVERFLOW);
            write_reg64(unit.reg_base_va, CONTROL_REG, control);
        }
    }
}

#[inline]
fn queue_command(unit: &mut AmdUnit, word0: u64, word1: u64) {
    let offset = unit.cmd_tail as usize * CMD_ENTRY_SIZE;
    unsafe {
        let cmd_ptr = unit.cmd_buf_va.add(offset) as *mut u64;
        cmd_ptr.write_volatile(word0);
        cmd_ptr.add(1).write_volatile(word1);
    }
    unit.cmd_tail = (unit.cmd_tail + 1) % CMD_ENTRY_COUNT;
}

#[inline]
fn command_head_slot(unit: &AmdUnit) -> u32 {
    let head = unsafe { read_reg64(unit.reg_base_va, CMD_HEAD) };
    ((head / CMD_ENTRY_SIZE as u64) % CMD_ENTRY_COUNT as u64) as u32
}

fn unit_matches_requester_id(unit: &AmdUnit, requester_id: u16) -> bool {
    resolve_requester_id_alias(unit, requester_id).is_some()
}

fn resolve_requester_id_alias(unit: &AmdUnit, requester_id: u16) -> Option<u16> {
    enum RangeMapping {
        Identity,
        Alias(u16),
    }

    let mut fallback = None;
    let mut range_start = None;

    for entry in &unit.device_entries {
        match entry {
            AmdIvhdDeviceEntry::All { .. } => fallback = Some(requester_id),
            AmdIvhdDeviceEntry::Select {
                requester_id: entry_id,
                ..
            }
            | AmdIvhdDeviceEntry::ExtSelect {
                requester_id: entry_id,
                ..
            }
            | AmdIvhdDeviceEntry::AcpiHid {
                requester_id: entry_id,
                ..
            } => {
                if *entry_id == requester_id {
                    return Some(requester_id);
                }
            }
            AmdIvhdDeviceEntry::AliasSelect {
                requester_id: entry_id,
                used_id,
                ..
            }
            | AmdIvhdDeviceEntry::Special {
                requester_id: entry_id,
                used_id,
                ..
            } => {
                if *entry_id == requester_id {
                    return Some(*used_id);
                }
            }
            AmdIvhdDeviceEntry::StartRange {
                requester_id: entry_id,
                ..
            }
            | AmdIvhdDeviceEntry::ExtStartRange {
                requester_id: entry_id,
                ..
            } => range_start = Some((*entry_id, RangeMapping::Identity)),
            AmdIvhdDeviceEntry::AliasStartRange {
                requester_id: entry_id,
                used_id,
                ..
            } => range_start = Some((*entry_id, RangeMapping::Alias(*used_id))),
            AmdIvhdDeviceEntry::EndRange {
                requester_id: end_id,
                ..
            } => {
                if let Some((start_id, mapping)) = range_start.take() {
                    if requester_id >= start_id && requester_id <= *end_id {
                        return Some(match mapping {
                            RangeMapping::Identity => requester_id,
                            RangeMapping::Alias(used_id) => used_id,
                        });
                    }
                }
            }
            AmdIvhdDeviceEntry::Pad4
            | AmdIvhdDeviceEntry::Pad8
            | AmdIvhdDeviceEntry::Unknown { .. } => {}
        }
    }

    fallback
}

#[inline]
fn clear_status_bits(base: *mut u8, bits: u64) {
    if bits != 0 {
        unsafe { write_reg64(base, STATUS_REG, bits) };
    }
}

#[inline]
unsafe fn read_reg64(base: *mut u8, off: usize) -> u64 {
    unsafe { read_volatile(base.add(off) as *const u64) }
}

#[inline]
unsafe fn write_reg64(base: *mut u8, off: usize, v: u64) {
    unsafe { write_volatile(base.add(off) as *mut u64, v) }
}
