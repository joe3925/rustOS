use alloc::vec::Vec;
use core::mem::replace;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PciCapabilityError {
    ConfigUnavailable,
    InvalidPointer,
}

#[derive(Clone, Copy, Debug)]
pub struct PciCapability {
    pub offset: u16,
    pub header: u32,
}

pub struct PciCapabilities<F> {
    read32: F,
    next: u16,
    visited: u64,
}

impl<F: FnMut(u16) -> Option<u32>> PciCapabilities<F> {
    pub fn new(mut read32: F) -> Result<Self, PciCapabilityError> {
        let status = read32(4).ok_or(PciCapabilityError::ConfigUnavailable)?;
        let next = if status & (1 << 20) == 0 {
            0
        } else {
            (read32(0x34).ok_or(PciCapabilityError::ConfigUnavailable)? & 0xff) as u16
        };
        Ok(Self { read32, next, visited: 0 })
    }
}

impl<F: FnMut(u16) -> Option<u32>> Iterator for PciCapabilities<F> {
    type Item = Result<PciCapability, PciCapabilityError>;

    fn next(&mut self) -> Option<Self::Item> {
        let offset = replace(&mut self.next, 0);
        if offset == 0 {
            return None;
        }
        if !(0x40..=0xfc).contains(&offset) || offset & 3 != 0 {
            return Some(Err(PciCapabilityError::InvalidPointer));
        }
        let bit = 1u64 << (offset / 4);
        if self.visited & bit != 0 {
            return Some(Err(PciCapabilityError::InvalidPointer));
        }
        self.visited |= bit;
        let Some(header) = (self.read32)(offset) else {
            return Some(Err(PciCapabilityError::ConfigUnavailable));
        };
        self.next = ((header >> 8) & 0xff) as u16;
        Some(Ok(PciCapability { offset, header }))
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, kernel_macros::ProtocolType)]
pub struct EcamSegment {
    pub base: u64,
    pub seg: u16,
    pub start_bus: u8,
    pub end_bus: u8,
}

impl EcamSegment {
    #[inline]
    pub const fn new(base: u64, seg: u16, start_bus: u8, end_bus: u8) -> Self {
        Self {
            base,
            seg,
            start_bus,
            end_bus,
        }
    }

    #[inline]
    pub const fn contains_bus(&self, bus: u8) -> bool {
        bus >= self.start_bus && bus <= self.end_bus
    }

    #[inline]
    pub const fn config_space_phys_addr(&self, bus: u8, dev: u8, func: u8, offset: u16) -> u64 {
        self.base
            + ((bus as u64) << 20)
            + ((dev as u64) << 15)
            + ((func as u64) << 12)
            + (offset as u64)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PciConfigAddress {
    pub segment: u16,
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub offset: u16,
}

impl PciConfigAddress {
    #[inline]
    pub const fn new(segment: u16, bus: u8, device: u8, function: u8, offset: u16) -> Self {
        Self {
            segment,
            bus,
            device,
            function,
            offset,
        }
    }

    #[inline]
    pub const fn aligned_u32_offset(self) -> u16 {
        self.offset & !3
    }
}


#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, kernel_macros::ProtocolType)]
pub enum PciConfigWidth {
    Byte = 1,
    Word = 2,
    Dword = 4,
}

#[derive(Clone, Debug)]
pub enum PciConfiguration {
    Ecam(Vec<EcamSegment>),
    Platform { segment: u16, start_bus: u8, end_bus: u8 },
}

#[derive(Clone, Debug)]
pub struct PciBusResources {
    pub configuration: PciConfiguration,
    pub routes: Vec<PrtEntry>,
    pub windows: Vec<PciWindow>,
}

#[derive(Clone, Copy, Debug)]
pub enum PciWindow {
    Memory { start: u64, length: u64, flags: u32 },
    Port { start: u64, length: u64, flags: u32 },
    Interrupt { vector: u32, level: bool, sharable: bool },
}

#[repr(C)]
#[derive(Clone, Copy, Debug, kernel_macros::ProtocolType)]
pub struct PrtEntry {
    pub device: u8,
    pub pin: u8,
    pub gsi: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, kernel_macros::ProtocolType)]
pub enum BarKind {
    None,
    Io,
    Mem32,
    Mem64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, kernel_macros::ProtocolType)]
pub struct Bar {
    pub kind: BarKind,
    pub base: u64,
    pub size: u64,
    pub prefetch: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, kernel_macros::ProtocolType)]
pub struct MsixInfo {
    pub cap_offset: u16,
    pub table_bar: u8,
    pub table_offset: u32,
    pub table_size: u16,
    pub pba_bar: u8,
    pub pba_offset: u32,
}

impl Default for Bar {
    fn default() -> Self {
        Bar {
            kind: BarKind::None,
            base: 0,
            size: 0,
            prefetch: false,
        }
    }
}
