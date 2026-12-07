use alloc::sync::Arc;
use crate::device::{DeviceObject, Protocol, ProtocolHandle, ProtocolId};
use crate::error::KernelError;
use crate::pci::{EcamSegment, PrtEntry};
use alloc::vec::Vec;

checked_protocol!(AcpiPciProtocol, AcpiPciProtocolVTable, 0x10000000000000000000000000000005, {
    get_ecam_segments() -> Vec<EcamSegment>,
    get_prt_entries() -> Vec<PrtEntry>,
});
