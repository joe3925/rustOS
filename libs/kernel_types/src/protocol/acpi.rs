use crate::error::KernelError;
use kernel_macros::protocol;
use crate::pci::{EcamSegment, PrtEntry};
use alloc::vec::Vec;

#[protocol]
pub trait AcpiPciProtocol {
    fn get_ecam_segments(&self) -> Result<Vec<EcamSegment>, KernelError>;
    fn get_prt_entries(&self) -> Result<Vec<PrtEntry>, KernelError>;
}
