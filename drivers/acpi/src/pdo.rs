use alloc::sync::Arc;
use alloc::vec::Vec;
use aml::aml::namespace::AmlName;
use crate::aml::{AmlContext, McfgSeg, PrtEntry};
use spin::RwLock;

#[repr(C)]
pub struct AcpiPdoExt {
    pub acpi_path: AmlName,
    pub ctx: Arc<RwLock<AmlContext>>,
    pub ecam: Vec<McfgSeg>,
    pub prt: Vec<PrtEntry>,
}
