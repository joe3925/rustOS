use kernel_api::kernel_types::pci::PciBusResources;

#[repr(C)]
pub struct AcpiPdoExt {
    pub resources: PciBusResources,
}
