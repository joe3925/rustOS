use aarch64::BOOT_VIRTUAL_LAYOUT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootVirtualLayout {
    pub kernel_image_base: u64,
    pub stub_image_base: u64,
    pub stub_dynamic_range_start: u64,
    pub stub_dynamic_range_end: u64,
}

impl BootVirtualLayout {
    const fn checked(self) -> Self {
        assert!(self.kernel_image_base < self.stub_image_base);
        assert!(self.stub_image_base < self.stub_dynamic_range_start);
        assert!(self.stub_dynamic_range_start < self.stub_dynamic_range_end);
        self
    }
}

pub mod x86_64 {
    use super::BootVirtualLayout;

    pub const BOOT_VIRTUAL_LAYOUT: BootVirtualLayout = BootVirtualLayout {
        kernel_image_base: 0xFFFF_8000_0000_0000,
        stub_image_base: 0xFFFF_8200_0000_0000,
        stub_dynamic_range_start: 0xFFFF_8300_0000_0000,
        stub_dynamic_range_end: 0xFFFF_9000_0000_0000,
    }.checked();


}

pub mod aarch64 {
    use super::BootVirtualLayout;

    pub const BOOT_VIRTUAL_LAYOUT: BootVirtualLayout = BootVirtualLayout {
        kernel_image_base: 0xFFFF_8000_0000_0000,
        stub_image_base: 0xFFFF_8200_0000_0000,
        stub_dynamic_range_start: 0xFFFF_8300_0000_0000,
        stub_dynamic_range_end: 0xFFFF_9000_0000_0000,
    }.checked();
}

pub fn boot_virtual_layout(target_arch: &str) -> Option<BootVirtualLayout> {
    match target_arch {
        "x86_64" => Some(x86_64::BOOT_VIRTUAL_LAYOUT),
        "aarch64" => Some(BOOT_VIRTUAL_LAYOUT),
        _ => None,
    }
}
