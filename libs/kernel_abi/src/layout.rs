#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootVirtualLayout {
    pub kernel_image_base: u64,
}

pub mod x86_64 {
    use super::BootVirtualLayout;

    pub const BOOT_VIRTUAL_LAYOUT: BootVirtualLayout = BootVirtualLayout {
        kernel_image_base: 0xFFFF_8000_0000_0000,
    };
}

pub mod aarch64 {
    use super::BootVirtualLayout;

    pub const BOOT_VIRTUAL_LAYOUT: BootVirtualLayout = BootVirtualLayout {
        kernel_image_base: 0xFFFF_8000_0000_0000,
    };
}

pub fn boot_virtual_layout(target_arch: &str) -> Option<BootVirtualLayout> {
    match target_arch {
        "x86_64" => Some(x86_64::BOOT_VIRTUAL_LAYOUT),
        "aarch64" => Some(aarch64::BOOT_VIRTUAL_LAYOUT),
        _ => None,
    }
}
