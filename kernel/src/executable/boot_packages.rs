use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;
use kernel_abi::{BootByteSlice, BootPackage, MAX_BOOT_PACKAGES};
use crate::util::boot_info;

#[derive(Clone)]
pub struct BootPkg {
    pub name: String,
    pub toml: Vec<u8>,
    pub image: Vec<u8>,
}

pub fn take_boot_packages() -> Vec<BootPkg> {

    let boot = boot_info();
    let packages = &boot.boot_packages;
    if packages.len() > MAX_BOOT_PACKAGES {
        panic!("boot info contains too many boot packages");
    }
    validate_stub_slice(
        packages.as_ptr() as usize,
        packages
            .len()
            .saturating_mul(size_of::<BootPackage>()),
        boot.stub_base,
        boot.stub_size,
        "boot package table",
    );
    let descriptors = packages.as_slice();
    let mut names = BTreeSet::new();
    let mut owned = Vec::with_capacity(descriptors.len());
    for descriptor in descriptors {
        let name_bytes = copy_stub_bytes(&descriptor.name, boot.stub_base, boot.stub_size, "name");
        let name = String::from_utf8(name_bytes).expect("boot package name is not UTF-8");
        if name.is_empty()
            || name.contains('/')
            || name.contains('\\')
            || name.contains('\0')
            || name.contains("..")
        {
            panic!("invalid boot package name `{name}`");
        }
        if !names.insert(name.clone()) {
            panic!("duplicate boot package `{name}` in boot info");
        }
        let toml = copy_stub_bytes(
            &descriptor.configuration,
            boot.stub_base,
            boot.stub_size,
            "configuration",
        );
        let image = copy_stub_bytes(&descriptor.image, boot.stub_base, boot.stub_size, "image");
        if toml.is_empty() || image.is_empty() {
            panic!("boot package `{name}` contains an empty artifact");
        }
        owned.push(BootPkg { name, toml, image });
    }
    owned
}

fn copy_stub_bytes(
    bytes: &BootByteSlice,
    stub_base: u64,
    stub_size: u64,
    what: &str,
) -> Vec<u8> {
    validate_stub_slice(
        bytes.as_ptr() as usize,
        bytes.len(),
        stub_base,
        stub_size,
        what,
    );
    bytes.as_slice().to_vec()
}

fn validate_stub_slice(ptr: usize, len: usize, stub_base: u64, stub_size: u64, what: &str) {
    if len == 0 {
        return;
    }
    if ptr == 0 {
        panic!("boot package {what} has a null pointer");
    }
    let start = ptr as u64;
    let end = start
        .checked_add(len as u64)
        .expect("boot package range overflow");
    let stub_end = stub_base
        .checked_add(stub_size)
        .expect("kernel stub range overflow");
    if start < stub_base || end > stub_end {
        panic!("boot package {what} lies outside kernel stub memory");
    }
}
