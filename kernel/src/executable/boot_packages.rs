use crate::drivers::pnp::driver_index::{driver_integrity, read_driver_package};
use crate::memory::paging::frame_alloc::KernelFrameAllocator;
use crate::memory::paging::types::MappingSize;
use crate::security::{AccessToken, SYSTEM_USER, SYSTEM_GROUP, INITIAL_IDENTITY, Launch, Security};
use crate::util::boot_info;
use crate::{BOOT_PAYLOAD, registry};
use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::mem::{align_of, size_of};
use core::ops::{Deref, Range};
use core::slice::from_raw_parts;
use core::str::from_utf8;
use kernel_abi::{BootSlice, MAX_BOOT_DRIVERS, MemoryRegionKind};
use kernel_types::arch::PhysAddr;
use kernel_types::device::DriverPackage;
use kernel_types::fs::Path;
use kernel_types::pnp::BootType;
use spin::Mutex;
use user_types::security::Privileges;
use user_types::startup::ImageIntegrity;

pub(crate) static INITIAL_PROCESS: Mutex<Option<Launch>> = Mutex::new(None);
pub(super) const SYSTEM_LIBRARY_DIRECTORY: &str = "C:/system/lib";
pub(super) const SYSTEM_LIBRARIES: &[&str] = &["user_std.dll"];

struct BootArena {
    physical_address: u64,
    range: Range<usize>,
}

impl BootArena {
    fn checked<'a, T>(&'a self, slice: &'a BootSlice<T>) -> &'a [T] {
        if slice.is_empty() {
            return &[];
        }
        let start = slice.as_ptr() as usize;
        let end = slice
            .len()
            .checked_mul(size_of::<T>())
            .and_then(|len| start.checked_add(len))
            .expect("boot data range overflow");
        assert!(
            start.is_multiple_of(align_of::<T>())
                && self.range.start <= start
                && end <= self.range.end,
            "invalid boot data range"
        );
        slice.as_slice()
    }
}

impl Drop for BootArena {
    fn drop(&mut self) {
        unsafe {
            KernelFrameAllocator::release_reserved_mapping_frame(
                PhysAddr::new(self.physical_address),
                MappingSize {
                    bytes: self.range.len() as u64,
                },
            );
        }
    }
}

pub(crate) struct BootImage {
    arena: Arc<BootArena>,
    offset: usize,
    len: usize,
}

impl Deref for BootImage {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        unsafe {
            from_raw_parts(
                (self.arena.range.start + self.offset) as *const u8,
                self.len,
            )
        }
    }
}

pub(crate) struct BootstrappedDriver {
    pub package: Arc<DriverPackage>,
    pub image: BootImage,
    pub integrity: ImageIntegrity,
}

pub(crate) fn take_boot_drivers() -> Vec<BootstrappedDriver> {
    let boot = boot_info();
    let payload = BOOT_PAYLOAD
        .lock()
        .take()
        .expect("boot payload already consumed")
        .0;
    let phys = payload.physical_address;
    let len = payload
        .page_count
        .checked_mul(4096)
        .expect("boot payload size overflow");
    let end = phys.checked_add(len).expect("boot payload range overflow");
    assert!(len > 0 && phys.is_multiple_of(4096) && end <= boot.arch_info.physical_memory_len);
    assert!(
        boot.memory_regions
            .iter()
            .any(|r| r.kind == MemoryRegionKind::Bootloader && r.start <= phys && end <= r.end),
        "boot payload was not reserved"
    );
    let offset = boot.arch_info.physical_memory_offset;
    let top = offset.checked_add(end).expect("boot mapping overflow");
    let range = (top - len) as usize..top as usize;
    let arena = Arc::new(BootArena {
        physical_address: phys,
        range,
    });
    assert!((1..=MAX_BOOT_DRIVERS).contains(&payload.drivers.len()));
    registry::init(
        [
            arena.checked(&payload.snapshots[0]),
            arena.checked(&payload.snapshots[1]),
        ],
        arena.checked(&payload.wal),
        boot.read_only,
    )
    .expect("invalid boot registry");

    let path = arena.checked(&payload.initial_path);
    let image = arena.checked(&payload.initial_image);
    let libraries = arena.checked(&payload.library_paths);
    if !path.is_empty() {
        assert!(!image.is_empty(), "empty initial executable");
        let path = Path::parse(from_utf8(path).expect("invalid initial path"), None)
            .expect("invalid initial path");
        let directory = path.parent().expect("missing initial process directory");
        assert!(directory.file_name().is_some(), "initial process needs a protected directory");
        let library_paths = from_utf8(libraries).expect("invalid library path encoding")
            .split_terminator('\0')
            .map(|raw| Path::parse(raw, None).expect("invalid boot library directory"))
            .collect();
        let security = Security {
            identity: INITIAL_IDENTITY,
            token: Some(AccessToken {
                user_id: SYSTEM_USER,
                groups: Arc::from([SYSTEM_GROUP]),
                deny_only: Arc::from([]),
                privileges: Privileges::all(),
                devices: Default::default(),
            }),
            trusted_directory: Some(Arc::new(directory)),
            library_paths,
            snapshot: None,
        };
        *INITIAL_PROCESS.lock() = Some(Launch {
            image: path,
            image_integrity: None,
            boot_image: Some(BootImage {
                arena: arena.clone(),
                offset: image.as_ptr() as usize - arena.range.start,
                len: image.len(),
            }),
            security: Arc::new(security),
            bootstrap_queue: None,
            stdio: [None, None, None],
            working_directory: None,
            arguments: Vec::new(),
            environment: Vec::new(),
        });
    } else {
        assert!(image.is_empty() && libraries.is_empty(), "incomplete userspace boot payload");
    }

    let mut names = BTreeSet::new();
    let mut drivers = Vec::with_capacity(payload.drivers.len());
    for info in arena.checked(&payload.drivers) {
        let name = from_utf8(arena.checked(&info.service_name)).expect("invalid boot service name");
        assert!(
            !name.is_empty()
                && !name.contains(['/', '\\', '\0'])
                && names.insert(name.to_ascii_lowercase()),
            "invalid or duplicate boot service {name}"
        );
        let package = read_driver_package(name).expect("boot service missing from registry");
        let image_path =
            from_utf8(arena.checked(&info.image_path)).expect("invalid boot driver path");
        let toml_path = from_utf8(arena.checked(&info.toml_path)).expect("invalid boot TOML path");
        assert!(
            package.start == BootType::Boot
                && package.role as u32 == info.role
                && package.unload as u32 == info.unload
                && package.toml_path == toml_path
                && package.image_path
                    == Path::from_string(image_path).expect("invalid driver path"),
            "boot service metadata mismatch for {name}"
        );
        let toml = from_utf8(arena.checked(&info.toml)).expect("invalid boot driver TOML encoding");
        let image = arena.checked(&info.image);
        assert!(
            !toml.is_empty() && !image.is_empty(),
            "empty boot file for {name}"
        );
        drivers.push(BootstrappedDriver {
            package,
            integrity: driver_integrity(name, toml.as_bytes())
                .unwrap_or_else(|| panic!("missing or invalid boot driver checksum for {name}")),
            image: BootImage {
                arena: arena.clone(),
                offset: image.as_ptr() as usize - arena.range.start,
                len: image.len(),
            },
        });
    }
    drivers
}
