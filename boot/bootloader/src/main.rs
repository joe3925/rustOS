#![no_std]
#![no_main]

extern crate alloc;

#[cfg(target_arch = "aarch64")]
#[path = "aarch64.rs"]
mod arch;
#[cfg(target_arch = "x86_64")]
#[path = "x86_64.rs"]
mod arch;
mod framebuffer;
#[cfg(target_arch = "aarch64")]
mod mapper;
mod pe;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::convert::Infallible;
use core::mem::{forget, size_of};
use core::ptr::addr_of_mut;
use core::slice::from_raw_parts_mut;
use core::str::from_utf8;
use kernel_abi::{
    BootByteSlice, BootDriverInfo, BootInfo, BootPayload, BootSlice, FdtHeader, MAX_BOOT_DRIVERS,
    MAX_BOOT_MEMORY_REGIONS, MemoryRegion, MemoryRegionKind, MemoryRegions, Optional,
};
use registry_format::{SNAPSHOTS, WAL_PATH, recover};
use serde::Deserialize;
use toml::from_str;
use uefi::boot::{AllocateType, OpenProtocolAttributes, OpenProtocolParams};
use uefi::mem::memory_map::{MemoryMap, MemoryType};
use uefi::proto::loaded_image::LoadedImage;
use uefi::proto::media::block::BlockIO;
use uefi::proto::media::file::{Directory, File, FileAttribute, FileInfo, FileMode};
use uefi::proto::media::fs::SimpleFileSystem;
use uefi::proto::media::partition::PartitionInfo;
use uefi::system::with_config_table;
use uefi::table::cfg::ConfigTableEntry;
use uefi::{CString16, Guid, Status, boot, entry, guid, helpers, println};

type ActiveBootInfo = BootInfo<arch::ArchInfo>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u32,
    system: System,
    #[serde(default)]
    framebuffer: FrameBufferConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct System {
    partition: String,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FrameBufferConfig {
    width: Option<usize>,
    height: Option<usize>,
}

#[derive(PartialEq, Clone, Copy)]
struct SegmentPerms {
    write: bool,
    execute: bool,
}

struct Segment {
    virt: u64,
    phys: u64,
    size: u64,
    perms: SegmentPerms,
}

static mut INFO: ActiveBootInfo = ActiveBootInfo::empty();
static mut REGIONS: [MemoryRegion; MAX_BOOT_MEMORY_REGIONS] =
    [MemoryRegion::empty(); MAX_BOOT_MEMORY_REGIONS];

fn pages(len: usize) -> Result<&'static mut [u8], &'static str> {
    let count = len.div_ceil(4096);
    if count == 0 || count > 262144 {
        return Err("invalid allocation size");
    }
    let ptr = boot::allocate_pages(AllocateType::AnyPages, MemoryType::LOADER_DATA, count)
        .map_err(|_| "insufficient loader memory")?;
    unsafe {
        ptr.as_ptr().write_bytes(0, count * 4096);
        Ok(from_raw_parts_mut(ptr.as_ptr(), count * 4096))
    }
}

fn read(root: &mut Directory, path: &str, optional: bool) -> Result<Vec<u8>, &'static str> {
    let name = CString16::try_from(path.trim_start_matches("C:").replace('/', "\\").as_str())
        .map_err(|_| "invalid path")?;
    let mut file = match root.open(&name, FileMode::Read, FileAttribute::empty()) {
        Ok(file) => file.into_regular_file().ok_or("expected a regular file")?,
        Err(e) if optional && e.status() == Status::NOT_FOUND => return Ok(Vec::new()),
        Err(e) => {
            println!("open {path}: {e:?}");
            return Err("boot file unavailable");
        }
    };
    let len = file
        .get_boxed_info::<FileInfo>()
        .map_err(|_| "file metadata")?
        .file_size();
    if len > 256 * 1024 * 1024 || (len == 0 && !optional) {
        return Err("invalid boot file length");
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len as usize)
        .map_err(|_| "boot file allocation")?;
    bytes.resize(len as usize, 0);
    let mut remaining = &mut bytes[..];
    while !remaining.is_empty() {
        let count = file.read(remaining).map_err(|_| "file read error")?;
        if count == 0 {
            return Err("truncated boot file");
        }
        remaining = &mut remaining[count..];
    }
    Ok(bytes)
}

fn init() -> Result<Infallible, &'static str> {
    let config: Config = {
        let mut esp =
            boot::get_image_file_system(boot::image_handle()).map_err(|_| "EFI filesystem")?;
        let bytes = read(
            &mut esp.open_volume().map_err(|_| "ESP")?,
            "/EFI/rustOS/boot.toml",
            false,
        )?;
        from_str(from_utf8(&bytes).map_err(|_| "boot.toml encoding")?)
            .map_err(|_| "invalid boot.toml")?
    };
    if config.version != 1 {
        return Err("unsupported boot.toml version");
    }
    let guid: Guid = config
        .system
        .partition
        .parse()
        .map_err(|_| "invalid OS partition GUID")?;
    let mut selected = None;
    for handle in boot::find_handles::<SimpleFileSystem>().map_err(|_| "filesystem handles")? {
        let Ok(info) = boot::open_protocol_exclusive::<PartitionInfo>(handle) else {
            continue;
        };
        let Some(partition) = info.gpt_partition_entry() else {
            continue;
        };
        let id = partition.unique_partition_guid;
        if id == guid && selected.replace(handle).is_some() {
            return Err("ambiguous OS partition GUID");
        }
    }
    let handle = selected.ok_or("OS partition not found")?;
    let info = unsafe { &mut *addr_of_mut!(INFO) };
    info.system_partition = guid.to_bytes();
    info.read_only = unsafe {
        boot::open_protocol::<BlockIO>(
            OpenProtocolParams {
                handle,
                agent: boot::image_handle(),
                controller: None,
            },
            OpenProtocolAttributes::GetProtocol,
        )
    }
    .map_err(|_| "OS volume media")?
    .media()
    .is_read_only();
    println!("rustOS: system volume {guid}, read-only={}", info.read_only);
    with_config_table(|entries| {
        for entry in entries {
            match entry.guid {
                ConfigTableEntry::ACPI2_GUID => {
                    info.rsdp_addr = Optional::Some(entry.address as u64)
                }
                ConfigTableEntry::ACPI_GUID if info.rsdp_addr == Optional::None => {
                    info.rsdp_addr = Optional::Some(entry.address as u64)
                }
                id if id == guid!("b1b621d5-f19c-41a5-830b-d9152c69aae0") => {
                    info.fdt_header = Optional::Some(entry.address as *const FdtHeader)
                }
                _ => {}
            }
        }
    });
    info.framebuffer = match framebuffer::framebuffer(&config.framebuffer) {
        Ok(fb) => {
            println!(
                "rustOS: framebuffer {}x{}",
                fb.info().width,
                fb.info().height
            );
            Optional::Some(fb)
        }
        Err(reason) => {
            println!("rustOS: no framebuffer ({reason:?})");
            Optional::None
        }
    };
    let segments = {
        let mut fs = boot::open_protocol_exclusive::<SimpleFileSystem>(handle)
            .map_err(|_| "OS filesystem")?;
        let mut root = fs.open_volume().map_err(|_| "OS filesystem root")?;
        let segments = pe::load(&read(&mut root, "/system/kernel.exe", false)?, info)?;
        let a = read(&mut root, SNAPSHOTS[0], true)?;
        let b = read(&mut root, SNAPSHOTS[1], true)?;
        let wal = read(&mut root, WAL_PATH, true)?;
        let state = recover([&a, &b], &wal)?;
        let services = &state
            .registry
            .root
            .get("SYSTEM")
            .and_then(|s| s.sub_keys.get("CurrentControlSet"))
            .and_then(|s| s.sub_keys.get("Services"))
            .ok_or("missing service registry")?
            .sub_keys;
        let mut files = Vec::new();
        let mut size = a.len() + b.len() + wal.len();
        let mut seen = BTreeSet::new();
        for (name, key) in services {
            if key.string("Type") == Some("UserService") || key.number("Start") != Some(0) {
                continue;
            }
            if files.len() == MAX_BOOT_DRIVERS
                || name.is_empty()
                || name.contains(['/', '\\', '\0'])
                || !seen.insert(name.to_ascii_lowercase())
            {
                return Err("invalid boot service set");
            }
            let image = key.string("ImagePath").ok_or("missing driver image path")?;
            let toml = key
                .string("TomlPath")
                .ok_or("missing driver configuration path")?;
            for path in [image, toml] {
                if !(path.starts_with("C:/") || path.starts_with("C:\\"))
                    || path[3..].contains([':', '\0'])
                    || path[3..]
                        .split(['/', '\\'])
                        .any(|p| p.is_empty() || p == "." || p == "..")
                {
                    return Err("invalid driver path");
                }
            }
            if !matches!(key.number("Role"), Some(0..=2))
                || key.number("UnloadPolicy").unwrap_or(0) > 1
            {
                return Err("invalid boot driver metadata");
            }
            let dll = read(&mut root, image, false)?;
            let cfg = read(&mut root, toml, false)?;
            size += size_of::<BootDriverInfo>()
                + name.len()
                + image.len()
                + toml.len()
                + dll.len()
                + cfg.len();
            if size > 256 * 1024 * 1024 {
                return Err("boot payload too large");
            }
            files.push((name, key, image, toml, dll, cfg));
        }
        if files.is_empty() {
            return Err("no boot drivers");
        }
        let arena = pages(size)?;
        let phys = arena.as_ptr() as u64;
        let virt = phys
            .checked_add(arch::OFFSET)
            .ok_or("boot payload address")?;
        let count = files.len();
        let mut offset = count * size_of::<BootDriverInfo>();
        let (table, data) = arena.split_at_mut(offset);
        let first = offset;
        let mut store = |source: &[u8]| {
            let start = offset;
            offset += source.len();
            data[start - first..offset - first].copy_from_slice(source);
            unsafe {
                BootByteSlice::from_raw_parts((virt + start as u64) as *const u8, source.len())
            }
        };
        for (i, (name, key, image, toml, dll, cfg)) in files.into_iter().enumerate() {
            let entry = BootDriverInfo {
                service_name: store(name.as_bytes()),
                image_path: store(image.as_bytes()),
                toml_path: store(toml.as_bytes()),
                image: store(&dll),
                toml: store(&cfg),
                role: key.number("Role").ok_or("missing driver role")?,
                unload: key.number("UnloadPolicy").unwrap_or(0),
            };
            unsafe {
                table
                    .as_mut_ptr()
                    .cast::<BootDriverInfo>()
                    .add(i)
                    .write(entry);
            }
        }
        info.payload = BootPayload {
            physical_address: phys,
            page_count: size.div_ceil(4096) as u64,
            snapshots: [store(&a), store(&b)],
            wal: store(&wal),
            drivers: unsafe { BootSlice::from_raw_parts(virt as *const BootDriverInfo, count) },
        };
        println!(
            "rustOS: loaded {count} boot drivers, {size} bytes including registry and metadata"
        );
        segments
    };
    let (base, len) = boot::open_protocol_exclusive::<LoadedImage>(boot::image_handle())
        .map_err(|_| "EFI application")?
        .info();
    let stack = pages(1024 * 1024)?;
    let top = stack.as_ptr() as u64 + stack.len() as u64;
    let map = boot::memory_map(MemoryType::LOADER_DATA).map_err(|_| "UEFI memory map")?;
    let length = map
        .entries()
        .filter(|d| {
            !matches!(
                d.ty,
                MemoryType::MMIO | MemoryType::MMIO_PORT_SPACE | MemoryType::RESERVED
            )
        })
        .map(|d| d.phys_start + d.page_count * 4096)
        .max()
        .ok_or("empty memory map")?;
    info.arch_info.physical_memory_offset = arch::OFFSET;
    info.arch_info.physical_memory_len = length;
    arch::enter(info, &segments, top, base as u64, len, &map)
}

unsafe fn exit(info: &mut ActiveBootInfo) {
    let map = unsafe { boot::exit_boot_services(Some(MemoryType::LOADER_DATA)) };
    let regions = unsafe { &mut *addr_of_mut!(REGIONS) };
    let mut count = 0;
    for descriptor in map.entries() {
        let start = descriptor.phys_start;
        let end = start + descriptor.page_count * 4096;
        if start == end {
            continue;
        }
        let kind = match descriptor.ty {
            MemoryType::BOOT_SERVICES_CODE
            | MemoryType::BOOT_SERVICES_DATA
            | MemoryType::CONVENTIONAL => MemoryRegionKind::Usable,
            MemoryType::LOADER_CODE | MemoryType::LOADER_DATA => MemoryRegionKind::Bootloader,
            _ => MemoryRegionKind::Reserved,
        };
        if count > 0 && regions[count - 1].kind == kind && regions[count - 1].end == start {
            regions[count - 1].end = end;
        } else {
            regions[count] = MemoryRegion { start, end, kind };
            count += 1;
        }
    }
    info.memory_regions = unsafe { MemoryRegions::from_raw_parts(regions.as_mut_ptr(), count) };
    forget(map);
}

#[entry]
fn main() -> Status {
    if helpers::init().is_err() {
        return Status::LOAD_ERROR;
    }
    match init() {
        Err(error) => {
            println!("rustOS boot error: {error}");
            Status::LOAD_ERROR
        }
        Ok(never) => match never {},
    }
}
