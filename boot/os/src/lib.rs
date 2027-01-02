use driver_package::{Driver, key, set};
use fatfs::{
    Dir, FatType, FileSystem, FormatVolumeOptions, FsOptions, ReadWriteSeek, format_volume,
};
use fscommon::StreamSlice;
use gpt::GptConfig;
use gpt::disk::LogicalBlockSize;
use gpt::mbr::ProtectiveMBR;
use gpt::partition::Partition;
use gpt::partition_types::{BASIC, EFI};
use kernel_abi::MAX_BOOT_DRIVERS;
use registry_format::{
    Registry, RegistrySnapshot, SCHEMA_VERSION, SNAPSHOT_VERSION, SNAPSHOTS, encode_frame,
    image_binding, image_checksum, value,
};
use std::collections::BTreeSet;
use std::error::Error;
use std::fs::{File, create_dir_all, read, read_dir, read_to_string};
use std::io::{Read, copy};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;

const MIB: u64 = 1024 * 1024;
const CLASS_LIST: &[(&str, &str)] = &[
    ("disk", "Block storage"),
    ("volume", "Mountable partitions"),
    ("kbd", "Keyboards"),
    ("mouse", "Pointing devices"),
    ("hid", "Human Interface Devices"),
    ("display", "Display controller"),
    ("gpu", "3D accelerator"),
    ("net", "Network adapters"),
    ("usb", "USB host controllers / hubs"),
    ("battery", "Battery / power sources"),
    ("wifi", "Wireless LAN"),
    ("serial", "Serial ports / UART"),
    ("parallel", "Parallel ports"),
];

pub enum ImageOutput<'a> {
    Disk(&'a Path),
    Directory(&'a Path),
}

pub struct ImageRequest<'a> {
    pub kernel: &'a Path,
    pub loader: &'a Path,
    pub initial_process: &'a str,
    pub target: &'a str,
    pub output: ImageOutput<'a>,
    pub boot_drivers: Option<&'a [String]>,
    pub drivers: Vec<(&'a str, &'a Path, &'a Path)>,
}

fn write_system_files(
    request: &ImageRequest<'_>,
    mut write: impl FnMut(&str, &mut dyn Read) -> Result<(), Box<dyn Error>>,
) -> Result<Vec<String>, Box<dyn Error>> {
    let mut overrides = BTreeSet::new();
    if let Some(drivers) = request.boot_drivers {
        let installed: BTreeSet<_> = request.drivers.iter().map(|(name, _, _)| *name).collect();
        for name in drivers {
            if !installed.contains(name.as_str()) {
                return Err(format!("boot driver {name} is not in the platform packages").into());
            }
            if !overrides.insert(name.as_str()) {
                return Err(format!("duplicate boot driver {name}").into());
            }
        }
    }
    write("system/kernel.exe", &mut File::open(request.kernel)?)?;
    let mut registry = Registry {
        schema_version: SCHEMA_VERSION,
        ..Registry::default()
    };
    set(
        key(&mut registry, "SYSTEM/SETUP")?,
        "FirstBoot",
        value::Value::Bool(true),
    );
    for &(class, description) in CLASS_LIST {
        let k = key(
            &mut registry,
            &format!("SYSTEM/CurrentControlSet/Class/{class}"),
        )?;
        set(k, "Class", value::Value::Str(String::new()));
        set(k, "Description", value::Value::Str(description.into()));
        set(k, "Version", value::Value::U32(1));
        for list in ["UpperFilters", "LowerFilters", "Members"] {
            k.sub_keys.entry(list.into()).or_default();
        }
    }
    let mut seen = BTreeSet::new();
    let mut selected = request.boot_drivers.unwrap_or_default().to_vec();
    for &(name, configuration, binary) in &request.drivers {
        let text = read_to_string(configuration)?;
        let driver = Driver::parse(&text).map_err(|error| format!("{name}: {error}"))?;
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(format!("duplicate driver package {name}").into());
        }
        let (image_path, toml_path) = driver.paths(name);
        let boot = request.boot_drivers.map(|_| overrides.contains(name));
        let image = read(binary)?;
        let checksum = image_checksum(&image_binding(name, text.as_bytes()), &image);
        if driver.register(&mut registry, name, boot, checksum)? && boot.is_none() {
            selected.push(name.to_owned());
        }
        write(&image_path[3..], &mut image.as_slice())?;
        write(&toml_path[3..], &mut text.as_bytes())?;
    }
    if !(1..=MAX_BOOT_DRIVERS).contains(&selected.len()) {
        return Err(format!("expected between 1 and {MAX_BOOT_DRIVERS} boot drivers").into());
    }
    let snapshot = encode_frame(
        SNAPSHOT_VERSION,
        0,
        &RegistrySnapshot {
            registry: Some(registry),
        },
    )?;
    write(&SNAPSHOTS[0][3..], &mut snapshot.as_slice())?;
    Ok(selected)
}

fn write_efi_files(
    target: &str,
    loader: &Path,
    system: Option<&Partition>,
    initial_process: &str,
    boot_drivers: Option<&[String]>,
    mut write: impl FnMut(&str, &mut dyn Read) -> Result<(), Box<dyn Error>>,
) -> Result<(), Box<dyn Error>> {
    let fallback = match target {
        "aarch64-unknown-uefi" => "EFI/BOOT/BOOTAA64.EFI",
        "x86_64-unknown-uefi" => "EFI/BOOT/BOOTX64.EFI",
        _ => return Err("unsupported UEFI architecture".into()),
    };
    let drivers = match boot_drivers {
        Some(names) => format!("boot_drivers = {}\n", toml::Value::try_from(names)?),
        None => String::new(),
    };
    let partition = match system {
        Some(system) => format!("partition = \"{}\"\n", system.part_guid),
        None => String::new(),
    };
    let config = format!(
        "version = 1\n[system]\n{partition}{drivers}\
         [framebuffer]\nwidth = 1280\nheight = 720\n[userspace]\ninitial_process = {}\n",
        toml::Value::String(initial_process.to_owned())
    );
    write(fallback, &mut File::open(loader)?)?;
    write("EFI/Leeward/boot.toml", &mut config.as_bytes())
}

pub fn format_efi_partition(
    mut volume: impl ReadWriteSeek,
    sector_size: u16,
    target: &str,
    loader: &Path,
    system: &Partition,
    initial_process: &str,
    boot_drivers: Option<&[String]>,
) -> Result<(), Box<dyn Error>> {
    let options = FormatVolumeOptions::new()
        .fat_type(FatType::Fat32)
        .bytes_per_sector(sector_size);
    format_volume(&mut volume, options)?;
    volume.rewind()?;
    let fs = FileSystem::new(volume, FsOptions::new())?;
    if fs.fat_type() != FatType::Fat32 {
        return Err("EFI partition is too small for FAT32".into());
    }
    write_efi_files(
        target,
        loader,
        Some(system),
        initial_process,
        boot_drivers,
        |path, source| write_image_entry(&fs.root_dir(), path, source),
    )?;
    fs.unmount()?;
    Ok(())
}

pub fn create_uefi_image(request: ImageRequest<'_>) -> Result<PathBuf, Box<dyn Error>> {
    let output = match request.output {
        ImageOutput::Disk(output) => output,
        ImageOutput::Directory(dir) => {
            create_dir_all(dir)?;
            if read_dir(dir)?.next().is_some() {
                return Err(format!("staging directory is not empty: {}", dir.display()).into());
            }
            let write = |path: &str, source: &mut dyn Read| -> Result<(), Box<dyn Error>> {
                let destination = dir.join(path);
                create_dir_all(destination.parent().ok_or("invalid staging path")?)?;
                copy(source, &mut File::create_new(destination)?)?;
                Ok(())
            };
            let drivers = write_system_files(&request, write)?;
            write_efi_files(
                request.target,
                request.loader,
                None,
                request.initial_process,
                Some(&drivers),
                write,
            )?;
            return Ok(dir.to_owned());
        }
    };
    let dir = output.parent().ok_or("invalid image path")?;
    create_dir_all(dir)?;
    let mut image = NamedTempFile::new_in(dir)?;
    let disk = image.as_file_mut();
    let esp_size = 64 * MIB;
    let os_size = 256 * MIB;
    let disk_size = esp_size + os_size + 4 * MIB;
    disk.set_len(disk_size)?;
    ProtectiveMBR::with_lb_size((disk_size / 512 - 1) as u32).overwrite_lba0(disk)?;
    let block = LogicalBlockSize::Lb512;
    let mut table = GptConfig::new()
        .writable(true)
        .initialized(false)
        .logical_block_size(block)
        .create_from_device(Box::new(&mut *disk), None)?;
    table.update_partitions(Default::default())?;
    let esp = table.add_partition("EFI", esp_size, EFI, 0, Some(2048))?;
    let os = table.add_partition("Leeward", os_size, BASIC, 0, Some(2048))?;
    let system = table.partitions()[&os].clone();
    let esp_start = table.partitions()[&esp].bytes_start(block)?;
    let os_start = table.partitions()[&os].bytes_start(block)?;
    table.write()?;
    let drivers = {
        let options = FormatVolumeOptions::new()
            .fat_type(FatType::Fat32)
            .bytes_per_cluster(512);
        format_volume(
            StreamSlice::new(&mut *disk, os_start, os_start + os_size)?,
            options,
        )?;
        let fs = FileSystem::new(
            StreamSlice::new(&mut *disk, os_start, os_start + os_size)?,
            FsOptions::new(),
        )?;
        let drivers = write_system_files(&request, |path, source| {
            write_image_entry(&fs.root_dir(), path, source)
        })?;
        fs.unmount()?;
        drivers
    };
    format_efi_partition(
        StreamSlice::new(&mut *disk, esp_start, esp_start + esp_size)?,
        512,
        request.target,
        request.loader,
        &system,
        request.initial_process,
        Some(&drivers),
    )?;
    disk.sync_all()?;
    image.persist(output)?;
    Ok(output.to_owned())
}

fn write_image_entry<T: ReadWriteSeek>(
    root: &Dir<'_, T>,
    image_path: &str,
    mut source: impl Read,
) -> Result<(), Box<dyn Error>> {
    let mut destination = create_fat_file(root, image_path)?;
    destination
        .truncate()
        .map_err(|err| format!("failed to truncate FAT file {image_path}: {err}"))?;
    copy(&mut source, &mut destination)
        .map_err(|err| format!("failed to write FAT file {image_path}: {err}"))?;
    Ok(())
}

fn create_fat_file<'a, T: ReadWriteSeek>(
    root: &Dir<'a, T>,
    image_path: &str,
) -> Result<fatfs::File<'a, T>, String> {
    let normalized = image_path.trim_start_matches('/');
    let mut parts = normalized.split('/').peekable();
    let mut directory = root.clone();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() {
            return directory
                .create_file(part)
                .map_err(|err| format!("failed to create FAT file {image_path}: {err}"));
        }
        directory = match directory.open_dir(part) {
            Ok(existing) => existing,
            Err(_) => directory
                .create_dir(part)
                .map_err(|err| format!("failed to create FAT directory for {image_path}: {err}"))?,
        };
    }
    Err(format!("image path does not name a file: {image_path}"))
}
