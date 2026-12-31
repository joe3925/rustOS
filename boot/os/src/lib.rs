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
    Key, Registry, RegistrySnapshot, SCHEMA_VERSION, SERVICES_ROOT, SNAPSHOT_VERSION, SNAPSHOTS,
    Value, encode_frame, escape_key, value,
};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fs::{File, create_dir_all, read_dir, read_to_string};
use std::io::{Read, copy};
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use toml::from_str;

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

#[derive(Deserialize)]
struct Driver {
    image: String,
    start: String,
    role: Option<String>,
    unload: Option<String>,
    class: Option<String>,
    #[serde(default)]
    hwids: Vec<String>,
    filter: Option<Filter>,
    #[serde(default)]
    registry: Vec<RegWrite>,
}

#[derive(Deserialize)]
struct Filter {
    position: String,
    order: Option<u32>,
    #[serde(flatten)]
    target: BTreeMap<String, String>,
}

#[derive(Deserialize)]
struct RegWrite {
    path: String,
    values: BTreeMap<String, toml::Value>,
}

fn key<'a>(registry: &'a mut Registry, path: &str) -> &'a mut Key {
    let mut parts = path.split(['/', '\\']).filter(|s| !s.is_empty());
    let mut current = registry
        .root
        .entry(parts.next().unwrap().into())
        .or_default();
    for part in parts {
        current = current.sub_keys.entry(part.into()).or_default();
    }
    current
}

fn set(key: &mut Key, name: &str, data: value::Value) {
    key.values.insert(name.into(), Value { value: Some(data) });
}

fn append(key: &mut Key, service: &str) {
    set(
        key,
        &key.values.len().to_string(),
        value::Value::Str(service.into()),
    );
}

impl Driver {
    fn register(
        self,
        registry: &mut Registry,
        name: &str,
        image_path: &str,
        toml_path: &str,
        boot: Option<bool>,
    ) -> Result<bool, Box<dyn Error>> {
        let role = match (self.role.as_deref(), self.filter.is_some()) {
            (Some("service"), false) => 0,
            (Some("function"), false) => 1,
            (None | Some("filter"), true) => 2,
            _ => return Err(format!("{name}: invalid role or filter").into()),
        };
        let start = match (self.start.as_str(), boot) {
            ("boot" | "demand", Some(selected)) => u32::from(!selected),
            ("boot", None) => 0,
            ("demand", None) => 1,
            ("disabled", Some(true)) => return Err(format!("{name}: disabled boot driver").into()),
            ("disabled", _) => 2,
            _ => return Err(format!("{name}: invalid start").into()),
        };
        let unload = match self.unload.as_deref() {
            Some("pinned") | None => 0,
            Some("explicit") => 1,
            _ => return Err(format!("{name}: invalid unload policy").into()),
        };
        let service = key(registry, &format!("{SERVICES_ROOT}/{name}"));
        set(
            service,
            "ImagePath",
            value::Value::Str(format!("C:/{image_path}")),
        );
        set(
            service,
            "TomlPath",
            value::Value::Str(format!("C:/{toml_path}")),
        );
        set(service, "Start", value::Value::U32(start));
        set(service, "Role", value::Value::U32(role));
        set(service, "UnloadPolicy", value::Value::U32(unload));
        if role == 1 {
            for id in &self.hwids {
                if id.is_empty() {
                    return Err(format!("{name}: empty hardware ID").into());
                }
                append(service.sub_keys.entry("Hwids".into()).or_default(), id);
            }
            if let Some(class) = self.class.filter(|s| !s.is_empty()) {
                set(service, "Class", value::Value::Str(class.clone()));
                let k = key(registry, &format!("SYSTEM/CurrentControlSet/Class/{class}"));
                for list in ["UpperFilters", "LowerFilters"] {
                    k.sub_keys.entry(list.into()).or_default();
                }
                append(k.sub_keys.entry("Members".into()).or_default(), name);
                if self.hwids.is_empty() {
                    set(k, "Class", value::Value::Str(name.into()));
                    if !k.values.contains_key("Version") {
                        set(k, "Version", value::Value::U32(1));
                    }
                    if !k.values.contains_key("Description") {
                        set(k, "Description", value::Value::Str(class));
                    }
                }
            }
        } else if let Some(filter) = self.filter {
            let pos = filter.position;
            let list = match pos.as_str() {
                "upper" => "UpperFilters",
                "lower" => "LowerFilters",
                _ => return Err(format!("{name}: invalid filter position").into()),
            };
            if filter.target.len() != 1 {
                return Err(format!("{name}: expected one filter target").into());
            }
            let (kind, target) = filter.target.into_iter().next().unwrap();
            if target.is_empty() || !matches!(kind.as_str(), "class" | "hwid" | "driver") {
                return Err(format!("{name}: invalid filter target").into());
            }
            let order = filter.order.unwrap_or(100);
            let details = service.sub_keys.entry("Filter".into()).or_default();
            set(details, "Position", value::Value::Str(pos.clone()));
            set(details, "Order", value::Value::U32(order));
            set(details, "TargetKind", value::Value::Str(kind.clone()));
            set(details, "Target", value::Value::Str(target.clone()));
            if kind == "class" {
                append(
                    key(
                        registry,
                        &format!("SYSTEM/CurrentControlSet/Class/{target}/{list}"),
                    ),
                    name,
                );
            }
            let k = key(
                registry,
                &format!(
                    "SYSTEM/CurrentControlSet/Filters/{kind}/{}/{pos}/{name}",
                    escape_key(&target)
                ),
            );
            set(k, "Order", value::Value::U32(order));
            set(k, "Service", value::Value::Str(name.into()));
        }
        for reg in self.registry {
            if reg.path.trim_matches(['/', '\\']).is_empty() {
                return Err(format!("{name}: empty registry path").into());
            }
            let k = key(registry, &reg.path);
            for (field, data) in reg.values {
                set(
                    k,
                    &field,
                    match data {
                        toml::Value::String(s) => value::Value::Str(s),
                        toml::Value::Integer(n) => value::Value::U32(n.try_into()?),
                        _ => return Err(format!("{name}: invalid registry value {field}").into()),
                    },
                );
            }
        }
        Ok(start == 0)
    }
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
        key(&mut registry, "SYSTEM/SETUP"),
        "FirstBoot",
        value::Value::Bool(true),
    );
    for &(class, description) in CLASS_LIST {
        let k = key(
            &mut registry,
            &format!("SYSTEM/CurrentControlSet/Class/{class}"),
        );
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
        let driver: Driver = from_str(&text).map_err(|e| format!("{name}: {e}"))?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            || !seen.insert(name.to_ascii_lowercase())
            || !driver.image.eq_ignore_ascii_case(&format!("{name}.dll"))
        {
            return Err(format!("invalid or duplicate package {name} ({})", driver.image).into());
        }
        let image_path = format!("system/mod/{}", driver.image);
        let toml_path = format!("system/toml/{name}.toml");
        let boot = request.boot_drivers.map(|_| overrides.contains(name));
        if driver.register(&mut registry, name, &image_path, &toml_path, boot)? && boot.is_none() {
            selected.push(name.to_owned());
        }
        write(&image_path, &mut File::open(binary)?)?;
        write(&toml_path, &mut text.as_bytes())?;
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
