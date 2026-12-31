use crate::config::load_host;
use crate::symbols::sha256;
use crate::{env_path, find_in_path};
use dunce::canonicalize;
use fatfs::{FileSystem, FsOptions};
use fscommon::StreamSlice;
use gpt::disk::LogicalBlockSize;
use gpt::header::{Header, read_header_from_arbitrary_device};
use gpt::partition::file_read_partitions;
use gpt::partition_types::{BASIC, EFI};
use leeward_boot_image::format_efi_partition;
use serde_json::{Value, from_slice};
use std::collections::BTreeSet;
use std::env::consts::{EXE_SUFFIX, OS};
use std::env::var;
use std::error::Error;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, copy};
#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::NamedTempFile;
use uuid::Uuid;

pub(super) struct SystemDisk {
    pub path: PathBuf,
    pub format: String,
}

enum Image {
    Raw(File),
    Virtual { tool: PathBuf, file: String },
}

impl Image {
    fn read_range(&mut self, offset: u64, size: u64) -> Result<NamedTempFile, Box<dyn Error>> {
        let mut out = NamedTempFile::new()?;
        match self {
            Self::Raw(disk) => {
                let mut range = StreamSlice::new(disk, offset, offset + size)?;
                copy(&mut range, &mut out)?;
            }
            Self::Virtual { tool, file } => {
                let result = Command::new(tool)
                    .args(["convert", "--image-opts", "-O", "raw"])
                    .arg(format!("driver=raw,offset={offset},size={size},{file}"))
                    .arg(out.path())
                    .output()?;
                if !result.status.success() {
                    return Err(String::from_utf8_lossy(&result.stderr).into_owned().into());
                }
            }
        }
        if out.as_file().metadata()?.len() != size {
            return Err("short disk image read".into());
        }
        out.rewind()?;
        Ok(out)
    }

    fn write_range(
        &mut self,
        offset: u64,
        size: u64,
        data: &mut NamedTempFile,
    ) -> Result<(), Box<dyn Error>> {
        if data.as_file().metadata()?.len() != size {
            return Err("EFI filesystem size does not match the partition".into());
        }
        match self {
            Self::Raw(disk) => {
                data.rewind()?;
                let mut range = StreamSlice::new(&mut *disk, offset, offset + size)?;
                if copy(data, &mut range)? != size {
                    return Err("short EFI partition write".into());
                }
                disk.sync_all()?;
            }
            Self::Virtual { tool, file } => {
                let result = Command::new(tool)
                    .args([
                        "convert",
                        "-n",
                        "-t",
                        "writeback",
                        "-f",
                        "raw",
                        "--target-image-opts",
                    ])
                    .arg(data.path())
                    .arg(format!("driver=raw,offset={offset},size={size},{file}"))
                    .output()?;
                if !result.status.success() {
                    return Err(String::from_utf8_lossy(&result.stderr).into_owned().into());
                }
            }
        }
        let written = self.read_range(offset, size)?;
        if sha256(written.path())? != sha256(data.path())? {
            return Err("EFI partition read-back differs from the staged filesystem".into());
        }
        Ok(())
    }
}

impl SystemDisk {
    pub fn configured() -> Result<Option<Self>, String> {
        let Some(path) = env_path("LEEWARD_DISK") else {
            return Ok(None);
        };
        if !path.is_file() {
            return Err(format!(
                "LEEWARD_DISK must be an existing disk image file: {}",
                path.display()
            ));
        }
        let format = var("LEEWARD_DISK_FORMAT").unwrap_or_else(|_| {
            match path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase()
                .as_str()
            {
                "vhdx" => "vhdx".into(),
                "qcow2" => "qcow2".into(),
                _ => "raw".into(),
            }
        });
        let path =
            canonicalize(&path).map_err(|err| format!("LEEWARD_DISK {}: {err}", path.display()))?;
        Ok(Some(Self { path, format }))
    }

    pub fn replace_efi(
        &self,
        root: &Path,
        target: &str,
        loader: &Path,
        initial_process: &str,
    ) -> Result<(), Box<dyn Error>> {
        let (mut image, bytes) = match self.format.as_str() {
            "raw" => {
                let mut options = OpenOptions::new();
                options.read(true).write(true);
                #[cfg(windows)]
                options.share_mode(0);
                let disk = options.open(&self.path)?;
                disk.try_lock()?;
                let bytes = disk.metadata()?.len();
                (Image::Raw(disk), bytes)
            }
            "vhdx" | "qcow2" => {
                let host = load_host(root, OS)?;
                let tool = env_path("LEEWARD_QEMU")
                    .map(|path| path.with_file_name(format!("qemu-img{EXE_SUFFIX}")))
                    .filter(|path| path.is_file())
                    .or_else(|| find_in_path("qemu-img"))
                    .or_else(|| {
                        host.executable_patterns
                            .iter()
                            .map(|pattern| {
                                PathBuf::from(
                                    pattern
                                        .to_string_lossy()
                                        .replace("{executable}", "qemu-img"),
                                )
                            })
                            .find(|path| path.is_file())
                    })
                    .ok_or("qemu-img is required to update VHDX and QCOW2 disks")?;
                let result = Command::new(&tool)
                    .args(["info", "--output=json", "-f", &self.format])
                    .arg(&self.path)
                    .output()?;
                if !result.status.success() {
                    return Err(String::from_utf8_lossy(&result.stderr).into_owned().into());
                }
                let info: Value = from_slice(&result.stdout)?;
                let bytes = info["virtual-size"]
                    .as_u64()
                    .ok_or("missing virtual disk size")?;
                let name = self
                    .path
                    .to_str()
                    .ok_or("invalid virtual disk path")?
                    .replace(',', ",,");
                let file = format!(
                    "file.driver={},file.file.driver=file,file.file.filename={name}",
                    self.format
                );
                (Image::Virtual { tool, file }, bytes)
            }
            format => {
                return Err(format!(
                    "unsupported LEEWARD_DISK_FORMAT for EFI replacement: {format}"
                )
                .into());
            }
        };

        if bytes < 8192 {
            return Err("image is too short for GPT".into());
        }
        let mut start = image.read_range(0, 8192)?;
        let (block, primary) = [LogicalBlockSize::Lb512, LogicalBlockSize::Lb4096]
            .into_iter()
            .find_map(|block| {
                read_header_from_arbitrary_device(&mut start, block)
                    .ok()
                    .map(|h| (block, h))
            })
            .ok_or("missing or invalid primary GPT header")?;
        let sector = u64::from(block);
        let last = bytes / sector - 1;
        let mut end = image.read_range(bytes - 2 * sector, 2 * sector)?;
        let backup = read_header_from_arbitrary_device(&mut end, block)?;
        let table_sectors = (u64::from(primary.num_parts) * 128).div_ceil(sector);
        if !bytes.is_multiple_of(sector)
            || primary.header_size_le != 92
            || backup.header_size_le != 92
            || primary.current_lba != 1
            || primary.backup_lba != last
            || backup.current_lba != last
            || backup.backup_lba != 1
            || primary.disk_guid != backup.disk_guid
            || primary.crc32_parts != backup.crc32_parts
            || primary.first_usable != backup.first_usable
            || primary.last_usable != backup.last_usable
            || primary.part_size != 128
            || backup.part_size != 128
            || primary.num_parts != backup.num_parts
            || primary.num_parts == 0
            || primary.part_start < 2
            || primary.part_start.saturating_add(table_sectors) > primary.first_usable
            || primary.first_usable > primary.last_usable
            || primary.last_usable >= backup.part_start
            || backup.part_start.saturating_add(table_sectors) > last
        {
            return Err("invalid or inconsistent GPT layout".into());
        }
        let mut read_entries = |mut header: Header| {
            let mut entries =
                image.read_range(header.part_start * sector, table_sectors * sector)?;
            header.part_start = 0;
            Ok::<_, Box<dyn Error>>(file_read_partitions(&mut entries, &header, block)?)
        };
        let parts = read_entries(primary.clone())?;
        if parts != read_entries(backup)? {
            return Err("GPT partition tables disagree".into());
        }
        let mut ordered: Vec<_> = parts.values().collect();
        ordered.sort_by_key(|p| p.first_lba);
        let mut next = primary.first_usable;
        let mut guids = BTreeSet::new();
        for part in ordered {
            if part.first_lba < next
                || part.last_lba < part.first_lba
                || part.last_lba > primary.last_usable
                || part.part_guid.is_nil()
                || !guids.insert(part.part_guid)
            {
                return Err("overlapping or invalid GPT partitions".into());
            }
            next = part.last_lba + 1;
        }
        let mut esps = parts.values().filter(|p| p.part_type_guid == EFI);
        let esp = esps.next().ok_or("GPT has no EFI system partition")?;
        if esps.next().is_some() {
            return Err("GPT has multiple EFI system partitions".into());
        }
        let offset = esp.bytes_start(block)?;
        let size = esp.bytes_len(block)?;
        let mut previous = image.read_range(offset, size)?;
        let configured = (|| {
            let fs = FileSystem::new(
                File::open(previous.path()).ok()?,
                FsOptions::new().update_accessed_date(false),
            )
            .ok()?;
            let mut text = String::new();
            fs.root_dir()
                .open_file("EFI/Leeward/boot.toml")
                .ok()?
                .take(65536)
                .read_to_string(&mut text)
                .ok()?;
            let config = text.parse::<toml::Table>().ok()?;
            let guid = config
                .get("system")?
                .get("partition")?
                .as_str()?
                .parse::<Uuid>()
                .ok()?;
            parts
                .values()
                .find(|p| p.part_guid == guid && p.part_type_guid != EFI)
        })();
        let mut named = parts
            .values()
            .filter(|p| p.name.eq_ignore_ascii_case("Leeward") && p.part_type_guid != EFI);
        let mut basic = parts.values().filter(|p| p.part_type_guid == BASIC);
        let system = configured
            .or_else(|| match (named.next(), named.next()) {
                (Some(system), None) => Some(system),
                (None, None) => basic.next().filter(|_| basic.next().is_none()),
                _ => None,
            })
            .ok_or("cannot identify a unique Leeward system partition")?;

        let mut staged = NamedTempFile::new()?;
        staged.as_file().set_len(size)?;
        format_efi_partition(staged.as_file_mut(), sector as u16, target, loader, system, initial_process, None)?;
        staged.as_file().sync_all()?;
        println!(
            "==> formatting EFI partition {} as FAT32, system partition {}",
            esp.part_guid, system.part_guid
        );
        if let Err(failure) = image.write_range(offset, size, &mut staged) {
            if let Err(restore) = image.write_range(offset, size, &mut previous) {
                let (_, path) = previous.keep()?;
                return Err(format!(
                    "{failure}. Restore failed: {restore}. Original EFI contents saved to {}",
                    path.display()
                )
                .into());
            }
            return Err(format!("{failure}. Restored the original EFI filesystem").into());
        }
        Ok(())
    }
}
