use crate::resolve_artifact_manifest;
use goblin::pe::PE;
use goblin::pe::options::ParseOptions;
use pdb::PDB;
use serde::{Deserialize, Serialize};
use serde_json::{from_slice, to_vec};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, canonicalize, create_dir_all, metadata, rename};
use std::io::{Read, Write, copy};
use std::path::{Path, PathBuf};
use tempfile::{NamedTempFile, tempdir_in};
use uuid::Uuid;

const SCHEMA: &str = "leeward.benchpack.symbols.v1";
const MAX_INDEX: u64 = 1024 * 1024;
const MAX_FILE: u64 = 512 * 1024 * 1024;
const MAX_TOTAL: u64 = 2 * 1024 * 1024 * 1024;

#[derive(Clone, Deserialize, Serialize)]
pub struct SymbolSet {
    #[serde(skip)]
    pub image: PathBuf,
    #[serde(skip)]
    pub blobs: Vec<SymbolBlob>,
    schema: String,
    output_id: String,
    pub boot_sha256: String,
    pub set_id: String,
    pub mode: String,
    platform: String,
    profile: String,
    modules: Vec<SymbolModule>,
    files: Vec<SymbolBlob>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub struct SymbolModule {
    name: String,
    machine: u16,
    pub image_sha256: String,
    debug_sha256: Option<String>,
    pub debug_format: String,
    pdb_guid: Option<String>,
    pdb_age: Option<u32>,
    pub pdb_name: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct SymbolBlob {
    #[serde(skip)]
    pub path: PathBuf,
    role: String,
    name: String,
    pub size: u64,
    pub sha256: String,
    link: Option<String>,
    blob: Option<String>,
}

pub fn sha256(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|error| format!("Cannot read {}: {error}", path.display()))?;
    let mut hash = Sha256::new();
    copy(&mut file, &mut hash).map_err(|error| format!("Cannot hash {}: {error}", path.display()))?;
    Ok(format!("{:x}", hash.finalize()))
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('.')
        && !name.ends_with('.')
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}

impl SymbolModule {
    pub fn inspect(image: &Path) -> Result<Self, String> {
        let name = image
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|n| valid_name(n))
            .ok_or_else(|| format!("Invalid image name: {}", image.display()))?;
        let mut file = File::open(image).map_err(|e| e.to_string())?;
        let size = file.metadata().map_err(|e| e.to_string())?.len();
        if size == 0 || size > MAX_FILE {
            return Err(format!("Invalid image size for {name}: {size}"));
        }
        let mut bytes = vec![0; size as usize];
        let mut digest = Sha256::new();
        for part in bytes.chunks_mut(128 * 1024) {
            file.read_exact(part).map_err(|e| e.to_string())?;
            digest.update(part);
        }
        let options = ParseOptions::default()
            .with_parse_resources(false)
            .with_parse_imports(false)
            .with_parse_tls_data(false);
        let pe = PE::parse_with_opts(&bytes, &options).map_err(|e| format!("Invalid PE {name}: {e}"))?;
        let mut module = Self {
            name: name.to_string(),
            machine: pe.header.coff_header.machine,
            image_sha256: format!("{:x}", digest.finalize()),
            debug_sha256: None,
            debug_format: "none".into(),
            pdb_guid: None,
            pdb_age: None,
            pdb_name: None,
        };
        if pe.sections.iter().any(|s| s.name().ok() == Some(".debug_info") && s.size_of_raw_data > 0) {
            module.debug_format = "dwarf".into();
        } else if let Some(debug) = pe.debug_data {
            if let Some(rsds) = debug.codeview_pdb70_debug_info {
                module.debug_format = "rsds".into();
                module.pdb_guid = Some(Uuid::from_bytes_le(rsds.signature).to_string());
                module.pdb_age = Some(rsds.age);
                module.pdb_name = str::from_utf8(rsds.filename)
                    .ok()
                    .and_then(|path| path.trim_end_matches('\0').rsplit(['/', '\\']).next())
                    .filter(|name| valid_name(name) && name.to_ascii_lowercase().ends_with(".pdb"))
                    .map(str::to_owned);
            } else if debug.codeview_pdb20_debug_info.is_some() {
                module.debug_format = "nb10".into();
            }
        }
        Ok(module)
    }

    pub fn matches_pdb(&self, path: &Path) -> bool {
        let Ok(file) = File::open(path) else { return false };
        if !file.metadata().is_ok_and(|info| info.is_file() && (1..=MAX_FILE).contains(&info.len())) {
            return false;
        }
        let Ok(mut pdb) = PDB::open(file) else { return false };
        let Ok(info) = pdb.pdb_information() else { return false };
        self.pdb_age == Some(info.age) && self.pdb_guid.as_ref() == Some(&info.guid.to_string())
    }
}

impl SymbolBlob {
    fn link(&self, set_id: &str) -> String {
        format!("symbols/{set_id}/{}/{}", self.sha256, self.name)
    }

    fn verify(&self, path: &Path) -> Result<(), String> {
        let info = metadata(path).map_err(|e| format!("Cannot inspect {}: {e}", path.display()))?;
        if !info.is_file() || info.len() != self.size || sha256(path)? != self.sha256 {
            return Err(format!("Invalid symbol size or SHA-256: {}", path.display()));
        }
        Ok(())
    }
}

impl SymbolSet {
    fn identity(&self) -> String {
        let mut digest = Sha256::new();
        let mut add = |text: &str| {
            digest.update((text.len() as u64).to_le_bytes());
            digest.update(text.as_bytes());
        };
        add(SCHEMA);
        add(&self.boot_sha256);
        add(&self.platform);
        add(&self.profile);
        for module in &self.modules {
            add(&module.name);
            add(&module.machine.to_string());
            add(&module.image_sha256);
            add(module.debug_sha256.as_deref().unwrap_or_default());
        }
        for file in &self.files {
            add(&file.sha256);
            add(&file.role);
            add(&file.name);
        }
        format!("{:x}", digest.finalize())
    }

    pub fn index(&self, output_id: &str) -> Result<Vec<u8>, String> {
        let mut index = self.clone();
        index.output_id = output_id.to_string();
        if output_id.is_empty() {
            index.mode = "linked".into();
        }
        for file in &mut index.files {
            file.link = (index.mode == "linked").then(|| file.link(&index.set_id));
            file.blob = (index.mode == "embedded").then(|| format!("symbols/blobs/{}.bin", file.sha256));
        }
        let encoded = to_vec(&index).map_err(|e| e.to_string())?;
        if encoded.len() as u64 > MAX_INDEX {
            return Err("Symbol index exceeds 1 MiB".into());
        }
        Ok(encoded)
    }

    fn snapshot(&self, root: &Path) -> Result<PathBuf, String> {
        let base = root.join("symbols");
        create_dir_all(&base).map_err(|e| e.to_string())?;
        let target = base.join(&self.set_id);
        let root = canonicalize(root).map_err(|e| e.to_string())?;
        if canonicalize(&base).map_err(|e| e.to_string())? != root.join("symbols") {
            return Err(format!("Symbol directory points outside {}", root.display()));
        }
        if target.exists() {
            for file in &self.files {
                let path = root.join(file.link(&self.set_id));
                if canonicalize(&path).map_err(|e| e.to_string())? != path {
                    return Err(format!("Invalid symbol link: {}", path.display()));
                }
                file.verify(&path)?;
            }
        } else {
            let stage = tempdir_in(&base).map_err(|e| e.to_string())?;
            for file in &self.files {
                let directory = stage.path().join(&file.sha256);
                create_dir_all(&directory).map_err(|e| e.to_string())?;
                let destination = directory.join(&file.name);
                let mut input = File::open(&file.path).map_err(|e| e.to_string())?.take(file.size + 1);
                let mut output = File::create_new(&destination).map_err(|e| e.to_string())?;
                copy(&mut input, &mut output).map_err(|e| e.to_string())?;
                output.sync_all().map_err(|e| e.to_string())?;
                drop(output);
                file.verify(&destination)?;
            }
            rename(stage.path(), &target).map_err(|e| format!("Cannot publish symbols: {e}"))?;
        }
        Ok(target)
    }
}

pub fn prepare(
    bench_dir: &Path,
    boot_image: &Path,
    manifest: Option<&Path>,
    export: Option<&Path>,
    mode: &str,
    platform: &str,
    profile: &str,
) -> Result<SymbolSet, String> {
    let boot_sha256 = sha256(boot_image)?;
    let image = if manifest.is_some() {
        boot_image.to_path_buf()
    } else {
        let path = bench_dir.join("pinned-boot.img");
        let mut input = File::open(boot_image).map_err(|e| e.to_string())?;
        let mut pinned = File::create_new(&path).map_err(|e| e.to_string())?;
        copy(&mut input, &mut pinned).map_err(|e| e.to_string())?;
        pinned.sync_all().map_err(|e| e.to_string())?;
        drop(pinned);
        if sha256(&path)? != boot_sha256 {
            return Err("The boot image changed during capture preparation".into());
        }
        path
    };
    let mut set = SymbolSet {
        image,
        schema: SCHEMA.into(),
        boot_sha256,
        platform: platform.into(),
        profile: profile.into(),
        mode: mode.into(),
        output_id: String::new(),
        set_id: String::new(),
        modules: Vec::new(),
        files: Vec::new(),
        blobs: Vec::new(),
    };
    let companion = |path: &Path| {
        let mut name = path.as_os_str().to_owned();
        name.push(".symbols.json");
        PathBuf::from(name)
    };
    if let Some(path) = manifest {
        let artifacts = resolve_artifact_manifest(path, platform, profile)?;
        if artifacts.boot_image != boot_image {
            return Err("The boot image differs from the build manifest".into());
        }
        let mut files = BTreeMap::new();
        let mut names = BTreeSet::new();
        for (image, debug) in [(artifacts.kernel, artifacts.kernel_debug)].into_iter().chain(artifacts.drivers)
        {
            let mut module = SymbolModule::inspect(&image)?;
            if !names.insert(module.name.to_ascii_lowercase()) {
                return Err(format!("Duplicate symbol module: {}", module.name));
            }
            if files.contains_key(&module.image_sha256) {
                return Err(format!("More than one module name for image {}", module.name));
            }
            files.insert(
                module.image_sha256.clone(),
                SymbolBlob {
                    size: metadata(&image).map_err(|e| e.to_string())?.len(),
                    sha256: module.image_sha256.clone(),
                    name: module.name.clone(),
                    role: "image".into(),
                    path: image,
                    link: None,
                    blob: None,
                },
            );
            if let (Some(debug), Some(name)) = (debug, &module.pdb_name) {
                if module.matches_pdb(&debug) {
                    let hash = sha256(&debug)?;
                    module.debug_sha256 = Some(hash.clone());
                    let file = files.entry(hash.clone()).or_insert(SymbolBlob {
                        size: metadata(&debug).map_err(|e| e.to_string())?.len(),
                        sha256: hash,
                        name: name.clone(),
                        role: "debug".into(),
                        path: debug,
                        link: None,
                        blob: None,
                    });
                    if file.role != "debug" || file.name != *name {
                        return Err(format!("Conflicting names for debug file {name}"));
                    }
                } else {
                    eprintln!("warning: incompatible PDB for {}", module.name);
                }
            }
            set.modules.push(module);
        }
        set.modules.sort_by(|a, b| a.name.cmp(&b.name));
        set.files = files.into_values().collect();
    } else if mode != "none" {
        let path = companion(boot_image);
        let imported = (|| -> Result<SymbolSet, String> {
            let root =
                canonicalize(path.parent().ok_or("Missing companion directory")?).map_err(|e| e.to_string())?;
            let mut encoded = Vec::new();
            File::open(&path)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .take(MAX_INDEX + 1)
                .read_to_end(&mut encoded)
                .map_err(|e| e.to_string())?;
            if encoded.len() as u64 > MAX_INDEX {
                return Err("Companion index exceeds 1 MiB".into());
            }
            let mut index: SymbolSet = from_slice(&encoded).map_err(|e| e.to_string())?;
            if index.schema != SCHEMA
                || index.mode != "linked"
                || !index.output_id.is_empty()
                || index.platform != platform
                || index.profile != profile
                || index.boot_sha256 != set.boot_sha256
                || index.modules.is_empty()
                || index.modules.len() > 1024
                || index.files.len() > 2048
                || !index.modules.is_sorted_by(|a, b| a.name < b.name)
                || !index.files.is_sorted_by(|a, b| a.sha256 < b.sha256)
                || index.set_id != index.identity()
            {
                return Err("The companion index does not match the requested boot image or build".into());
            }
            let mut files = BTreeMap::new();
            let mut total = 0;
            for file in &mut index.files {
                total += file.size.min(MAX_FILE + 1);
                if !(1..=MAX_FILE).contains(&file.size)
                    || total > MAX_TOTAL
                    || file.sha256.len() != 64
                    || !file.sha256.bytes().all(|b| b.is_ascii_hexdigit())
                    || !valid_name(&file.name)
                    || file.blob.is_some()
                    || file.link.as_deref() != Some(&file.link(&index.set_id))
                {
                    return Err("Invalid symbol file descriptor".into());
                }
                file.path = root.join(file.link(&index.set_id));
                if canonicalize(&file.path).map_err(|e| e.to_string())? != file.path {
                    return Err("Symbol link escapes its snapshot".into());
                }
                file.verify(&file.path)?;
                if files.insert(&file.sha256, &*file).is_some() {
                    return Err("Duplicate symbol file".into());
                }
            }
            let mut used = BTreeSet::new();
            let mut names = BTreeSet::new();
            for module in &index.modules {
                let image = files
                    .get(&module.image_sha256)
                    .filter(|f| f.role == "image")
                    .ok_or("Missing module image")?;
                let mut actual = SymbolModule::inspect(&image.path)?;
                used.insert(&image.sha256);
                if let Some(hash) = &module.debug_sha256 {
                    let pdb = files.get(hash).filter(|f| f.role == "debug").ok_or("Missing module PDB")?;
                    if actual.pdb_name.as_ref() != Some(&pdb.name) || !actual.matches_pdb(&pdb.path) {
                        return Err(format!("Invalid PDB identity for {}", module.name));
                    }
                    actual.debug_sha256 = Some(hash.clone());
                    used.insert(&pdb.sha256);
                }
                if actual != *module || !names.insert(module.name.to_ascii_lowercase()) {
                    return Err(format!("Invalid image identity for {}", module.name));
                }
            }
            if used.len() != files.len() || !names.contains("kernel.exe") {
                return Err("Invalid symbol inventory".into());
            }
            Ok(index)
        })();
        match imported {
            Ok(index) => {
                set.files = index.files;
                set.modules = index.modules;
            }
            Err(error) => {
                eprintln!("warning: {error}. Capturing raw addresses without a symbol bundle.");
                set.mode = "none".into();
            }
        }
    }
    set.set_id = set.identity();
    if set.mode == "none" {
        println!("==> Symbols: none, boot SHA-256 {}", set.boot_sha256);
        return Ok(set);
    }
    let bytes = set.files.iter().map(|f| f.size).sum::<u64>();
    if bytes > MAX_TOTAL || set.files.len() > 2048 || set.modules.len() > 1024 {
        return Err("Symbol inventory exceeds the capture limits".into());
    }
    println!("==> Symbols: {}, {} bytes, set {}", set.mode, bytes, set.set_id);
    for module in &set.modules {
        let status = match module.debug_format.as_str() {
            "rsds" if module.debug_sha256.is_some() => "verified PDB",
            "rsds" => "missing PDB",
            "dwarf" => "embedded DWARF",
            "nb10" => "unsupported NB10",
            _ => "no debug information",
        };
        println!("    {}: {status}", module.name);
    }
    if let Some(image) = export {
        if sha256(image)? != set.boot_sha256 {
            return Err("Cannot publish symbols for a different boot image".into());
        }
        let root = image.parent().ok_or("Missing boot export directory")?;
        set.snapshot(root)?;
        let mut index = NamedTempFile::new_in(root).map_err(|e| e.to_string())?;
        index.write_all(&set.index("")?).map_err(|e| e.to_string())?;
        index.as_file().sync_all().map_err(|e| e.to_string())?;
        index
            .persist_noclobber(companion(image))
            .map_err(|e| format!("Cannot publish companion index: {e}"))?;
    }
    if set.mode == "linked" {
        set.snapshot(&bench_dir.join("packs"))?;
    } else {
        eprintln!("Embedded symbols can contain private binaries and source paths.");
        set.blobs = set.files.clone();
        if manifest.is_none() {
            let pinned = set.snapshot(bench_dir)?;
            for blob in &mut set.blobs {
                blob.path = pinned.join(&blob.sha256).join(&blob.name);
            }
        }
    }
    Ok(set)
}
