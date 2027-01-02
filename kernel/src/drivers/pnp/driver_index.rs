pub use registry_format::{escape_key, SERVICES_ROOT};
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use crate::registry::reg::{get_value, get_key};
use crate::error::error;
use kernel_types::device::DriverPackage;
use kernel_types::error::{KernelError, RegistryErrorKind};
use kernel_types::fs::Path;
use kernel_types::pnp::{BootType, DriverRole, DriverUnloadPolicy};
use kernel_types::status::Data;
use registry_format::{IMAGE_CHECKSUM, Key, Registry, decode_checksum, image_binding, value};
use registry_format::storage::walk;
use user_types::startup::ImageIntegrity;

#[derive(Debug, Clone)]
pub struct HwIndex {
    pub by_id: BTreeMap<String, Vec<Arc<DriverPackage>>>,
    pub by_driver: BTreeMap<String, Arc<DriverPackage>>,
}
impl HwIndex {
    pub fn new() -> Self {
        Self {
            by_id: BTreeMap::new(),
            by_driver: BTreeMap::new(),
        }
    }
    pub fn insert(&mut self, pkg: Arc<DriverPackage>) {
        for raw in &pkg.hwids {
            self.by_id.entry(canonicalize_id(raw)).or_default().push(pkg.clone());
        }
        self.by_driver.insert(pkg.name.to_ascii_lowercase(), pkg);
    }

    pub fn matching(&self, ids: &[&str], role: DriverRole) -> Vec<Arc<DriverPackage>> {
        let mut seen = BTreeSet::new();
        let mut matches = Vec::new();
        for id in ids {
            if let Some(candidates) = self.by_id.get(&canonicalize_id(id)) {
                for pkg in candidates {
                    if pkg.role == role && pkg.start != BootType::Disabled && seen.insert(&pkg.name) {
                        matches.push(pkg.clone());
                    }
                }
            }
        }
        matches
    }
}

pub fn canonicalize_id(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let c = ch.to_ascii_uppercase();
        match c {
            '\\' => out.push('\\'),
            '/' => out.push('\\'),
            _ => out.push(c),
        }
    }
    out
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterPosition {
    Upper,
    Lower,
}

impl FilterPosition {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upper => "upper",
            Self::Lower => "lower",
        }
    }

    pub const fn class_list(self) -> &'static str {
        match self {
            Self::Upper => "UpperFilters",
            Self::Lower => "LowerFilters",
        }
    }
}

pub fn service_key(service: &str) -> String {
    format!("{SERVICES_ROOT}/{service}")
}

pub(crate) fn driver_integrity(name: &str, manifest: &[u8]) -> Option<ImageIntegrity> {
    let Data::Str(text) = get_value(&service_key(name), IMAGE_CHECKSUM)? else {
        return None;
    };
    Some(ImageIntegrity {
        binding: image_binding(name, manifest),
        checksum: decode_checksum(&text)?,
    })
}

pub fn class_key(class: &str) -> String {
    format!("SYSTEM/CurrentControlSet/Class/{class}")
}

pub fn filter_key(kind: &str, id: &str, position: FilterPosition) -> String {
    format!("SYSTEM/CurrentControlSet/Filters/{kind}/{}/{}", escape_key(id), position.as_str())
}

pub fn read_driver_package(service: &str) -> Option<Arc<DriverPackage>> {
    parse_driver_package(service, &get_key(&service_key(service))?)
}

fn parse_driver_package(service: &str, key: &Key) -> Option<Arc<DriverPackage>> {
    if key.string("Type").is_some_and(|kind| kind != "Driver") {
        return None;
    }
    let image_path = Path::from_string(key.string("ImagePath")?).ok()?;
    let toml_path = key.string("TomlPath")?.to_string();
    Path::from_string(&toml_path).ok()?;
    let start = match key.number("Start")? {
        0 => BootType::Boot,
        1 => BootType::Demand,
        2 => BootType::Disabled,
        _ => return None,
    };
    let role = match key.number("Role")? {
        0 => DriverRole::Service,
        1 => DriverRole::Function,
        2 => DriverRole::Filter,
        _ => return None,
    };
    let unload = match key.number("UnloadPolicy") {
        Some(1) => DriverUnloadPolicy::Explicit,
        _ => DriverUnloadPolicy::Pinned,
    };
    let mut hwids = Vec::new();
    if let Some(ids) = key.sub_keys.get("Hwids") {
        for id in ids.values.values() {
            match id.value.as_ref()? {
                value::Value::Str(id) if !id.is_empty() => hwids.push(id.clone()),
                _ => return None,
            }
        }
    }
    Some(Arc::new(DriverPackage {
        name: service.to_string(), image_path, toml_path, start, role, unload, hwids,
    }))
}

pub fn build_hw_index(registry: &Registry) -> Result<HwIndex, KernelError> {
    let mut idx = HwIndex::new();
    let services = walk(registry, SERVICES_ROOT)
        .ok_or_else(|| error(RegistryErrorKind::KeyNotFound))?;
    for (name, key) in &services.sub_keys {
        if let Some(pkg) = parse_driver_package(name, key) {
            idx.insert(pkg);
        }
    }
    for packages in idx.by_id.values_mut() {
        packages.sort_by(|a, b| a.name.cmp(&b.name));
        packages.dedup_by(|a, b| a.name == b.name);
    }
    Ok(idx)
}
