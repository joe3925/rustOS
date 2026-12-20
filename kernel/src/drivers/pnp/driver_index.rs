use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use crate::registry::reg::{get_value, get_values, list_keys};
use kernel_types::device::DriverPackage;
use kernel_types::error::KernelError;
use kernel_types::fs::Path;
use kernel_types::pnp::{BootType, DriverRole, DriverUnloadPolicy};
use kernel_types::status::Data;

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
pub fn escape_key(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for byte in s.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 15) as usize] as char);
        }
    }
    out
}

pub const SERVICES_ROOT: &str = "SYSTEM/CurrentControlSet/Services";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterPosition {
    Upper,
    Lower,
}

impl FilterPosition {
    pub fn from_str(value: &str) -> Option<Self> {
        match value {
            "upper" => Some(Self::Upper),
            "lower" => Some(Self::Lower),
            _ => None,
        }
    }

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

pub fn class_key(class: &str) -> String {
    format!("SYSTEM/CurrentControlSet/Class/{class}")
}

pub fn filter_key(kind: &str, id: &str, position: FilterPosition) -> String {
    format!("SYSTEM/CurrentControlSet/Filters/{kind}/{}/{}", escape_key(id), position.as_str())
}

pub fn read_driver_package(service: &str) -> Option<Arc<DriverPackage>> {
    let key = service_key(service);
    if matches!(get_value(&key, "Type"), Some(Data::Str(kind)) if kind == "UserService") { return None; }
    let image_path = match get_value(&key, "ImagePath")? {
        Data::Str(path) => Path::from_string(&path).ok()?,
        _ => return None,
    };
    let toml_path = match get_value(&key, "TomlPath")? {
        Data::Str(path) => {
            Path::from_string(&path).ok()?;
            path
        }
        _ => return None,
    };
    let start = match get_value(&key, "Start")? {
        Data::U32(0) => BootType::Boot,
        Data::U32(1) => BootType::Demand,
        Data::U32(2) => BootType::Disabled,
        _ => return None,
    };
    let role = match get_value(&key, "Role")? {
        Data::U32(0) => DriverRole::Service,
        Data::U32(1) => DriverRole::Function,
        Data::U32(2) => DriverRole::Filter,
        _ => return None,
    };
    let unload = match get_value(&key, "UnloadPolicy") {
        Some(Data::U32(1)) => DriverUnloadPolicy::Explicit,
        _ => DriverUnloadPolicy::Pinned,
    };
    let mut hwids = Vec::new();
    for (_, value) in get_values(&format!("{key}/Hwids")).unwrap_or_default() {
        match value {
            Data::Str(id) if !id.is_empty() => hwids.push(id),
            _ => return None,
        }
    }
    Some(Arc::new(DriverPackage {
        name: service.to_string(), image_path, toml_path, start, role, unload, hwids,
    }))
}

pub fn build_hw_index() -> Result<HwIndex, KernelError> {
    let mut idx = HwIndex::new();
    let services_root = SERVICES_ROOT;
    let service_keys = list_keys(services_root)?;
    for kpath in service_keys {
        let rel = kpath
            .strip_prefix(&(services_root.to_string() + "/"))
            .unwrap_or("");
        if rel.contains('/') {
            continue;
        }
        let drv_name = rel.to_string();

        let Some(pkg) = read_driver_package(&drv_name) else {
            continue;
        };

        idx.by_driver.insert(drv_name, pkg.clone());
        for raw in &pkg.hwids {
            let id = canonicalize_id(raw);
            idx.by_id.entry(id).or_default().push(pkg.clone());
        }
    }
    for packages in idx.by_id.values_mut() {
        packages.sort_by(|a, b| a.name.cmp(&b.name));
        packages.dedup_by(|a, b| a.name == b.name);
    }
    Ok(idx)
}
