use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use crate::drivers::driver_install::parse_driver_toml;
use crate::registry::reg::{get_value, list_keys};
use kernel_types::device::DriverPackage;
use kernel_types::error::KernelError;
use kernel_types::fs::Path;
use kernel_types::pnp::{BootType, DriverRole};
use kernel_types::status::Data;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MatchClass {
    Exact,
    Compatible,
    Class,
}

#[derive(Debug, Clone)]
pub struct DriverBinding {
    pub pkg: Arc<DriverPackage>,
    pub kind: MatchClass,
    pub score: u32,
}

#[derive(Debug, Clone)]
pub struct HwIndex {
    pub by_id: BTreeMap<String, Vec<DriverBinding>>,
    pub by_driver: BTreeMap<String, Arc<DriverPackage>>,
}
impl HwIndex {
    pub fn new() -> Self {
        Self {
            by_id: BTreeMap::new(),
            by_driver: BTreeMap::new(),
        }
    }
    pub fn matching(&self, ids: &[&str], role: DriverRole) -> Vec<DriverBinding> {
        let mut by_service = BTreeMap::<String, DriverBinding>::new();
        for id in ids {
            let key = canonicalize_id(id);
            let Some(candidates) = self.by_id.get(&key) else {
                continue;
            };
            for candidate in candidates {
                if candidate.pkg.role != role || candidate.pkg.start == BootType::Disabled {
                    continue;
                }
                let entry = by_service
                    .entry(candidate.pkg.name.clone())
                    .or_insert_with(|| candidate.clone());
                if candidate.score > entry.score {
                    *entry = candidate.clone();
                }
            }
        }

        let mut matches: Vec<_> = by_service.into_values().collect();
        matches.sort_by(|left, right| {
            right
                .score
                .cmp(&left.score)
                .then_with(|| left.pkg.name.cmp(&right.pkg.name))
        });
        matches
    }
}

pub fn rank(kind: MatchClass) -> u32 {
    let k = match kind {
        MatchClass::Exact => 3,
        MatchClass::Compatible => 2,
        MatchClass::Class => 1,
    };
    k * 100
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
pub fn classify_id(id: &str) -> MatchClass {
    if id.contains("\\CC_") || id.contains("\\CLASS_") {
        MatchClass::Class
    } else if id.contains('&') || id.matches('\\').count() >= 1 {
        MatchClass::Exact
    } else {
        MatchClass::Compatible
    }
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

pub async fn build_hw_index() -> Result<HwIndex, KernelError> {
    let mut idx = HwIndex::new();
    let services_root = "SYSTEM/CurrentControlSet/Services";
    let service_keys = list_keys(services_root).await?;
    for kpath in service_keys {
        let rel = kpath
            .strip_prefix(&(services_root.to_string() + "/"))
            .unwrap_or("");
        if rel.contains('/') {
            continue;
        }
        let drv_name = rel.to_string();

        let image = match get_value(&kpath, "ImagePath").await {
            Some(Data::Str(s)) => Path::from_string(&s),
            _ => continue,
        };
        let toml_path = match get_value(&kpath, "TomlPath").await {
            Some(Data::Str(s)) => s,
            _ => continue,
        };
        let start = match get_value(&kpath, "Start").await {
            Some(Data::U32(v)) => match v {
                0 => BootType::Boot,
                1 => BootType::Demand,
                2 => BootType::Disabled,
                _ => continue,
            },
            _ => continue,
        };

        let dt = match parse_driver_toml(&Path::from_string(&toml_path)).await {
            Ok(d) => d,
            Err(_) => continue,
        };
        let pkg = Arc::new(DriverPackage {
            name: drv_name.clone(),
            image_path: image,
            toml_path,
            start,
            role: dt.role,
            hwids: dt.hwids,
        });

        idx.by_driver.insert(drv_name, pkg.clone());
        for raw in &pkg.hwids {
            let id = canonicalize_id(raw);
            let kind = classify_id(&id);
            let sc = rank(kind);
            idx.by_id.entry(id).or_default().push(DriverBinding {
                pkg: pkg.clone(),
                kind,
                score: sc,
            });
        }
    }
    for (_id, vec) in idx.by_id.iter_mut() {
        vec.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.pkg.name.cmp(&b.pkg.name))
        });
        vec.dedup_by(|a, b| a.pkg.name == b.pkg.name);
    }
    Ok(idx)
}
