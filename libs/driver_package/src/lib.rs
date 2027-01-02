#![no_std]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use registry_format::{Key, Registry, SERVICES_ROOT, Value, escape_key, value};
use serde::Deserialize;
use toml::from_str;

pub struct Driver {
    image: String,
    start: u32,
    role: u32,
    unload: u32,
    class: Option<String>,
    hwids: Vec<String>,
    filter: Option<Filter>,
    registry: Vec<RegWrite>,
}

#[derive(Deserialize)]
struct Manifest {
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
    values: BTreeMap<String, Setting>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Setting {
    Text(String),
    Number(u32),
}

fn valid_name(name: &str) -> bool {
    (1..=250).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        && !matches!(
            name.to_ascii_uppercase().as_bytes(),
            b"CON"
                | b"PRN"
                | b"AUX"
                | b"NUL"
                | [b'C', b'O', b'M', b'1'..=b'9']
                | [b'L', b'P', b'T', b'1'..=b'9']
        )
}

fn component(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && !name.contains(['/', '\\'])
        && !name.contains(char::is_control)
}

fn registry_path(path: &str) -> Result<Vec<&str>, String> {
    if path.is_empty() || path.len() > 4096 {
        return Err("invalid registry path length".into());
    }
    let parts: Vec<_> = path.split(['/', '\\']).collect();
    if parts.len() > 32 || !parts.iter().all(|part| component(part)) {
        return Err("invalid registry path".into());
    }
    Ok(parts)
}

pub fn key<'a>(registry: &'a mut Registry, path: &str) -> Result<&'a mut Key, String> {
    let parts = registry_path(path)?;
    let mut current = registry.root.entry(parts[0].into()).or_default();
    for part in &parts[1..] {
        current = current.sub_keys.entry((*part).into()).or_default();
    }
    Ok(current)
}

pub fn set(key: &mut Key, name: &str, data: value::Value) {
    key.values.insert(name.into(), Value { value: Some(data) });
}

fn append(key: &mut Key, service: &str) {
    let mut index = key.values.len();
    while key.values.contains_key(&index.to_string()) {
        index += 1;
    }
    set(key, &index.to_string(), value::Value::Str(service.into()));
}

impl Driver {
    pub fn name(&self) -> &str {
        &self.image[..self.image.len() - 4]
    }

    pub fn paths(&self, name: &str) -> (String, String) {
        (
            format!("C:/system/mod/{}", self.image),
            format!("C:/system/toml/{name}.toml"),
        )
    }

    pub fn parse_installation(manifest: &str) -> Result<Self, String> {
        let driver = Self::parse(manifest)?;
        let parameters = format!("{SERVICES_ROOT}/{}/Parameters", driver.name());
        for write in &driver.registry {
            let path = write.path.replace('\\', "/");
            if path != parameters
                && !path.strip_prefix(&parameters).is_some_and(|suffix| suffix.starts_with('/'))
            {
                return Err("driver settings must be under the driver's Parameters key".into());
            }
        }
        Ok(driver)
    }

    pub fn parse(manifest: &str) -> Result<Self, String> {
        let input: Manifest = from_str(manifest).map_err(|error| error.to_string())?;
        let (name, extension) = input.image.rsplit_once('.').ok_or("expected driver DLL")?;
        if !valid_name(name) || !extension.eq_ignore_ascii_case("dll") {
            return Err("invalid driver DLL name".into());
        }
        let role = match (input.role.as_deref(), input.filter.is_some()) {
            (Some("service"), false) => 0,
            (Some("function"), false) => 1,
            (None | Some("filter"), true) => 2,
            _ => return Err("invalid role or filter".into()),
        };
        let start = match input.start.as_str() {
            "boot" => 0,
            "demand" => 1,
            "disabled" => 2,
            _ => return Err("invalid start".into()),
        };
        let unload = match input.unload.as_deref() {
            Some("pinned") | None => 0,
            Some("explicit") => 1,
            _ => return Err("invalid unload policy".into()),
        };
        let class = input.class.filter(|s| !s.is_empty());
        if class.as_deref().is_some_and(|s| !component(s))
            || input
                .hwids
                .iter()
                .any(|id| id.is_empty() || id.contains(char::is_control))
        {
            return Err("invalid driver class or hardware ID".into());
        }
        if let Some(filter) = &input.filter {
            if filter.target.len() != 1 || !matches!(filter.position.as_str(), "upper" | "lower") {
                return Err("expected one filter target and an upper or lower position".into());
            }
            let (kind, target) = filter.target.first_key_value().unwrap();
            let valid = match kind.as_str() {
                "class" => component(target),
                "driver" => valid_name(target),
                "hwid" => !target.is_empty() && !target.contains(char::is_control),
                _ => false,
            };
            if !valid {
                return Err("invalid filter target".into());
            }
        }
        for write in &input.registry {
            registry_path(&write.path)?;
            if write.values.keys().any(|field| !component(field)) {
                return Err("invalid registry value name".into());
            }
        }
        Ok(Self {
            image: input.image,
            role,
            start,
            unload,
            class,
            hwids: input.hwids,
            filter: input.filter,
            registry: input.registry,
        })
    }

    pub fn register(
        self,
        registry: &mut Registry,
        name: &str,
        boot: Option<bool>,
        checksum: [u8; 32],
    ) -> Result<bool, String> {
        if !self.name().eq_ignore_ascii_case(name) {
            return Err(format!("driver name does not match {}", self.image));
        }
        let start = match (self.start, boot) {
            (2, Some(true)) => return Err(format!("{name}: disabled boot driver")),
            (2, _) => 2,
            (_, Some(selected)) => u32::from(!selected),
            (start, None) => start,
        };
        let (image_path, manifest_path) = self.paths(name);
        for reg in self.registry {
            let k = key(registry, &reg.path)?;
            for (field, data) in reg.values {
                set(
                    k,
                    &field,
                    match data {
                        Setting::Text(s) => value::Value::Str(s),
                        Setting::Number(n) => value::Value::U32(n),
                    },
                );
            }
        }
        let service = key(registry, &format!("{SERVICES_ROOT}/{name}"))?;
        service.set_checksum(checksum);
        set(service, "Type", value::Value::Str("Driver".into()));
        set(service, "ImagePath", value::Value::Str(image_path));
        set(service, "TomlPath", value::Value::Str(manifest_path));
        set(service, "Start", value::Value::U32(start));
        set(service, "Role", value::Value::U32(self.role));
        set(service, "UnloadPolicy", value::Value::U32(self.unload));
        if self.role == 1 {
            for id in &self.hwids {
                append(service.sub_keys.entry("Hwids".into()).or_default(), id);
            }
            if let Some(class) = self.class {
                set(service, "Class", value::Value::Str(class.clone()));
                let k = key(registry, &format!("SYSTEM/CurrentControlSet/Class/{class}"))?;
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
            let list = if pos == "upper" {
                "UpperFilters"
            } else {
                "LowerFilters"
            };
            let (kind, target) = filter.target.into_iter().next().unwrap();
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
                    )?,
                    name,
                );
            }
            let k = key(
                registry,
                &format!(
                    "SYSTEM/CurrentControlSet/Filters/{kind}/{}/{pos}/{name}",
                    escape_key(&target)
                ),
            )?;
            set(k, "Order", value::Value::U32(order));
            set(k, "Service", value::Value::Str(name.into()));
        }
        Ok(start == 0)
    }
}
