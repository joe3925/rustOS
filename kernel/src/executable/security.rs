use crate::drivers::pnp::driver_index::SERVICES_ROOT;
use crate::object_manager::behavior::{
    ACQUIRE_MEMORY_BIT, CONFIGURE_BIT, CONSUME_BIT, OBSERVE_BIT, SUBMIT_BIT,
};
use crate::object_manager::manager::Object;
use crate::registry::reg::{get_value, get_values, list_keys};
use crate::structs::io_request::message::MessageQueue;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use async_lock::OnceCell;
use kernel_types::fs::Path;
use kernel_types::status::Data;
use spin::Mutex;

#[derive(Debug)]
pub struct ServiceConfig {
    pub image: Path,
    pub boot: bool,
    pub dependencies: Vec<String>,
    devices: BTreeMap<String, u64>,
}

#[derive(Default, Debug)]
pub struct Session {
    pub services: BTreeMap<String, ServiceConfig>,
    pub running: Mutex<BTreeMap<String, Weak<Service>>>,
    pub ready: Arc<OnceCell<bool>>,
}

#[derive(Default, Debug)]
pub struct Service {
    pub name: String,
    pub ready: Arc<OnceCell<bool>>,
    pub endpoints: Mutex<BTreeMap<String, (Weak<Object>, bool)>>,
}

#[derive(Default, Debug)]
pub struct Security {
    pub session: Arc<Session>,
    pub supervisor: bool,
    pub service: Option<Arc<Service>>,
    pub elevated: bool,
    pub parent: Weak<MessageQueue>,
}

impl Security {
    pub fn trusted_session() -> Result<Self, ()> {
        let mut session = Session::default();
        for key in list_keys(SERVICES_ROOT).map_err(|_| ())? {
            let Some(name) = key.strip_prefix(&format!("{SERVICES_ROOT}/")) else {
                continue;
            };
            if name.contains('/')
                || !matches!(get_value(&key, "Type"), Some(Data::Str(kind)) if kind == "UserService")
            {
                continue;
            }
            let boot = match get_value(&key, "Start") {
                Some(Data::U32(0)) => true,
                Some(Data::U32(1)) => false,
                Some(Data::U32(2)) => continue,
                _ => return Err(()),
            };
            if name.is_empty()
                || name.len() > 128
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            {
                return Err(());
            }
            let name = name.to_ascii_lowercase();
            let Some(Data::Str(raw)) = get_value(&key, "ImagePath") else {
                return Err(());
            };
            let mut image = Path::from_string(&raw).map_err(|_| ())?;
            image.normalize();
            if !image.as_str().to_ascii_lowercase().starts_with("c:/bin/") {
                return Err(());
            }
            let mut devices = BTreeMap::new();
            for (_, value) in get_values(&format!("{key}/Resources")).unwrap_or_default() {
                let Data::Str(grant) = value else {
                    return Err(());
                };
                let (access, path) = grant.split_once(' ').ok_or(())?;
                let path = path.to_ascii_lowercase();
                if !path.starts_with("\\links\\devices\\") {
                    return Err(());
                }
                let bit = match access {
                    "Consume" => CONSUME_BIT,
                    "Configure" => CONFIGURE_BIT,
                    "AcquireMemory" => ACQUIRE_MEMORY_BIT,
                    _ => return Err(()),
                };
                *devices.entry(path).or_default() |= bit;
            }
            let mut dependencies = Vec::new();
            for (_, value) in get_values(&format!("{key}/Dependencies")).unwrap_or_default() {
                let Data::Str(dependency) = value else {
                    return Err(());
                };
                if dependency.is_empty()
                    || !dependency
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                {
                    return Err(());
                }
                dependencies.push(dependency.to_ascii_lowercase());
            }
            if session
                .services
                .insert(
                    name,
                    ServiceConfig {
                        image,
                        boot,
                        dependencies,
                        devices,
                    },
                )
                .is_some()
            {
                return Err(());
            }
        }
        Ok(Self {
            session: Arc::new(session),
            supervisor: true,
            ..Self::default()
        })
    }

    pub fn device_access(&self, path: &str) -> u64 {
        let mut bits = OBSERVE_BIT | SUBMIT_BIT;
        if self.elevated {
            bits |= CONFIGURE_BIT;
        }
        if let Some(service) = &self.service {
            if let Some(grant) = self
                .session
                .services
                .get(&service.name)
                .and_then(|config| config.devices.get(path))
            {
                bits |= *grant;
            }
        }
        bits
    }

    pub fn begin_service(&self, name: &str) -> Option<(Path, Arc<Service>)> {
        if !self.supervisor {
            return None;
        }
        let config = self.session.services.get(name)?;
        let mut running = self.session.running.lock();
        if running.get(name).and_then(Weak::upgrade).is_some() {
            return None;
        }
        for dep in &config.dependencies {
            let dependency = running.get(dep)?.upgrade()?;
            if dependency.ready.get() != Some(&true) {
                return None;
            }
        }
        let service = Arc::new(Service {
            name: name.to_string(),
            ..Service::default()
        });
        running.insert(name.to_string(), Arc::downgrade(&service));
        Some((config.image.clone(), service))
    }
}
