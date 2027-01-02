use crate::executable::boot_packages::BootImage;
use crate::executable::program::HandleEntry;
use crate::object_manager::manager::Object;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use kernel_types::fs::Path;
use kernel_types::object_manager::OmError;
use user_types::device::storage::PHYSICAL_DISK_INTERFACE;
use user_types::object::{DEVICE_RIGHTS, DeviceInterfaceId, ObjectRights};
use user_types::security::Privileges;
use user_types::startup::ImageIntegrity;

pub const SYSTEM_USER: u64 = 1;
pub const SYSTEM_GROUP: u64 = 3;

#[derive(Debug, Clone)]
pub struct AccessToken {
    pub user_id: u64,
    pub groups: Arc<[u64]>,
    pub deny_only: Arc<[u64]>,
    pub privileges: Privileges,
    pub devices: BTreeMap<DeviceInterfaceId, ObjectRights>,
}

pub const INITIAL_IDENTITY: u64 = 1;
static NEXT_IDENTITY: AtomicU64 = AtomicU64::new(INITIAL_IDENTITY + 1);

#[derive(Debug, PartialEq, Eq)]
pub enum Principal {
    Everyone,
    Process(u64),
    Identity(u64),
    User(u64),
    Group(u64),
}

#[derive(Debug, Default)]
pub struct SecurityDescriptor {
    grants: Vec<(Principal, ObjectRights)>,
    pub interface: Option<DeviceInterfaceId>,
}

impl SecurityDescriptor {
    pub fn set(&mut self, principal: Principal, rights: ObjectRights) {
        if let Some(index) = self.grants.iter().position(|(who, _)| *who == principal) {
            if rights.is_empty() {
                self.grants.swap_remove(index);
            } else {
                self.grants[index].1 = rights;
            }
        } else if !rights.is_empty() {
            self.grants.push((principal, rights));
        }
    }

    pub fn rights_for(&self, pid: u64, security: &Security) -> ObjectRights {
        if let Some(id) = &self.interface {
            return security.device_rights(id);
        }
        let mut rights = ObjectRights::empty();
        for (principal, grant) in &self.grants {
            let applies = match principal {
                Principal::Everyone => true,
                Principal::Process(owner) => *owner == pid,
                Principal::Identity(id) => security.identity == *id,
                Principal::User(id) => security.token.as_ref().is_some_and(|t| t.user_id == *id),
                Principal::Group(id) => security.token.as_ref().is_some_and(|t| t.groups.binary_search(id).is_ok()),
            };
            if applies {
                rights |= *grant;
            }
        }
        rights
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ImageSnapshot {
    pub executable: Arc<Vec<u8>>,
    pub libraries: BTreeMap<String, (Path, Arc<Vec<u8>>)>,
}

#[derive(Debug, Default, Clone)]
pub struct Security {
    pub token: Option<AccessToken>,
    pub identity: u64,
    pub trusted_directory: Option<Arc<Path>>,
    pub library_paths: Arc<[Path]>,
    pub(crate) snapshot: Option<ImageSnapshot>,
}

#[derive(Debug)]
pub struct SecurityContext {
    pub image: Path,
    pub security: Arc<Security>,
}

pub struct Launch {
    pub image: Path,
    pub image_integrity: Option<ImageIntegrity>,
    pub(crate) boot_image: Option<BootImage>,
    pub security: Arc<Security>,
    pub bootstrap_queue: Option<Arc<Object>>,
    pub stdio: [Option<HandleEntry>; 3],
    pub working_directory: Option<Path>,
    pub arguments: Vec<u8>,
    pub environment: Vec<u8>,
}

impl Security {
    pub(crate) fn device_rights(&self, id: &DeviceInterfaceId) -> ObjectRights {
        if self.identity == INITIAL_IDENTITY {
            DEVICE_RIGHTS
        } else if id.as_str() == PHYSICAL_DISK_INTERFACE {
            ObjectRights::empty()
        } else {
            self.token.as_ref().and_then(|t| t.devices.get(id)).copied().unwrap_or_default()
        }
    }

    pub(crate) fn child(
        &self,
        image: &Path,
        privileges: Privileges,
        devices: BTreeMap<DeviceInterfaceId, ObjectRights>,
        snapshot: Option<ImageSnapshot>,
    ) -> Result<Arc<Self>, OmError> {
        let token = self.token.as_ref().ok_or(OmError::AccessDenied)?;
        if !token.privileges.contains(Privileges::LAUNCH | privileges)
            || devices.iter().any(|(id, rights)| !self.device_rights(id).contains(*rights))
        {
            return Err(OmError::AccessDenied);
        }
        let privileged = privileges.intersects(Privileges::DELEGATE | Privileges::ASSIGN_USER)
            || devices.values().any(|rights| !ObjectRights::OBSERVE.contains(*rights));
        if snapshot.is_some() {
            if !token.privileges.contains(Privileges::DELEGATE)
                || !privileges.is_empty()
                || !devices.is_empty()
            {
                return Err(OmError::AccessDenied);
            }
        } else if privileged {
            let directory = self.trusted_directory.as_deref().ok_or(OmError::AccessDenied)?;
            let path = image.as_str();
            let len = directory.as_str().len();
            if !token.privileges.contains(Privileges::DELEGATE)
                || !path.get(..len).is_some_and(|prefix| prefix.eq_ignore_ascii_case(directory.as_str()))
                || path.as_bytes().get(len) != Some(&b'/')
            {
                return Err(OmError::AccessDenied);
            }
        }
        let identity = NEXT_IDENTITY.try_update(Ordering::Relaxed, Ordering::Relaxed, |id| {
            id.checked_add(1)
        }).map_err(|_| OmError::OutOfMemory)?;
        Ok(Arc::new(Self {
            identity,
            token: Some(AccessToken {
                user_id: token.user_id,
                groups: token.groups.clone(),
                deny_only: token.deny_only.clone(),
                privileges,
                devices,
            }),
            trusted_directory: self.trusted_directory.clone(),
            library_paths: self.library_paths.clone(),
            snapshot,
        }))
    }
}
