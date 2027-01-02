#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use bitflags::bitflags;

#[cfg(feature = "api")]
pub mod api;

pub const QUERY_SECURITY: u32 = 0;
pub const SET_SECURITY: u32 = 1;
pub const EFFECTIVE_ACCESS: u32 = 2;
pub const SET_OWNER: u32 = 3;

bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct FileRights: u32 {
        const READ_DATA = 1 << 0;
        const WRITE_DATA = 1 << 1;
        const APPEND_DATA = 1 << 2;
        const EXECUTE = 1 << 3;
        const READ_ATTRIBUTES = 1 << 4;
        const WRITE_ATTRIBUTES = 1 << 5;
        const LIST_DIRECTORY = 1 << 6;
        const TRAVERSE = 1 << 7;
        const CREATE_FILE = 1 << 8;
        const CREATE_DIRECTORY = 1 << 9;
        const DELETE = 1 << 10;
        const RENAME = 1 << 11;
        const READ_PERMISSIONS = 1 << 12;
        const CHANGE_PERMISSIONS = 1 << 13;
        const CHANGE_OWNER = 1 << 14;

        const READ = Self::READ_DATA.bits() | Self::READ_ATTRIBUTES.bits()
            | Self::READ_PERMISSIONS.bits();
        const WRITE = Self::WRITE_DATA.bits() | Self::APPEND_DATA.bits()
            | Self::WRITE_ATTRIBUTES.bits();
        const MODIFY = Self::READ.bits() | Self::WRITE.bits()
            | Self::EXECUTE.bits() | Self::LIST_DIRECTORY.bits() | Self::TRAVERSE.bits()
            | Self::CREATE_FILE.bits() | Self::CREATE_DIRECTORY.bits()
            | Self::DELETE.bits() | Self::RENAME.bits();
        const FULL_CONTROL = Self::MODIFY.bits() | Self::CHANGE_PERMISSIONS.bits()
            | Self::CHANGE_OWNER.bits();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessTarget {
    User(u64),
    Group(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Inheritance {
    ThisObject = 0,
    Files = 1,
    Directories = 2,
    FilesAndDirectories = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessEntry {
    pub target: AccessTarget,
    pub allow: FileRights,
    pub deny: FileRights,
    pub inheritance: Inheritance,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityDescriptor {
    pub owner: u64,
    pub inherit: bool,
    pub entries: Vec<AccessEntry>,
}

impl SecurityDescriptor {
    pub fn new(owner: u64) -> Self {
        Self {
            owner,
            inherit: true,
            entries: Vec::new(),
        }
    }

    fn entry(&mut self, target: AccessTarget) -> &mut AccessEntry {
        let inheritance = Inheritance::FilesAndDirectories;
        let index = self
            .entries
            .iter()
            .position(|e| e.target == target && e.inheritance == inheritance)
            .unwrap_or_else(|| {
                self.entries.push(AccessEntry {
                    target,
                    inheritance,
                    allow: FileRights::empty(),
                    deny: FileRights::empty(),
                });
                self.entries.len() - 1
            });
        &mut self.entries[index]
    }

    pub fn allow_user(&mut self, user: u64, rights: FileRights) {
        self.entry(AccessTarget::User(user)).allow |= rights;
    }

    pub fn deny_user(&mut self, user: u64, rights: FileRights) {
        self.entry(AccessTarget::User(user)).deny |= rights;
    }

    pub fn allow_group(&mut self, group: u64, rights: FileRights) {
        self.entry(AccessTarget::Group(group)).allow |= rights;
    }

    pub fn deny_group(&mut self, group: u64, rights: FileRights) {
        self.entry(AccessTarget::Group(group)).deny |= rights;
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(16 + self.entries.len() * 20);
        bytes.extend_from_slice(b"ACL1");
        bytes.extend_from_slice(&u32::from(self.inherit).to_le_bytes());
        bytes.extend_from_slice(&self.owner.to_le_bytes());
        for entry in &self.entries {
            let (kind, id) = match entry.target {
                AccessTarget::User(id) => (0, id),
                AccessTarget::Group(id) => (1, id),
            };
            bytes.extend_from_slice(&[kind, entry.inheritance as u8, 0, 0]);
            bytes.extend_from_slice(&id.to_le_bytes());
            bytes.extend_from_slice(&entry.allow.bits().to_le_bytes());
            bytes.extend_from_slice(&entry.deny.bits().to_le_bytes());
        }
        bytes
    }

    pub fn append_record(&self, path: &str, out: &mut Vec<u8>) -> Option<()> {
        let bytes = self.encode();
        let length = u32::try_from(bytes.len()).ok()?;
        out.extend_from_slice(&u32::try_from(path.len()).ok()?.to_le_bytes());
        out.extend_from_slice(path.as_bytes());
        out.extend_from_slice(&length.to_le_bytes());
        out.extend_from_slice(&bytes);
        Some(())
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let (header, body) = bytes.split_first_chunk::<16>()?;
        if &header[..4] != b"ACL1" || !body.len().is_multiple_of(20) {
            return None;
        }
        let inherit = match u32::from_le_bytes(header[4..8].try_into().ok()?) {
            0 => false,
            1 => true,
            _ => return None,
        };
        let owner = u64::from_le_bytes(header[8..16].try_into().ok()?);
        if owner == 0 {
            return None;
        }
        let mut entries = Vec::new();
        entries.try_reserve_exact(body.len() / 20).ok()?;
        for bytes in body.chunks_exact(20) {
            let id = u64::from_le_bytes(bytes[4..12].try_into().ok()?);
            if id == 0 || bytes[2..4] != [0, 0] {
                return None;
            }
            let target = match bytes[0] {
                0 => AccessTarget::User(id),
                1 => AccessTarget::Group(id),
                _ => return None,
            };
            let inheritance = match bytes[1] {
                0 => Inheritance::ThisObject,
                1 => Inheritance::Files,
                2 => Inheritance::Directories,
                3 => Inheritance::FilesAndDirectories,
                _ => return None,
            };
            entries.push(AccessEntry {
                target,
                inheritance,
                allow: FileRights::from_bits(u32::from_le_bytes(bytes[12..16].try_into().ok()?))?,
                deny: FileRights::from_bits(u32::from_le_bytes(bytes[16..20].try_into().ok()?))?,
            });
        }
        Some(Self {
            owner,
            inherit,
            entries,
        })
    }
}

pub fn effective_access<'a>(
    hierarchy: impl IntoIterator<Item = &'a SecurityDescriptor>,
    user: u64,
    groups: &[u64],
    deny_only: &[u64],
    is_dir: bool,
) -> FileRights {
    let mut granted = FileRights::empty();
    let mut unresolved = FileRights::all();
    for (depth, descriptor) in hierarchy.into_iter().enumerate() {
        let mut user_allow = FileRights::empty();
        let mut user_deny = FileRights::empty();
        let mut group_allow = FileRights::empty();
        let mut group_deny = FileRights::empty();
        for entry in &descriptor.entries {
            if depth != 0
                && !match entry.inheritance {
                    Inheritance::ThisObject => false,
                    Inheritance::Files => !is_dir,
                    Inheritance::Directories => is_dir,
                    Inheritance::FilesAndDirectories => true,
                }
            {
                continue;
            }
            match entry.target {
                AccessTarget::User(id) if id == user => {
                    user_allow |= entry.allow;
                    user_deny |= entry.deny;
                }
                AccessTarget::Group(id) if deny_only.contains(&id) => {
                    group_deny |= entry.deny;
                }
                AccessTarget::Group(id) if groups.contains(&id) => {
                    group_allow |= entry.allow;
                    group_deny |= entry.deny;
                }
                _ => {}
            }
        }
        for (allow, deny) in [(user_allow, user_deny), (group_allow, group_deny)] {
            granted |= (unresolved & allow) - deny;
            unresolved.remove(allow | deny);
        }
        if !descriptor.inherit || unresolved.is_empty() {
            break;
        }
    }
    granted
}
