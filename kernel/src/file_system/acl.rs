use crate::drivers::drive::vfs::{NamespaceEdit, SecurityStorage, VFS};
use crate::error::error_without_backtrace;
use crate::file_system::file::File;
use crate::security::SYSTEM_USER;
use alloc::collections::btree_map::Entry;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::str::from_utf8;
use kernel_sync::locks::AsyncMutex;
use kernel_types::error::{ErrorKind, FileErrorKind, KernelError};
use kernel_types::fs::{OpenedFile, Path};
use registry_format::{FRAME_CHECKSUM_LEN, FRAME_HEADER_LEN, Message, decode_frame, encode_frame};
use user_acl::{FileRights, SecurityDescriptor, effective_access};
use user_types::fs::OpenFlags;

const ROOT: u64 = 1;
const VERSION: u32 = 1;
const SET: u8 = 1;
const CREATE: u8 = 2;
const DELETE: u8 = 3;
const RENAME: u8 = 4;
const COMMIT: u8 = 5;
const CANCEL: u8 = 6;

static VOLUMES: AsyncMutex<BTreeMap<String, Volume>> = AsyncMutex::new(BTreeMap::new());

#[derive(Default)]
struct Node {
    children: BTreeMap<String, u64>,
    acl: Option<SecurityDescriptor>,
}

struct Volume {
    storage: Arc<SecurityStorage>,
    root: Path,
    nodes: BTreeMap<u64, Node>,
    last_id: u64,
    names: BTreeMap<String, BTreeSet<String>>,
    kinds: BTreeMap<String, bool>,
    writable: bool,
    pending: Option<NamespaceEdit>,
    sequence: u64,
    bytes: u64,
}

fn component(path: &Path, index: usize) -> &str {
    let span = path.components()[index];
    &path.as_str()[span.start..span.end]
}

fn validate(path: &Path) -> Result<(), KernelError> {
    if path.symlink().is_none() || path.as_str().len() > 4096 {
        return Err(error_without_backtrace(FileErrorKind::BadPath));
    }
    for i in 0..path.components().len() {
        let name = component(path, i);
        if name.ends_with([' ', '.']) || name.contains(':') || name.chars().any(char::is_control) {
            return Err(error_without_backtrace(FileErrorKind::BadPath));
        }
        if i == 0 && name.to_uppercase() == "$VFS" {
            return Err(error_without_backtrace(FileErrorKind::AccessDenied));
        }
    }
    Ok(())
}

fn bytes<'a>(data: &mut &'a [u8]) -> Result<&'a [u8], KernelError> {
    let (length, rest) = data
        .split_first_chunk::<4>()
        .ok_or_else(|| error_without_backtrace(FileErrorKind::CorruptFilesystem))?;
    let (value, tail) = rest
        .split_at_checked(u32::from_le_bytes(*length) as usize)
        .ok_or_else(|| error_without_backtrace(FileErrorKind::CorruptFilesystem))?;
    *data = tail;
    Ok(value)
}

fn read_path(root: &Path, data: &mut &[u8]) -> Result<Path, KernelError> {
    let name = from_utf8(bytes(data)?)
        .map_err(|_| error_without_backtrace(FileErrorKind::CorruptFilesystem))?;
    if name
        .split(['/', '\\'])
        .any(|part| matches!(part, "." | ".."))
    {
        return Err(error_without_backtrace(FileErrorKind::CorruptFilesystem));
    }
    let path = root.clone().join(name)?;
    validate(&path)?;
    Ok(path)
}

fn write_path(out: &mut Vec<u8>, path: &Path) {
    let raw = path.as_str()[3..].as_bytes();
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(raw);
}

async fn open_optional(path: &Path) -> Result<Option<(File, OpenedFile)>, KernelError> {
    match File::open_with_info(path, OpenFlags::Open | OpenFlags::ReadOnly).await {
        Ok(opened) => Ok(Some(opened)),
        Err(err) if err.kind() == ErrorKind::File(FileErrorKind::PathNotFound) => Ok(None),
        Err(err) => Err(err),
    }
}

async fn inspect(path: &Path) -> Result<Option<bool>, KernelError> {
    let Some((file, info)) = open_optional(path).await? else {
        return Ok(None);
    };
    file.close().await?;
    Ok(Some(info.is_dir))
}

impl Volume {
    fn locate(&self, path: &Path) -> Option<u64> {
        let mut id = ROOT;
        for i in 0..path.components().len() {
            id = *self.nodes[&id]
                .children
                .get(&component(path, i).to_uppercase())?;
        }
        Some(id)
    }

    fn materialize(&mut self, path: &Path) -> Result<u64, KernelError> {
        let mut id = ROOT;
        for i in 0..path.components().len() {
            let name = component(path, i).to_uppercase();
            if let Some(&next) = self.nodes[&id].children.get(&name) {
                id = next;
            } else {
                self.last_id = self
                    .last_id
                    .checked_add(1)
                    .ok_or_else(|| error_without_backtrace(FileErrorKind::NoSpace))?;
                self.nodes
                    .get_mut(&id)
                    .unwrap()
                    .children
                    .insert(name, self.last_id);
                id = self.last_id;
                self.nodes.insert(id, Node::default());
            }
        }
        Ok(id)
    }

    fn descriptor(&self, path: &Path) -> SecurityDescriptor {
        let mut owner = self.nodes[&ROOT]
            .acl
            .as_ref()
            .map_or(SYSTEM_USER, |acl| acl.owner);
        let mut node = Some(ROOT);
        for i in 0..path.components().len() {
            node = node.and_then(|id| {
                self.nodes[&id]
                    .children
                    .get(&component(path, i).to_uppercase())
                    .copied()
            });
            if let Some(acl) = node.and_then(|id| self.nodes[&id].acl.as_ref()) {
                owner = acl.owner;
            }
        }
        node.and_then(|id| self.nodes[&id].acl.clone())
            .unwrap_or_else(|| SecurityDescriptor::new(owner))
    }

    fn detach(&mut self, path: &Path) -> Option<u64> {
        let mut stack = Vec::new();
        let mut id = ROOT;
        for i in 0..path.components().len() {
            let name = component(path, i).to_uppercase();
            let next = *self.nodes[&id].children.get(&name)?;
            stack.push((id, name));
            id = next;
        }
        while let Some((parent, name)) = stack.pop() {
            let node = self.nodes.get_mut(&parent).unwrap();
            node.children.remove(&name);
            if parent == ROOT || node.acl.is_some() || !node.children.is_empty() {
                break;
            }
            self.nodes.remove(&parent);
        }
        Some(id)
    }

    fn assign(&mut self, path: &Path, acl: SecurityDescriptor) -> Result<(), KernelError> {
        if let Some(parent) = path.parent()
            && acl.entries.is_empty()
            && acl.inherit
            && acl.owner == self.descriptor(&parent).owner
        {
            if let Some(id) = self.locate(path) {
                let node = self.nodes.get_mut(&id).unwrap();
                node.acl = None;
                if node.children.is_empty() {
                    self.detach(path);
                    self.nodes.remove(&id);
                }
            }
        } else {
            let id = self.materialize(path)?;
            self.nodes.get_mut(&id).unwrap().acl = Some(acl);
        }
        Ok(())
    }

    fn replay(&mut self, frame: &[u8]) -> Result<(), KernelError> {
        let (&op, mut data) = frame
            .split_first()
            .ok_or_else(|| error_without_backtrace(FileErrorKind::CorruptFilesystem))?;
        if matches!(op, CANCEL | COMMIT) {
            let pending = self
                .pending
                .take()
                .ok_or_else(|| error_without_backtrace(FileErrorKind::CorruptFilesystem))?;
            if op == COMMIT {
                match pending {
                    NamespaceEdit::Create(path, owner) => {
                        self.assign(&path, SecurityDescriptor::new(owner))?
                    }
                    NamespaceEdit::Delete(path) => {
                        if let Some(id) = self.detach(&path) {
                            self.nodes.remove(&id);
                        }
                    }
                    NamespaceEdit::Rename(src, dst) => {
                        let owner = self.descriptor(&src).owner;
                        let id = self.detach(&src);
                        let parent = dst.parent().ok_or_else(|| {
                            error_without_backtrace(FileErrorKind::CorruptFilesystem)
                        })?;
                        let new_owner = self.descriptor(&parent).owner;
                        if let Some(id) = id {
                            let parent = self.materialize(&parent)?;
                            let name = dst.file_name().unwrap().to_uppercase();
                            self.nodes
                                .get_mut(&parent)
                                .unwrap()
                                .children
                                .insert(name, id);
                            let node = self.nodes.get_mut(&id).unwrap();
                            if node.acl.is_none() && new_owner != owner {
                                node.acl = Some(SecurityDescriptor::new(owner));
                            }
                        } else if new_owner != owner {
                            self.assign(&dst, SecurityDescriptor::new(owner))?;
                        }
                    }
                }
            }
        } else if self.pending.is_none() {
            let path = read_path(&self.root, &mut data)?;
            if op != SET && path.components().is_empty() {
                return Err(error_without_backtrace(FileErrorKind::CorruptFilesystem));
            }
            match op {
                SET => {
                    let descriptor = SecurityDescriptor::decode(data)
                        .ok_or_else(|| error_without_backtrace(FileErrorKind::CorruptFilesystem))?;
                    return self.assign(&path, descriptor);
                }
                CREATE => {
                    let (owner, rest) = data
                        .split_first_chunk::<8>()
                        .ok_or_else(|| error_without_backtrace(FileErrorKind::CorruptFilesystem))?;
                    let owner = u64::from_le_bytes(*owner);
                    if owner == 0 {
                        return Err(error_without_backtrace(FileErrorKind::CorruptFilesystem));
                    }
                    self.pending = Some(NamespaceEdit::Create(path, owner));
                    data = rest;
                }
                DELETE => self.pending = Some(NamespaceEdit::Delete(path)),
                RENAME => {
                    let dst = read_path(&self.root, &mut data)?;
                    if dst.components().is_empty()
                        || dst
                            .as_str()
                            .to_uppercase()
                            .starts_with(&format!("{}/", path.as_str().to_uppercase()))
                    {
                        return Err(error_without_backtrace(FileErrorKind::CorruptFilesystem));
                    }
                    self.pending = Some(NamespaceEdit::Rename(path, dst));
                }
                _ => return Err(error_without_backtrace(FileErrorKind::CorruptFilesystem)),
            }
        } else {
            return Err(error_without_backtrace(FileErrorKind::CorruptFilesystem));
        }
        if !data.is_empty() {
            return Err(error_without_backtrace(FileErrorKind::CorruptFilesystem));
        }
        Ok(())
    }

    async fn record(&mut self, data: Vec<u8>) -> Result<(), KernelError> {
        if !self.writable {
            return Err(error_without_backtrace(FileErrorKind::AccessDenied));
        }
        if matches!(*self.storage, SecurityStorage::Memory(_)) {
            return self.replay(&data);
        }
        if let Some(provider) = self.storage.provider() {
            if let Some(pending) = &self.pending {
                (provider.complete)(pending, data[0] == COMMIT).await?;
            } else {
                let mut payload = &data[1..];
                let path = read_path(&self.root, &mut payload)?;
                if data[0] == SET {
                    let descriptor = SecurityDescriptor::decode(payload)
                        .ok_or_else(|| error_without_backtrace(FileErrorKind::BadPath))?;
                    (provider.set)(&path, &descriptor).await?;
                } else {
                    self.replay(&data)?;
                    let pending = self
                        .pending
                        .take()
                        .ok_or_else(|| error_without_backtrace(FileErrorKind::BadPath))?;
                    (self.storage.provider().unwrap().prepare)(&pending).await?;
                    self.pending = Some(pending);
                    return Ok(());
                }
            }
            return self.replay(&data);
        }
        let seq = self
            .sequence
            .checked_add(1)
            .ok_or_else(|| error_without_backtrace(FileErrorKind::NoSpace))?;
        let frame = encode_frame(VERSION, seq, &data)
            .map_err(|_| error_without_backtrace(FileErrorKind::NoBuffer))?;
        let (file, info) = File::open_with_info(
            &self.root.clone().join("$VFS/Journal")?,
            &[
                OpenFlags::Create,
                OpenFlags::ReadWrite,
                OpenFlags::WriteThrough,
            ],
        )
        .await?;
        let result = async {
            if info.size != self.bytes {
                return Err(error_without_backtrace(FileErrorKind::CorruptFilesystem));
            }
            let transfer = file.append(&frame).await?.transfer;
            if let Some(err) = transfer.error {
                return Err(err);
            }
            if transfer.bytes_transferred != frame.len() {
                return Err(error_without_backtrace(FileErrorKind::FilesystemError));
            }
            file.flush().await
        }
        .await;
        let close = file.close().await;
        result?;
        close?;
        self.bytes += frame.len() as u64;
        self.sequence = seq;
        self.replay(&data)
    }

    async fn recover(&mut self) -> Result<(), KernelError> {
        let applied = match &self.pending {
            None => return Ok(()),
            Some(NamespaceEdit::Create(path, _)) => inspect(path).await?.is_some(),
            Some(NamespaceEdit::Delete(path)) => inspect(path).await?.is_none(),
            Some(NamespaceEdit::Rename(src, dst)) => {
                match (inspect(src).await?, inspect(dst).await?) {
                    (None, Some(_)) => true,
                    (Some(_), None) => false,
                    _ => return Err(error_without_backtrace(FileErrorKind::CorruptFilesystem)),
                }
            }
        };
        let outcome = vec![if applied { COMMIT } else { CANCEL }];
        if self.writable {
            self.record(outcome).await
        } else {
            self.replay(&outcome)
        }
    }

    async fn load(
        root: Path,
        read_only: bool,
        storage: Arc<SecurityStorage>,
    ) -> Result<Self, KernelError> {
        let mut volume = Self {
            storage,
            root,
            nodes: BTreeMap::from([(ROOT, Node::default())]),
            last_id: ROOT,
            names: BTreeMap::new(),
            kinds: BTreeMap::new(),
            writable: !read_only,
            pending: None,
            sequence: 0,
            bytes: 0,
        };
        let base = match &*volume.storage {
            SecurityStorage::Memory(descriptor) => Some(descriptor.clone()),
            SecurityStorage::Native(provider) | SecurityStorage::ExtendedAttributes(provider) => {
                Some(
                    (provider.query)(&volume.root)
                        .await?
                        .ok_or_else(|| error_without_backtrace(FileErrorKind::CorruptFilesystem))?,
                )
            }
            SecurityStorage::Managed => None,
        };
        if let Some(base) = base {
            volume.nodes.get_mut(&ROOT).unwrap().acl = Some(base);
            return Ok(volume);
        }
        let Some((seed, info)) = open_optional(&volume.root.clone().join("$VFS/Metadata")?).await?
        else {
            volume.writable = false;
            let mut descriptor = SecurityDescriptor::new(SYSTEM_USER);
            descriptor.allow_user(SYSTEM_USER, FileRights::FULL_CONTROL);
            volume.nodes.get_mut(&ROOT).unwrap().acl = Some(descriptor);
            return Ok(volume);
        };
        let mut data = Vec::new();
        data.try_reserve_exact(info.size as usize)
            .map_err(|_| error_without_backtrace(FileErrorKind::NoBuffer))?;
        data.resize(info.size as usize, 0);
        let result = seed.read_exact_at(0, &mut data).await;
        seed.close().await?;
        result?;
        let mut tail = data.as_slice();
        while !tail.is_empty() {
            let path = read_path(&volume.root, &mut tail)?;
            let descriptor = SecurityDescriptor::decode(bytes(&mut tail)?)
                .ok_or_else(|| error_without_backtrace(FileErrorKind::CorruptFilesystem))?;
            volume.assign(&path, descriptor)?;
        }
        if volume.nodes[&ROOT].acl.is_none() {
            return Err(error_without_backtrace(FileErrorKind::CorruptFilesystem));
        }
        let journal_path = volume.root.clone().join("$VFS/Journal")?;
        if let Some((journal, info)) = open_optional(&journal_path).await? {
            while volume.bytes < info.size {
                let remaining = info.size - volume.bytes;
                if remaining < FRAME_HEADER_LEN as u64 {
                    break;
                }
                data.resize(FRAME_HEADER_LEN, 0);
                journal.read_exact_at(volume.bytes, &mut data).await?;
                let size = u64::from_le_bytes(data[12..20].try_into().unwrap())
                    .checked_add((FRAME_HEADER_LEN + FRAME_CHECKSUM_LEN) as u64)
                    .ok_or_else(|| error_without_backtrace(FileErrorKind::CorruptFilesystem))?;
                if size > remaining {
                    break;
                }
                data.try_reserve(size as usize - FRAME_HEADER_LEN)
                    .map_err(|_| error_without_backtrace(FileErrorKind::NoBuffer))?;
                data.resize(size as usize, 0);
                journal
                    .read_exact_at(
                        volume.bytes + FRAME_HEADER_LEN as u64,
                        &mut data[FRAME_HEADER_LEN..],
                    )
                    .await?;
                let (seq, payload, len) = decode_frame(&data, VERSION)
                    .map_err(|_| error_without_backtrace(FileErrorKind::CorruptFilesystem))?;
                if seq != volume.sequence + 1 {
                    return Err(error_without_backtrace(FileErrorKind::CorruptFilesystem));
                }
                volume
                    .replay(&Vec::<u8>::decode(payload).map_err(|_| {
                        error_without_backtrace(FileErrorKind::CorruptFilesystem)
                    })?)?;
                volume.sequence = seq;
                volume.bytes += len as u64;
            }
            journal.close().await?;
            if volume.bytes != info.size && volume.writable {
                let journal = File::open(
                    &journal_path,
                    &[
                        OpenFlags::Open,
                        OpenFlags::ReadWrite,
                        OpenFlags::WriteThrough,
                    ],
                )
                .await?;
                journal.set_len(volume.bytes).await?;
                journal.flush().await?;
                journal.close().await?;
            }
            volume.recover().await?;
        }
        Ok(volume)
    }

    async fn canonical(&mut self, path: &Path) -> Result<bool, KernelError> {
        let mut parent = self.root.clone();
        for i in 0..path.components().len() {
            let name = component(path, i);
            let key = name.to_uppercase();
            let prefix = parent.as_str().to_uppercase();
            if !self
                .names
                .get(&prefix)
                .is_some_and(|entries| entries.contains(&key))
            {
                let entries = File::list_dir(&parent).await?;
                let mut names = BTreeSet::new();
                for entry in entries {
                    if !names.insert(entry.to_uppercase()) {
                        return Err(error_without_backtrace(FileErrorKind::CorruptFilesystem));
                    }
                }
                if !names.contains(&key) {
                    parent.push(name)?;
                    if inspect(&parent).await?.is_some() {
                        return Err(error_without_backtrace(FileErrorKind::AccessDenied));
                    }
                    return Ok(false);
                }
                self.names.insert(prefix, names);
            }
            parent.push(name)?;
            if let Some(provider) = self.storage.provider() {
                if let Some(acl) = (provider.query)(&parent).await? {
                    self.assign(&parent, acl)?;
                }
            }
        }
        Ok(true)
    }

    fn rights(
        &self,
        path: &Path,
        user: u64,
        groups: &[u64],
        deny_only: &[u64],
        directory: bool,
    ) -> FileRights {
        let placeholder = SecurityDescriptor::new(SYSTEM_USER);
        let eval = |lineage: &[&SecurityDescriptor], is_dir| {
            effective_access(
                lineage.iter().rev().copied(),
                user,
                groups,
                deny_only,
                is_dir,
            )
        };
        let mut id = Some(ROOT);
        let mut lineage = vec![self.nodes[&ROOT].acl.as_ref().unwrap()];
        for i in 0..path.components().len() {
            if !eval(&lineage, true).contains(FileRights::TRAVERSE) {
                return FileRights::empty();
            }
            id = id.and_then(|id| {
                self.nodes[&id]
                    .children
                    .get(&component(path, i).to_uppercase())
                    .copied()
            });
            let node = id
                .and_then(|id| self.nodes[&id].acl.as_ref())
                .unwrap_or(&placeholder);
            lineage.push(node);
        }
        let mut rights = eval(&lineage, directory);
        let mut changes = FileRights::DELETE | FileRights::RENAME;
        if !directory || !rights.intersects(changes) || path.components().is_empty() {
            if path.components().is_empty() {
                rights.remove(changes);
            }
            return rights;
        }
        let Some(id) = id else { return rights };
        let mask = changes;
        let mut stack = vec![(id, lineage)];
        while let Some((id, lineage)) = stack.pop() {
            for child in self.nodes[&id].children.values() {
                let mut next = lineage.clone();
                next.push(self.nodes[child].acl.as_ref().unwrap_or(&placeholder));
                changes &= eval(&next, true) & eval(&next, false);
                if changes.is_empty() {
                    return rights - mask;
                }
                stack.push((*child, next));
            }
        }
        rights - (mask - changes)
    }
}

async fn volume<'a>(
    volumes: &'a mut BTreeMap<String, Volume>,
    path: &Path,
) -> Result<&'a mut Volume, KernelError> {
    validate(path)?;
    let drive = path
        .symlink()
        .ok_or_else(|| error_without_backtrace(FileErrorKind::BadPath))?;
    let (symlink, storage) = VFS.security_for(drive)?;
    if volumes
        .get(&symlink)
        .is_some_and(|current| !Arc::ptr_eq(&current.storage, &storage))
    {
        volumes.remove(&symlink);
    }
    let volume = match volumes.entry(symlink) {
        Entry::Occupied(entry) => entry.into_mut(),
        Entry::Vacant(entry) => {
            entry.insert(Volume::load(Path::from_symlink(drive)?, false, storage).await?)
        }
    };
    if volume.root.symlink() != Some(drive) {
        return Err(error_without_backtrace(FileErrorKind::AccessDenied));
    }
    if volume.pending.is_some() {
        volume.recover().await?;
    }
    Ok(volume)
}

pub(crate) async fn mount(read_only: bool) -> Result<(), KernelError> {
    let root = Path::from_symlink('C')?;
    let mut volumes = VOLUMES.lock().await;
    let (symlink, storage) = VFS.security_for('C')?;
    let loaded = Volume::load(root, read_only, storage)
        .await
        .map_err(|err| {
            err.with_context("mounting C:/$VFS/Metadata and replaying C:/$VFS/Journal")
        })?;
    volumes.insert(symlink, loaded);
    Ok(())
}

pub(crate) async fn kind(path: &Path) -> Result<Option<bool>, KernelError> {
    let mut volumes = VOLUMES.lock().await;
    let volume = volume(&mut volumes, path).await?;
    if !volume.canonical(path).await? {
        return Ok(None);
    }
    let name = path.as_str().to_uppercase();
    if let Some(directory) = volume.kinds.get(&name) {
        return Ok(Some(*directory));
    }
    let kind = inspect(path).await?;
    if let Some(directory) = kind {
        volume.kinds.insert(name, directory);
    }
    Ok(kind)
}

pub(crate) async fn resolve(
    path: &Path,
    user: u64,
    groups: &[u64],
    deny_only: &[u64],
    directory: bool,
) -> Result<FileRights, KernelError> {
    let mut volumes = VOLUMES.lock().await;
    let volume = volume(&mut volumes, path).await?;
    volume.canonical(path).await?;
    Ok(volume.rights(path, user, groups, deny_only, directory))
}

pub(crate) async fn descriptor(path: &Path) -> Result<SecurityDescriptor, KernelError> {
    let mut volumes = VOLUMES.lock().await;
    let volume = volume(&mut volumes, path).await?;
    if !volume.canonical(path).await? {
        return Err(error_without_backtrace(FileErrorKind::PathNotFound));
    }
    Ok(volume.descriptor(path))
}

pub(crate) async fn set(path: &Path, descriptor: SecurityDescriptor) -> Result<(), KernelError> {
    let mut volumes = VOLUMES.lock().await;
    let volume = volume(&mut volumes, path).await?;
    if !volume.canonical(path).await? {
        return Err(error_without_backtrace(FileErrorKind::PathNotFound));
    }
    let mut record = vec![SET];
    write_path(&mut record, path);
    record.extend_from_slice(&descriptor.encode());
    volume.record(record).await
}

pub(crate) async fn begin_delete(path: &Path) -> Result<(), KernelError> {
    let mut volumes = VOLUMES.lock().await;
    let volume = volume(&mut volumes, path).await?;
    if !volume.canonical(path).await? {
        return Err(error_without_backtrace(FileErrorKind::PathNotFound));
    }
    let id = volume.locate(path);
    if id.is_some_and(|id| id == ROOT || !volume.nodes[&id].children.is_empty()) {
        return Err(error_without_backtrace(FileErrorKind::AccessDenied));
    }
    if id.is_some() || volume.storage.provider().is_some() {
        let mut record = vec![DELETE];
        write_path(&mut record, path);
        volume.record(record).await?;
    }
    volume.kinds.clear();
    volume.names.clear();
    Ok(())
}

pub(crate) async fn begin_create(path: &Path, owner: u64) -> Result<(), KernelError> {
    let mut volumes = VOLUMES.lock().await;
    let volume = volume(&mut volumes, path).await?;
    if volume.canonical(path).await? {
        return Err(error_without_backtrace(FileErrorKind::AlreadyExists));
    }
    if volume.locate(path).is_some()
        && !(owner == SYSTEM_USER && volume.descriptor(path).owner == SYSTEM_USER)
    {
        return Err(error_without_backtrace(FileErrorKind::AccessDenied));
    }
    if volume.storage.provider().is_some() || volume.descriptor(path).owner != owner {
        let mut record = vec![CREATE];
        write_path(&mut record, path);
        record.extend_from_slice(&owner.to_le_bytes());
        volume.record(record).await?;
    }
    volume.kinds.clear();
    volume.names.clear();
    Ok(())
}

pub(crate) async fn begin_rename(src: &Path, dst: &Path) -> Result<(), KernelError> {
    let mut volumes = VOLUMES.lock().await;
    let volume = volume(&mut volumes, src).await?;
    validate(dst)?;
    if src.symlink() != dst.symlink() || src.components().is_empty() || dst.components().is_empty()
    {
        return Err(error_without_backtrace(FileErrorKind::BadPath));
    }
    if !volume.canonical(src).await? {
        return Err(error_without_backtrace(FileErrorKind::PathNotFound));
    }
    if src.as_str().to_uppercase() == dst.as_str().to_uppercase() {
        return Ok(());
    }
    if dst
        .as_str()
        .to_uppercase()
        .starts_with(&format!("{}/", src.as_str().to_uppercase()))
    {
        return Err(error_without_backtrace(FileErrorKind::BadPath));
    }
    if volume.canonical(dst).await? || volume.locate(dst).is_some() {
        return Err(error_without_backtrace(FileErrorKind::AlreadyExists));
    }
    if volume.storage.provider().is_some()
        || volume.locate(src).is_some()
        || volume.descriptor(src).owner != volume.descriptor(dst).owner
    {
        let mut record = vec![RENAME];
        write_path(&mut record, src);
        write_path(&mut record, dst);
        volume.record(record).await?;
    }
    volume.kinds.clear();
    volume.names.clear();
    Ok(())
}

pub(crate) async fn finish() -> Result<(), KernelError> {
    let mut volumes = VOLUMES.lock().await;
    for volume in volumes.values_mut() {
        volume.recover().await?;
    }
    Ok(())
}
