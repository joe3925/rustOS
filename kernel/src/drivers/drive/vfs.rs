use alloc::format;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::sync::Arc;
use kernel_types::async_ffi::AbiFuture;
use user_acl::SecurityDescriptor;
use core::marker::PhantomData;
use core::str::from_utf8_unchecked;
use crate::drivers::pnp::manager::PNP_MANAGER;
use crate::error::{error, error_with_message};
use kernel_routing::IoRequest;
use kernel_routing::io::send_down_stack;
use spin::RwLock;
use kernel_types::error::{
    DriverErrorKind, ErrorKind, FileErrorKind, KernelError, ResultErrorContext,
};
use kernel_types::fs::{*, Path};
use kernel_types::io::{CachedIoTarget, IoTarget, IoTargetSource};
use kernel_types::request::{
    Fs, FsClose, FsCreate, FsDelete, FsOpen, FsOperation, FsPayload, FsReadDir, FsRemoveDir, FsRename,
};
use user_types::fs::OpenFlags;

pub enum NamespaceEdit {
    Create(Path, u64),
    Delete(Path),
    Rename(Path, Path),
}

pub struct FsSecurity {
    pub query: for<'a> fn(&'a Path) -> AbiFuture<'a, Result<Option<SecurityDescriptor>, KernelError>>,
    pub set: for<'a> fn(&'a Path, &'a SecurityDescriptor) -> AbiFuture<'a, Result<(), KernelError>>,
    pub prepare: for<'a> fn(&'a NamespaceEdit) -> AbiFuture<'a, Result<(), KernelError>>,
    pub complete: for<'a> fn(&'a NamespaceEdit, bool) -> AbiFuture<'a, Result<(), KernelError>>,
}

pub enum SecurityStorage {
    Managed,
    ExtendedAttributes(FsSecurity),
    Native(FsSecurity),
    Memory(SecurityDescriptor),
}

impl SecurityStorage {
    pub(crate) fn provider(&self) -> Option<&FsSecurity> {
        match self {
            Self::Native(ops) | Self::ExtendedAttributes(ops) => Some(ops),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct MountedVolume {
    pub label: String,
    pub mount_symlink: String,
    pub object_name: String,
}

#[derive(Debug)]
pub(crate) struct VfsHandle {
    volume_symlink: String,
    inner_id: u64,
    target: CachedIoTarget,
}

/// Resolves labels to mount symlinks and forwards FsOps to FS drivers.
pub struct Vfs {
    label_map: RwLock<BTreeMap<String, String>>,
    target_cache: RwLock<BTreeMap<String, IoTarget>>,
    storage: RwLock<BTreeMap<String, Arc<SecurityStorage>>>,
}

pub(crate) static VFS: Vfs = Vfs {
    label_map: RwLock::new(BTreeMap::new()),
    target_cache: RwLock::new(BTreeMap::new()),
    storage: RwLock::new(BTreeMap::new()),
};

impl Vfs {
    pub(crate) fn security_for(&self, drive: char) -> Result<(String, Arc<SecurityStorage>), KernelError> {
        let labels = self.label_map.read();
        let symlink = labels.get(&format!("{drive}:")).ok_or_else(|| error(FileErrorKind::DriveNotFound))?;
        let storage = self.storage.read().get(symlink).cloned().ok_or_else(|| error(FileErrorKind::AccessDenied))?;
        Ok((symlink.clone(), storage))
    }

    pub fn set_label(&self, label: String, mount_symlink: String) {
        self.set_label_with_security(label, mount_symlink, SecurityStorage::Managed);
    }

    pub fn set_label_with_security(&self, label: String, mount_symlink: String, storage: SecurityStorage) {
        let tgt = PNP_MANAGER.resolve_targetio_from_symlink(mount_symlink.clone());
        let mut map = self.label_map.write();
        if let Some(old) = map.insert(label, mount_symlink.clone()) {
            // drop old map entry from target cache
            self.target_cache.write().remove(&old);
            if !map.values().any(|target| target == &old) {
                self.storage.write().remove(&old);
            }
        }
        self.storage.write().entry(mount_symlink.clone()).or_insert_with(|| Arc::new(storage));
        drop(map);
        if let Some(tgt) = tgt {
            // mount_symlink is consumed here â€” no further clone needed
            self.target_cache.write()
                .insert(mount_symlink, tgt);
        }
    }

    pub fn remove_label(&self, label: &str) {
        let mut labels = self.label_map.write();
        if let Some(old) = labels.remove(label) {
            self.target_cache.write().remove(&old);
            if !labels.values().any(|target| target == &old) {
                self.storage.write().remove(&old);
            }
        }
    }

    pub async fn list_mounted_volumes(&self) -> Vec<MountedVolume> {
        let labels = self.label_map.read();
        let mut out: Vec<MountedVolume> = Vec::with_capacity(labels.len());

        for (label, mount_symlink) in labels.iter() {
            let symlink = mount_symlink.clone();
            out.push(MountedVolume {
                label: label.clone(),
                object_name: symlink.clone(),
                mount_symlink: symlink,
            });
        }

        out
    }

    fn resolve_path(&self, user_path: Path) -> Result<(String, Path), FileErrorKind> {
        if user_path.symlink().is_none() && user_path.components().is_empty() {
            return Err(FileErrorKind::BadPath);
        }

        if let Some(d) = user_path.symlink() {
            let label_buf: [u8; 2] = [d as u8, b':'];
            // SAFETY: d is a validated ASCII drive letter, so [d, ':'] is valid UTF-8
            let label_str = unsafe { from_utf8_unchecked(&label_buf) };
            let symlink = self.label_map.read().get(label_str).cloned().ok_or(FileErrorKind::DriveNotFound)?;
            // Build the fs_path from components (without drive)
            let fs_path = user_path.with_symlink(None).map_err(|_| FileErrorKind::BadPath)?;
            return Ok((symlink, fs_path));
        }

        Err(FileErrorKind::BadPath)
    }

    fn resolve_target(&self, symlink: &str) -> Result<IoTarget, KernelError> {
        if let Some(t) = self.target_cache.read().get(symlink).cloned() {
            return Ok(t);
        }
        let tgt = PNP_MANAGER.resolve_targetio_from_symlink_ref(symlink).ok_or_else(|| {
            error_with_message(
                DriverErrorKind::NoSuchDevice,
                format_args!("filesystem target {symlink} was not found"),
            )
        })?;
        self.target_cache.write()
            .insert(symlink.to_string(), tgt.clone());
        Ok(tgt)
    }

    async fn call_fs<'data, O>(
        &self,
        volume_symlink: &str,
        target: impl IoTargetSource + Send,
        params: O::Params<'data>,
    ) -> Result<O::Result, KernelError>
    where
        O: FsOperation + 'data,
        Fs<'data, O>: IoRequest,
    {
        let mut request_handle = Fs::<O> {
            payload: FsPayload {
                params,
                result: None,
                _marker: PhantomData,
            },
        };
        send_down_stack(target, &mut request_handle)
            .await
            .with_context(|| format!("forwarding filesystem request to `{volume_symlink}`"))?;

        request_handle.payload.result.take().ok_or_else(|| {
            error_with_message(
                DriverErrorKind::InvalidParameter,
                format_args!("filesystem driver for `{volume_symlink}` completed without a result"),
            )
        })
    }

    pub(crate) async fn call_handle<'data, O>(
        &self,
        handle: &VfsHandle,
        params: impl FnOnce(u64) -> O::Params<'data>,
    ) -> Result<O::Result, KernelError>
    where
        O: FsOperation + 'data,
        Fs<'data, O>: IoRequest,
    {
        self.call_fs::<O>(&handle.volume_symlink, &handle.target, params(handle.inner_id))
            .await
            .with_context(|| format!("dispatching request for file handle {}", handle.inner_id))
    }

    pub(crate) async fn open(&self, p: FsOpenParams) -> Result<(VfsHandle, OpenedFile), KernelError> {
        let (symlink, fs_path) = self.resolve_path(p.path).map_err(error)?;
        let target = self.resolve_target(&symlink)?.cached();

        if p.flags.contains(OpenFlags::CreateNew) {
            self
                .call_fs::<FsCreate>(
                    &symlink,
                    &target,
                    FsCreateParams {
                        path: fs_path.clone(),
                        dir: false,
                        flags: OpenFlags::CreateNew,
                    },
                )
                .await
                .with_context(|| format!("creating `{fs_path:?}` with create-new semantics"))??;
        }

        let mut opened = self
            .call_fs::<FsOpen>(
                &symlink,
                &target,
                FsOpenParams {
                    path: fs_path.clone(),
                    flags: p.flags,
                },
            )
            .await
            .with_context(|| format!("opening `{fs_path:?}`"))?;

        if p.flags.contains(OpenFlags::Create)
            && matches!(
                opened.as_ref().err().map(KernelError::kind),
                Some(ErrorKind::File(FileErrorKind::PathNotFound))
            )
        {
            self
                .call_fs::<FsCreate>(
                    &symlink,
                    &target,
                    FsCreateParams {
                        path: fs_path.clone(),
                        dir: false,
                        flags: OpenFlags::Create,
                    },
                )
                .await
                .with_context(|| format!("creating missing file `{fs_path:?}`"))??;
            opened = self
                .call_fs::<FsOpen>(
                    &symlink,
                    &target,
                    FsOpenParams {
                        path: fs_path.clone(),
                        flags: p.flags,
                    },
                )
                .await
                .with_context(|| format!("opening newly created file `{fs_path:?}`"))?;
        }

        let opened = opened?;
        let handle = VfsHandle {
            volume_symlink: symlink,
            inner_id: opened.fs_file_id,
            target,
        };
        Ok((handle, opened))
    }

    pub(crate) async fn close(&self, handle: &VfsHandle) -> Result<(), KernelError> {
        self.call_handle::<FsClose>(handle, |fs_file_id| FsCloseParams { fs_file_id }).await?
    }

    pub async fn create(&self, mut p: FsCreateParams) -> Result<(), KernelError> {
        let (symlink, path) = self.resolve_path(p.path).map_err(error)?;
        p.path = path.clone();
        self.call_fs::<FsCreate>(&symlink, &self.resolve_target(&symlink)?, p)
            .await
            .with_context(|| format!("creating `{path:?}`"))?
    }

    pub async fn remove_dir(
        &self,
        mut p: FsRemoveDirParams,
    ) -> Result<(), KernelError> {
        let (symlink, path) = self.resolve_path(p.path).map_err(error)?;
        p.path = path.clone();
        self.call_fs::<FsRemoveDir>(&symlink, &self.resolve_target(&symlink)?, p)
            .await
            .with_context(|| format!("removing directory `{path:?}`"))?
    }

    pub async fn delete(&self, mut p: FsDeleteParams) -> Result<(), KernelError> {
        let (symlink, path) = self.resolve_path(p.path).map_err(error)?;
        p.path = path.clone();
        self.call_fs::<FsDelete>(&symlink, &self.resolve_target(&symlink)?, p)
            .await
            .with_context(|| format!("deleting file `{path:?}`"))?
    }

    pub async fn rename(&self, mut p: FsRenameParams) -> Result<(), KernelError> {
        let (source_symlink, source) = self.resolve_path(p.src).map_err(error)?;
        let (destination_symlink, destination) = self.resolve_path(p.dst).map_err(error)?;
        if source_symlink != destination_symlink {
            return Err(error_with_message(
                FileErrorKind::BadPath,
                format_args!("cross-volume rename is not supported"),
            ));
        }
        p.src = source.clone();
        p.dst = destination.clone();
        self.call_fs::<FsRename>(&source_symlink, &self.resolve_target(&source_symlink)?, p)
            .await
            .with_context(|| format!("renaming `{source:?}` to `{destination:?}`"))?
    }

    pub async fn list_dir(&self, mut p: FsListDirParams) -> Result<Vec<String>, KernelError> {
        let (symlink, path) = self.resolve_path(p.path).map_err(error)?;
        p.path = path.clone();
        self.call_fs::<FsReadDir>(&symlink, &self.resolve_target(&symlink)?, p)
            .await
            .with_context(|| format!("listing directory `{path:?}`"))?
    }
}
