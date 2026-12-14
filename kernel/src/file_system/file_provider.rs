use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::hint::cold_path;
use core::sync::atomic::{AtomicU8, Ordering};
use crate::drivers::drive::vfs::{Vfs, VfsHandle};
use crate::error::error;
use crate::file_system::bootstrap_filesystem::BootstrapProvider;
use crate::executable::boot_packages::take_boot_packages;
use kernel_types::dma::{FromDevice, IoBuffer, ToDevice};
use kernel_types::error::{FileErrorKind, KernelError};
use kernel_types::fs::{*, Path};
use kernel_types::request::{FsAppend, FsFlush, FsGetInfo, FsRead, FsSeek, FsSetLen, FsWrite, FsZeroRange};
use spin::Lazy;

#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ProviderKind {
    Bootstrap = 0,
    Vfs = 1,
}

pub static BOOTSTRAP_PROVIDER: Lazy<BootstrapProvider> =
    Lazy::new(|| BootstrapProvider::new(take_boot_packages()));
pub static VFS_PROVIDER: Lazy<Vfs> = Lazy::new(Vfs::new);

pub fn initialize_bootstrap_provider() {
    let _ = &*BOOTSTRAP_PROVIDER;
}

static CURRENT_PROVIDER: AtomicU8 = AtomicU8::new(ProviderKind::Bootstrap as u8);

pub fn install_file_provider(kind: ProviderKind) {
    CURRENT_PROVIDER.store(kind as u8, Ordering::Release);
}

#[derive(Copy, Clone, Debug)]
pub(crate) enum Provider {
    Bootstrap,
    Vfs,
}

#[derive(Debug)]
pub(crate) enum FileHandle {
    Bootstrap(u64),
    Vfs(VfsHandle),
}

#[inline]
pub(crate) fn provider() -> Provider {
    match CURRENT_PROVIDER.load(Ordering::Acquire) {
        x if x == ProviderKind::Vfs as u8 => Provider::Vfs,
        _ => Provider::Bootstrap,
    }
}

#[inline]
fn bootstrap<T>(f: impl FnOnce() -> T) -> T {
    cold_path();
    f()
}

impl Provider {
    pub async fn open_path(
        self,
        path: &Path,
        flags: OpenOptions,
    ) -> Result<(FileHandle, OpenedFile), KernelError> {
        match self {
            Provider::Bootstrap => bootstrap(|| {
                let opened = BOOTSTRAP_PROVIDER.open_path_sync(path.as_str(), flags)?;
                Ok((FileHandle::Bootstrap(opened.fs_file_id), opened))
            }),
            Provider::Vfs => {
                let (handle, opened) = VFS_PROVIDER.open(FsOpenParams {
                    flags,
                    path: path.clone(),
                }).await?;
                Ok((FileHandle::Vfs(handle), opened))
            }
        }
    }

    pub async fn list_dir_path(self, path: &Path) -> Result<Vec<String>, KernelError> {
        match self {
            Provider::Bootstrap => bootstrap(|| {
                BOOTSTRAP_PROVIDER.list_dir_path_sync(path.as_str())
            }),
            Provider::Vfs => {
                VFS_PROVIDER
                    .list_dir(FsListDirParams { path: path.clone() })
                    .await
            }
        }
    }

    pub async fn make_dir_path(self, path: &Path) -> Result<(), KernelError> {
        match self {
            Provider::Bootstrap => bootstrap(|| {
                BOOTSTRAP_PROVIDER.make_dir_path_sync(path.as_str())
            }),
            Provider::Vfs => {
                VFS_PROVIDER
                    .create(FsCreateParams {
                        path: path.clone(),
                        dir: true,
                        flags: OpenFlags::Create,
                    })
                    .await
            }
        }
    }

    pub async fn remove_dir_path(self, path: &Path) -> Result<(), KernelError> {
        match self {
            Provider::Bootstrap => bootstrap(|| {
                BOOTSTRAP_PROVIDER.remove_dir_path_sync(path.as_str())
            }),
            Provider::Vfs => {
                VFS_PROVIDER
                    .remove_dir(FsRemoveDirParams { path: path.clone() })
                    .await
            }
        }
    }

    pub async fn rename_path(self, src: &Path, dst: &Path) -> Result<(), KernelError> {
        match self {
            Provider::Bootstrap => bootstrap(|| {
                BOOTSTRAP_PROVIDER.rename_path_sync(src.as_str(), dst.as_str())
            }),
            Provider::Vfs => {
                VFS_PROVIDER
                    .rename(FsRenameParams {
                        src: src.clone(),
                        dst: dst.clone(),
                    })
                    .await
            }
        }
    }

    pub async fn delete_path(self, path: &Path) -> Result<(), KernelError> {
        match self {
            Provider::Bootstrap => bootstrap(|| {
                BOOTSTRAP_PROVIDER.delete_path_sync(path.as_str())
            }),
            Provider::Vfs => {
                VFS_PROVIDER
                    .delete(FsDeleteParams { path: path.clone() })
                    .await
            }
        }
    }
}

impl FileHandle {
    pub async fn seek_handle(
        &self,
        offset: i64,
        origin: FsSeekWhence,
    ) -> Result<u64, KernelError> {
        match self {
            Self::Bootstrap(file_id) => bootstrap(|| {
                BOOTSTRAP_PROVIDER.seek_handle_sync(*file_id, offset, origin)
            }),
            Self::Vfs(handle) => VFS_PROVIDER
                .call_handle::<FsSeek>(handle, |fs_file_id| FsSeekParams {
                    fs_file_id,
                    offset,
                    origin,
                })
                .await?,
        }
    }

    pub async fn read_iobuffer_at<'buffer>(
        &self,
        offset: u64,
        mut buffer: IoBuffer<'buffer, 'buffer, FromDevice>,
    ) -> Result<TransferOutcome, KernelError> {
        if !buffer.is_cpu_accessible() {
            return Err(error(FileErrorKind::NoBuffer));
        }
        match self {
            Self::Bootstrap(file_id) => bootstrap(|| {
                Ok(BOOTSTRAP_PROVIDER.read_into(*file_id, offset, buffer.len(), |bytes| {
                    buffer.copy_from_slice(0, bytes).map_err(FileErrorKind::BufferError)
                }))
            }),
            Self::Vfs(handle) => VFS_PROVIDER
                .call_handle::<FsRead>(handle, |fs_file_id| FsReadParams {
                    fs_file_id,
                    offset,
                    buffer: Some(buffer),
                })
                .await,
        }
    }

    pub async fn write_iobuffer_at<'buffer>(
        &self,
        offset: u64,
        buffer: IoBuffer<'buffer, 'buffer, ToDevice>,
        write_through: bool,
    ) -> Result<TransferOutcome, KernelError> {
        if !buffer.is_cpu_accessible() {
            return Err(error(FileErrorKind::NoBuffer));
        }
        match self {
            Self::Bootstrap(file_id) => bootstrap(|| {
                let mut bytes = vec![0; buffer.len()];
                buffer.copy_to_slice(0, &mut bytes)
                    .map_err(|e| error(FileErrorKind::BufferError(e)))?;
                Ok(BOOTSTRAP_PROVIDER.write_at_sync(*file_id, offset, &bytes))
            }),
            Self::Vfs(handle) => VFS_PROVIDER
                .call_handle::<FsWrite>(handle, |fs_file_id| FsWriteParams {
                    write_through,
                    fs_file_id,
                    offset,
                    buffer: Some(buffer),
                })
                .await,
        }
    }

    pub async fn flush_handle(&self) -> Result<(), KernelError> {
        match self {
            Self::Bootstrap(file_id) => bootstrap(|| BOOTSTRAP_PROVIDER.flush_handle_sync(*file_id)),
            Self::Vfs(handle) => VFS_PROVIDER
                .call_handle::<FsFlush>(handle, |fs_file_id| FsFlushParams {
                    fs_file_id,
                })
                .await?,
        }
    }

    pub async fn get_info(&self) -> Result<FileInfo, KernelError> {
        match self {
            Self::Bootstrap(file_id) => bootstrap(|| BOOTSTRAP_PROVIDER.get_info_sync(*file_id)),
            Self::Vfs(handle) => VFS_PROVIDER
                .call_handle::<FsGetInfo>(handle, |fs_file_id| FsGetInfoParams {
                    fs_file_id,
                })
                .await?,
        }
    }

    pub async fn set_len(&self, new_size: u64) -> Result<(), KernelError> {
        match self {
            Self::Bootstrap(file_id) => bootstrap(|| {
                BOOTSTRAP_PROVIDER.set_len_sync(*file_id, new_size)
            }),
            Self::Vfs(handle) => VFS_PROVIDER
                .call_handle::<FsSetLen>(handle, |fs_file_id| FsSetLenParams {
                    fs_file_id,
                    new_size,
                })
                .await?,
        }
    }

    pub async fn append_iobuffer<'buffer>(
        &self,
        buffer: IoBuffer<'buffer, 'buffer, ToDevice>,
        write_through: bool,
    ) -> Result<AppendOutcome, KernelError> {
        if !buffer.is_cpu_accessible() {
            return Err(error(FileErrorKind::NoBuffer));
        }
        match self {
            Self::Bootstrap(file_id) => bootstrap(|| {
                let mut bytes = vec![0; buffer.len()];
                buffer.copy_to_slice(0, &mut bytes)
                    .map_err(|e| error(FileErrorKind::BufferError(e)))?;
                BOOTSTRAP_PROVIDER.append_sync(*file_id, &bytes)
            }),
            Self::Vfs(handle) => VFS_PROVIDER
                .call_handle::<FsAppend>(handle, |fs_file_id| FsAppendParams {
                    write_through,
                    fs_file_id,
                    buffer: Some(buffer),
                })
                .await,
        }
    }

    pub async fn zero_range(
        &self,
        offset: u64,
        len: u64,
    ) -> Result<(), KernelError> {
        match self {
            Self::Bootstrap(file_id) => bootstrap(|| {
                BOOTSTRAP_PROVIDER.zero_range_sync(*file_id, offset, len)
            }),
            Self::Vfs(handle) => VFS_PROVIDER
                .call_handle::<FsZeroRange>(handle, |fs_file_id| FsZeroRangeParams {
                    fs_file_id,
                    offset,
                    len,
                })
                .await?,
        }
    }
}
