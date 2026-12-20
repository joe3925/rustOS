use crate::drivers::drive::vfs::{Vfs, VfsHandle};
use kernel_types::error::KernelError;
use kernel_types::fs::*;
use kernel_types::request::{FsFlush, FsGetInfo, FsSeek, FsSetLen, FsZeroRange};
use spin::Lazy;

pub static VFS_PROVIDER: Lazy<Vfs> = Lazy::new(Vfs::new);

impl VfsHandle {
    pub async fn seek_handle(&self, offset: i64, origin: FsSeekWhence) -> Result<u64, KernelError> {
        VFS_PROVIDER
            .call_handle::<FsSeek>(self, |fs_file_id| FsSeekParams {
                fs_file_id,
                offset,
                origin,
            })
            .await?
    }

    pub async fn flush_handle(&self) -> Result<(), KernelError> {
        VFS_PROVIDER
            .call_handle::<FsFlush>(self, |fs_file_id| FsFlushParams { fs_file_id })
            .await?
    }

    pub async fn get_info(&self) -> Result<FileInfo, KernelError> {
        VFS_PROVIDER
            .call_handle::<FsGetInfo>(self, |fs_file_id| FsGetInfoParams { fs_file_id })
            .await?
    }

    pub async fn set_len(&self, new_size: u64) -> Result<(), KernelError> {
        VFS_PROVIDER
            .call_handle::<FsSetLen>(self, |fs_file_id| FsSetLenParams {
                fs_file_id,
                new_size,
            })
            .await?
    }

    pub async fn zero_range(&self, offset: u64, len: u64) -> Result<(), KernelError> {
        VFS_PROVIDER
            .call_handle::<FsZeroRange>(self, |fs_file_id| FsZeroRangeParams {
                fs_file_id,
                offset,
                len,
            })
            .await?
    }
}
