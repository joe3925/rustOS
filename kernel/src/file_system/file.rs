use alloc::string::{String, ToString};
use alloc::sync::Weak;
use alloc::vec::Vec;
use crate::{error, println};
use crate::benchmarking::used_memory;
#[cfg(feature = "kernel-bench")]
use crate::benchmarking::boot::Phase;
use crate::drivers::drive::vfs::{VFS, VfsHandle};
use crate::drivers::pnp::manager::PNP_MANAGER;
use crate::memory::paging::frame_alloc::used_bytes;
use crate::executable::boot_packages::INITIAL_PROCESS;
use crate::executable::pe_loadable::PELoader;
use crate::registry::attach_volume;
use crate::scheduling::runtime::KernelExecutorPlatform;
use crate::util::TOTAL_TIME;
use kernel_executor::runtime::{spawn, spawn_detached};
use kernel_executor::runtime::TaskOutcome;
use kernel_types::dma::{FromDevice, IoBuffer, ToDevice};
use kernel_types::error::{ErrorKind, FileErrorKind, KernelError};
use kernel_types::fs::{
    FileInfo, FsGetInfoParams, FsAppendParams, FsCreateParams, FsDeleteParams, FsFlushParams, FsListDirParams, FsOpenParams,
    FsReadParams, FsRemoveDirParams, FsRenameParams, FsSeekParams, FsSeekWhence, FsSetLenParams,
    FsWriteParams, FsZeroRangeParams, Path, TransferOutcome,
};
use kernel_types::request::{FsAppend, FsGetInfo, FsFlush, FsRead, FsSeek, FsSetLen, FsWrite, FsZeroRange};
#[cfg(any(feature = "kernel-bench", feature = "kernel-correctness"))]
use crate::benchmarking::{exit_benchmark_vm, register_builtin_suites, run_configured_suites};
use user_types::fs::{OpenFlags, OpenFlagsMask};

#[derive(Debug)]
pub struct FileTransferError {
    pub transferred: usize,
    pub error: KernelError,
}

impl From<KernelError> for FileTransferError {
    fn from(error: KernelError) -> Self {
        Self { transferred: 0, error }
    }
}

impl From<FileTransferError> for KernelError {
    fn from(failure: FileTransferError) -> Self {
        failure.error
    }
}

impl FileTransferError {
    fn with_prefix(mut self, completed: usize) -> Self {
        self.transferred = self.transferred.saturating_add(completed);
        self
    }

    fn finish(outcome: TransferOutcome) -> Result<usize, Self> {
        match outcome.error {
            None => Ok(outcome.bytes_transferred),
            Some(error) => Err(Self { transferred: outcome.bytes_transferred, error }),
        }
    }
}

#[derive(Debug)]
pub struct File {
    handle: Option<VfsHandle>,
    path: Path,
    pub(crate) size: u64,
    is_dir: bool,
    write_through: bool,
}

impl File {
    fn handle(&self) -> &VfsHandle {
        self.handle.as_ref().expect("open file has no handle")
    }

    pub extern "C" fn remove_drive_from_path(path: &str) -> &str {
        let b = path.as_bytes();
        if b.len() >= 2 && b[1] == b':' {
            &path[2..]
        } else {
            path
        }
    }

    pub extern "C" fn remove_file_from_path(path: &str) -> &str {
        let parent = path.rsplit_once('\\').map_or("", |(parent, _)| parent);
        if parent.is_empty() || parent == "\\\\" {
            "\\"
        } else {
            parent
        }
    }

    pub extern "C" fn get_drive_letter(path: &[u8]) -> Option<String> {
        if path.len() >= 3
            && (path[0] as char).is_ascii_alphabetic()
            && path[1] == b':'
            && path[2] == b'\\'
        {
            Some(String::from_utf8_lossy(&path[0..2]).to_string())
        } else {
            None
        }
    }

    pub extern "C" fn check_path(path: &str) -> Result<(), FileErrorKind> {
        let sanitized = Self::remove_drive_from_path(path);
        let parts = sanitized.trim_matches('\\').split('\\');
        for comp in parts {
            if comp.is_empty() || comp == "." || comp == ".." {
                return Err(FileErrorKind::BadPath);
            }
            if comp.chars().count() > 255 {
                return Err(FileErrorKind::BadPath);
            }
            if comp.ends_with(' ') || comp.ends_with('.') {
                return Err(FileErrorKind::BadPath);
            }
            let invalid = ['\\', '/', ':', '*', '?', '"', '<', '>', '|'];
            for ch in comp.chars() {
                if ch < '\u{20}' || invalid.contains(&ch) {
                    return Err(FileErrorKind::BadPath);
                }
            }
        }
        Ok(())
    }
    pub fn set_write_through(&mut self, enable: bool) {
        self.write_through = enable;
    }

    pub async fn open(path: &Path, flags: impl Into<OpenFlagsMask>) -> Result<Self, KernelError> {
        let flags = flags.into().validate()?;
        let write_through = flags.contains(OpenFlags::WriteThrough);
        let (handle, res) = VFS.open(FsOpenParams { flags, path: path.clone() }).await?;
        Ok(Self {
            handle: Some(handle),
            path: path.clone(),
            size: res.size,
            is_dir: res.is_dir,
            write_through,
        })
    }

    pub async fn delete(&mut self) -> Result<(), KernelError> {
        VFS.delete(FsDeleteParams { path: self.path.clone() }).await
    }

    pub async fn list_dir(path: &Path) -> Result<Vec<String>, KernelError> {
        VFS.list_dir(FsListDirParams { path: path.clone() }).await
    }

    pub async fn remove_dir(path: &Path) -> Result<(), KernelError> {
        VFS.remove_dir(FsRemoveDirParams { path: path.clone() }).await
    }

    pub async fn make_dir(path: &Path) -> Result<(), KernelError> {
        let drive = match path.symlink() {
            Some(d) => d,
            None => return Err(error::error(FileErrorKind::BadPath)),
        };

        if path.components().is_empty() {
            return Ok(());
        }

        let mut cur_path = Path::from_symlink(drive)?;
        let raw = path.as_str();

        for sp in path.components() {
            let comp = &raw[sp.start..sp.end];
            cur_path.push(comp)?;

            if let Err(e) = VFS.create(FsCreateParams { path: cur_path.clone(), dir: true, flags: OpenFlags::Create }).await {
                if e.kind() != ErrorKind::File(FileErrorKind::AlreadyExists) {
                    return Err(e);
                }
            }
        }

        Ok(())
    }
    pub async fn read(&self, buf: &mut [u8]) -> Result<usize, FileTransferError> {
        self.read_at(0, buf).await
    }

    pub async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, FileTransferError> {
        if buf.is_empty() {
            return Ok(0);
        }

        let len = buf.len();
        let buffer = unsafe { IoBuffer::from_virt_from_device(buf.as_mut_ptr() as usize, len) };

        self.read_iobuffer_at(offset, buffer).await
    }

    pub async fn read_iobuffer_at<'buffer>(
        &self,
        offset: u64,
        buffer: IoBuffer<'buffer, 'buffer, FromDevice>,
    ) -> Result<usize, FileTransferError> {
        if buffer.is_empty() {
            return Ok(0);
        }

        let handle = self.handle();
        if !buffer.is_cpu_accessible() {
            return Err(error::error(FileErrorKind::NoBuffer).into());
        }
        let result = VFS
            .call_handle::<FsRead>(handle, |fs_file_id| FsReadParams {
                fs_file_id,
                offset,
                buffer: Some(buffer),
            })
            .await?;
        FileTransferError::finish(result)
    }

    pub async fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, FileTransferError> {
        if data.is_empty() {
            return Ok(0);
        }

        let len = data.len();
        let buffer = unsafe { IoBuffer::from_virt_to_device(data.as_ptr() as usize, len) };

        self.write_iobuffer_at(offset, buffer).await
    }

    pub async fn write_iobuffer_at<'buffer>(
        &mut self,
        offset: u64,
        buffer: IoBuffer<'buffer, 'buffer, ToDevice>,
    ) -> Result<usize, FileTransferError> {
        if buffer.is_empty() {
            return Ok(0);
        }

        let handle = self.handle();
        if !buffer.is_cpu_accessible() {
            return Err(error::error(FileErrorKind::NoBuffer).into());
        }
        let result = VFS
            .call_handle::<FsWrite>(handle, |fs_file_id| FsWriteParams {
                write_through: self.write_through,
                fs_file_id,
                offset,
                buffer: Some(buffer),
            })
            .await?;
        if result.bytes_transferred != 0 {
            self.size = self.size.max(offset.saturating_add(result.bytes_transferred as u64));
        }
        FileTransferError::finish(result)
    }

    pub async fn write(&mut self, data: &[u8]) -> Result<(), FileTransferError> {
        let mut written = 0;
        while written < data.len() {
            let count = self.write_at(written as u64, &data[written..])
                .await.map_err(|failure| failure.with_prefix(written))?;
            if count == 0 || count > data.len() - written {
                return Err(FileTransferError {
                    transferred: written,
                    error: error::error(FileErrorKind::FilesystemError),
                });
            }
            written += count;
        }
        Ok(())
    }

    pub async fn read_exact_at(&self, offset: u64, data: &mut [u8]) -> Result<(), FileTransferError> {
        let mut read = 0;
        while read < data.len() {
            let position = offset.checked_add(read as u64).ok_or_else(|| FileTransferError {
                transferred: read,
                error: error::error(FileErrorKind::BadPath),
            })?;
            let count = self.read_at(position, &mut data[read..])
                .await.map_err(|failure| failure.with_prefix(read))?;
            if count == 0 || count > data.len() - read {
                return Err(FileTransferError {
                    transferred: read,
                    error: error::error(FileErrorKind::FilesystemError),
                });
            }
            read += count;
        }
        Ok(())
    }

    pub async fn rename(&mut self, dst: &Path) -> Result<(), KernelError> {
        VFS.rename(FsRenameParams { src: self.path.clone(), dst: dst.clone() }).await?;
        self.path = dst.clone();
        Ok(())
    }

    pub async fn seek(
        &self,
        offset: i64,
        origin: FsSeekWhence,
    ) -> Result<u64, KernelError> {
        VFS.call_handle::<FsSeek>(self.handle(), |fs_file_id| FsSeekParams {
            fs_file_id,
            offset,
            origin,
        }).await?
    }

    pub async fn metadata(&self) -> Result<FileInfo, KernelError> {
        VFS.call_handle::<FsGetInfo>(self.handle(), |fs_file_id| FsGetInfoParams { fs_file_id }).await?
    }

    pub async fn flush(&self) -> Result<(), KernelError> {
        VFS.call_handle::<FsFlush>(self.handle(), |fs_file_id| FsFlushParams { fs_file_id }).await?
    }

    pub async fn close(mut self) -> Result<(), KernelError> {
        let Some(handle) = self.handle.take() else { return Ok(()); };
        match spawn::<KernelExecutorPlatform, _, _>(VFS.close(handle)).await {
            TaskOutcome::Completed(result) => result,
            _ => Err(error::error(FileErrorKind::FilesystemError)),
        }
    }

    /// Sets the file length to the specified size.
    /// If `new_size` is less than the current size, the file is truncated.
    /// If `new_size` is greater than the current size, the file is extended
    /// with zero bytes for reads in the extended region.
    pub async fn set_len(&mut self, new_size: u64) -> Result<(), KernelError> {
        VFS.call_handle::<FsSetLen>(self.handle(), |fs_file_id| FsSetLenParams {
            fs_file_id,
            new_size,
        }).await??;
        self.size = new_size;
        Ok(())
    }

    /// Appends data to the end of the file atomically.
    /// Returns the number of bytes written and updates the cached file size.
    pub async fn append(&mut self, data: &[u8]) -> Result<usize, FileTransferError> {
        if data.is_empty() {
            return Ok(0);
        }

        let len = data.len();
        let buffer = unsafe { IoBuffer::from_virt_to_device(data.as_ptr() as usize, len) };

        self.append_iobuffer(buffer).await
    }

    pub async fn append_iobuffer<'buffer>(
        &mut self,
        buffer: IoBuffer<'buffer, 'buffer, ToDevice>,
    ) -> Result<usize, FileTransferError> {
        if buffer.is_empty() {
            return Ok(0);
        }

        let handle = self.handle();
        if !buffer.is_cpu_accessible() {
            return Err(error::error(FileErrorKind::NoBuffer).into());
        }
        let res = VFS
            .call_handle::<FsAppend>(handle, |fs_file_id| FsAppendParams {
                write_through: self.write_through,
                fs_file_id,
                buffer: Some(buffer),
            })
            .await?;
        self.size = res.new_size;
        FileTransferError::finish(res.transfer)
    }

    /// Zeros the specified byte range within the file.
    /// The range must be within the current file bounds (offset <= file_len).
    /// If the range extends past EOF, only bytes up to EOF are zeroed.
    pub async fn zero_range(&mut self, offset: u64, len: u64) -> Result<(), KernelError> {
        VFS.call_handle::<FsZeroRange>(self.handle(), |fs_file_id| FsZeroRangeParams {
            fs_file_id,
            offset,
            len,
        }).await?
    }
}
impl Drop for File {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            spawn_detached::<KernelExecutorPlatform, _>(async move {
                if let Err(error) = VFS.close(handle).await {
                    println!("failed to close dropped file: {error}");
                }
            });
        }
    }
}

pub async fn attach_system_volume(read_only: bool) -> Result<(), KernelError> {
    #[cfg(feature = "kernel-bench")]
    Phase::Registry.mark();
    if !attach_volume(read_only).await? {
        return Ok(());
    }

    spawn_detached::<KernelExecutorPlatform, _>(async { PNP_MANAGER.recheck_all_devices().await });
    let boot_ms = TOTAL_TIME.get().unwrap().elapsed_millis();
    #[cfg(feature = "kernel-bench")]
    Phase::Mounted.mark();
    let secs = boot_ms as f64 / 1000 as f64;
    let used_bytes = used_bytes();
    let used_mib = used_bytes as f64 / (1024 * 1024) as f64;
    let heap_mib = used_memory() as f64 / (1024.0 * 1024.0);
    println!(
        "boot time: {:.3}s, Used memory: {:.2} MiB, Used heap: {:.2} MiB",
        secs, used_mib, heap_mib
    );
    #[cfg(any(feature = "kernel-bench", feature = "kernel-correctness"))]
    if option_env!("RUSTOS_BENCH_AUTORUN") != Some("0") {
        spawn_detached::<KernelExecutorPlatform, _>(async {
            register_builtin_suites();
            let passed = run_configured_suites().await;
            exit_benchmark_vm(passed);
        });
        return Ok(());
    }

    if let Some(launch) = INITIAL_PROCESS.lock().take() {
        spawn_detached::<KernelExecutorPlatform, _>(async move {
            PELoader::load(launch, Weak::new()).await.expect("initial process launch failed");
        });
    }
    Ok(())
}
