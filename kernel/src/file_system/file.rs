use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::mem::take;
use crate::{error, println};
use crate::benchmarking::used_memory;
use crate::file_system::file_provider;
use crate::file_system::file_provider::{BOOTSTRAP_PROVIDER, Provider};
use crate::memory::paging::frame_alloc::used_bytes;
use crate::registry::rebind_and_persist_after_provider_switch;
use crate::scheduling::runtime::KernelExecutorPlatform;
use crate::util::TOTAL_TIME;
use kernel_executor::runtime::{spawn, spawn_detached};
use kernel_executor::runtime::TaskOutcome;
use kernel_types::dma::{FromDevice, IoBuffer, ToDevice};
use kernel_types::error::{ErrorKind, FileErrorKind, KernelError};
use kernel_types::fs::{FsSeekWhence, OpenFlags, OpenFlagsMask, Path};
use crate::benchmarking::bench_c_drive_io_inner;
#[cfg(any(feature = "kernel-bench", feature = "kernel-correctness"))]
use crate::benchmarking::{exit_benchmark_vm, register_builtin_suites, run_configured_suites};

#[derive(Debug)]
pub struct FileTransferError {
    pub transferred: usize,
    pub error: KernelError,
}

#[derive(Debug)]
pub struct File {
    provider: Provider,
    fs_file_id: u64,
    path: Path,
    pub(crate) size: u64,
    is_dir: bool,
    write_through: bool,
}

impl File {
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
        Self::open_on(file_provider::provider(), path, flags).await
    }

    pub(crate) async fn open_on(
        provider: Provider,
        path: &Path,
        flags: impl Into<OpenFlagsMask>,
    ) -> Result<Self, KernelError> {
        let flags = flags.into().validate()?;
        let write_through = flags.contains(OpenFlags::WriteThrough);
        let res = provider.open_path(path, flags).await?;
        if let Some(e) = res.error {
            return Err(e);
        }
        Ok(Self {
            provider,
            fs_file_id: res.fs_file_id,
            path: path.clone(),
            size: res.size,
            is_dir: res.is_dir,
            write_through,
        })
    }

    pub async fn delete(&mut self) -> Result<(), KernelError> {
        let r = self.provider.delete_path(&self.path).await?;
        match r.error {
            None => Ok(()),
            Some(e) => Err(e),
        }
    }

    pub async fn list_dir(path: &Path) -> Result<Vec<String>, KernelError> {
        let r = file_provider::provider().list_dir_path(path).await?;
        if let Some(error) = r.error {
            return Err(error);
        }
        r.names.ok_or_else(|| error::error(FileErrorKind::FilesystemError))
    }

    pub async fn remove_dir(path: &Path) -> Result<(), KernelError> {
        let r = file_provider::provider().remove_dir_path(path).await?;
        match r.error {
            None => Ok(()),
            Some(e) => Err(e),
        }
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

            let r = file_provider::provider().make_dir_path(&cur_path).await?;

            if let Some(e) = r.error {
                if e.kind() != ErrorKind::File(FileErrorKind::AlreadyExists) {
                    return Err(e);
                }
            }
        }

        Ok(())
    }
    pub async fn read(&self, buf: &mut [u8]) -> Result<usize, KernelError> {
        self.read_at(0, buf).await
    }

    pub async fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, KernelError> {
        if buf.is_empty() {
            return Ok(0);
        }

        let len = buf.len();
        let buffer = unsafe { IoBuffer::from_virt_from_device(buf.as_mut_ptr() as usize, len) };

        self.read_iobuffer_at(offset, buffer).await.map_err(|failure| failure.error)
    }

    pub async fn read_iobuffer_at<'buffer>(
        &self,
        offset: u64,
        buffer: IoBuffer<'buffer, 'buffer, FromDevice>,
    ) -> Result<usize, FileTransferError> {
        if buffer.is_empty() {
            return Ok(0);
        }

        let result = self.provider
            .read_iobuffer_at(self.fs_file_id, offset, buffer)
            .await.map_err(|error| FileTransferError { transferred: 0, error })?;
        match result.error {
            None => Ok(result.bytes_read),
            Some(error) => Err(FileTransferError { transferred: result.bytes_read, error }),
        }
    }

    pub async fn write_at(&mut self, offset: u64, data: &[u8]) -> Result<usize, KernelError> {
        if data.is_empty() {
            return Ok(0);
        }

        let len = data.len();
        let buffer = unsafe { IoBuffer::from_virt_to_device(data.as_ptr() as usize, len) };

        self.write_iobuffer_at(offset, buffer).await.map_err(|failure| failure.error)
    }

    pub async fn write_iobuffer_at<'buffer>(
        &mut self,
        offset: u64,
        buffer: IoBuffer<'buffer, 'buffer, ToDevice>,
    ) -> Result<usize, FileTransferError> {
        if buffer.is_empty() {
            return Ok(0);
        }

        let result = self.provider
            .write_iobuffer_at(self.fs_file_id, offset, buffer, self.write_through)
            .await.map_err(|error| FileTransferError { transferred: 0, error })?;
        if result.written != 0 {
            self.size = self.size.max(offset.saturating_add(result.written as u64));
        }
        match result.error {
            None => Ok(result.written),
            Some(error) => Err(FileTransferError { transferred: result.written, error }),
        }
    }

    pub async fn write(&mut self, data: &[u8]) -> Result<(), KernelError> {
        let mut written = 0;
        while written < data.len() {
            let count = self.write_at(written as u64, &data[written..]).await?;
            if count == 0 || count > data.len() - written {
                return Err(error::error(FileErrorKind::FilesystemError));
            }
            written += count;
        }
        Ok(())
    }

    pub async fn read_exact_at(&self, offset: u64, data: &mut [u8]) -> Result<(), KernelError> {
        let mut read = 0;
        while read < data.len() {
            let position = offset.checked_add(read as u64)
                .ok_or_else(|| error::error(FileErrorKind::BadPath))?;
            let count = self.read_at(position, &mut data[read..]).await?;
            if count == 0 || count > data.len() - read {
                return Err(error::error(FileErrorKind::FilesystemError));
            }
            read += count;
        }
        Ok(())
    }

    pub async fn rename(&mut self, dst: &Path) -> Result<(), KernelError> {
        let result = self.provider.rename_path(&self.path, dst).await?;
        if let Some(error) = result.error {
            return Err(error);
        }
        self.path = dst.clone();
        Ok(())
    }

    pub fn link_boot_image(&self, dst: &Path) -> Result<bool, KernelError> {
        match self.provider {
            Provider::Bootstrap => {
                let result = BOOTSTRAP_PROVIDER.link_boot_image(self.path.as_str(), dst.as_str());
                if let Some(error) = result.error {
                    return Err(error);
                }
                Ok(true)
            }
            Provider::Vfs => Ok(false),
        }
    }

    pub async fn seek(
        &self,
        offset: i64,
        origin: FsSeekWhence,
    ) -> Result<u64, KernelError> {
        let res = self
            .provider
            .seek_handle(self.fs_file_id, offset, origin)
            .await?;
        if let Some(e) = res.error {
            return Err(e);
        }
        Ok(res.pos)
    }

    pub async fn flush(&self) -> Result<(), KernelError> {
        let res = self.provider.flush_handle(self.fs_file_id).await?;
        match res.error {
            None => Ok(()),
            Some(e) => Err(e),
        }
    }

    pub async fn close(mut self) -> Result<(), KernelError> {
        let id = take(&mut self.fs_file_id);
        if id == 0 {
            return Ok(());
        }

        let provider = self.provider;
        let res = match provider {
            Provider::Bootstrap => file_provider::BOOTSTRAP_PROVIDER.close_handle_sync(id),
            Provider::Vfs => match spawn::<KernelExecutorPlatform, _, _>(async move {
                provider.close_handle(id).await
            }).await {
                TaskOutcome::Completed(result) => result?,
                _ => return Err(error::error(FileErrorKind::FilesystemError)),
            },
        };
        match res.error {
            None => Ok(()),
            Some(e) => Err(e),
        }
    }

    /// Sets the file length to the specified size.
    /// If `new_size` is less than the current size, the file is truncated.
    /// If `new_size` is greater than the current size, the file is extended
    /// with zero bytes for reads in the extended region.
    pub async fn set_len(&mut self, new_size: u64) -> Result<(), KernelError> {
        let res = self.provider.set_len(self.fs_file_id, new_size).await?;
        if let Some(e) = res.error {
            return Err(e);
        }
        self.size = new_size;
        Ok(())
    }

    /// Appends data to the end of the file atomically.
    /// Returns the number of bytes written and updates the cached file size.
    pub async fn append(&mut self, data: &[u8]) -> Result<usize, KernelError> {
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
    ) -> Result<usize, KernelError> {
        if buffer.is_empty() {
            return Ok(0);
        }

        let res = self
            .provider
            .append_iobuffer(self.fs_file_id, buffer, self.write_through)
            .await?;
        if let Some(e) = res.error {
            return Err(e);
        }
        self.size = res.new_size;
        Ok(res.written)
    }

    /// Zeros the specified byte range within the file.
    /// The range must be within the current file bounds (offset <= file_len).
    /// If the range extends past EOF, only bytes up to EOF are zeroed.
    pub async fn zero_range(&mut self, offset: u64, len: u64) -> Result<(), KernelError> {
        let res = self
            .provider
            .zero_range(self.fs_file_id, offset, len)
            .await?;
        match res.error {
            None => Ok(()),
            Some(e) => Err(e),
        }
    }
}
impl Drop for File {
    fn drop(&mut self) {
        let id = take(&mut self.fs_file_id);
        if id == 0 {
            return;
        }
        let provider = self.provider;
        if matches!(provider, Provider::Bootstrap) {
            if let Some(error) = file_provider::BOOTSTRAP_PROVIDER.close_handle_sync(id).error {
                println!("failed to close dropped file handle {id}: {error}");
            }
        } else {
            spawn_detached::<KernelExecutorPlatform, _>(async move {
                match provider.close_handle(id).await {
                    Ok(result) if result.error.is_none() => {}
                    Ok(result) => println!("failed to close dropped file handle {id}: {}", result.error.unwrap()),
                    Err(error) => println!("failed to close dropped file handle {id}: {error}"),
                }
            });
        }
    }
}

pub async fn switch_to_vfs() -> Result<(), KernelError> {
    // The mount manager has already validated the boot volume directories.
    // The registry transition publishes VFS only after its durable merge.
    if !rebind_and_persist_after_provider_switch().await? {
        return Ok(());
    }

    let boot_ms = TOTAL_TIME.get().unwrap().elapsed_millis();
    let secs = boot_ms as f64 / 1000 as f64;
    let used_bytes = used_bytes();
    let used_mib = used_bytes as f64 / (1024 * 1024) as f64;
    let heap_mib = used_memory() as f64 / (1024.0 * 1024.0);
    println!(
        "boot time: {:.3}s, Used memory: {:.2} MiB, Used heap: {:.2} MiB",
        secs, used_mib, heap_mib
    );
    bench_c_drive_io_inner(true, false, None, 1024 * 1024 * 10, 1024 * 1024 * 10).await;
    bench_c_drive_io_inner(false, true, None, 1024 * 1024 * 1024, 1024 * 1024 * 1024 * 3).await;

    #[cfg(any(feature = "kernel-bench", feature = "kernel-correctness"))]
    if option_env!("RUSTOS_BENCH_AUTORUN") != Some("0") {
        spawn_detached::<KernelExecutorPlatform, _>(async {
            register_builtin_suites();
            let passed = run_configured_suites().await;
            exit_benchmark_vm(passed);
        });
        return Ok(());
    }

    Ok(())
}
