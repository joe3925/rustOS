use crate::IoKind;
use alloc::vec::Vec;
use core::convert::TryFrom;

use crate::dir_entry::DirEntryEditor;
use crate::error::{Error, IoError};
use crate::fs::{FileSystem, OemCpConverter, ReadWriteSeek};
use crate::io::{IoBase, Read, ReadIoBuffer, SeekFrom, Write, WriteIoBuffer};
use crate::time::{Date, DateTime, TimeProvider};

use kernel_types::dma::{FromDevice, IoBuffer, IoBufferAccess, IoBufferError, ToDevice};
use kernel_types::request::Write as WriteRequest;

pub const MAX_FILE_SIZE: u32 = u32::MAX;
const WRITE_BATCH_LIMIT: usize = 32;

fn take_io_run<'a, 'buffer, Access: IoBufferAccess>(
    buffer: &'a mut Option<IoBuffer<'buffer, 'buffer, Access>>,
    remaining: usize,
    size: usize,
) -> Result<IoBuffer<'a, 'a, Access>, IoBufferError> {
    let current = buffer.take().ok_or(IoBufferError::InvalidRange)?;
    let offset = current.len().checked_sub(remaining).ok_or(IoBufferError::InvalidRange)?;
    if offset != 0 {
        return buffer.insert(current).view_mut(offset, size);
    }
    if size == remaining {
        return Ok(current);
    }
    match current.split_at(size) {
        Ok((piece, tail)) => {
            *buffer = Some(tail);
            Ok(piece)
        }
        Err((original, IoBufferError::InvalidRange)) => buffer.insert(original).view_mut(0, size),
        Err((_, error)) => Err(error),
    }
}

/// A FAT filesystem file object used for reading and writing data.
///
/// This struct is created by the `open_file` or `create_file` methods on `Dir`.
pub struct File<'a, IO: ReadWriteSeek, TP, OCC> {
    // Note first_cluster is None if file is empty
    first_cluster: Option<u32>,
    // Note: if offset points between clusters current_cluster is the previous cluster
    current_cluster: Option<u32>,
    contiguous_len: u32,
    // current position in this file
    offset: u32,
    // file dir entry editor - None for root dir
    entry: Option<DirEntryEditor>,
    // file-system reference
    fs: &'a FileSystem<IO, TP, OCC>,
}

/// Cached state for an opened FAT file.
///
/// This stores the path-independent state needed to recreate a [`File`] while
/// holding a [`FileSystem`] reference, avoiding repeated directory traversal for
/// each file operation.
#[derive(Clone, Debug)]
pub struct CachedFileState {
    first_cluster: Option<u32>,
    current_cluster: Option<u32>,
    contiguous_len: u32,
    offset: u32,
    entry: Option<DirEntryEditor>,
}

impl CachedFileState {
    pub fn size(&self) -> u64 {
        self.entry
            .as_ref()
            .and_then(|entry| entry.inner().size())
            .unwrap_or(0) as u64
    }

    pub fn is_contiguous(&self) -> bool {
        u64::from(self.contiguous_len) >= self.size()
    }

    /// Recreates a [`File`] from cached open state.
    #[must_use]
    pub fn into_file<'a, IO: ReadWriteSeek, TP, OCC>(self, fs: &'a FileSystem<IO, TP, OCC>) -> File<'a, IO, TP, OCC> {
        File {
            first_cluster: self.first_cluster,
            current_cluster: self.current_cluster,
            contiguous_len: self.contiguous_len,
            offset: self.offset,
            entry: self.entry,
            fs,
        }
    }

    /// Returns the on-disk directory entry position for this file, if it has one.
    #[must_use]
    pub fn entry_pos(&self) -> Option<u64> {
        self.entry.as_ref().map(DirEntryEditor::pos)
    }

    /// Refreshes the directory-entry metadata while preserving this handle's cursor.
    ///
    /// This is used after operations such as rename which move the directory
    /// entry but should not reset an already-open file handle's current offset.
    pub fn refresh_dir_entry_from(&mut self, fresh: &Self) {
        if self.first_cluster != fresh.first_cluster {
            self.contiguous_len = fresh.contiguous_len;
        } else {
            self.contiguous_len = self.contiguous_len.min(fresh.size() as u32);
        }
        self.first_cluster = fresh.first_cluster;
        self.entry = fresh.entry.clone();
    }
}

/// Cached-state update returned when a rename moves an opened file's directory entry.
#[derive(Clone, Debug)]
pub struct RenamedFileState {
    old_entry_pos: u64,
    new_state: CachedFileState,
}

impl RenamedFileState {
    pub(crate) fn new(old_entry_pos: u64, new_state: CachedFileState) -> Self {
        Self {
            old_entry_pos,
            new_state,
        }
    }

    /// Directory entry position used by cached handles before the rename.
    #[must_use]
    pub fn old_entry_pos(&self) -> u64 {
        self.old_entry_pos
    }

    /// Fresh cached metadata for the renamed file.
    #[must_use]
    pub fn new_state(&self) -> &CachedFileState {
        &self.new_state
    }
}

/// An extent containing a file's data on disk.
///
/// This is created by the `extents` method on `File`, and represents
/// a byte range on the disk that contains a file's data. All values
/// are in bytes.
#[derive(Clone, Debug)]
pub struct Extent {
    pub offset: u64,
    pub size: u32,
}

impl<'a, IO: ReadWriteSeek, TP: TimeProvider, OCC: OemCpConverter> File<'a, IO, TP, OCC> {
    pub(crate) fn new(
        first_cluster: Option<u32>,
        entry: Option<DirEntryEditor>,
        fs: &'a FileSystem<IO, TP, OCC>,
    ) -> Self {
        File {
            first_cluster,
            entry,
            fs,
            contiguous_len: 0,
            current_cluster: None, // cluster before first one
            offset: 0,
        }
    }

    /// Converts this file handle into path-independent cached open state.
    #[must_use]
    pub fn into_cached_state(self) -> CachedFileState {
        CachedFileState {
            first_cluster: self.first_cluster,
            current_cluster: self.current_cluster,
            contiguous_len: self.contiguous_len,
            offset: self.offset,
            entry: self.entry,
        }
    }

    /// Recreates a file handle from cached open state.
    #[must_use]
    pub fn from_cached_state(state: CachedFileState, fs: &'a FileSystem<IO, TP, OCC>) -> Self {
        state.into_file(fs)
    }

    /// Truncate file in current position.
    ///
    /// # Errors
    ///
    /// `Error::Io` will be returned if the underlying storage object returned an I/O error.
    ///
    /// # Panics
    ///
    /// Will panic if this is the root directory.
    pub async fn truncate(&mut self) -> Result<(), Error<IO::Error>> {
        trace!("File::truncate");
        self.contiguous_len = self.contiguous_len.min(self.offset);
        if let Some(ref mut e) = self.entry {
            e.set_size(self.offset);
            if self.offset == 0 {
                e.set_first_cluster(None, self.fs.fat_type());
            }
        } else {
            // Note: we cannot handle this case because there is no size field
            panic!("Trying to truncate a file without an entry");
        }
        if let Some(current_cluster) = self.current_cluster {
            // current cluster is none only if offset is 0
            debug_assert!(self.offset > 0);
            self.fs.truncate_cluster_chain(current_cluster).await
        } else {
            debug_assert!(self.offset == 0);
            if let Some(n) = self.first_cluster {
                self.fs.free_cluster_chain(n).await?;
                self.first_cluster = None;
            }
            Ok(())
        }
    }

    /// Get the extents of a file on disk.
    ///
    /// This returns an iterator over the byte ranges on-disk occupied by
    /// this file.
    #[cfg(feature = "alloc")]
    pub async fn extents(&mut self) -> Result<alloc::vec::Vec<Extent>, Error<IO::Error>> {
        let fs = self.fs;
        let cluster_size = fs.cluster_size();
        let Some(mut bytes_left) = self.size() else {
            return Ok(alloc::vec::Vec::new());
        };
        let Some(first) = self.first_cluster else {
            return Ok(alloc::vec::Vec::new());
        };

        let mut extents = alloc::vec::Vec::new();
        let mut cluster = first;
        let mut iter = fs.cluster_iter(first);
        loop {
            let size = cluster_size.min(bytes_left);
            bytes_left -= size;
            extents.push(Extent {
                offset: fs.offset_from_cluster(cluster),
                size,
            });
            if bytes_left == 0 {
                break;
            }
            if let Some(r) = iter.next().await {
                cluster = r?;
            } else {
                break;
            }
        }
        Ok(extents)
    }

    pub(crate) fn abs_pos(&self) -> Option<u64> {
        // Returns current position relative to filesystem start
        // Note: when between clusters it returns position after previous cluster
        match self.current_cluster {
            Some(n) => {
                let cluster_size = self.fs.cluster_size();
                let offset_mod_cluster_size = self.offset % cluster_size;
                let offset_in_cluster = if offset_mod_cluster_size == 0 {
                    // position points between clusters - we are returning previous cluster so
                    // offset must be set to the cluster size
                    cluster_size
                } else {
                    offset_mod_cluster_size
                };
                let offset_in_fs = self.fs.offset_from_cluster(n) + u64::from(offset_in_cluster);
                Some(offset_in_fs)
            }
            None => None,
        }
    }

    async fn flush_dir_entry(&mut self) -> Result<(), Error<IO::Error>> {
        if let Some(ref mut e) = self.entry {
            e.flush(self.fs).await?;
        }
        Ok(())
    }

    /// Sets date and time of creation for this file.
    ///
    /// Note: it is set to a value from the `TimeProvider` when creating a file.
    pub fn set_created(&mut self, date_time: DateTime) {
        if let Some(ref mut e) = self.entry {
            e.set_created(date_time);
        }
    }

    /// Sets date of last access for this file.
    ///
    /// Note: it is overwritten by a value from the `TimeProvider` on every file read operation.
    pub fn set_accessed(&mut self, date: Date) {
        if let Some(ref mut e) = self.entry {
            e.set_accessed(date);
        }
    }

    /// Sets date and time of last modification for this file.
    ///
    /// Note: it is overwritten by a value from the `TimeProvider` on every file write operation.
    pub fn set_modified(&mut self, date_time: DateTime) {
        if let Some(ref mut e) = self.entry {
            e.set_modified(date_time);
        }
    }

    fn size(&self) -> Option<u32> {
        match self.entry {
            Some(ref e) => e.inner().size(),
            None => None,
        }
    }

    fn is_dir(&self) -> bool {
        match self.entry {
            Some(ref e) => e.inner().is_dir(),
            None => true, // root directory
        }
    }

    fn bytes_left_in_file(&self) -> Option<usize> {
        // Note: seeking beyond end of file is not allowed so overflow is impossible
        self.size().map(|s| (s - self.offset) as usize)
    }

    fn set_first_cluster(&mut self, cluster: u32) {
        self.contiguous_len = 0;
        self.first_cluster = Some(cluster);
        if let Some(ref mut e) = self.entry {
            e.set_first_cluster(self.first_cluster, self.fs.fat_type());
        }
    }

    pub(crate) fn first_cluster(&self) -> Option<u32> {
        self.first_cluster
    }

    async fn flush(&mut self) -> Result<(), Error<IO::Error>> {
        self.flush_dir_entry().await?;
        let mut disk = self.fs.disk.borrow_mut();
        disk.flush().await?;
        Ok(())
    }

    pub(crate) fn is_root_dir(&self) -> bool {
        self.entry.is_none()
    }
}

impl<IO: ReadWriteSeek, TP: TimeProvider, OCC: OemCpConverter> File<'_, IO, TP, OCC> {
    fn update_dir_entry_after_write(&mut self) {
        let offset = self.offset;
        if let Some(ref mut e) = self.entry {
            let now = self.fs.options.time_provider.get_current_date_time();
            e.set_modified(now);
            if e.inner().size().map_or(false, |s| offset > s) {
                e.set_size(offset);
            }
        }
    }
}

// Note: derive cannot be used because of invalid bounds. See: https://github.com/rust-lang/rust/issues/26925
impl<IO: ReadWriteSeek, TP, OCC> Clone for File<'_, IO, TP, OCC> {
    fn clone(&self) -> Self {
        File {
            first_cluster: self.first_cluster,
            current_cluster: self.current_cluster,
            contiguous_len: self.contiguous_len,
            offset: self.offset,
            entry: self.entry.clone(),
            fs: self.fs,
        }
    }
}

impl<IO: ReadWriteSeek, TP: TimeProvider, OCC: OemCpConverter> IoBase for File<'_, IO, TP, OCC> {
    type Error = Error<IO::Error>;
}

impl<IO: ReadWriteSeek, TP: TimeProvider, OCC: OemCpConverter> Read for File<'_, IO, TP, OCC> {
    async fn read<'a>(&'a mut self, buf: &'a mut [u8], kind: IoKind) -> Result<usize, Self::Error> {
        trace!("File::read");

        if buf.is_empty() {
            return Ok(0);
        }

        let cluster_size = self.fs.cluster_size();
        let mut total_read = 0usize;

        while total_read < buf.len() {
            let offset_in_cluster = self.offset % cluster_size;

            let current_cluster_opt = if offset_in_cluster == 0 {
                match self.current_cluster {
                    None => self.first_cluster,
                    Some(n) => {
                        let r = self.fs.cluster_iter(n).next().await;
                        match r {
                            Some(Err(err)) => return Err(err),
                            Some(Ok(n)) => Some(n),
                            None => None,
                        }
                    }
                }
            } else {
                self.current_cluster
            };

            let Some(current_cluster) = current_cluster_opt else {
                return Ok(total_read);
            };

            let remaining = &mut buf[total_read..];
            let bytes_left_in_file = self.bytes_left_in_file().unwrap_or(remaining.len());

            if bytes_left_in_file == 0 {
                return Ok(total_read);
            }

            let max_read_size = remaining.len().min(bytes_left_in_file);
            let mut read_size = max_read_size.min((cluster_size - offset_in_cluster) as usize);
            let mut last_cluster = current_cluster;

            while read_size < max_read_size {
                let next_cluster = match self.fs.cluster_iter(last_cluster).next().await {
                    Some(Err(err)) => return Err(err),
                    Some(Ok(n)) => n,
                    None => break,
                };

                if next_cluster != last_cluster + 1 {
                    break;
                }

                last_cluster = next_cluster;

                let remaining_capacity = max_read_size - read_size;
                read_size += remaining_capacity.min(cluster_size as usize);
            }

            if read_size == 0 {
                return Ok(total_read);
            }

            trace!(
                "read {} bytes starting in cluster {} ending in cluster {}",
                read_size,
                current_cluster,
                last_cluster
            );

            let offset_in_fs = self.fs.offset_from_cluster(current_cluster) + u64::from(offset_in_cluster);

            let read_bytes = {
                let mut disk = self.fs.disk.borrow_mut();
                disk.seek(SeekFrom::Start(offset_in_fs))?;
                disk.read(&mut remaining[..read_size], kind).await?
            };

            if read_bytes == 0 {
                return Ok(total_read);
            }

            let cluster_advance =
                ((u64::from(offset_in_cluster) + read_bytes as u64 - 1) / u64::from(cluster_size)) as u32;

            self.offset += read_bytes as u32;
            self.current_cluster = Some(current_cluster + cluster_advance);

            total_read += read_bytes;
        }

        if total_read != 0 {
            if let Some(ref mut e) = self.entry {
                if self.fs.options.update_accessed_date {
                    let now = self.fs.options.time_provider.get_current_date();
                    e.set_accessed(now);
                }
            }
        }

        Ok(total_read)
    }
}

impl<IO: ReadWriteSeek, TP: TimeProvider, OCC: OemCpConverter> Write for File<'_, IO, TP, OCC> {
    async fn write<'a>(&'a mut self, buf: &'a [u8], kind: IoKind) -> Result<usize, Self::Error> {
        trace!("File::write");

        if buf.is_empty() {
            return Ok(0);
        }

        let cluster_size = self.fs.cluster_size();
        let bytes_left_until_max_file_size = u64::from(MAX_FILE_SIZE - self.offset);

        if buf.len() as u64 > bytes_left_until_max_file_size {
            return Err(Error::FileTooLarge);
        }

        self.fs.set_dirty_flag(true).await?;

        let mut total_written = 0usize;

        while total_written < buf.len() {
            let offset_in_cluster = self.offset % cluster_size;
            let remaining = &buf[total_written..];

            let current_cluster = if offset_in_cluster == 0 {
                let next_cluster = match self.current_cluster {
                    None => self.first_cluster,
                    Some(n) => {
                        let r = self.fs.cluster_iter(n).next().await;
                        match r {
                            Some(Err(err)) => return Err(err),
                            Some(Ok(n)) => Some(n),
                            None => None,
                        }
                    }
                };

                if let Some(n) = next_cluster {
                    n
                } else {
                    let new_cluster = self.fs.alloc_cluster(self.current_cluster, self.is_dir()).await?;
                    trace!("allocated cluster {}", new_cluster);

                    if self.first_cluster.is_none() {
                        self.set_first_cluster(new_cluster);
                    }

                    new_cluster
                }
            } else {
                match self.current_cluster {
                    Some(n) => n,
                    None => panic!("Offset inside cluster but no cluster allocated"),
                }
            };

            let mut last_cluster = current_cluster;
            let mut write_size = remaining.len().min((cluster_size - offset_in_cluster) as usize);

            while write_size < remaining.len() {
                let next_cluster = match self.fs.cluster_iter(last_cluster).next().await {
                    Some(Err(err)) => return Err(err),
                    Some(Ok(n)) => n,
                    None => {
                        let new_cluster = self.fs.alloc_cluster(Some(last_cluster), self.is_dir()).await?;
                        trace!("allocated cluster {}", new_cluster);
                        new_cluster
                    }
                };

                if next_cluster != last_cluster + 1 {
                    break;
                }

                last_cluster = next_cluster;

                let remaining_capacity = remaining.len() - write_size;
                write_size += remaining_capacity.min(cluster_size as usize);
            }

            trace!(
                "write {} bytes starting in cluster {} ending in cluster {}",
                write_size,
                current_cluster,
                last_cluster
            );

            let offset_in_fs = self.fs.offset_from_cluster(current_cluster) + u64::from(offset_in_cluster);

            let written_bytes = {
                let mut disk = self.fs.disk.borrow_mut();
                disk.seek(SeekFrom::Start(offset_in_fs))?;
                disk.write(&remaining[..write_size], kind).await?
            };

            if written_bytes == 0 {
                return Ok(total_written);
            }

            let cluster_advance =
                ((u64::from(offset_in_cluster) + written_bytes as u64 - 1) / u64::from(cluster_size)) as u32;

            self.offset += written_bytes as u32;
            self.current_cluster = Some(current_cluster + cluster_advance);
            self.update_dir_entry_after_write();

            total_written += written_bytes;
        }

        Ok(total_written)
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        Self::flush(self).await
    }
}

impl<IO, TP, OCC> File<'_, IO, TP, OCC>
where
    IO: ReadWriteSeek + ReadIoBuffer + WriteIoBuffer,
    TP: TimeProvider,
    OCC: OemCpConverter,
{
    /// Reads file payload into an opaque owned I/O buffer. The payload is never
    /// inspected by fatfs; the buffer is only split to match FAT cluster runs.
    pub async fn read_iobuffer<'buffer>(
        &mut self,
        buffer: IoBuffer<'buffer, 'buffer, FromDevice>,
        kind: IoKind,
    ) -> Result<usize, Error<IO::Error>> {
        let fs = self.fs;
        let mut disk = fs.disk.borrow_mut();
        self.read_iobuffer_with(&mut *disk, buffer, kind).await
    }

    fn record_run(&mut self, offset: u32, cluster: u32, len: usize) {
        if offset <= self.contiguous_len
            && self.first_cluster.is_some_and(|first| {
                cluster.checked_sub(first) == Some(offset / self.fs.cluster_size())
            })
        {
            let end = offset.saturating_add(u32::try_from(len).unwrap_or(u32::MAX));
            self.contiguous_len = self.contiguous_len.max(end);
        }
    }

    #[inline(always)]
    async fn io_run<R: ReadWriteSeek<Error = IO::Error>>(
        &mut self,
        disk: &mut R,
        len: usize,
        writing: bool,
    ) -> Result<Option<(u32, usize)>, Error<IO::Error>> {
        let cluster_size = self.fs.cluster_size();
        if self.contiguous_len.saturating_sub(self.offset) as usize >= len {
            if let Some(first) = self.first_cluster {
                return Ok(Some((first + self.offset / cluster_size, len)));
            }
        }

        let within = self.offset % cluster_size;
        let current = if within == 0 {
            match self.current_cluster {
                None => self.first_cluster,
                Some(n) => self.fs.cluster_iter_with(&mut *disk, n).next().await.transpose()?,
            }
        } else {
            self.current_cluster
        };
        let Some(cluster) = current else {
            return Ok(None);
        };
        let mut bytes = len.min((cluster_size - within) as usize);
        let mut last = cluster;
        while bytes < len {
            match self.fs.cluster_iter_with(&mut *disk, last).next().await {
                Some(next) => {
                    let next = next?;
                    if next != last + 1 {
                        break;
                    }
                    last = next;
                }
                None if writing => return Err(Error::CorruptedFileSystem),
                None => break,
            }
            bytes += (len - bytes).min(cluster_size as usize);
        }
        self.record_run(self.offset, cluster, bytes);
        Ok(Some((cluster, bytes)))
    }

    pub async fn read_iobuffer_with<'buffer, R>(
        &mut self,
        disk: &mut R,
        mut buffer: IoBuffer<'buffer, 'buffer, FromDevice>,
        kind: IoKind,
    ) -> Result<usize, Error<IO::Error>>
    where
        R: ReadWriteSeek<Error = IO::Error> + ReadIoBuffer,
    {
        if let Some(remaining) = self.bytes_left_in_file() {
            buffer.truncate(remaining);
        }
        if buffer.is_empty() {
            return Ok(0);
        }

        let cluster_size = self.fs.cluster_size();
        let mut total_read = 0usize;
        let total_len = buffer.len();
        let mut buffer = Some(buffer);

        while total_read < total_len {
            let offset_in_cluster = self.offset % cluster_size;
            let Some((current_cluster, read_size)) =
                self.io_run(disk, total_len - total_read, false).await?
            else {
                return Ok(total_read);
            };

            let piece = take_io_run(&mut buffer, total_len - total_read, read_size)
                .map_err(|_| Error::InvalidInput)?;

            let offset_in_fs = self.fs.offset_from_cluster(current_cluster) + u64::from(offset_in_cluster);
            let result = {
                disk.seek(SeekFrom::Start(offset_in_fs))?;
                disk.read_iobuffer(piece, kind).await
            };
            let read_bytes = match &result {
                Ok(bytes) => *bytes,
                Err(error) => error.transferred(),
            };
            if read_bytes > read_size {
                return Err(Error::InvalidInput);
            }
            if read_bytes == 0 {
                result?;
                return Ok(total_read);
            }

            let cluster_advance =
                ((u64::from(offset_in_cluster) + read_bytes as u64 - 1) / u64::from(cluster_size)) as u32;
            self.offset += read_bytes as u32;
            self.current_cluster = Some(current_cluster + cluster_advance);
            total_read += read_bytes;

            result?;
            if read_bytes != read_size {
                return Ok(total_read);
            }
        }

        if total_read != 0 {
            if let Some(ref mut entry) = self.entry {
                if self.fs.options.update_accessed_date {
                    entry.set_accessed(self.fs.options.time_provider.get_current_date());
                }
            }
        }

        Ok(total_read)
    }

    async fn prepare_write_run(
        &mut self,
        offset: u32,
        previous_cluster: Option<u32>,
        remaining_len: usize,
    ) -> Result<(u32, usize), Error<IO::Error>> {
        let cluster_size = self.fs.cluster_size();
        let offset_in_cluster = offset % cluster_size;
        let current_cluster = if offset_in_cluster == 0 {
            let next_cluster = match previous_cluster {
                None => self.first_cluster,
                Some(n) => match self.fs.cluster_iter(n).next().await {
                    Some(Err(err)) => return Err(err),
                    Some(Ok(n)) => Some(n),
                    None => None,
                },
            };
            if let Some(n) = next_cluster {
                n
            } else {
                let new_cluster = self.fs.alloc_cluster(previous_cluster, self.is_dir()).await?;
                if self.first_cluster.is_none() {
                    self.set_first_cluster(new_cluster);
                }
                new_cluster
            }
        } else {
            previous_cluster.expect("Offset inside cluster but no cluster allocated")
        };

        let mut last_cluster = current_cluster;
        let mut write_size = remaining_len.min((cluster_size - offset_in_cluster) as usize);
        while write_size < remaining_len {
            let next_cluster = match self.fs.cluster_iter(last_cluster).next().await {
                Some(Err(err)) => return Err(err),
                Some(Ok(n)) => n,
                None => self.fs.alloc_cluster(Some(last_cluster), self.is_dir()).await?,
            };
            if next_cluster != last_cluster + 1 {
                break;
            }
            last_cluster = next_cluster;
            write_size += (remaining_len - write_size).min(cluster_size as usize);
        }

        Ok((current_cluster, write_size))
    }

    pub async fn reserve_len(&mut self, end: u64) -> Result<(), Error<IO::Error>> {
        if end > u64::from(MAX_FILE_SIZE) {
            return Err(Error::FileTooLarge);
        }
        self.fs.set_dirty_flag(true).await?;
        let saved_offset = self.offset;
        let saved_cluster = self.current_cluster;
        let result = async {
            self.seek(SeekFrom::End(0)).await?;
            let cluster_size = u64::from(self.fs.cluster_size());
            let mut offset = self.offset;
            let mut previous = self.current_cluster;
            while u64::from(offset) < end {
                let (cluster, bytes) = self
                    .prepare_write_run(offset, previous, (end - u64::from(offset)) as usize)
                    .await?;
                self.record_run(offset, cluster, bytes);
                let within = u64::from(offset) % cluster_size;
                previous = Some(cluster + ((within + bytes as u64 - 1) / cluster_size) as u32);
                offset += bytes as u32;
            }
            Ok(())
        }
        .await;
        self.offset = saved_offset;
        self.current_cluster = saved_cluster;
        result
    }

    pub async fn write_iobuffer_with<'buffer, R>(
        &mut self,
        disk: &mut R,
        buffer: IoBuffer<'buffer, 'buffer, ToDevice>,
        kind: IoKind,
    ) -> Result<usize, Error<IO::Error>>
    where
        R: ReadWriteSeek<Error = IO::Error> + WriteIoBuffer,
    {
        if buffer.is_empty() {
            return Ok(0);
        }
        if buffer.len() as u64 > u64::from(MAX_FILE_SIZE - self.offset) {
            return Err(Error::FileTooLarge);
        }
        let cluster_size = self.fs.cluster_size();
        let total_len = buffer.len();
        let mut total_written = 0usize;
        let mut buffer = Some(buffer);
        while total_written < total_len {
            let offset_in_cluster = self.offset % cluster_size;
            let (current_cluster, write_size) = self
                .io_run(disk, total_len - total_written, true)
                .await?
                .ok_or(Error::CorruptedFileSystem)?;
            let piece = take_io_run(&mut buffer, total_len - total_written, write_size)
                .map_err(|_| Error::InvalidInput)?;
            let physical =
                self.fs.offset_from_cluster(current_cluster) + u64::from(offset_in_cluster);
            disk.seek(SeekFrom::Start(physical))?;
            let result = disk.write_iobuffer(piece, kind).await;
            let written = match &result {
                Ok(bytes) => *bytes,
                Err(error) => error.transferred(),
            };
            if written > write_size {
                return Err(Error::InvalidInput);
            }
            if written == 0 {
                result?;
                break;
            }
            let advance = ((u64::from(offset_in_cluster) + written as u64 - 1)
                / u64::from(cluster_size)) as u32;
            self.offset += written as u32;
            self.current_cluster = Some(current_cluster + advance);
            self.update_dir_entry_after_write();
            total_written += written;
            result?;
            if written != write_size {
                break;
            }
        }
        Ok(total_written)
    }

    /// Writes opaque file payload from an owned I/O buffer.
    pub async fn write_iobuffer<'buffer>(
        &mut self,
        buffer: IoBuffer<'buffer, 'buffer, ToDevice>,
        kind: IoKind,
    ) -> Result<usize, Error<IO::Error>> {
        if buffer.is_empty() {
            return Ok(0);
        }
        if buffer.len() as u64 > u64::from(MAX_FILE_SIZE - self.offset) {
            return Err(Error::FileTooLarge);
        }

        self.fs.set_dirty_flag(true).await?;
        let cluster_size = self.fs.cluster_size();
        let total_len = buffer.len();
        let mut total_written = 0usize;
        let mut buffer = Some(buffer);

        while total_written < total_len {
            let offset_in_cluster = self.offset % cluster_size;
            let (current_cluster, write_size) = self
                .prepare_write_run(self.offset, self.current_cluster, total_len - total_written)
                .await?;

            let piece = take_io_run(&mut buffer, total_len - total_written, write_size)
                .map_err(|_| Error::InvalidInput)?;

            let offset_in_fs = self.fs.offset_from_cluster(current_cluster) + u64::from(offset_in_cluster);
            let result = {
                let mut disk = self.fs.disk.borrow_mut();
                disk.seek(SeekFrom::Start(offset_in_fs))?;
                disk.write_iobuffer(piece, kind).await
            };
            let written_bytes = match &result {
                Ok(bytes) => *bytes,
                Err(error) => error.transferred(),
            };
            if written_bytes > write_size {
                return Err(Error::InvalidInput);
            }
            if written_bytes == 0 {
                result?;
                return Ok(total_written);
            }

            let cluster_advance =
                ((u64::from(offset_in_cluster) + written_bytes as u64 - 1) / u64::from(cluster_size)) as u32;
            self.offset += written_bytes as u32;
            self.current_cluster = Some(current_cluster + cluster_advance);
            self.update_dir_entry_after_write();
            total_written += written_bytes;

            result?;
            if written_bytes != write_size {
                return Ok(total_written);
            }
        }

        Ok(total_written)
    }

    pub async fn write_iobuffer_batch<'buffer>(
        &mut self,
        buffer_len: usize,
        total_len: usize,
        mut create_buffer: impl FnMut(usize) -> Result<IoBuffer<'buffer, 'buffer, ToDevice>, Error<IO::Error>>,
        kind: IoKind,
    ) -> Result<usize, Error<IO::Error>> {
        if total_len == 0 {
            return Ok(0);
        }
        if buffer_len == 0 {
            return Err(Error::InvalidInput);
        }
        if total_len as u64 > u64::from(MAX_FILE_SIZE - self.offset) {
            return Err(Error::FileTooLarge);
        }
        self.fs.set_dirty_flag(true).await?;
        let cluster_size = self.fs.cluster_size();
        let mut total_written = 0usize;
        let mut requests = Vec::with_capacity(WRITE_BATCH_LIMIT);
        let mut spans = Vec::with_capacity(WRITE_BATCH_LIMIT);

        while total_written < total_len {
            let mut planned_bytes = 0usize;
            let mut planned_offset = self.offset;
            let mut planned_cluster = self.current_cluster;

            while requests.len() < WRITE_BATCH_LIMIT && total_written + planned_bytes < total_len {
                let offset_in_cluster = planned_offset % cluster_size;
                let mut remaining = (total_len - total_written - planned_bytes).min(buffer_len);
                if offset_in_cluster != 0 {
                    remaining = remaining.min((cluster_size - offset_in_cluster) as usize);
                }
                let (current_cluster, write_size) = self
                    .prepare_write_run(planned_offset, planned_cluster, remaining)
                    .await?;
                let buffer = create_buffer(write_size)?;
                if buffer.len() != write_size {
                    return Err(Error::InvalidInput);
                }
                let offset_in_fs = self.fs.offset_from_cluster(current_cluster) + u64::from(offset_in_cluster);
                requests.push(WriteRequest::new(offset_in_fs, write_size, false, 0, Some(buffer)));
                spans.push((current_cluster, offset_in_cluster, write_size));
                let advance = ((u64::from(offset_in_cluster) + write_size as u64 - 1) / u64::from(cluster_size)) as u32;
                planned_cluster = Some(current_cluster + advance);
                planned_offset += write_size as u32;
                planned_bytes += write_size;
            }

            let result = {
                let mut disk = self.fs.disk.borrow_mut();
                disk.write_iobuffer_batch(&mut requests, kind).await
            };

            for (request, (current_cluster, offset_in_cluster, expected)) in requests.drain(..).zip(spans.drain(..)) {
                let written = if result.is_ok() { request.len } else { request.transferred };
                if written > expected {
                    return Err(Error::InvalidInput);
                }
                if written == 0 {
                    result?;
                    return Ok(total_written);
                }
                let advance = ((u64::from(offset_in_cluster) + written as u64 - 1) / u64::from(cluster_size)) as u32;
                self.offset += written as u32;
                self.current_cluster = Some(current_cluster + advance);
                self.update_dir_entry_after_write();
                total_written += written;
                if written != expected {
                    result?;
                    return Ok(total_written);
                }
            }
            result?;
        }
        Ok(total_written)
    }
}

impl<IO: ReadWriteSeek, TP: TimeProvider, OCC: OemCpConverter> File<'_, IO, TP, OCC> {
    pub fn position(&self) -> u64 {
        u64::from(self.offset)
    }

    pub async fn seek(&mut self, pos: SeekFrom) -> Result<u64, Error<IO::Error>> {
        let fs = self.fs;
        let mut disk = fs.disk.borrow_mut();
        self.seek_with(&mut *disk, pos).await
    }

    pub async fn seek_with<R: ReadWriteSeek<Error = IO::Error>>(
        &mut self,
        disk: &mut R,
        pos: SeekFrom,
    ) -> Result<u64, Error<IO::Error>> {
        trace!("File::seek");
        let size_opt = self.size();
        let new_offset_opt: Option<u32> = match pos {
            SeekFrom::Current(x) => i64::from(self.offset)
                .checked_add(x)
                .and_then(|n| u32::try_from(n).ok()),
            SeekFrom::Start(x) => u32::try_from(x).ok(),
            SeekFrom::End(o) => size_opt
                .and_then(|s| i64::from(s).checked_add(o))
                .and_then(|n| u32::try_from(n).ok()),
        };
        let Some(mut new_offset) = new_offset_opt else {
            error!("Invalid seek offset");
            return Err(Error::InvalidInput);
        };
        if let Some(size) = size_opt {
            if new_offset > size {
                warn!("Seek beyond the end of the file");
                new_offset = size;
            }
        }
        trace!("file seek {} -> {} - entry {:?}", self.offset, new_offset, self.entry);
        if new_offset == self.offset {
            // position is the same - nothing to do
            return Ok(u64::from(self.offset));
        }
        let new_offset_in_clusters = self.fs.clusters_from_bytes(u64::from(new_offset));
        let old_offset_in_clusters = self.fs.clusters_from_bytes(u64::from(self.offset));
        let new_cluster = if new_offset == 0 {
            None
        } else if new_offset <= self.contiguous_len {
            self.first_cluster.map(|first| first + new_offset_in_clusters - 1)
        } else if new_offset_in_clusters == old_offset_in_clusters {
            self.current_cluster
        } else if let Some(first_cluster) = self.first_cluster {
            // calculate number of clusters to skip
            // return the previous cluster if the offset points to the cluster boundary
            // Note: new_offset_in_clusters cannot be 0 here because new_offset is not 0
            debug_assert!(new_offset_in_clusters > 0);
            let clusters_to_skip = new_offset_in_clusters - 1;
            let mut cluster = first_cluster;
            let mut iter = self.fs.cluster_iter_with(disk, first_cluster);
            for i in 0..clusters_to_skip {
                cluster = if let Some(r) = iter.next().await {
                    r?
                } else {
                    // cluster chain ends before the new position - seek to the end of the last cluster
                    new_offset = self.fs.bytes_from_clusters(i + 1) as u32;
                    break;
                };
            }
            Some(cluster)
        } else {
            // empty file - always seek to 0
            new_offset = 0;
            None
        };
        self.offset = new_offset;
        self.current_cluster = new_cluster;
        Ok(u64::from(self.offset))
    }
}
