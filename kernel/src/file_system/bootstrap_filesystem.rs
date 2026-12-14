use alloc::format;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicU64, Ordering};
use crate::println;
use crate::error::error;
use crate::executable::boot_packages::BootPkg;
use kernel_types::error::{FileErrorKind, KernelError};
use kernel_types::fs::*;
use spin::RwLock;

const C_PREFIX: &str = "C:/";
const REG_DIR: &str = "C:/system/registry";
const DRIVER_ROOT: &str = "C:/install/drivers";

fn norm_upcase(p: &str) -> String {
    let s = p.replace('\\', "/");
    if !s.starts_with(C_PREFIX) {
        return s.to_uppercase();
    }
    let mut out = String::from("C:/");
    let mut last_was_slash = true;
    for ch in s["C:/".len()..].chars() {
        if ch == '/' {
            if !last_was_slash {
                out.push('/');
            }
            last_was_slash = true;
        } else {
            out.push(ch.to_ascii_uppercase());
            last_was_slash = false;
        }
    }
    if out.ends_with('/') && out.len() > 3 {
        out.pop();
    }
    out
}
fn parent_of(path: &str) -> &str {
    match path.rsplit_once('/') {
        Some(("C:", _)) | None => C_PREFIX,
        Some((parent, _)) => parent,
    }
}
fn leaf_of(path: &str) -> &str {
    path.rsplit_once('/').map(|(_, b)| b).unwrap_or(path)
}

enum Node {
    Directory(BTreeMap<String, String>),
    Boot(Arc<Vec<u8>>),
    Ram(Vec<u8>),
}

impl Node {
    fn dir() -> Self {
        Self::Directory(BTreeMap::new())
    }

    fn is_dir(&self) -> bool {
        matches!(self, Self::Directory(_))
    }

    fn children_mut(&mut self) -> Option<&mut BTreeMap<String, String>> {
        match self {
            Self::Directory(children) => Some(children),
            _ => None,
        }
    }

}

pub struct BootstrapProvider {
    nodes: RwLock<BTreeMap<String, Node>>,
    next_id: AtomicU64,
    handles: RwLock<BTreeMap<u64, String>>,
}

impl BootstrapProvider {
    pub fn new(boot: Vec<BootPkg>) -> Self {
        let prov = Self {
            nodes: RwLock::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            handles: RwLock::new(BTreeMap::new()),
        };
        prov.init_tree(boot);
        prov
    }

    fn init_tree(&self, boot: Vec<BootPkg>) {
        let mut n = self.nodes.write();

        for d in [
            "C:/",
            "C:/install",
            DRIVER_ROOT,
            "C:/system",
            "C:/system/toml",
            "C:/system/mod",
            REG_DIR,
        ] {
            let dk = norm_upcase(d);
            n.entry(dk.clone()).or_insert_with(Node::dir);
        }

        // Add registry directory to system's children
        n.get_mut(&norm_upcase("C:/system"))
            .unwrap()
            .children_mut().unwrap()
            .insert("registry".into(), norm_upcase(REG_DIR));

        for bp in boot {
            let ddir = norm_upcase(&format!("{}/{}", DRIVER_ROOT, bp.name));
            n.entry(ddir.clone()).or_insert_with(Node::dir);

            n.get_mut(&norm_upcase(DRIVER_ROOT))
                .unwrap()
                .children_mut().unwrap()
                .insert(bp.name.to_string(), ddir.clone());

            let toml_name = format!("{}.toml", bp.name);
            let dll_name = format!("{}.dll", bp.name);

            let toml_src = norm_upcase(&format!("{}/{}", ddir, toml_name));
            let dll_src = norm_upcase(&format!("{}/{}", ddir, dll_name));

            let toml_bytes = Arc::new(bp.toml);
            let image_bytes = Arc::new(bp.image);
            n.insert(toml_src.clone(), Node::Boot(toml_bytes.clone()));
            n.insert(dll_src.clone(), Node::Boot(image_bytes.clone()));

            n.get_mut(&ddir)
                .unwrap()
                .children_mut().unwrap()
                .insert(toml_name.clone(), toml_src.clone());
            n.get_mut(&ddir)
                .unwrap()
                .children_mut().unwrap()
                .insert(dll_name.clone(), dll_src.clone());

            let toml_target = norm_upcase(&format!("C:/system/toml/{}", toml_name));
            let dll_target = norm_upcase(&format!("C:/system/mod/{}", dll_name));

            n.insert(toml_target.clone(), Node::Boot(toml_bytes));
            n.insert(dll_target.clone(), Node::Boot(image_bytes));

            n.get_mut(&norm_upcase("C:/system/toml"))
                .unwrap()
                .children_mut().unwrap()
                .insert(toml_name, toml_target);

            n.get_mut(&norm_upcase("C:/system/mod"))
                .unwrap()
                .children_mut().unwrap()
                .insert(dll_name, dll_target);
        }
    }

    fn must_c(&self, path: &str) -> Result<String, FileErrorKind> {
        let p = norm_upcase(path);
        if !p.starts_with(C_PREFIX) {
            return Err(FileErrorKind::PathNotFound);
        }
        Ok(p)
    }

    fn file_data<'a>(nodes: &'a BTreeMap<String, Node>, path: &'a str) -> Result<&'a [u8], FileErrorKind> {
        match nodes.get(path).ok_or(FileErrorKind::PathNotFound)? {
            Node::Boot(bytes) => Ok(bytes),
            Node::Ram(bytes) => Ok(bytes),
            Node::Directory(_) => Err(FileErrorKind::BadPath),
        }
    }

    pub(crate) fn seek_handle_sync(
        &self,
        file_id: u64,
        offset: i64,
        origin: FsSeekWhence,
    ) -> Result<u64, KernelError> {
        let info = self.get_info_sync(file_id)?;
        let base = match origin {
            FsSeekWhence::Set | FsSeekWhence::Cur => 0,
            FsSeekWhence::End => info.size,
        };
        Ok(base.saturating_add_signed(offset))
    }

    pub(crate) fn read_into(
        &self,
        file_id: u64,
        offset: u64,
        len: usize,
        copy: impl FnOnce(&[u8]) -> Result<(), FileErrorKind>,
    ) -> TransferOutcome {
        let result: Result<usize, FileErrorKind> = (|| {
            let handles = self.handles.read();
            let path = handles.get(&file_id).ok_or(FileErrorKind::PathNotFound)?;
            let nodes = self.nodes.read();
            let bytes = Self::file_data(&nodes, path)?;
            let start = usize::try_from(offset).unwrap_or(usize::MAX).min(bytes.len());
            let count = len.min(bytes.len() - start);
            copy(&bytes[start..start + count])?;
            Ok(count)
        })();
        match result {
            Ok(bytes_transferred) => TransferOutcome { bytes_transferred, error: None },
            Err(kind) => TransferOutcome { bytes_transferred: 0, error: Some(error(kind)) },
        }
    }

    fn ensure_dir(&self, p: &str) -> Result<(), FileErrorKind> {
        let p = norm_upcase(p);
        if !p.starts_with(C_PREFIX) {
            return Err(FileErrorKind::PathNotFound);
        }
        let mut map = self.nodes.write();
        if map.contains_key(&p) {
            let is_dir = map.get(&p).unwrap().is_dir();
            if is_dir {
                return Ok(());
            }
            return Err(FileErrorKind::BadPath);
        }
        let parent = parent_of(&p).to_string();
        if !map.get(&parent).is_some_and(Node::is_dir) {
            return Err(FileErrorKind::BadPath);
        }
        map.insert(p.clone(), Node::dir());
        map.get_mut(&parent)
            .unwrap()
            .children_mut().unwrap()
            .insert(leaf_of(&p).to_string(), p);
        Ok(())
    }


}

impl BootstrapProvider {
    pub(crate) fn open_path_sync(&self, path: &str, flags: OpenOptions) -> Result<OpenedFile, KernelError> {
        let result = (|| {
            let path = self.must_c(path)?;
            let mut handles = self.handles.write();
            let mut nodes = self.nodes.write();
            if nodes.contains_key(&path) {
                if flags.contains(OpenFlags::CreateNew) {
                    return Err(FileErrorKind::AlreadyExists);
                }
            } else if flags.contains(OpenFlags::CreateNew) || flags.contains(OpenFlags::Create) {
                nodes.get_mut(parent_of(&path)).ok_or(FileErrorKind::PathNotFound)?
                    .children_mut().ok_or(FileErrorKind::BadPath)?
                    .insert(leaf_of(&path).to_string(), path.clone());
                nodes.insert(path.clone(), Node::Ram(Vec::new()));
            } else {
                return Err(FileErrorKind::PathNotFound);
            }
            let node = nodes.get(&path).unwrap();
            let is_dir = node.is_dir();
            let size = Self::file_data(&nodes, &path).map_or(0, |bytes| bytes.len() as u64);
            let id = self.next_id.fetch_add(1, Ordering::Relaxed);
            handles.insert(id, path);
            Ok(OpenedFile { fs_file_id: id, is_dir, size })
        })();
        result.map_err(error)
    }

    pub(crate) fn close_handle_sync(&self, file_id: u64) -> Result<(), KernelError> {
        self.handles.write().remove(&file_id)
            .map(|_| ())
            .ok_or_else(|| error(FileErrorKind::PathNotFound))
    }

    pub(crate) fn read_at_sync(&self, file_id: u64, offset: u64, buf: &mut [u8]) -> TransferOutcome {
        self.read_into(file_id, offset, buf.len(), |bytes| {
            buf[..bytes.len()].copy_from_slice(bytes);
            Ok(())
        })
    }

    pub(crate) fn write_at_sync(&self, file_id: u64, offset: u64, data: &[u8]) -> TransferOutcome {
        let result = (|| {
            let handles = self.handles.read();
            let path = handles.get(&file_id).ok_or(FileErrorKind::PathNotFound)?;
            let mut map = self.nodes.write();
            let node = map.get_mut(path).ok_or(FileErrorKind::PathNotFound)?;
            match node {
                Node::Ram(bytes) => {
                    let start = usize::try_from(offset).map_err(|_| FileErrorKind::FileTooLarge)?;
                    let end = start.checked_add(data.len()).ok_or(FileErrorKind::FileTooLarge)?;
                    if bytes.len() < end {
                        bytes.try_reserve(end - bytes.len()).map_err(|_| FileErrorKind::NoSpace)?;
                        bytes.resize(end, 0);
                    }
                    bytes[start..end].copy_from_slice(data);
                    Ok(data.len())
                }
                Node::Directory(_) => Err(FileErrorKind::BadPath),
                Node::Boot(_) => Err(FileErrorKind::AccessDenied),
            }
        })();
        match result {
            Ok(bytes_transferred) => TransferOutcome { bytes_transferred, error: None },
            Err(kind) => TransferOutcome { bytes_transferred: 0, error: Some(error(kind)) },
        }
    }

    pub(crate) fn flush_handle_sync(&self, file_id: u64) -> Result<(), KernelError> {
        if self.handles.read().contains_key(&file_id) {
            Ok(())
        } else {
            Err(error(FileErrorKind::PathNotFound))
        }
    }

    pub(crate) fn get_info_sync(&self, file_id: u64) -> Result<FileInfo, KernelError> {
        let handles = self.handles.read();
        let path = handles.get(&file_id).ok_or_else(|| error(FileErrorKind::PathNotFound))?;
        let map = self.nodes.read();
        let node = map.get(path).ok_or_else(|| error(FileErrorKind::PathNotFound))?;
        Ok(FileInfo {
            size: Self::file_data(&map, path).map_or(0, |bytes| bytes.len() as u64),
            is_dir: node.is_dir(),
            attrs: 0,
        })
    }

    pub(crate) fn list_dir_path_sync(&self, path: &str) -> Result<Vec<String>, KernelError> {
        let path = self.must_c(path).map_err(error)?;
        match self.nodes.read().get(&path) {
            Some(Node::Directory(children)) => Ok(children.keys().cloned().collect()),
            Some(_) => Err(error(FileErrorKind::BadPath)),
            None => Err(error(FileErrorKind::PathNotFound)),
        }
    }

    pub(crate) fn make_dir_path_sync(&self, path: &str) -> Result<(), KernelError> {
        self.ensure_dir(path).map_err(error)
    }

    pub(crate) fn remove_dir_path_sync(&self, _path: &str) -> Result<(), KernelError> {
        println!("remove_dir_path_sync");
        Err(error(FileErrorKind::UnknownFailure))
    }

    pub(crate) fn link_boot_image(&self, src: &str, dst: &str) -> Result<(), KernelError> {
        let result = (|| {
            let source = self.must_c(src)?;
            let destination = self.must_c(dst)?;
            let mut nodes = self.nodes.write();
            let bytes = match nodes.get(&source) {
                Some(Node::Boot(bytes)) => bytes.clone(),
                Some(_) => return Err(FileErrorKind::AccessDenied),
                None => return Err(FileErrorKind::PathNotFound),
            };
            if let Some(node) = nodes.get(&destination) {
                return match node {
                    Node::Boot(existing) if Arc::ptr_eq(existing, &bytes) => Ok(()),
                    _ => Err(FileErrorKind::AlreadyExists),
                };
            }
            nodes.get_mut(parent_of(&destination)).ok_or(FileErrorKind::PathNotFound)?
                .children_mut().ok_or(FileErrorKind::BadPath)?
                .insert(leaf_of(&destination).to_string(), destination.clone());
            nodes.insert(destination, Node::Boot(bytes));
            Ok(())
        })();
        result.map_err(error)
    }

    pub(crate) fn rename_path_sync(&self, src: &str, dst: &str) -> Result<(), KernelError> {
        let result = (|| {
            let source = self.must_c(src)?;
            let destination = self.must_c(dst)?;
            let mut handles = self.handles.write();
            let mut nodes = self.nodes.write();
            Self::file_data(&nodes, &source)?;
            if source == destination {
                return Ok(());
            }
            if nodes.contains_key(&destination) {
                return Err(FileErrorKind::AlreadyExists);
            }
            nodes.get_mut(parent_of(&destination)).ok_or(FileErrorKind::PathNotFound)?
                .children_mut().ok_or(FileErrorKind::BadPath)?
                .insert(leaf_of(&destination).to_string(), destination.clone());
            nodes.get_mut(parent_of(&source)).unwrap().children_mut().unwrap().retain(|_, path| path != &source);
            let node = nodes.remove(&source).unwrap();
            nodes.insert(destination.clone(), node);
            for path in handles.values_mut() {
                if *path == source {
                    *path = destination.clone();
                }
            }
            Ok(())
        })();
        result.map_err(error)
    }

    pub(crate) fn delete_path_sync(&self, path: &str) -> Result<(), KernelError> {
        let path = self.must_c(path).map_err(error)?;
        let mut map = self.nodes.write();
        match map.get(&path) {
            Some(Node::Directory(_)) => return Err(error(FileErrorKind::BadPath)),
            None => return Err(error(FileErrorKind::PathNotFound)),
            Some(_) => {}
        }
        if let Some(Node::Directory(children)) = map.get_mut(parent_of(&path)) {
            children.retain(|_, child| child != &path);
        }
        map.remove(&path);
        Ok(())
    }

    pub(crate) fn set_len_sync(&self, file_id: u64, new_size: u64) -> Result<(), KernelError> {
        let handles = self.handles.read();
        let path = handles.get(&file_id).ok_or_else(|| error(FileErrorKind::PathNotFound))?;
        let mut map = self.nodes.write();
        let node = map.get_mut(path).ok_or_else(|| error(FileErrorKind::PathNotFound))?;
        let Node::Ram(bytes) = node else {
            return Err(error(FileErrorKind::AccessDenied));
        };
        let len = usize::try_from(new_size).map_err(|_| error(FileErrorKind::FileTooLarge))?;
        bytes.try_reserve(len.saturating_sub(bytes.len())).map_err(|_| error(FileErrorKind::NoSpace))?;
        bytes.resize(len, 0);
        Ok(())
    }

    pub(crate) fn append_sync(&self, file_id: u64, data: &[u8]) -> Result<AppendOutcome, KernelError> {
        let handles = self.handles.read();
        let path = handles.get(&file_id).ok_or_else(|| error(FileErrorKind::PathNotFound))?;
        let mut map = self.nodes.write();
        let node = map.get_mut(path).ok_or_else(|| error(FileErrorKind::PathNotFound))?;
        let Node::Ram(bytes) = node else {
            return Err(error(FileErrorKind::AccessDenied));
        };
        let transfer = match bytes.try_reserve(data.len()) {
            Ok(()) => {
                bytes.extend_from_slice(data);
                TransferOutcome { bytes_transferred: data.len(), error: None }
            }
            Err(_) => TransferOutcome {
                bytes_transferred: 0,
                error: Some(error(FileErrorKind::NoSpace)),
            },
        };
        Ok(AppendOutcome {
            transfer,
            new_size: bytes.len() as u64,
        })
    }

    pub(crate) fn zero_range_sync(&self, file_id: u64, offset: u64, len: u64) -> Result<(), KernelError> {
        let handles = self.handles.read();
        let path = handles.get(&file_id).ok_or_else(|| error(FileErrorKind::PathNotFound))?;
        let mut map = self.nodes.write();
        let node = map.get_mut(path).ok_or_else(|| error(FileErrorKind::PathNotFound))?;
        let Node::Ram(bytes) = node else {
            return Err(error(FileErrorKind::AccessDenied));
        };
        if offset > bytes.len() as u64 {
            return Err(error(FileErrorKind::BadPath));
        }
        let end = offset.saturating_add(len).min(bytes.len() as u64);
        bytes[offset as usize..end as usize].fill(0);
        Ok(())
    }
}
