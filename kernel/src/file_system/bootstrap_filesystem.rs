use alloc::format;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::cmp::min;
use core::sync::atomic::{AtomicU64, Ordering};
use crate::println;
use crate::error::error;
use crate::util::BootPkg;
use kernel_types::error::FileErrorKind;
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
    path.rsplit_once('/').map(|(a, _)| a).unwrap_or("C:/")
}
fn leaf_of(path: &str) -> &str {
    path.rsplit_once('/').map(|(_, b)| b).unwrap_or(path)
}

enum DataRef {
    Boot(Vec<u8>),
    Ram(Vec<u8>),
    Alias(String),
}

struct Node {
    is_dir: bool,
    data: Option<DataRef>,
    children: BTreeMap<String, String>,
}

impl Node {
    fn dir() -> Self {
        Self {
            is_dir: true,
            data: None,
            children: BTreeMap::new(),
        }
    }
    fn file(data: DataRef) -> Self {
        Self {
            is_dir: false,
            data: Some(data),
            children: BTreeMap::new(),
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
            .children
            .insert("registry".into(), norm_upcase(REG_DIR));

        for bp in boot {
            let ddir = norm_upcase(&format!("{}/{}", DRIVER_ROOT, bp.name));
            n.entry(ddir.clone()).or_insert_with(Node::dir);

            n.get_mut(&norm_upcase(DRIVER_ROOT))
                .unwrap()
                .children
                .insert(bp.name.to_string(), ddir.clone());

            let toml_name = format!("{}.toml", bp.name);
            let dll_name = format!("{}.dll", bp.name);

            let toml_src = norm_upcase(&format!("{}/{}", ddir, toml_name));
            let dll_src = norm_upcase(&format!("{}/{}", ddir, dll_name));

            n.insert(toml_src.clone(), Node::file(DataRef::Boot(bp.toml)));
            n.insert(dll_src.clone(), Node::file(DataRef::Boot(bp.image)));

            n.get_mut(&ddir)
                .unwrap()
                .children
                .insert(toml_name.clone(), toml_src.clone());
            n.get_mut(&ddir)
                .unwrap()
                .children
                .insert(dll_name.clone(), dll_src.clone());

            let toml_target = norm_upcase(&format!("C:/system/toml/{}", toml_name));
            let dll_target = norm_upcase(&format!("C:/system/mod/{}", dll_name));

            n.insert(toml_target.clone(), Node::file(DataRef::Alias(toml_src)));
            n.insert(dll_target.clone(), Node::file(DataRef::Alias(dll_src)));

            n.get_mut(&norm_upcase("C:/system/toml"))
                .unwrap()
                .children
                .insert(toml_name, toml_target);

            n.get_mut(&norm_upcase("C:/system/mod"))
                .unwrap()
                .children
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
        let mut current = path;
        for _ in 0..=nodes.len() {
            let node = nodes.get(current).ok_or(FileErrorKind::PathNotFound)?;
            match node.data.as_ref() {
                Some(DataRef::Boot(bytes) | DataRef::Ram(bytes)) => return Ok(bytes),
                Some(DataRef::Alias(target)) => current = target,
                None => return Err(FileErrorKind::BadPath),
            }
        }
        Err(FileErrorKind::CorruptFilesystem)
    }

    fn size_of(&self, path: &str) -> usize {
        Self::file_data(&self.nodes.read(), path).map_or(0, <[u8]>::len)
    }

    pub(crate) fn seek_handle_sync(
        &self,
        file_id: u64,
        offset: i64,
        origin: FsSeekWhence,
    ) -> FsSeekResult {
        let path = match self.handles.read().get(&file_id) {
            Some(p) => p.clone(),
            None => {
                return (FsSeekResult {
                    pos: 0,
                    error: Some(error(FileErrorKind::PathNotFound)),
                });
            }
        };

        let size = self.size_of(&path) as i128;

        let base: i128 = match origin {
            FsSeekWhence::Set => 0,
            FsSeekWhence::Cur => 0,
            FsSeekWhence::End => size,
        };

        let new_pos_i = base + offset as i128;
        let new_pos = if new_pos_i < 0 { 0 } else { new_pos_i as u64 };

        (FsSeekResult {
            pos: new_pos,
            error: None,
        })
    }

    pub(crate) fn read_into(
        &self,
        file_id: u64,
        offset: u64,
        len: usize,
        copy: impl FnOnce(&[u8]) -> Result<(), FileErrorKind>,
    ) -> FsReadResult {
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
            Ok(bytes_read) => FsReadResult { bytes_read, error: None },
            Err(kind) => FsReadResult { bytes_read: 0, error: Some(error(kind)) },
        }
    }

    fn write_slice(&self, path: &str, offset: u64, data: &[u8]) -> Result<u32, FileErrorKind> {
        let mut map = self.nodes.write();
        let node = map.get_mut(path).ok_or(FileErrorKind::PathNotFound)?;

        if node.is_dir {
            return Err(FileErrorKind::BadPath);
        }

        match node.data.as_mut().unwrap() {
            DataRef::Ram(v) => {
                let need = (offset as usize).saturating_add(data.len());
                if v.len() < need {
                    v.resize(need, 0);
                }
                v[offset as usize..offset as usize + data.len()].copy_from_slice(data);
                Ok(data.len() as u32)
            }

            DataRef::Boot(_) => {
                println!("DataRef::Boot(_)");

                Err(FileErrorKind::UnknownFailure)
            }
            DataRef::Alias(_) => Err(FileErrorKind::UnknownFailure),
        }
    }

    fn ensure_dir(&self, p: &str) -> Result<(), FileErrorKind> {
        let p = norm_upcase(p);
        if !p.starts_with(C_PREFIX) {
            return Err(FileErrorKind::PathNotFound);
        }
        let mut map = self.nodes.write();
        if map.contains_key(&p) {
            let is_dir = map.get(&p).unwrap().is_dir;
            if is_dir {
                return Ok(());
            }
            return Err(FileErrorKind::BadPath);
        }
        let parent = parent_of(&p).to_string();
        if !map.contains_key(&parent) {
            return Err(FileErrorKind::BadPath);
        }
        map.insert(p.clone(), Node::dir());
        map.get_mut(&parent)
            .unwrap()
            .children
            .insert(leaf_of(&p).to_string(), p);
        Ok(())
    }

    fn create_file_if_missing(&self, path: &str) -> Result<(), FileErrorKind> {
        let p = norm_upcase(path);
        if !p.starts_with(C_PREFIX) {
            return Err(FileErrorKind::PathNotFound);
        }

        let mut map = self.nodes.write();

        // Already exists
        if map.contains_key(&p) {
            return Ok(());
        }

        // Check parent exists and is a directory
        let parent = parent_of(&p).to_string();
        match map.get(&parent) {
            Some(n) if n.is_dir => {}
            Some(_) => return Err(FileErrorKind::BadPath),
            None => return Err(FileErrorKind::PathNotFound),
        }

        // Create empty RAM-backed file
        let leaf = leaf_of(&p).to_string();
        map.insert(p.clone(), Node::file(DataRef::Ram(Vec::new())));
        map.get_mut(&parent).unwrap().children.insert(leaf, p);

        Ok(())
    }
}

impl BootstrapProvider {
    pub(crate) fn open_path_sync(&self, path: &str, flags: OpenFlagsMask) -> FsOpenResult {
        let p = match self.must_c(path) {
            Ok(p) => p,
            Err(e) => {
                return (FsOpenResult {
                    fs_file_id: 0,
                    is_dir: false,
                    size: 0,
                    error: Some(error(e)),
                });
            }
        };

        // Check create flags (order in slice does not matter)
        let wants_create_new = flags.contains(OpenFlags::CreateNew);
        let wants_create = wants_create_new || flags.contains(OpenFlags::Create);

        let (exists, is_dir) = {
            let map = self.nodes.read();
            match map.get(&p) {
                Some(n) => (true, n.is_dir),
                None => (false, false),
            }
        };

        if !exists {
            if wants_create {
                // Try to create the file
                if let Err(e) = self.create_file_if_missing(&p) {
                    return (FsOpenResult {
                        fs_file_id: 0,
                        is_dir: false,
                        size: 0,
                        error: Some(error(e)),
                    });
                }
            } else {
                return (FsOpenResult {
                    fs_file_id: 0,
                    is_dir: false,
                    size: 0,
                    error: Some(error(FileErrorKind::PathNotFound)),
                });
            }
        } else if wants_create_new {
            return (FsOpenResult {
                fs_file_id: 0,
                is_dir: false,
                size: 0,
                error: Some(error(FileErrorKind::AlreadyExists)),
            });
        }

        let id = self.next_id.fetch_add(1, Ordering::AcqRel).max(1);
        self.handles.write().insert(id, p.clone());

        // Re-check after potential creation
        let (is_dir, size) = {
            let map = self.nodes.read();
            match map.get(&p) {
                Some(n) => (n.is_dir, Self::file_data(&map, &p).map_or(0, |bytes| bytes.len() as u64)),
                None => (false, 0),
            }
        };

        (FsOpenResult {
            fs_file_id: id,
            is_dir,
            size,
            error: None,
        })
    }

    pub(crate) fn close_handle_sync(&self, file_id: u64) -> FsCloseResult {
        let removed = self.handles.write().remove(&file_id).is_some();
        (FsCloseResult {
            error: if removed {
                None
            } else {
                Some(error(FileErrorKind::PathNotFound))
            },
        })
    }

    pub(crate) fn read_at_sync(&self, file_id: u64, offset: u64, buf: &mut [u8]) -> FsReadResult {
        self.read_into(file_id, offset, buf.len(), |bytes| {
            buf[..bytes.len()].copy_from_slice(bytes);
            Ok(())
        })
    }

    pub(crate) fn write_at_sync(&self, file_id: u64, offset: u64, data: &[u8]) -> FsWriteResult {
        let path = match self.handles.read().get(&file_id) {
            Some(p) => p.clone(),
            None => {
                return (FsWriteResult {
                    written: 0,
                    error: Some(error(FileErrorKind::PathNotFound)),
                });
            }
        };
        match self.write_slice(&path, offset, data) {
            Ok(w) => {
                (FsWriteResult {
                    written: w as usize,
                    error: None,
                })
            }
            Err(e) => {
                (FsWriteResult {
                    written: 0,
                    error: Some(error(e)),
                })
            }
        }
    }

    pub(crate) fn flush_handle_sync(&self, _file_id: u64) -> FsFlushResult {
        (FsFlushResult { error: None })
    }

    pub(crate) fn get_info_sync(&self, file_id: u64) -> FsGetInfoResult {
        let path = match self.handles.read().get(&file_id) {
            Some(p) => p.clone(),
            None => {
                return (FsGetInfoResult {
                    size: 0,
                    is_dir: false,
                    attrs: 0,
                    error: Some(error(FileErrorKind::PathNotFound)),
                });
            }
        };
        let (exists, is_dir, size) = {
            let map = self.nodes.read();
            match map.get(&path) {
                None => (false, false, 0u64),
                Some(n) => (true, n.is_dir, Self::file_data(&map, &path).map_or(0, |bytes| bytes.len() as u64)),
            }
        };
        if !exists {
            return (FsGetInfoResult {
                size: 0,
                is_dir: false,
                attrs: 0,
                error: Some(error(FileErrorKind::PathNotFound)),
            });
        }
        (FsGetInfoResult {
            size,
            is_dir,
            attrs: 0,
            error: None,
        })
    }

    pub(crate) fn list_dir_path_sync(&self, path: &str) -> FsListDirResult {
        let p = match self.must_c(path) {
            Ok(p) => p,
            Err(e) => {
                return (FsListDirResult {
                    names: None,
                    error: Some(error(e)),
                });
            }
        };
        let (exists, is_dir, names) = {
            let map = self.nodes.read();
            match map.get(&p) {
                Some(n) if n.is_dir => {
                    let mut v = Vec::new();
                    for (name, _) in n.children.iter() {
                        v.push(name.clone());
                    }
                    (true, true, v)
                }
                Some(_) => (true, false, Vec::new()),
                None => (false, false, Vec::new()),
            }
        };
        if !exists {
            return (FsListDirResult {
                names: None,
                error: Some(error(FileErrorKind::PathNotFound)),
            });
        }
        if !is_dir {
            return (FsListDirResult {
                names: None,
                error: Some(error(FileErrorKind::BadPath)),
            });
        }
        (FsListDirResult {
            names: Some(names),
            error: None,
        })
    }

    pub(crate) fn make_dir_path_sync(&self, path: &str) -> FsCreateResult {
        let r = self.ensure_dir(path).err();
        (FsCreateResult {
            error: r.map(error),
        })
    }

    pub(crate) fn remove_dir_path_sync(&self, _path: &str) -> FsCreateResult {
        println!("remove_dir_path_sync");
        (FsCreateResult {
            error: Some(error(FileErrorKind::UnknownFailure)),
        })
    }

    pub(crate) fn rename_path_sync(&self, src: &str, dst: &str) -> FsRenameResult {
        let s = match self.must_c(src) {
            Ok(p) => p,
            Err(e) => {
                return (FsRenameResult {
                    error: Some(error(e)),
                });
            }
        };
        let d = match self.must_c(dst) {
            Ok(p) => p,
            Err(e) => {
                return (FsRenameResult {
                    error: Some(error(e)),
                });
            }
        };

        let mut map = self.nodes.write();
        if let Err(kind) = Self::file_data(&map, &s) {
            return FsRenameResult { error: Some(error(kind)) };
        }
        if s == d {
            return FsRenameResult { error: None };
        }
        if let Some(destination) = map.get(&d) {
            return FsRenameResult {
                error: match destination.data.as_ref() {
                    Some(DataRef::Alias(target)) if target == &s => None,
                    _ => Some(error(FileErrorKind::AlreadyExists)),
                },
            };
        }

        let dparent = parent_of(&d).to_string();
        let dleaf = leaf_of(&d).to_string();
        match map.get(&dparent) {
            Some(n) if n.is_dir => {}
            Some(_) => {
                return (FsRenameResult {
                    error: Some(error(FileErrorKind::BadPath)),
                });
            }
            None => {
                return (FsRenameResult {
                    error: Some(error(FileErrorKind::BadPath)),
                });
            }
        }

        map.insert(d.clone(), Node::file(DataRef::Alias(s.clone())));
        map.get_mut(&dparent)
            .unwrap()
            .children
            .insert(dleaf, d.clone());

        (FsRenameResult { error: None })
    }

    pub(crate) fn delete_path_sync(&self, path: &str) -> FsCreateResult {
        let p = match self.must_c(path) {
            Ok(p) => p,
            Err(e) => {
                return (FsCreateResult {
                    error: Some(error(e)),
                });
            }
        };

        let mut map = self.nodes.write();

        // Check if file exists and is not a directory
        match map.get(&p) {
            Some(n) if !n.is_dir => {}
            Some(_) => {
                return (FsCreateResult {
                    error: Some(error(FileErrorKind::BadPath)),
                });
            }
            None => {
                return (FsCreateResult {
                    error: Some(error(FileErrorKind::PathNotFound)),
                });
            }
        }

        // Remove from parent's children
        let parent = parent_of(&p).to_string();
        let leaf = leaf_of(&p).to_string();
        if let Some(parent_node) = map.get_mut(&parent) {
            parent_node.children.remove(&leaf);
        }

        // Remove the node itself
        map.remove(&p);

        (FsCreateResult { error: None })
    }

    pub(crate) fn set_len_sync(&self, file_id: u64, new_size: u64) -> FsSetLenResult {
        let path = match self.handles.read().get(&file_id) {
            Some(p) => p.clone(),
            None => {
                return (FsSetLenResult {
                    error: Some(error(FileErrorKind::PathNotFound)),
                });
            }
        };

        let mut map = self.nodes.write();
        let node = match map.get_mut(&path) {
            Some(n) => n,
            None => {
                return (FsSetLenResult {
                    error: Some(error(FileErrorKind::PathNotFound)),
                });
            }
        };

        if node.is_dir {
            return (FsSetLenResult {
                error: Some(error(FileErrorKind::AccessDenied)),
            });
        }

        match node.data.as_mut() {
            Some(DataRef::Ram(v)) => {
                v.resize(new_size as usize, 0);
                (FsSetLenResult { error: None })
            }
            Some(DataRef::Boot(_)) => {
                (FsSetLenResult {
                    error: Some(error(FileErrorKind::AccessDenied)),
                })
            }
            Some(DataRef::Alias(_)) => {
                (FsSetLenResult {
                    error: Some(error(FileErrorKind::AccessDenied)),
                })
            }
            None => {
                println!("set_len_sync: node not found");
                (FsSetLenResult {
                    error: Some(error(FileErrorKind::UnknownFailure)),
                })
            }
        }
    }

    pub(crate) fn append_sync(&self, file_id: u64, data: &[u8]) -> FsAppendResult {
        let path = match self.handles.read().get(&file_id) {
            Some(p) => p.clone(),
            None => {
                return (FsAppendResult {
                    written: 0,
                    new_size: 0,
                    error: Some(error(FileErrorKind::PathNotFound)),
                });
            }
        };

        let mut map = self.nodes.write();
        let node = match map.get_mut(&path) {
            Some(n) => n,
            None => {
                return (FsAppendResult {
                    written: 0,
                    new_size: 0,
                    error: Some(error(FileErrorKind::PathNotFound)),
                });
            }
        };

        if node.is_dir {
            return (FsAppendResult {
                written: 0,
                new_size: 0,
                error: Some(error(FileErrorKind::AccessDenied)),
            });
        }

        match node.data.as_mut() {
            Some(DataRef::Ram(v)) => {
                v.extend_from_slice(data);
                let new_size = v.len() as u64;
                (FsAppendResult {
                    written: data.len(),
                    new_size,
                    error: None,
                })
            }
            Some(DataRef::Boot(_)) => {
                (FsAppendResult {
                    written: 0,
                    new_size: 0,
                    error: Some(error(FileErrorKind::AccessDenied)),
                })
            }
            Some(DataRef::Alias(_)) => {
                (FsAppendResult {
                    written: 0,
                    new_size: 0,
                    error: Some(error(FileErrorKind::AccessDenied)),
                })
            }
            None => {
                println!("append_sync: node not found");
                (FsAppendResult {
                    written: 0,
                    new_size: 0,
                    error: Some(error(FileErrorKind::UnknownFailure)),
                })
            }
        }
    }

    pub(crate) fn zero_range_sync(&self, file_id: u64, offset: u64, len: u64) -> FsZeroRangeResult {
        let path = match self.handles.read().get(&file_id) {
            Some(p) => p.clone(),
            None => {
                return (FsZeroRangeResult {
                    error: Some(error(FileErrorKind::PathNotFound)),
                });
            }
        };

        let mut map = self.nodes.write();
        let node = match map.get_mut(&path) {
            Some(n) => n,
            None => {
                return (FsZeroRangeResult {
                    error: Some(error(FileErrorKind::PathNotFound)),
                });
            }
        };

        if node.is_dir {
            return (FsZeroRangeResult {
                error: Some(error(FileErrorKind::AccessDenied)),
            });
        }

        match node.data.as_mut() {
            Some(DataRef::Ram(v)) => {
                let file_len = v.len() as u64;
                if offset > file_len {
                    return (FsZeroRangeResult {
                        error: Some(error(FileErrorKind::BadPath)),
                    });
                }
                let end = (offset.saturating_add(len)).min(file_len);
                let zero_len = end.saturating_sub(offset) as usize;
                if zero_len > 0 {
                    let start = offset as usize;
                    for i in start..start + zero_len {
                        v[i] = 0;
                    }
                }
                (FsZeroRangeResult { error: None })
            }
            Some(DataRef::Boot(_)) => {
                (FsZeroRangeResult {
                    error: Some(error(FileErrorKind::AccessDenied)),
                })
            }
            Some(DataRef::Alias(_)) => {
                (FsZeroRangeResult {
                    error: Some(error(FileErrorKind::AccessDenied)),
                })
            }
            None => {
                println!("zero_range_sync: node not found");
                (FsZeroRangeResult {
                    error: Some(error(FileErrorKind::UnknownFailure)),
                })
            }
        }
    }
}
