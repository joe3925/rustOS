// We explictly use File::close everywhere here because its used in early boot and nested block on is forbiden.
use alloc::{format, vec};
use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use crate::structs::io_request::message::{MessageQueue, Packet};
use core::mem::replace;
use alloc::vec::Vec;
#[cfg(feature = "kernel-bench")]
use crate::benchmarking::bench_span_guard;
use crate::println;
use crate::scheduling::runtime::KernelExecutorPlatform;
use kernel_executor::runtime::{TaskOutcome, spawn};
use crate::error::error;
use crate::file_system::file::File;
use kernel_sync::locks::AsyncMutex;
use kernel_types::error::{
    ErrorKind, FileErrorKind, KernelError, RegistryErrorKind,
};
use kernel_types::fs::Path;
use user_types::fs::OpenFlags;
use kernel_types::status::Data;
use reg::get_value;
use registry_format::{
    SNAPSHOT_VERSION, WAL_VERSION, SNAPSHOTS, WAL_PATH, CreateKey, DeleteKey, DeleteValue, Delta, Key, Registry, RegistryBatch,
    RegistrySnapshot, SetValue, Value, recover, delta, encode_frame, reconcile, value,
};
use registry_format::reconcile::canonical_path;
use spin::{Mutex, Once, RwLock};

const MIN_CHECKPOINT_BYTES: u64 = 256 * 1024;

struct RegistryState {
    registry: Arc<Registry>,
    wal_seq: u64,
    snapshot_slot: usize,
}

struct RegistryStore {
    state: RwLock<RegistryState>,
    io: AsyncMutex<RegistryIo>,
}

struct RegistryIo {
    initial: Option<(Arc<Registry>, u64)>,
    pending: Vec<u8>,
    read_only: bool,
    wal: Option<File>,
    wal_bytes: u64,
    truncate_before_append: bool,
}

pub(crate) static WATCHES: Mutex<Vec<(u64, String, Weak<MessageQueue>)>> = Mutex::new(Vec::new());
static REGISTRY: Once<RegistryStore> = Once::new();

fn value_from_data(data: Data) -> Value {
    let value = match data {
        Data::U32(value) => value::Value::U32(value),
        Data::U64(value) => value::Value::U64(value),
        Data::I32(value) => value::Value::I32(value),
        Data::I64(value) => value::Value::I64(value),
        Data::Bool(value) => value::Value::Bool(value),
        Data::Str(value) => value::Value::Str(value),
    };
    Value { value: Some(value) }
}

fn data_from_value(value: Value) -> Result<Data, KernelError> {
    match value
        .value
        .ok_or_else(|| error(RegistryErrorKind::EncodingFailed))?
    {
        value::Value::U32(value) => Ok(Data::U32(value)),
        value::Value::U64(value) => Ok(Data::U64(value)),
        value::Value::I32(value) => Ok(Data::I32(value)),
        value::Value::I64(value) => Ok(Data::I64(value)),
        value::Value::Bool(value) => Ok(Data::Bool(value)),
        value::Value::Str(value) => Ok(Data::Str(value)),
    }
}

pub(crate) enum Edit {
    MergePersistent(Box<dyn FnOnce(&mut Registry) -> Result<(), KernelError> + Send>),
    Create(String),
    CreateNew(String),
    Set(SetValue),
    SetPersistent(SetValue),
    Delete(DeleteKey),
    DeleteValue(DeleteValue),
}

impl Edit {
    pub(crate) fn set(path: &str, name: &str, data: Data) -> Self {
        Self::Set(SetValue {
            key_path: path.to_string(),
            name: name.to_string(),
            data: Some(value_from_data(data)),
        })
    }
}

impl RegistryStore {
    async fn commit(&'static self, edits: Vec<Edit>) -> Result<bool, KernelError> {
        let mut io = self.io.lock().await;
        let (mut registry, sequence) = {
            let state = self.state.read();
            (state.registry.clone(), state.wal_seq)
        };
        let mut changes = Vec::with_capacity(edits.len());
        for edit in edits {
            let operation = match edit {
                Edit::MergePersistent(merge) => {
                    if io.read_only || io.initial.is_some() {
                        return Err(error(RegistryErrorKind::PersistenceFailed));
                    }
                    let previous = registry.clone();
                    merge(Arc::make_mut(&mut registry))?;
                    let mut pending = vec![(String::new(), &registry.root, Some(&previous.root))];
                    while let Some((base, keys, old)) = pending.pop() {
                        if old.is_some_and(|prior| prior.keys().any(|name| !keys.contains_key(name))) {
                            return Err(error(RegistryErrorKind::EncodingFailed));
                        }
                        for (child, key) in keys {
                            let before = old.and_then(|prior| prior.get(child));
                            if before == Some(key) {
                                continue;
                            }
                            let path = join_path(&base, child);
                            if before.is_none() {
                                changes.push(Delta { delta: Some(delta::Delta::CreateKey(CreateKey { path: path.clone() })) });
                            } else if before.is_some_and(|prior| prior.values.keys().any(|name| !key.values.contains_key(name))) {
                                return Err(error(RegistryErrorKind::EncodingFailed));
                            }
                            for (name, value) in &key.values {
                                if before.and_then(|prior| prior.values.get(name)) != Some(value) {
                                    changes.push(Delta { delta: Some(delta::Delta::SetValue(SetValue {
                                        key_path: path.clone(), name: name.clone(), data: Some(value.clone()),
                                    })) });
                                }
                            }
                            pending.push((path, &key.sub_keys, before.map(|prior| &prior.sub_keys)));
                        }
                    }
                    continue;
                }
                Edit::CreateNew(path) => {
                    if io.read_only || io.initial.is_some() {
                        return Err(error(RegistryErrorKind::PersistenceFailed));
                    }
                    if walk(&registry, &path).is_some() {
                        return Err(error(RegistryErrorKind::KeyAlreadyExists));
                    }
                    delta::Delta::CreateKey(CreateKey { path })
                }
                Edit::Create(path) => {
                    if path_parts(&path).next().is_none() {
                        return Err(error(RegistryErrorKind::KeyAlreadyExists));
                    }
                    if walk(&registry, &path).is_some() {
                        continue;
                    }
                    delta::Delta::CreateKey(CreateKey { path })
                }
                Edit::SetPersistent(_) if io.read_only || io.initial.is_some() => {
                    return Err(error(RegistryErrorKind::PersistenceFailed));
                }
                Edit::Set(value) | Edit::SetPersistent(value) => {
                    let key = walk(&registry, &value.key_path)
                        .ok_or_else(|| error(RegistryErrorKind::KeyNotFound))?;
                    if let Some(old) = key.values.get(&value.name) {
                        if Some(old) == value.data.as_ref() {
                            continue;
                        }
                    }
                    delta::Delta::SetValue(value)
                }
                Edit::Delete(key) => delta::Delta::DeleteKey(key),
                Edit::DeleteValue(value) => delta::Delta::DeleteValue(value),
            };
            let present = match &operation {
                delta::Delta::DeleteKey(key) => walk(&registry, &key.path).is_some(),
                delta::Delta::DeleteValue(value) => walk(&registry, &value.key_path)
                    .is_some_and(|key| key.values.contains_key(&value.name)),
                _ => true,
            };
            let change = Delta { delta: Some(operation) };
            if !present {
                continue;
            }
            reconcile::apply(Arc::make_mut(&mut registry), &change)
                .map_err(|message| error(RegistryErrorKind::EncodingFailed).with_context(message))?;
            changes.push(change);
        }
        if changes.is_empty() {
            return Ok(false);
        }
        let sequence = sequence.checked_add(1)
            .ok_or_else(|| error(RegistryErrorKind::PersistenceFailed))?;
        if !io.read_only {
            let batch = Delta {
                delta: Some(delta::Delta::Batch(RegistryBatch { changes })),
            };
            let record = encode_frame(WAL_VERSION, sequence, &batch)
                .map_err(|_| error(RegistryErrorKind::EncodingFailed))?;
            if io.initial.is_some() {
                io.pending.extend_from_slice(&record);
            } else {
                append_wal(&mut io, &record).await?;
            }
        }
        let previous = {
            let mut state = self.state.write();
            state.wal_seq = sequence;
            replace(&mut state.registry, registry)
        };
        let watchers = WATCHES.lock().clone();
        if !watchers.is_empty() {
            let current = self.state.read().registry.clone();
            for (_, path, queue) in watchers {
                if let Some(queue) = queue.upgrade()
                    && walk(&previous, &path) != walk(&current, &path)
                {
                    let _ = queue.post(Packet {
                        sender: 0,
                        kind: 0,
                        data: Vec::new(),
                        no_overflow: true,
                        handles: Vec::new(),
                        delivery: None,
                    });
                }
            }
        }
        drop(previous);
        self.checkpoint_if_needed(&mut io).await;
        Ok(true)
    }

    async fn checkpoint_if_needed(&self, io: &mut RegistryIo) {
        let (bytes, slot) = {
            let state = self.state.read();
            if io.initial.is_some() || io.read_only || io.wal_bytes < MIN_CHECKPOINT_BYTES {
                return;
            }
            let Ok(bytes) = encode_snapshot(&state) else {
                return;
            };
            if io.wal_bytes <= (bytes.len() as u64).max(MIN_CHECKPOINT_BYTES) {
                return;
            }
            (bytes, 1 - state.snapshot_slot)
        };
        if persist_snapshot_at(SNAPSHOTS[slot], &bytes)
            .await
            .is_err()
        {
            return;
        }
        // Publish the new slot before clearing the log. Either log state can
        // be replayed with this durable snapshot after an interrupted clear.
        self.state.write().snapshot_slot = slot;
        io.wal_bytes = 0;
        io.truncate_before_append = true;
        let _ = io.prepare_wal().await;
    }
}

fn path_parts(path: &str) -> impl Iterator<Item = &str> {
    path.split(|ch| ch == '/' || ch == '\\')
        .filter(|part| !part.is_empty())
}

pub(crate) fn walk<'a>(registry: &'a Registry, path: &str) -> Option<&'a Key> {
    let mut parts = path_parts(path);
    let mut key = registry.root.get(parts.next()?)?;

    for part in parts {
        key = key.sub_keys.get(part)?;
    }

    Some(key)
}

async fn read_file(path: &str) -> Result<Vec<u8>, KernelError> {
    let (file, info) = File::open_with_info(
        &Path::from_string(path)?,
        &[OpenFlags::Open, OpenFlags::ReadOnly],
    )
    .await?;

    if info.size > 256 * 1024 * 1024 {
        return Err(close_preserving_error(
            file,
            error(RegistryErrorKind::EncodingFailed),
            "registry file exceeds the boot limit",
        ).await);
    }
    let mut bytes = vec![0; info.size as usize];

    let mut offset = 0;
    while offset < bytes.len() {
        match file.read_at(offset as u64, &mut bytes[offset..]).await {
            Ok(0) => {
                return Err(close_preserving_error(
                    file,
                    error(RegistryErrorKind::EncodingFailed),
                    "unexpected end of registry file",
                )
                .await);
            }
            Ok(n) => offset += n,
            Err(error) => {
                return Err(close_preserving_error(file, error.error, "reading registry file").await);
            }
        }
    }
    file.close().await?;

    Ok(bytes)
}

async fn close_preserving_error(file: File, error: KernelError, context: &str) -> KernelError {
    match file.close().await {
        Ok(()) => error,
        Err(close_error) => error.with_related_error(
            format!("{context}; closing the registry file also failed"),
            close_error,
        ),
    }
}

async fn persist_snapshot_at(path: &str, bytes: &[u8]) -> Result<(), KernelError> {
    let file = match File::open(
        &Path::from_string(path)?,
        &[OpenFlags::Create, OpenFlags::WriteThrough],
    )
    .await
    {
        Ok(file) => file,

        Err(error)
            if error.kind()
                == ErrorKind::File(
                    FileErrorKind::AlreadyExists,
                ) =>
        {
            File::open(
                &Path::from_string(path)?,
                &[
                    OpenFlags::Open,
                    OpenFlags::ReadWrite,
                    OpenFlags::WriteThrough,
                ],
            )
            .await?
        }
        Err(error) => {
            return Err(error.with_context("creating the registry snapshot file"));
        }
    };

    if let Err(error) = file.set_len(0).await {
        return Err(
            close_preserving_error(file, error, "after truncating the snapshot failed").await,
        );
    }

    let written = match file.write_at(0, bytes).await {
        Ok(written) => written,
        Err(error) => {
            return Err(
                close_preserving_error(file, error.error, "after writing the snapshot failed").await,
            );
        }
    };

    if written != bytes.len() {
        let error = error(RegistryErrorKind::PersistenceFailed).with_context(format!(
            "snapshot write was short: wrote {written} of {} bytes",
            bytes.len()
        ));
        return Err(close_preserving_error(file, error, "after a short snapshot write").await);
    }

    if let Err(error) = file.flush().await {
        return Err(close_preserving_error(file, error, "flushing snapshot").await);
    }
    file.close().await?;

    Ok(())
}

fn missing(error: &KernelError) -> bool {
    error.kind()
        == ErrorKind::File(FileErrorKind::PathNotFound)
}

impl RegistryIo {
    async fn prepare_wal(&mut self) -> Result<(), KernelError> {
        if self.wal.is_none() {
            let path = Path::from_string(WAL_PATH)?;
            let (file, info) = match File::open_with_info(
                &path,
                &[OpenFlags::Open, OpenFlags::ReadWrite, OpenFlags::WriteThrough],
            ).await {
                Ok(opened) => opened,
                Err(error) if missing(&error) => {
                    File::open_with_info(&path, &[OpenFlags::Create, OpenFlags::WriteThrough]).await?
                }
                Err(error) => return Err(error),
            };
            if !self.truncate_before_append {
                self.wal_bytes = info.size;
            }
            self.wal = Some(file);
        }
        if self.truncate_before_append {
            let file = self.wal.as_ref().unwrap();
            file.set_len(self.wal_bytes).await?;
            file.flush().await?;
            self.truncate_before_append = false;
        }
        Ok(())
    }
}

async fn append_wal(io: &mut RegistryIo, record: &[u8]) -> Result<(), KernelError> {
    io.prepare_wal().await?;
    let file = io.wal.as_ref().unwrap();
    io.truncate_before_append = true;
    let result = async {
        let outcome = file.append(record).await?;
        if let Some(error) = outcome.transfer.error {
            return Err(error);
        }
        if outcome.transfer.bytes_transferred != record.len() {
            return Err(error(RegistryErrorKind::PersistenceFailed).with_context("short WAL append"));
        }
        file.flush().await?;
        Ok(outcome.new_size)
    }.await;
    match result {
        Ok(size) => {
            io.wal_bytes = size;
            io.truncate_before_append = false;
            Ok(())
        }
        Err(error) => {
            if let Err(rollback) = io.prepare_wal().await {
                return Err(error.with_related_error("truncating the failed WAL append", rollback));
            }
            Err(error)
        }
    }
}

fn encode_snapshot(state: &RegistryState) -> Result<Vec<u8>, KernelError> {
    encode_frame(
        SNAPSHOT_VERSION,
        state.wal_seq,
        &RegistrySnapshot {
            registry: Some((*state.registry).clone()),
        },
    )
    .map_err(|_| error(RegistryErrorKind::EncodingFailed))
}

pub fn init(snapshots: [&[u8]; 2], wal: &[u8], read_only: bool) -> Result<(), KernelError> {
    let recovered = recover(snapshots, wal)
        .map_err(|message| error(RegistryErrorKind::EncodingFailed).with_context(message))?;
    let registry = Arc::new(recovered.registry);
    let replay = recovered.replay;
    REGISTRY.call_once(|| RegistryStore {
        state: RwLock::new(RegistryState {
            registry: registry.clone(),
            wal_seq: replay.sequence,
            snapshot_slot: recovered.slot,
        }),
        io: AsyncMutex::new(RegistryIo {
            initial: Some((registry, replay.sequence)),
            pending: Vec::new(),
            read_only,
            wal: None,
            wal_bytes: replay.valid_len as u64,
            truncate_before_append: false,
        }),
    });
    Ok(())
}

fn join_path(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_string()
    } else {
        format!("{base}/{name}")
    }
}


fn print_key(name: &str, key: &Key, depth: usize) {
    let indent = "  ".repeat(depth);

    println!("{}{}", indent, name);

    for (value_name, value) in &key.values {
        println!("{}  {} = {:?}", indent, value_name, value);
    }

    for (child_name, child) in &key.sub_keys {
        print_key(child_name, child, depth + 1);
    }
}

pub mod reg {
    use super::*;

    pub fn contains_key(path: &str) -> bool {
        REGISTRY.get().is_some_and(|store| walk(&store.state.read().registry, path).is_some())
    }

    pub fn get_values(path: &str) -> Option<Vec<(String, Data)>> {
        let store = REGISTRY.get()?;
        let state = store.state.read();
        walk(&state.registry, path)?.values.iter().map(|(name, value)| {
            data_from_value(value.clone()).ok().map(|value| (name.clone(), value))
        }).collect()
    }

    pub fn get_key(path: &str) -> Option<Key> {
        let store = REGISTRY.get()?;
        walk(&store.state.read().registry, path).cloned()
    }

    pub(crate) async fn commit_batch(edits: Vec<Edit>) -> Result<bool, KernelError> {
        let store = REGISTRY.get().ok_or_else(|| error(RegistryErrorKind::PersistenceFailed))?;
        match spawn::<KernelExecutorPlatform, _, _>(store.commit(edits)).await {
            TaskOutcome::Completed(result) => result,
            _ => Err(error(RegistryErrorKind::PersistenceFailed)),
        }
    }

    pub async fn create_key(path: String) -> Result<(), KernelError> {
        commit_batch(vec![Edit::Create(path)]).await.map(|_| ())
    }

    pub async fn delete_key(path: &str) -> Result<bool, KernelError> {
        commit_batch(vec![Edit::Delete(DeleteKey { path: canonical_path(path) })]).await
    }

    pub fn get_value(key_path: &str, name: &str) -> Option<Data> {
        let store = REGISTRY.get()?;
        let state = store.state.read();
        data_from_value(walk(&state.registry, key_path)?.values.get(name)?.clone()).ok()
    }

    pub async fn set_value(key_path: &str, name: &str, data: Data) -> Result<(), KernelError> {
        commit_batch(vec![Edit::set(key_path, name, data)]).await.map(|_| ())
    }

    pub async fn delete_value(key_path: &str, name: &str) -> Result<bool, KernelError> {
        commit_batch(vec![Edit::DeleteValue(DeleteValue {
            key_path: canonical_path(key_path),
            name: name.to_string(),
        })]).await
    }

    pub fn print_tree() {
        let Some(store) = REGISTRY.get() else {
            return;
        };

        let state = store.state.read();

        for (name, key) in &state.registry.root {
            print_key(name, key, 0);
        }
    }

    pub fn list_keys(base_path: &str) -> Result<Vec<String>, KernelError> {
        let store = REGISTRY
            .get()
            .ok_or_else(|| error(RegistryErrorKind::PersistenceFailed))?;

        let state = store.state.read();

        let key = walk(&state.registry, base_path)
            .ok_or_else(|| error(RegistryErrorKind::KeyNotFound))?;

        Ok(key
            .sub_keys
            .keys()
            .map(|name| join_path(base_path, name))
            .collect())
    }

    pub fn list_values(base_path: &str) -> Result<Vec<String>, KernelError> {
        let store = REGISTRY
            .get()
            .ok_or_else(|| error(RegistryErrorKind::PersistenceFailed))?;

        let state = store.state.read();

        let key = walk(&state.registry, base_path)
            .ok_or_else(|| error(RegistryErrorKind::KeyNotFound))?;

        Ok(key.values.keys().cloned().collect())
    }
}

pub async fn attach_volume(read_only: bool) -> Result<bool, KernelError> {
    match spawn::<KernelExecutorPlatform, _, _>(async move {
        let store = REGISTRY.get().ok_or_else(|| error(RegistryErrorKind::PersistenceFailed))?;
        let mut io = store.io.lock().await;
        let Some((initial, sequence)) = &io.initial else { return Ok(false) };
        #[cfg(feature = "kernel-bench")]
        let reads = bench_span_guard("registry.read-files");
        let mut files = [Vec::new(), Vec::new(), Vec::new()];
        for (buf, path) in files.iter_mut().zip([SNAPSHOTS[0], SNAPSHOTS[1], WAL_PATH]) {
            match read_file(path).await {
                Ok(bytes) => *buf = bytes,
                Err(err) if missing(&err) => {}
                Err(err) => return Err(err),
            }
        }
        #[cfg(feature = "kernel-bench")]
        drop(reads);
        #[cfg(feature = "kernel-bench")]
        let recovery = bench_span_guard("registry.recover");
        let current = recover([&files[0], &files[1]], &files[2])
            .map_err(|message| error(RegistryErrorKind::EncodingFailed).with_context(message))?;
        if current.registry != **initial || current.replay.sequence != *sequence {
            return Err(error(RegistryErrorKind::PersistenceFailed).with_context("registry changed during boot"));
        }
        #[cfg(feature = "kernel-bench")]
        drop(recovery);
        #[cfg(feature = "kernel-bench")]
        let _commit = bench_span_guard("registry.commit");
        io.read_only |= read_only;
        io.wal_bytes = current.replay.valid_len as u64;
        if io.read_only {
            io.pending = Vec::new();
        } else {
            if current.replay.valid_len < files[2].len() {
                io.truncate_before_append = true;
                io.prepare_wal().await?;
            }
            if !io.pending.is_empty() {
                let pending = replace(&mut io.pending, Vec::new());
                if let Err(err) = append_wal(&mut io, &pending).await {
                    io.pending = pending;
                    return Err(err);
                }
            }
        }
        store.state.write().snapshot_slot = current.slot;
        io.initial = None;
        store.checkpoint_if_needed(&mut io).await;
        Ok(true)
    }).await {
        TaskOutcome::Completed(result) => result,
        _ => Err(error(RegistryErrorKind::PersistenceFailed)),
    }
}

pub fn is_first_boot() -> bool {
    matches!(
        get_value("SYSTEM/SETUP", "FirstBoot"),
        Some(Data::Bool(true))
    )
}
