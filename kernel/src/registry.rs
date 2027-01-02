// We explictly use File::close everywhere here because its used in early boot and nested block on is forbiden.
use alloc::{format, vec};
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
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
    CreateKey, DeleteKey, DeleteValue, Delta, Key, Registry, SetValue, Value, delta, reconcile, value,
    LEGACY_SNAPSHOTS, LEGACY_WAL_PATH, SCHEMA_VERSION, SNAPSHOTS, WAL_PATH,
};
use registry_format::reconcile::canonical_path;
use registry_format::storage::{Hive, JournalFile, RegistryIo, RegistryState, encode_batch, join_path, merge_changes};
pub(crate) use registry_format::storage::walk;
use spin::{Mutex, Once, RwLock};

struct RegistryStore {
    state: RwLock<RegistryState>,
    io: AsyncMutex<RegistryIo<File>>,
}

pub(crate) static WATCHES: Mutex<Vec<(u64, String, Weak<MessageQueue>)>> = Mutex::new(Vec::new());
static REGISTRY: Once<Arc<RegistryStore>> = Once::new();
static SETTINGS: Once<Arc<RegistryStore>> = Once::new();
static POLICY: Once<Arc<RegistryStore>> = Once::new();
static USERS: RwLock<BTreeMap<u64, Arc<RegistryStore>>> = RwLock::new(BTreeMap::new());
static MOUNT: Once<AsyncMutex<()>> = Once::new();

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
    async fn commit(&self, edits: Vec<Edit>) -> Result<bool, KernelError> {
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
                    merge_changes(&previous, &registry, &mut changes)
                        .map_err(|message| error(RegistryErrorKind::EncodingFailed).with_context(message))?;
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
                Edit::SetPersistent(value) if value.data.is_none() => {
                    delta::Delta::DeleteValue(DeleteValue {
                        key_path: value.key_path,
                        name: value.name,
                    })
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
            let record = encode_batch(sequence, changes)
                .map_err(|_| error(RegistryErrorKind::EncodingFailed))?;
            if io.initial.is_some() {
                io.pending.extend_from_slice(&record);
            } else {
                io.append_wal(&record).await?;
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

    async fn checkpoint_if_needed(&self, io: &mut RegistryIo<File>) {
        if io.initial.is_some() || io.read_only {
            return;
        }
        let Some((slot, bytes)) = self.state.read().checkpoint(io.wal_bytes) else {
            return;
        };
        if persist_snapshot_at(&io.snapshots[slot], &bytes)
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

impl JournalFile for File {
    type Error = KernelError;

    async fn open_journal(path: &str) -> Result<(Self, u64), KernelError> {
        let path = Path::from_string(path)?;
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
        Ok((file, info.size))
    }

    async fn truncate_journal(&self, size: u64) -> Result<(), KernelError> {
        self.set_len(size).await?;
        self.flush().await
    }

    async fn append_record(&self, record: &[u8]) -> Result<u64, KernelError> {
        let outcome = self.append(record).await?;
        if let Some(error) = outcome.transfer.error {
            return Err(error);
        }
        if outcome.transfer.bytes_transferred != record.len() {
            return Err(error(RegistryErrorKind::PersistenceFailed).with_context("short WAL append"));
        }
        self.flush().await?;
        Ok(outcome.new_size)
    }

    fn rollback_error(write: KernelError, rollback: KernelError) -> KernelError {
        write.with_related_error("truncating the failed WAL append", rollback)
    }
}

async fn read_hive(paths: [&str; 3]) -> Result<Option<[Vec<u8>; 3]>, KernelError> {
    let mut files = [Vec::new(), Vec::new(), Vec::new()];
    let mut found = false;
    for (bytes, path) in files.iter_mut().zip(paths) {
        match read_file(path).await {
            Ok(data) => {
                *bytes = data;
                found = true;
            }
            Err(err) if missing(&err) => {}
            Err(err) => return Err(err),
        }
    }
    Ok(found.then_some(files))
}

async fn open_hive(hive: Hive, seed: Option<Registry>, read_only: bool) -> Result<Arc<RegistryStore>, KernelError> {
    let [first, second, wal_path] = hive.files();
    let mut files = read_hive([&first, &second, &wal_path]).await?;
    let mut initialize = false;
    if files.is_none() && let Hive::User(id) = hive {
        let base = format!("C:/system/registry/user-{id}");
        files = read_hive([&format!("{base}.0.pb"), &format!("{base}.1.pb"), &format!("{base}.wal")]).await?;
        initialize = files.is_some();
    }
    let (mut state, mut wal_bytes, mut truncate_before_append) = if let Some([a, b, wal]) = files {
        let (state, valid) = RegistryState::open([&a, &b], &wal)
            .map_err(|message| error(RegistryErrorKind::EncodingFailed).with_context(message))?;
        (state, valid, valid < wal.len() as u64)
    } else {
        let registry = seed.ok_or_else(|| error(RegistryErrorKind::KeyNotFound))?;
        initialize = true;
        (RegistryState {
            registry: Arc::new(registry),
            wal_seq: 0,
            snapshot_slot: 0,
        }, 0, false)
    };
    if initialize && !read_only {
        File::make_dir(&Path::from_string(&hive.directory())?).await?;
        let bytes = state.snapshot().map_err(|_| error(RegistryErrorKind::EncodingFailed))?;
        persist_snapshot_at(&first, &bytes).await?;
        state.snapshot_slot = 0;
        wal_bytes = 0;
        truncate_before_append = false;
    }
    Ok(Arc::new(RegistryStore {
        state: RwLock::new(state),
        io: AsyncMutex::new(RegistryIo {
            snapshots: [first, second],
            wal_path,
            initial: None,
            pending: Vec::new(),
            read_only,
            wal: None,
            wal_bytes,
            truncate_before_append,
        }),
    }))
}

pub fn init(snapshots: [&[u8]; 2], wal: &[u8], read_only: bool) -> Result<(), KernelError> {
    let (state, wal_bytes) = RegistryState::open(snapshots, wal)
        .map_err(|message| error(RegistryErrorKind::EncodingFailed).with_context(message))?;
    let initial = Some((state.registry.clone(), state.wal_seq));
    REGISTRY.call_once(|| Arc::new(RegistryStore {
        state: RwLock::new(state),
        io: AsyncMutex::new(RegistryIo {
            snapshots: SNAPSHOTS.map(String::from),
            wal_path: WAL_PATH.into(),
            initial,
            pending: Vec::new(),
            read_only,
            wal: None,
            wal_bytes,
            truncate_before_append: false,
        }),
    }));
    Ok(())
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

    pub(crate) fn hive_path(path: &str) -> Option<String> {
        Some(Hive::from_key(path)?.directory())
    }

    pub(crate) fn generation() -> u64 {
        REGISTRY.get().map_or(0, |store| store.state.read().wal_seq)
    }

    pub(crate) fn snapshot() -> Option<(u64, Arc<Registry>)> {
        let state = REGISTRY.get()?.state.read();
        Some((state.wal_seq, state.registry.clone()))
    }

    fn store_for(path: &str) -> Option<Arc<RegistryStore>> {
        match Hive::from_key(path) {
            Some(Hive::Settings) => SETTINGS.get().cloned(),
            Some(Hive::Policy) => POLICY.get().cloned(),
            Some(Hive::User(id)) => USERS.read().get(&id).cloned(),
            _ => REGISTRY.get().cloned(),
        }
    }

    pub(crate) fn mounted(id: u64) -> bool {
        USERS.read().contains_key(&id)
    }

    pub(crate) async fn mount_user(id: u64, create: bool) -> Result<(), KernelError> {
        let _guard = MOUNT.call_once(|| AsyncMutex::new(())).lock().await;
        if mounted(id) {
            return Ok(());
        }
        let machine = REGISTRY.get().ok_or_else(|| error(RegistryErrorKind::PersistenceFailed))?;
        let read_only = machine.io.lock().await.read_only;
        let seed = (create && !read_only).then(|| Registry {
            schema_version: SCHEMA_VERSION,
            ..Registry::default()
        });
        let store = open_hive(Hive::User(id), seed, read_only).await?;
        USERS.write().insert(id, store);
        Ok(())
    }

    pub fn contains_key(path: &str) -> bool {
        store_for(path).is_some_and(|store| walk(&store.state.read().registry, path).is_some())
    }

    pub fn get_values(path: &str) -> Option<Vec<(String, Data)>> {
        let store = store_for(path)?;
        let state = store.state.read();
        walk(&state.registry, path)?.values.iter().map(|(name, value)| {
            data_from_value(value.clone()).ok().map(|value| (name.clone(), value))
        }).collect()
    }

    pub fn get_key(path: &str) -> Option<Key> {
        let store = store_for(path)?;
        walk(&store.state.read().registry, path).cloned()
    }

    pub(crate) async fn commit_batch(edits: Vec<Edit>) -> Result<bool, KernelError> {
        let mut selected = None;
        for edit in &edits {
            let path = match edit {
                Edit::MergePersistent(_) => "SYSTEM",
                Edit::Create(path) | Edit::CreateNew(path) => path.as_str(),
                Edit::Set(value) | Edit::SetPersistent(value) => &value.key_path,
                Edit::Delete(key) => &key.path,
                Edit::DeleteValue(value) => &value.key_path,
            };
            let store = store_for(path).ok_or_else(|| error(RegistryErrorKind::PersistenceFailed))?;
            if selected.as_ref().is_some_and(|previous| !Arc::ptr_eq(previous, &store)) {
                return Err(error(RegistryErrorKind::PersistenceFailed));
            }
            selected = Some(store);
        }
        let Some(store) = selected else { return Ok(false) };
        match spawn::<KernelExecutorPlatform, _, _>(async move { store.commit(edits).await }).await {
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
        let store = store_for(key_path)?;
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
        let store = store_for(base_path)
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
        let store = store_for(base_path)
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
        let files = read_hive([SNAPSHOTS[0], SNAPSHOTS[1], WAL_PATH]).await?;
        let legacy = files.is_none();
        let files = match files {
            Some(files) => files,
            None => read_hive([LEGACY_SNAPSHOTS[0], LEGACY_SNAPSHOTS[1], LEGACY_WAL_PATH])
                .await?.ok_or_else(|| error(RegistryErrorKind::PersistenceFailed))?,
        };
        #[cfg(feature = "kernel-bench")]
        drop(reads);
        #[cfg(feature = "kernel-bench")]
        let recovery = bench_span_guard("registry.recover");
        let (current, valid) = RegistryState::open([&files[0], &files[1]], &files[2])
            .map_err(|message| error(RegistryErrorKind::EncodingFailed).with_context(message))?;
        if current.registry != *initial || current.wal_seq != *sequence {
            return Err(error(RegistryErrorKind::PersistenceFailed).with_context("registry changed during boot"));
        }
        #[cfg(feature = "kernel-bench")]
        drop(recovery);
        #[cfg(feature = "kernel-bench")]
        let _commit = bench_span_guard("registry.commit");
        io.read_only |= read_only;
        if legacy {
            io.snapshots = LEGACY_SNAPSHOTS.map(String::from);
            io.wal_path = LEGACY_WAL_PATH.into();
        }
        for (name, hive, destination) in [("SETTINGS", Hive::Settings, &SETTINGS), ("POLICY", Hive::Policy, &POLICY)] {
            let mut seed = Registry {
                schema_version: SCHEMA_VERSION,
                ..Registry::default()
            };
            seed.root.insert(name.into(), current.registry.root.get(name).cloned().unwrap_or_default());
            let tree = open_hive(hive, Some(seed), io.read_only).await?;
            destination.call_once(|| tree);
        }
        io.wal_bytes = valid;
        if io.read_only {
            io.pending = Vec::new();
        } else {
            if valid < files[2].len() as u64 {
                io.truncate_before_append = true;
                io.prepare_wal().await?;
            }
            if !io.pending.is_empty() {
                let pending = replace(&mut io.pending, Vec::new());
                if let Err(err) = io.append_wal(&pending).await {
                    io.pending = pending;
                    return Err(err);
                }
            }
        }
        store.state.write().snapshot_slot = current.snapshot_slot;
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
