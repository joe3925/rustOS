use crate::{
    CreateKey, Delta, Key, Registry, RegistryBatch, RegistrySnapshot, SNAPSHOT_VERSION, SetValue,
    WAL_VERSION, delta, encode_frame, recover,
};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::future::Future;
use prost::EncodeError;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hive {
    System,
    Settings,
    Policy,
    User(u64),
}

impl Hive {
    pub fn from_key(path: &str) -> Option<Self> {
        let mut components = path.split(['/', '\\']);
        match components.next()? {
            "SYSTEM" => Some(Self::System),
            "SETTINGS" => Some(Self::Settings),
            "POLICY" => Some(Self::Policy),
            "USERS" => {
                let name = components.next()?;
                let id = name.parse::<u64>().ok()?;
                (id != 0 && id.to_string() == name).then_some(Self::User(id))
            }
            _ => None,
        }
    }

    pub fn directory(self) -> String {
        match self {
            Self::System => "C:/system/registry/System".into(),
            Self::Settings => "C:/system/registry/Settings".into(),
            Self::Policy => "C:/system/registry/Policy".into(),
            Self::User(id) => format!("C:/system/registry/Users/{id}"),
        }
    }

    pub fn files(self) -> [String; 3] {
        let directory = self.directory();
        [
            format!("{directory}/hive.0.pb"),
            format!("{directory}/hive.1.pb"),
            format!("{directory}/hive.wal"),
        ]
    }
}

pub struct RegistryState {
    pub registry: Arc<Registry>,
    pub wal_seq: u64,
    pub snapshot_slot: usize,
}

impl RegistryState {
    pub fn open(snapshots: [&[u8]; 2], wal: &[u8]) -> Result<(Self, u64), &'static str> {
        let recovered = recover(snapshots, wal)?;
        let state = Self {
            registry: Arc::new(recovered.registry),
            wal_seq: recovered.replay.sequence,
            snapshot_slot: recovered.slot,
        };
        Ok((state, recovered.replay.valid_len as u64))
    }

    pub fn snapshot(&self) -> Result<Vec<u8>, EncodeError> {
        encode_frame(
            SNAPSHOT_VERSION,
            self.wal_seq,
            &RegistrySnapshot {
                registry: Some((*self.registry).clone()),
            },
        )
    }

    pub fn checkpoint(&self, wal_bytes: u64) -> Option<(usize, Vec<u8>)> {
        if wal_bytes < 256 * 1024 {
            return None;
        }
        let bytes = self.snapshot().ok()?;
        (wal_bytes > bytes.len() as u64).then_some((1 - self.snapshot_slot, bytes))
    }
}

pub fn encode_batch(sequence: u64, changes: Vec<Delta>) -> Result<Vec<u8>, EncodeError> {
    let batch = Delta {
        delta: Some(delta::Delta::Batch(RegistryBatch { changes })),
    };
    encode_frame(WAL_VERSION, sequence, &batch)
}

pub fn merge_changes(
    previous: &Registry,
    registry: &Registry,
    changes: &mut Vec<Delta>,
) -> Result<(), &'static str> {
    let mut pending = vec![(String::new(), &registry.root, Some(&previous.root))];
    while let Some((base, keys, old)) = pending.pop() {
        if old.is_some_and(|prior| prior.keys().any(|name| !keys.contains_key(name))) {
            return Err("merge cannot delete existing registry data");
        }
        for (child, key) in keys {
            let before = old.and_then(|prior| prior.get(child));
            if before == Some(key) {
                continue;
            }
            let path = join_path(&base, child);
            if before.is_none() {
                changes.push(Delta {
                    delta: Some(delta::Delta::CreateKey(CreateKey { path: path.clone() })),
                });
            } else if before.is_some_and(|prior| {
                prior
                    .values
                    .keys()
                    .any(|name| !key.values.contains_key(name))
            }) {
                return Err("merge cannot delete existing registry data");
            }
            for (name, value) in &key.values {
                if before.and_then(|prior| prior.values.get(name)) != Some(value) {
                    changes.push(Delta {
                        delta: Some(delta::Delta::SetValue(SetValue {
                            key_path: path.clone(),
                            name: name.clone(),
                            data: Some(value.clone()),
                        })),
                    });
                }
            }
            pending.push((path, &key.sub_keys, before.map(|prior| &prior.sub_keys)));
        }
    }

    Ok(())
}

pub fn walk<'a>(registry: &'a Registry, path: &str) -> Option<&'a Key> {
    let mut parts = path.split(['/', '\\']).filter(|part| !part.is_empty());
    let mut key = registry.root.get(parts.next()?)?;

    for part in parts {
        key = key.sub_keys.get(part)?;
    }

    Some(key)
}

pub fn join_path(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_string()
    } else {
        format!("{base}/{name}")
    }
}

pub struct RegistryIo<F> {
    pub snapshots: [String; 2],
    pub wal_path: String,
    pub initial: Option<(Arc<Registry>, u64)>,
    pub pending: Vec<u8>,
    pub read_only: bool,
    pub wal: Option<F>,
    pub wal_bytes: u64,
    pub truncate_before_append: bool,
}

pub trait JournalFile: Sized {
    type Error;

    fn open_journal(path: &str) -> impl Future<Output = Result<(Self, u64), Self::Error>> + Send;
    fn truncate_journal(&self, size: u64) -> impl Future<Output = Result<(), Self::Error>> + Send;
    fn append_record(&self, record: &[u8])
    -> impl Future<Output = Result<u64, Self::Error>> + Send;
    fn rollback_error(write: Self::Error, rollback: Self::Error) -> Self::Error;
}

impl<F: JournalFile> RegistryIo<F> {
    pub async fn prepare_wal(&mut self) -> Result<(), F::Error> {
        if self.wal.is_none() {
            let (file, size) = F::open_journal(&self.wal_path).await?;
            if !self.truncate_before_append {
                self.wal_bytes = size;
            }
            self.wal = Some(file);
        }
        if self.truncate_before_append {
            self.wal
                .as_ref()
                .unwrap()
                .truncate_journal(self.wal_bytes)
                .await?;
            self.truncate_before_append = false;
        }
        Ok(())
    }

    pub async fn append_wal(&mut self, record: &[u8]) -> Result<(), F::Error> {
        self.prepare_wal().await?;
        self.truncate_before_append = true;
        match self.wal.as_ref().unwrap().append_record(record).await {
            Ok(size) => {
                self.wal_bytes = size;
                self.truncate_before_append = false;
                Ok(())
            }
            Err(error) => match self.prepare_wal().await {
                Ok(()) => Err(error),
                Err(rollback) => Err(F::rollback_error(error, rollback)),
            },
        }
    }
}
