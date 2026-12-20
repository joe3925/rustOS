use crate::{Delta, FrameError, Key, Registry, RegistrySnapshot, decode_frame};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use prost::Message;

pub fn canonical_path(path: &str) -> String {
    path.split(['/', '\\'])
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}
fn key_mut<'a>(tree: &'a mut Registry, path: &str) -> Option<&'a mut Key> {
    let mut parts = path.split(['/', '\\']).filter(|p| !p.is_empty());
    let mut key = tree.root.get_mut(parts.next()?)?;
    for part in parts {
        key = key.sub_keys.get_mut(part)?;
    }
    Some(key)
}
pub fn apply(tree: &mut Registry, delta: &Delta) -> Result<(), &'static str> {
    match delta.delta.as_ref().ok_or("empty registry operation")? {
        crate::delta::Delta::CreateKey(d) => {
            let path = canonical_path(&d.path);
            let mut parts = path.split('/');
            let first = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or("empty key path")?;
            let mut key = tree.root.entry(first.to_string()).or_default();
            for part in parts {
                key = key.sub_keys.entry(part.to_string()).or_default();
            }
        }
        crate::delta::Delta::DeleteKey(d) => {
            let path = canonical_path(&d.path);
            let (parent, name) = path.rsplit_once('/').unwrap_or(("", &path));
            if parent.is_empty() {
                tree.root.remove(name);
            } else if let Some(key) = key_mut(tree, parent) {
                key.sub_keys.remove(name);
            }
        }
        crate::delta::Delta::SetValue(d) => {
            let data = d
                .data
                .clone()
                .filter(|v| v.value.is_some())
                .ok_or("missing value")?;
            key_mut(tree, &d.key_path)
                .ok_or("missing key")?
                .values
                .insert(d.name.clone(), data);
        }
        crate::delta::Delta::DeleteValue(d) => {
            if let Some(key) = key_mut(tree, &d.key_path) {
                key.values.remove(&d.name);
            }
        }
        crate::delta::Delta::Batch(_) => return Err("nested registry batch"),
    }
    Ok(())
}

pub struct Replay {
    pub sequence: u64,
    pub valid_len: usize,
}

/// Framing errors terminate the valid prefix. Semantic errors in complete,
/// checksummed records are not treated as disposable tail damage.
pub(crate) fn replay(
    tree: &mut Registry,
    snapshot_seq: u64,
    bytes: &[u8],
) -> Result<Replay, &'static str> {
    let mut out = Replay {
        sequence: snapshot_seq,
        valid_len: 0,
    };
    let mut previous = None;
    while out.valid_len < bytes.len() {
        let (seq, payload, len) = match decode_frame(&bytes[out.valid_len..], crate::WAL_VERSION) {
            Ok(frame) => frame,
            Err(FrameError::WrongVersion) => return Err("unsupported WAL version"),
            Err(_) => break,
        };
        if previous.is_some_and(|old| seq <= old) {
            return Err("WAL sequence is not increasing");
        }
        if seq > snapshot_seq {
            if out.sequence.checked_add(1) != Some(seq) {
                return Err("WAL sequence gap");
            }
            let delta = Delta::decode(payload).map_err(|_| "invalid WAL operation")?;
            match delta.delta.as_ref() {
                Some(crate::delta::Delta::Batch(batch)) => {
                    for change in &batch.changes {
                        apply(tree, change)?;
                    }
                }
                _ => apply(tree, &delta)?,
            }
            out.sequence = seq;
        }
        previous = Some(seq);
        out.valid_len += len;
    }
    Ok(out)
}

pub(crate) fn decode_snapshot(
    bytes: &[u8],
    schema_version: u32,
) -> Result<(u64, Registry), &'static str> {
    let (seq, payload, len) =
        decode_frame(bytes, crate::SNAPSHOT_VERSION).map_err(|_| "invalid snapshot frame")?;
    if len != bytes.len() {
        return Err("trailing snapshot bytes");
    }
    let snapshot = RegistrySnapshot::decode(payload).map_err(|_| "invalid snapshot payload")?;
    let registry = snapshot.registry.ok_or("missing snapshot registry")?;
    if registry.schema_version != schema_version {
        return Err("unsupported registry schema");
    }
    Ok((seq, registry))
}
