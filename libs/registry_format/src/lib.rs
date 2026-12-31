#![no_std]

use alloc::string::String;

use alloc::vec::Vec;
use crc32c_hw::compute;
use prost::EncodeError;
pub use prost::Message;
use reconcile::{Replay, decode_snapshot, replay};

extern crate alloc;

include!(concat!(env!("OUT_DIR"), "/leeward.registry.rs"));

pub const WAL_VERSION: u32 = 2;
pub const SNAPSHOT_VERSION: u32 = 2;
pub const FRAME_HEADER_LEN: usize = 20;
pub const FRAME_CHECKSUM_LEN: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameError {
    Truncated,
    WrongVersion,
    PayloadTooLarge,
    ChecksumMismatch,
}

pub fn encode_frame(
    version: u32,
    seq: u64,
    message: &impl Message,
) -> Result<Vec<u8>, EncodeError> {
    let payload_len = message.encoded_len();
    let mut bytes = Vec::with_capacity(FRAME_HEADER_LEN + payload_len + FRAME_CHECKSUM_LEN);

    bytes.extend_from_slice(&version.to_le_bytes());
    bytes.extend_from_slice(&seq.to_le_bytes());
    bytes.extend_from_slice(&(payload_len as u64).to_le_bytes());
    message.encode(&mut bytes)?;
    bytes.extend_from_slice(&compute(&bytes).to_le_bytes());

    Ok(bytes)
}

pub fn decode_frame(
    bytes: &[u8],
    expected_version: u32,
) -> Result<(u64, &[u8], usize), FrameError> {
    if bytes.len() < FRAME_HEADER_LEN + FRAME_CHECKSUM_LEN {
        return Err(FrameError::Truncated);
    }

    let version = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    if version != expected_version {
        return Err(FrameError::WrongVersion);
    }

    let seq = u64::from_le_bytes(bytes[4..12].try_into().unwrap());
    let payload_len = u64::from_le_bytes(bytes[12..20].try_into().unwrap());
    let payload_len = usize::try_from(payload_len).map_err(|_| FrameError::PayloadTooLarge)?;

    if payload_len > bytes.len() - FRAME_HEADER_LEN - FRAME_CHECKSUM_LEN {
        return Err(FrameError::Truncated);
    }

    let payload_end = FRAME_HEADER_LEN + payload_len;
    let frame_end = payload_end + FRAME_CHECKSUM_LEN;
    let expected_crc = u32::from_le_bytes(bytes[payload_end..frame_end].try_into().unwrap());

    if compute(&bytes[..payload_end]) != expected_crc {
        return Err(FrameError::ChecksumMismatch);
    }

    Ok((seq, &bytes[FRAME_HEADER_LEN..payload_end], frame_end))
}

pub mod reconcile;

pub const SNAPSHOTS: [&str; 2] = [
    "C:/system/registry/registry.0.pb",
    "C:/system/registry/registry.1.pb",
];
pub const WAL_PATH: &str = "C:/system/registry/registry.wal";
pub const SERVICES_ROOT: &str = "SYSTEM/CurrentControlSet/Services";
pub const SCHEMA_VERSION: u32 = 1;

pub struct RecoveredRegistry {
    pub registry: Registry,
    pub slot: usize,
    pub replay: Replay,
}

pub fn recover(snapshots: [&[u8]; 2], wal: &[u8]) -> Result<RecoveredRegistry, &'static str> {
    let (slot, (seq, mut registry)) = snapshots
        .into_iter()
        .enumerate()
        .filter_map(|(slot, bytes)| {
            decode_snapshot(bytes, SCHEMA_VERSION)
                .ok()
                .map(|s| (slot, s))
        })
        .max_by_key(|(slot, (seq, _))| (*seq, *slot == 0))
        .ok_or("no valid registry snapshot")?;
    let replay = replay(&mut registry, seq, wal)?;
    Ok(RecoveredRegistry {
        registry,
        slot,
        replay,
    })
}

impl Key {
    pub fn string(&self, name: &str) -> Option<&str> {
        match self.values.get(name)?.value.as_ref()? {
            value::Value::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn number(&self, name: &str) -> Option<u32> {
        match self.values.get(name)?.value.as_ref()? {
            value::Value::U32(n) => Some(*n),
            _ => None,
        }
    }
}

pub fn escape_key(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for byte in s.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 15) as usize] as char);
        }
    }
    out
}
