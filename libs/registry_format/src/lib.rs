#![no_std]

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use crc32c_hw::compute;
use prost::EncodeError;
pub use prost::Message;
use reconcile::{Replay, decode_snapshot, replay};
use sha2::{Digest, Sha256};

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
pub mod storage;

pub const SNAPSHOTS: [&str; 2] = [
    "C:/system/registry/System/hive.0.pb",
    "C:/system/registry/System/hive.1.pb",
];
pub const WAL_PATH: &str = "C:/system/registry/System/hive.wal";
pub const LEGACY_SNAPSHOTS: [&str; 2] = [
    "C:/system/registry/registry.0.pb",
    "C:/system/registry/registry.1.pb",
];
pub const LEGACY_WAL_PATH: &str = "C:/system/registry/registry.wal";
pub const SERVICES_ROOT: &str = "SYSTEM/CurrentControlSet/Services";
pub const IMAGE_CHECKSUM: &str = "Checksum";
pub const SCHEMA_VERSION: u32 = 1;

pub fn image_binding(name: &str, definition: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"Leeward.Image.v1\0")
        .chain_update((name.len() as u64).to_le_bytes())
        .chain_update(name.as_bytes())
        .chain_update(definition)
        .finalize()
        .into()
}

pub fn image_checksum(binding: &[u8; 32], image: &[u8]) -> [u8; 32] {
    Sha256::new()
        .chain_update(binding)
        .chain_update(image)
        .finalize()
        .into()
}

pub fn decode_checksum(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut digest = [0; 32];
    for (i, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(digest)
}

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
    pub fn set_checksum(&mut self, digest: [u8; 32]) {
        let mut text = String::with_capacity(64);
        for byte in digest {
            write!(text, "{byte:02x}").unwrap();
        }
        self.values.insert(
            IMAGE_CHECKSUM.into(),
            Value {
                value: Some(value::Value::Str(text)),
            },
        );
    }

    pub fn checksum(&self) -> Option<[u8; 32]> {
        decode_checksum(self.string(IMAGE_CHECKSUM)?)
    }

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
