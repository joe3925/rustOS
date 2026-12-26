#![no_std]

pub const BENCH_ARCHIVE_EXTENSION: &str = ".benchpack";
pub const MAX_TRACE_REGIONS: usize = 4096;
pub const MAX_TRACE_RECORD: u64 = 16 * 1024 * 1024;
pub const MAX_TRACE_PAYLOAD: u64 = 1024 * 1024 * 1024;
pub const MAX_TRACE_INDEX: u64 = 64 * 1024 * 1024;

pub const BENCH_ARCHIVE_FILE_MAGIC: [u8; 8] = *b"RSBPAK1\0";
pub const BENCH_ARCHIVE_RECORD_MAGIC: [u8; 8] = *b"RSBPRC1\0";

pub const BENCH_ARCHIVE_VERSION: u16 = 1;
pub const BENCH_ARCHIVE_FILE_HEADER_LEN: usize = 32;
pub const BENCH_ARCHIVE_RECORD_HEADER_LEN: usize = 64;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BenchArchiveFormat;

pub const BENCH_ARCHIVE_FORMAT: BenchArchiveFormat = BenchArchiveFormat;

#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenchArchiveRecordKind {
    Data = 1,
    Manifest = 2,
    PersistCommit = 3,
}

impl BenchArchiveRecordKind {
    pub const fn as_u16(self) -> u16 {
        self as u16
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BenchArchiveRecordMeta {
    pub kind: BenchArchiveRecordKind,
    pub flags: u16,
    pub path_len: u32,
    pub data_len: u64,
    pub sequence: u64,
    pub timestamp_ns: u64,
    pub path_hash: u64,
    pub data_hash: u64,
}

impl BenchArchiveFormat {
    pub fn file_header(self) -> [u8; BENCH_ARCHIVE_FILE_HEADER_LEN] {
        let mut out = [0u8; BENCH_ARCHIVE_FILE_HEADER_LEN];
        out[0..8].copy_from_slice(&BENCH_ARCHIVE_FILE_MAGIC);
        put_u16(&mut out, 8, BENCH_ARCHIVE_VERSION);
        put_u16(&mut out, 10, BENCH_ARCHIVE_FILE_HEADER_LEN as u16);
        out
    }

    pub fn record_header(self, meta: BenchArchiveRecordMeta) -> [u8; BENCH_ARCHIVE_RECORD_HEADER_LEN] {
        let mut out = [0u8; BENCH_ARCHIVE_RECORD_HEADER_LEN];
        out[0..8].copy_from_slice(&BENCH_ARCHIVE_RECORD_MAGIC);
        put_u16(&mut out, 8, BENCH_ARCHIVE_VERSION);
        put_u16(&mut out, 10, BENCH_ARCHIVE_RECORD_HEADER_LEN as u16);
        put_u16(&mut out, 12, meta.kind.as_u16());
        put_u16(&mut out, 14, meta.flags);
        put_u32(&mut out, 16, meta.path_len);
        put_u64(&mut out, 24, meta.data_len);
        put_u64(&mut out, 32, meta.sequence);
        put_u64(&mut out, 40, meta.timestamp_ns);
        put_u64(&mut out, 48, meta.path_hash);
        put_u64(&mut out, 56, meta.data_hash);
        out
    }

    pub fn hash_bytes(self, bytes: &[u8]) -> u64 {
        fnv1a_update(FNV_OFFSET_BASIS, bytes)
    }

    pub fn hash_parts(self, parts: &[&[u8]]) -> u64 {
        let mut h = FNV_OFFSET_BASIS;
        for part in parts {
            h = fnv1a_update(h, part);
        }
        h
    }
}

pub fn fnv1a_update(mut h: u64, bytes: &[u8]) -> u64 {
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

fn put_u16(out: &mut [u8], off: usize, v: u16) {
    out[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_u32(out: &mut [u8], off: usize, v: u32) {
    out[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_u64(out: &mut [u8], off: usize, v: u64) {
    out[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
