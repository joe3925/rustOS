#![no_std]

use core::slice::from_raw_parts_mut;
use user_types::fs::{OpenFlags, OpenFlagsMask};

const MIB: usize = 1024 * 1024;
const MAX_PASSES: usize = 10;
const OPEN: OpenFlagsMask = OpenFlagsMask::from_flag(OpenFlags::Create).with(OpenFlags::ReadWrite);
pub const DIRECTORY: &str = "C:/bench";
pub const REPORT_PATH: &str = "C:/bench/io_report.bin";
pub const MAX_SIZE: usize = 2 * MIB;

#[derive(Clone, Copy)]
pub struct Case {
    pub name: &'static str,
    pub path: &'static str,
    pub flags: OpenFlagsMask,
    pub file_bytes: usize,
    pub passes: usize,
}

pub const CASES: [Case; 3] = [
    Case {
        name: "buffered",
        path: "C:/bench/io_bench.bin",
        flags: OPEN,
        file_bytes: 1024 * MIB,
        passes: 1,
    },
    Case {
        name: "cached",
        path: "C:/bench/io_cache.bin",
        flags: OPEN,
        file_bytes: 10 * MIB,
        passes: MAX_PASSES,
    },
    Case {
        name: "read-write",
        path: "C:/bench/io_through.bin",
        flags: OPEN.with(OpenFlags::WriteThrough),
        file_bytes: 10 * MIB,
        passes: 5,
    },
];

const SIZES: [usize; 8] = [
    1024,
    16 * 1024,
    32 * 1024,
    64 * 1024,
    256 * 1024,
    512 * 1024,
    MIB,
    MAX_SIZE,
];

#[repr(C)]
#[derive(Debug, Default, PartialEq)]
pub struct Workload {
    seed: u64,
    file_bytes: u64,
    flags: u64,
    passes: u64,
}

impl Case {
    pub fn workload(self, seed: u64) -> Workload {
        Workload {
            seed,
            file_bytes: self.file_bytes as u64,
            flags: self.flags.0 as u64,
            passes: self.passes as u64,
        }
    }
}

impl Workload {
    pub fn ordered_sizes(&self) -> [usize; SIZES.len()] {
        let mut sizes = SIZES;
        let mut seed = self.seed;
        for index in (1..sizes.len()).rev() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            sizes.swap(index, seed as usize % (index + 1));
        }
        sizes
    }
}

#[repr(C)]
#[derive(Default)]
pub struct Samples {
    pub size: u64,
    pub write_ns: [u64; MAX_PASSES],
    pub read_ns: [u64; MAX_PASSES],
    pub flush_ns: u64,
    pub write_blocks: u64,
    pub read_blocks: u64,
    pub write_bytes: u64,
    pub read_bytes: u64,
}

#[repr(C)]
#[derive(Default)]
pub struct Report {
    pub workload: Workload,
    pub sizes: [Samples; SIZES.len()],
}

impl Report {
    pub fn bytes(&mut self) -> &mut [u8] {
        const { assert!(size_of::<Report>() == (4 + SIZES.len() * (2 * MAX_PASSES + 6)) * 8) };
        unsafe { from_raw_parts_mut((&raw mut *self).cast(), size_of::<Report>()) }
    }
}
