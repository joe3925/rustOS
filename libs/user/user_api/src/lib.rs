#![no_std]

#[cfg(all(feature = "alloc", not(feature = "no_alloc")))]
extern crate alloc;

use core::fmt::{self, Display, Formatter};
use core::time::Duration;
use user_types::status::{SyscallError, is_err};

pub use object::Handle;
pub use user_sys;
pub use user_types;

#[cfg(any(target_os = "leeward", leeward))]
mod crt;

pub mod exception;
pub mod input;
pub mod io;
pub mod memory;
pub mod message;
pub mod object;
pub mod process;
pub mod security;
pub mod system;
pub mod thread;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Syscall(SyscallError),
    UnknownSyscall(u64),
    Io {
        status: u64,
        result: u64,
        extra: u64,
    },
    InvalidArgument,
    InvalidData,
    Overflow,
    Allocation,
    BufferTooSmall(usize),
    Closed,
}

impl Display for Error {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syscall(error) => write!(f, "syscall failed with {error:?}"),
            Self::UnknownSyscall(raw) => write!(f, "unknown syscall error {raw:#x}"),
            Self::Io {
                status,
                result,
                extra,
            } => write!(f, "I/O status {status:#x}, result {result}, extra {extra}"),
            Self::InvalidArgument => f.write_str("invalid argument"),
            Self::InvalidData => f.write_str("invalid kernel response"),
            Self::Overflow => f.write_str("value out of range"),
            Self::Allocation => f.write_str("allocation failed"),
            Self::BufferTooSmall(n) => write!(f, "buffer requires {n} bytes"),
            Self::Closed => f.write_str("queue closed"),
        }
    }
}

impl core::error::Error for Error {}

#[inline]
pub fn check(raw: u64) -> Result<u64, Error> {
    if !is_err(raw) {
        Ok(raw)
    } else if let Some(error) = SyscallError::decode(raw) {
        Err(Error::Syscall(error))
    } else {
        Err(Error::UnknownSyscall(raw))
    }
}

fn timeout_ns(timeout: Option<Duration>) -> u64 {
    timeout.map_or(u64::MAX, |d| {
        d.as_nanos().min(u128::from(u64::MAX - 1)) as u64
    })
}
