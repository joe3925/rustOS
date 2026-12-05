#![no_std]
pub extern crate alloc;

mod routing;

pub use routing::*;

#[cfg(test)]
mod test;
