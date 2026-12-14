#![no_std]
#![allow(improper_ctypes, improper_ctypes_definitions)]
use kernel_types::benchmark::{BenchSpanId, BenchTag};

extern crate alloc;

macro_rules! declare_imports {
    ($( $(#[$attr:meta])* fn $name:ident $(<$($lt:lifetime),*>)? (
        $($arg:ident: $ty:ty),* $(,)?
    ) -> $result:ty; )*) => {
        #[link(name = "kernel")]
        unsafe extern "C" {
            $( $(#[$attr])* pub fn $name $(<$($lt),*>)? ($($arg: $ty),*) -> $result; )*
        }
    };
}

kernel_abi::kernel_exports!(declare_imports);

#[repr(C)]
#[derive(Debug)]
pub struct BenchSpanGuard {
    tag: BenchTag,
    span_id: BenchSpanId,
    enabled: bool,
}

impl BenchSpanGuard {
    #[inline]
    pub fn disabled(tag: BenchTag) -> Self {
        BenchSpanGuard {
            span_id: BenchSpanId(0),
            tag,
            enabled: false,
        }
    }

    #[inline]
    pub fn enabled(span_id: BenchSpanId, tag: BenchTag) -> Self {
        BenchSpanGuard {
            span_id,
            tag,
            enabled: true,
        }
    }

    #[inline]
    pub fn span_id(&self) -> BenchSpanId {
        self.span_id
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    #[inline]
    pub fn tag(&self) -> BenchTag {
        self.tag
    }
}

impl Drop for BenchSpanGuard {
    fn drop(&mut self) {
        if self.enabled {
            unsafe { bench_kernel_span_end(self.span_id, self.tag) };
        }
    }
}
