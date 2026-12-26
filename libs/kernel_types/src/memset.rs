use crate::arch::{Platform, PlatformInfo};
use core::ffi::{c_int, c_void};
use core::simd::Simd;

const LANES: usize = Platform::SIMD_BYTES;

#[inline(always)]
unsafe fn fill_edges<const N: usize>(start: *mut u8, byte: u8, len: usize) {
    let block = Simd::<u8, N>::splat(byte);
    unsafe {
        start.cast::<Simd<u8, N>>().write_unaligned(block);
        start.add(len - N).cast::<Simd<u8, N>>().write_unaligned(block);
    }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn memset(dst: *mut c_void, value: c_int, len: usize) -> *mut c_void {
    let byte = value as u8;
    let start = dst.cast::<u8>();
    unsafe {
        if len < LANES {
            match len {
                0 => {}
                1 => start.write(byte),
                2..=3 => fill_edges::<2>(start, byte, len),
                4..=7 => fill_edges::<4>(start, byte, len),
                8..=15 => fill_edges::<8>(start, byte, len),
                16..=31 => fill_edges::<16>(start, byte, len),
                _ => fill_edges::<32>(start, byte, len),
            }
            return dst;
        }

        let block = Simd::<u8, LANES>::splat(byte);
        if len <= LANES * 4 {
            if len <= LANES * 2 {
                fill_edges::<LANES>(start, byte, len);
                return dst;
            }
            let pair = [block; 2];
            start.cast::<[Simd<u8, LANES>; 2]>().write_unaligned(pair);
            start.add(len - LANES * 2).cast::<[Simd<u8, LANES>; 2]>().write_unaligned(pair);
            return dst;
        }
        let prefix = start.addr().wrapping_neg() & (LANES - 1);
        if prefix != 0 {
            start.cast::<Simd<u8, LANES>>().write_unaligned(block);
        }
        let mut cursor = start.add(prefix);
        let mut remaining = len - prefix;
        while remaining >= LANES * 8 {
            cursor.cast::<[Simd<u8, LANES>; 8]>().write([block; 8]);
            cursor = cursor.add(LANES * 8);
            remaining -= LANES * 8;
        }
        if remaining == 0 {
            return dst;
        }
        for count in [4, 2, 1] {
            if remaining >= LANES * count {
                for index in 0..count {
                    cursor.add(index * LANES).cast::<Simd<u8, LANES>>().write(block);
                }
                cursor = cursor.add(LANES * count);
                remaining -= LANES * count;
            }
        }
        if remaining != 0 {
            start.add(len - LANES).cast::<Simd<u8, LANES>>().write_unaligned(block);
        }
    }
    dst
}
