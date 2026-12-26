use crate::arch::{Platform, PlatformInfo};
use core::ffi::{c_int, c_void};
use core::simd::Simd;
use core::simd::cmp::SimdPartialEq;

const LANES: usize = Platform::SIMD_BYTES;

#[inline(always)]
unsafe fn difference(a: *const u8, b: *const u8) -> Simd<u8, LANES> {
    unsafe { a.cast::<Simd<u8, LANES>>().read_unaligned() ^ b.cast::<Simd<u8, LANES>>().read_unaligned() }
}

#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, len: usize) -> c_int {
    let a = a.cast::<u8>();
    let b = b.cast::<u8>();
    let mut i = 0;
    unsafe {
        if len >= LANES {
            let zero = Simd::splat(0);
            let first = difference(a, b).simd_ne(zero).to_bitmask();
            if first != 0 {
                let pos = first.trailing_zeros() as usize;
                return i32::from(*a.add(pos)) - i32::from(*b.add(pos));
            }
            i = LANES;
            while len - i >= LANES * 4 {
                let mut diff = zero;
                for block in 0..4 {
                    let pos = i + block * LANES;
                    diff |= difference(a.add(pos), b.add(pos));
                }
                if diff.simd_ne(zero).any() {
                    break;
                }
                i += LANES * 4;
            }
            while i < len {
                let pos = i.min(len - LANES);
                let diff = difference(a.add(pos), b.add(pos)).simd_ne(zero).to_bitmask();
                if diff != 0 {
                    let index = pos + diff.trailing_zeros() as usize;
                    return i32::from(*a.add(index)) - i32::from(*b.add(index));
                }
                i = pos + LANES;
            }
            return 0;
        }
        while len - i >= 8 {
            let left = a.add(i).cast::<u64>().read_unaligned();
            let right = b.add(i).cast::<u64>().read_unaligned();
            if left != right {
                return left.to_be().cmp(&right.to_be()) as c_int;
            }
            i += 8;
        }
        while i < len {
            let diff = i32::from(*a.add(i)) - i32::from(*b.add(i));
            if diff != 0 {
                return diff;
            }
            i += 1;
        }
    }
    0
}
