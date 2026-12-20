use core::ffi::{c_int, c_void};
use core::simd::Simd;
use crate::arch::{Platform, PlatformInfo};

const LANES: usize = Platform::SIMD_BYTES;

#[unsafe(no_mangle)]
#[inline(never)]
pub unsafe extern "C" fn memset(dst: *mut c_void, value: c_int, len: usize) -> *mut c_void {
    let byte = value as u8;
    let mut cursor = dst.cast::<u8>();
    let mut remaining = len;

    unsafe {
        while remaining != 0 && cursor.addr() & (LANES - 1) != 0 {
            cursor.write_volatile(byte);
            cursor = cursor.add(1);
            remaining -= 1;
        }

        let block = Simd::<u8, LANES>::splat(byte);
        while remaining >= LANES {
            cursor.cast::<Simd<u8, LANES>>().write(block);
            cursor = cursor.add(LANES);
            remaining -= LANES;
        }
        while remaining != 0 {
            cursor.write_volatile(byte);
            cursor = cursor.add(1);
            remaining -= 1;
        }
    }
    dst
}
