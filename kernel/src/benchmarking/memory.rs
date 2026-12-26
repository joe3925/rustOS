use super::{bench_case_end, bench_case_fail, bench_case_start, bench_measure_with_tolerance, bench_region};
use crate::console::{Console, Screen};
use crate::memory::paging::frame_alloc::KernelFrameAllocator;
use crate::memory::paging::frame_bitmap::{RuntimeFrameBitmap, count_set_bits_up_to, merge_boot_bitmap};
use crate::memory::paging::layout::base_page_size;
use crate::memory::paging::types::MappingSize;
use crate::memory::paging::zero::zero_physical_range;
use crate::platform::{ActivePlatform, TimerPlatform};
use crate::structs::stopwatch::Stopwatch;
use crate::util::{boot_info, nul_position};
use alloc::{format, vec};
use core::fmt::Write;
use core::hint::black_box;
use core::ptr::write_bytes;
use kernel_abi::{FrameBufferInfo, PixelFormat};
use kernel_types::arch::PhysAddr;
use kernel_types::async_ffi::{AbiFuture, FutureExt};
use kernel_types::benchmark::{BenchMetricDirection, BenchMetricUnit, BenchRunHandle, BenchSuiteStatus};
use registry_format::{CreateKey, WAL_VERSION, decode_frame, encode_frame};

fn measure(handle: BenchRunHandle, case: &str, operations: usize, mut run: impl FnMut(usize)) {
    if !bench_case_start(handle, case.into()) {
        bench_case_fail(handle, format!("Cannot start {case}"));
        return;
    }
    for i in 0..operations {
        run(i);
    }
    for trial in 0..11 {
        let region = bench_region(handle, "operations", trial);
        let start = ActivePlatform::ordered_cycle_counter();
        for i in 0..operations {
            run(i);
        }
        let elapsed = ActivePlatform::ordered_cycle_counter() - start;
        drop(region);
        if !bench_measure_with_tolerance(
            handle,
            "ns_per_op".into(),
            Stopwatch::from_cycles(elapsed).as_nanos() as f64 / operations as f64,
            BenchMetricUnit::Nanoseconds,
            BenchMetricDirection::LowerIsBetter,
            Some(5.0),
        ) {
            bench_case_fail(handle, format!("Cannot record {case}"));
            break;
        }
    }
    bench_case_end(handle);
}

pub(super) extern "C" fn suite(handle: BenchRunHandle) -> AbiFuture<'static, BenchSuiteStatus> {
    async move {
        let mut storage = vec![0u8; 65_536 + 128];
        let aligned = storage.as_mut_ptr().align_offset(64);
        for (size, offset) in [
            (8, 0),
            (16, 0),
            (31, 0),
            (32, 0),
            (63, 0),
            (64, 0),
            (128, 0),
            (256, 0),
            (4096, 0),
            (65_536, 0),
            (31, 1),
            (64, 7),
            (128, 15),
            (4096, 31),
        ] {
            let dst = storage[aligned + offset..][..size].as_mut_ptr();
            measure(handle, &format!("fill.{size}.offset-{offset}"), (16_777_216 / size).min(100_000), |i| {
                unsafe { write_bytes(black_box(dst), i as u8, black_box(size)) };
            });
        }

        for size in [32, 256, 4096, 65_536] {
            let src = vec![0x5au8; size];
            let dst = &mut storage[..size];
            measure(handle, &format!("copy.{size}"), (16_777_216 / size).min(100_000), |_| {
                black_box(&mut *dst).copy_from_slice(black_box(&src[..]));
            });
            for (label, index) in [("equal", None), ("first", Some(0)), ("last", Some(size - 1))] {
                if let Some(i) = index {
                    dst[i] ^= 1;
                }
                measure(
                    handle,
                    &format!("compare.{size}.{label}"),
                    (8_388_608 / size).clamp(4096, 100_000),
                    |_| {
                        black_box(black_box(&src[..]).cmp(black_box(&dst[..])));
                    },
                );
                dst.copy_from_slice(&src);
            }
        }

        let page = base_page_size();
        let span = 2 * 1024 * 1024;
        let Some(base) = KernelFrameAllocator::allocate_contiguous_frames_aligned((span / page) as usize, 1)
        else {
            bench_case_fail(handle, "Cannot reserve 2 MiB for page zeroing".into());
            return BenchSuiteStatus::Failed;
        };
        let address = boot_info().arch_info.physical_memory_offset + base.as_u64();
        for (case, size, batch, reuse) in [
            ("zero.page", page, 1, false),
            ("zero.reuse", page, 1, true),
            ("zero.batch-32", page, 32, false),
            ("zero.2m", span, 1, false),
        ] {
            let bytes = size * batch;
            measure(handle, case, (32 * 1024 * 1024 / bytes) as usize, |i| {
                let offset = (i as u64 * bytes) % span;
                unsafe {
                    for frame in 0..batch {
                        let phys = PhysAddr::new(base.as_u64() + offset + frame * size);
                        zero_physical_range(black_box(phys), black_box(size)).unwrap();
                    }
                    if reuse {
                        let ptr = black_box((address + offset) as *mut u8);
                        for pos in (0..page as usize).step_by(64) {
                            let byte = ptr.add(pos);
                            byte.write(black_box(byte.read()).wrapping_add(1));
                        }
                    }
                }
            });
        }
        unsafe { KernelFrameAllocator::free_mapping_frame(base, MappingSize { bytes: span }) };

        for size in [64, 256, 4096, 65_536, 1_048_576] {
            let entry = CreateKey { path: "k".repeat(size) };
            let frame = encode_frame(WAL_VERSION, 1, &entry).unwrap();
            measure(handle, &format!("registry.decode.{size}"), 2_097_152 / size, |_| {
                black_box(decode_frame(black_box(&frame), WAL_VERSION).unwrap());
            });
        }

        for size in [8, 24, 64, 256, 4096] {
            let mut path = vec![b'x'; size];
            for label in ["absent", "last", "early"] {
                match label {
                    "last" => path[size - 1] = 0,
                    "early" => path[3] = 0,
                    _ => {}
                }
                measure(
                    handle,
                    &format!("nul.{size}.{label}"),
                    (4_194_304 / size).clamp(10_000, 100_000),
                    |_| {
                        black_box(nul_position(black_box(&path)));
                    },
                );
            }
        }

        for words in [4096, 16_384] {
            let frames = words * 64 - 13;
            let old = vec![0x2222_4444_8888_1111; words];
            let reclaimed = vec![0x5555_aaaa_5555_aaaa; words];
            let mut dst = vec![0xff00_00ff_ff00_00ff; words];
            measure(handle, &format!("bitmap.merge.{words}"), 1_048_576 / words, |_| {
                merge_boot_bitmap(black_box(&mut dst), black_box(&old), black_box(&reclaimed), frames);
            });
            measure(handle, &format!("bitmap.count.{words}"), 1_048_576 / words, |_| {
                black_box(count_set_bits_up_to(black_box(&old), frames));
            });
        }

        for (label, word) in [("mostly-free", 1), ("mixed", 0x5555_5555_5555_5555), ("sparse-free", !1)] {
            let words = vec![word; 4096];
            let frames = words.len() * 64 - 13;
            measure(handle, &format!("bitmap.build.{label}"), 4, |_| {
                let builder = RuntimeFrameBitmap::prepare(frames).unwrap();
                drop(black_box(builder.build(black_box(&words)).unwrap()));
            });
        }

        let mut pixels = vec![0u8; 1024 * 768 * 4];
        let info = FrameBufferInfo {
            width: 1024,
            height: 768,
            stride: 1024,
            bytes_per_pixel: 4,
            byte_len: pixels.len(),
            pixel_format: PixelFormat::Bgr,
        };
        let mut console = Console::new(Screen::from_buffer(&mut pixels, info, 0, None, None));
        for (case, line, count) in [
            ("console.glyph", "K\r", 4096),
            ("console.line", "Detected 8192 MiB of memory. Starting the kernel frame allocator.\r", 128),
        ] {
            measure(handle, case, count, |_| {
                console.write_str(black_box(line)).unwrap();
                black_box(&console.screen.buffer_start);
            });
        }
        measure(handle, "console.clear", 16, |_| {
            black_box(&mut console.screen).clear_all();
        });
        measure(handle, "console.scroll", 16, |_| {
            black_box(&mut console.screen).scroll_up_pixels(18);
        });

        BenchSuiteStatus::Passed
    }
    .into_abi()
}
