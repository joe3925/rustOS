use super::{bench_region, bench_span_guard, capture_enabled};
use crate::file_system::file::File;
use crate::structs::stopwatch::Stopwatch;
use crate::{println, vec};
use alloc::vec::Vec;
use core::cmp::min;
use core::hint::black_box;
use kernel_types::benchmark::BenchRunHandle;
use kernel_types::dma::{IoBufferBacking, IoBufferBackingConfig, IoBufferBackingDesc};
use kernel_types::fs::Path;
use user_types::fs::OpenFlags;

const DISK_BENCH_DIR: &str = "C:\\bench";
const DISK_BENCH_FILE: &str = "io_bench.bin";
const DISK_BENCH_IOBUFFER_CREATE_OPS: u64 = 1_000_000;

const DISK_BENCH_SIZES: &[(usize, &str, &str, &str)] = &[
    (1024, "write.1k", "flush.1k", "read.1k"),
    (16 * 1024, "write.16k", "flush.16k", "read.16k"),
    (32 * 1024, "write.32k", "flush.32k", "read.32k"),
    (64 * 1024, "write.64k", "flush.64k", "read.64k"),
    (256 * 1024, "write.256k", "flush.256k", "read.256k"),
    (512 * 1024, "write.512k", "flush.512k", "read.512k"),
    (1024 * 1024, "write.1024k", "flush.1024k", "read.1024k"),
    (2048 * 1024, "write.2048k", "flush.2048k", "read.2048k"),
];

#[inline(always)]
fn mib_per_sec(bytes: u64, elapsed_ns: u128) -> f64 {
    if elapsed_ns == 0 {
        return 0.0;
    }
    let secs = elapsed_ns as f64 / 1_000_000_000.0;
    let mib = bytes as f64 / (1024.0 * 1024.0);
    mib / secs
}

fn lin_regress_overhead(bytes: &[u64], ns_per_op: &[u128]) -> Option<(f64, f64)> {
    if bytes.len() < 2 || ns_per_op.len() < 2 || bytes.len() != ns_per_op.len() {
        return None;
    }

    let n = bytes.len() as f64;
    let mut sum_x = 0.0;
    let mut sum_y = 0.0;
    let mut sum_xx = 0.0;
    let mut sum_xy = 0.0;

    for (b, t) in bytes.iter().zip(ns_per_op.iter()) {
        let x = *b as f64;
        let y = *t as f64;
        sum_x += x;
        sum_y += y;
        sum_xx += x * x;
        sum_xy += x * y;
    }

    let denom = n * sum_xx - sum_x * sum_x;
    if denom.abs() < f64::EPSILON {
        return None;
    }

    let slope = (n * sum_xy - sum_x * sum_y) / denom;
    let intercept = (sum_y * sum_xx - sum_x * sum_xy) / denom;
    Some((intercept, slope))
}

fn fill_disk_bench_pattern(buf: &mut [u8]) {
    let mut x = 0x9e37_79b9_7f4a_7c15u64;

    for b in buf {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x = x.wrapping_mul(0x2545_f491_4f6c_dd1d);
        *b = (x >> 56) as u8;
    }
}

pub struct CDriveSizeResult {
    pub size_bytes: usize,
    pub write_ns_per_op: Vec<u64>,
    pub read_ns_per_op: Vec<u64>,
}

pub struct CDriveBenchResult {
    pub sizes: Vec<CDriveSizeResult>,
}

pub async fn bench_c_drive_io(
    write_through: bool,
    cache_resident: bool,
    mut seed: u64,
    bytes_per_pass: usize,
    total_bytes: usize,
    handle: BenchRunHandle,
) -> Option<CDriveBenchResult> {
    if bytes_per_pass == 0 || total_bytes == 0 {
        println!("[disk-bench] bytes per pass and total bytes must be nonzero");
        return None;
    }
    let mode = if write_through {
        "write-through"
    } else if cache_resident {
        "cached"
    } else {
        "buffered"
    };
    let file_name = if cache_resident {
        "io_cache.bin"
    } else if write_through {
        "io_through.bin"
    } else {
        DISK_BENCH_FILE
    };
    let passes = total_bytes.div_ceil(bytes_per_pass);
    println!(
        "\n[disk-bench] path={}/{} mode={} total_per_pass={} MiB passes={} total_bytes={}",
        DISK_BENCH_DIR,
        file_name,
        mode,
        bytes_per_pass / 1024 / 1024,
        passes,
        total_bytes
    );
    let setup_timer = Stopwatch::start();
    let mut dir_path = Path::from_string(DISK_BENCH_DIR).ok()?;
    println!("[disk-bench] setup: creating/opening directory");
    let dir_timer = Stopwatch::start();
    if let Err(e) = File::make_dir(&dir_path).await {
        println!(
            "[disk-bench] failed to create bench dir {}: {:?}",
            DISK_BENCH_DIR, e
        );
        return None;
    }
    let dir_ns = dir_timer.elapsed_nanos();
    println!(
        "[disk-bench] setup: directory ready in {:.3} ms",
        dir_ns as f64 / 1_000_000.0
    );

    dir_path.push(file_name).ok()?;

    println!("[disk-bench] setup: opening/creating file");
    let open_timer = Stopwatch::start();
    let (file, info) = match File::open_with_info(
        &dir_path,
        if write_through {
            &[
                OpenFlags::Create,
                OpenFlags::ReadWrite,
                OpenFlags::WriteThrough,
            ][..]
        } else {
            &[OpenFlags::Create, OpenFlags::ReadWrite][..]
        },
    )
    .await
    {
        Ok(f) => f,
        Err(e) => {
            println!(
                "[disk-bench] failed to open {} for read/write: {:?}",
                file_name, e
            );
            return None;
        }
    };
    let open_ns = open_timer.elapsed_nanos();
    println!(
        "[disk-bench] setup: file open/create took {:.3} ms, size={} bytes",
        open_ns as f64 / 1_000_000.0,
        info.size
    );

    let bench_len = bytes_per_pass as u64;
    let initialize = info.size != bench_len;
    if initialize {
        println!(
            "[disk-bench] setup: resizing file from {} to {} bytes",
            info.size, bench_len
        );
        let resize_timer = Stopwatch::start();
        if let Err(e) = file.set_len(bench_len).await {
            println!(
                "[disk-bench] failed to size benchmark file to {} bytes: {:?}",
                bench_len, e
            );
            let _ = file.close().await;
            return None;
        }
        let resize_ns = resize_timer.elapsed_nanos();
        println!(
            "[disk-bench] setup: set_len took {:.3} ms; flushing file sizing",
            resize_ns as f64 / 1_000_000.0
        );

        let flush_timer = Stopwatch::start();
        if let Err(e) = file.flush().await {
            println!(
                "[disk-bench] failed to flush benchmark file sizing: {:?}",
                e
            );
            let _ = file.close().await;
            return None;
        }
        let flush_ns = flush_timer.elapsed_nanos();
        println!(
            "[disk-bench] setup: sizing flush took {:.3} ms",
            flush_ns as f64 / 1_000_000.0
        );
    } else {
        println!(
            "[disk-bench] setup: file size unchanged; skipping sizing and data initialization"
        );
    }

    println!("[disk-bench] setup: preparing I/O backing and data pattern");
    let backing_timer = Stopwatch::start();
    let max_size = DISK_BENCH_SIZES
        .iter()
        .map(|entry| entry.0)
        .max()
        .unwrap_or(4096);
    let mut buf = vec![0u8; max_size];

    fill_disk_bench_pattern(&mut buf);
    let io_backing = match IoBufferBacking::new(
        IoBufferBackingDesc::SliceMut(&mut buf),
        IoBufferBackingConfig::worst_case_for_len(max_size),
    ) {
        Ok(backing) => backing,
        Err(e) => {
            println!("[disk-bench] failed to create I/O backing: {:?}", e);
            let _ = file.close().await;
            return None;
        }
    };
    let backing_ns = backing_timer.elapsed_nanos();
    println!(
        "[disk-bench] setup: I/O backing and data pattern took {:.3} ms",
        backing_ns as f64 / 1_000_000.0
    );

    if initialize {
        println!(
            "[disk-bench] setup: writing {} bytes of initial data",
            bench_len
        );
        let initialize_timer = Stopwatch::start();
        let mut offset = 0;
        while offset < bench_len {
            let len = min(max_size, (bench_len - offset) as usize);
            let buffer = match io_backing.create_to_device(0, len) {
                Ok(buffer) => buffer,
                Err(e) => {
                    println!("[disk-bench] initialization lease failed: {:?}", e);
                    let _ = file.close().await;
                    return None;
                }
            };
            let result = file.write_iobuffer_at(offset, buffer).await;
            if !matches!(result, Ok(written) if written == len) {
                println!("[disk-bench] initialization write failed: {:?}", result);
                let _ = file.close().await;
                return None;
            }
            offset += len as u64;
        }
        let initialize_ns = initialize_timer.elapsed_nanos();
        println!(
            "[disk-bench] setup: initial data writes took {:.3} ms ({:.2} MiB/s); flushing data",
            initialize_ns as f64 / 1_000_000.0,
            mib_per_sec(bench_len, initialize_ns as u128)
        );
        let flush_timer = Stopwatch::start();
        if let Err(e) = file.flush().await {
            println!("[disk-bench] initialization flush failed: {:?}", e);
            let _ = file.close().await;
            return None;
        }
        let flush_ns = flush_timer.elapsed_nanos();
        println!(
            "[disk-bench] setup: initial data flush took {:.3} ms",
            flush_ns as f64 / 1_000_000.0
        );
    }

    let setup_ns = setup_timer.elapsed_nanos();
    println!(
        "[disk-bench] setup complete in {:.3} ms; starting {} I/O buffer creations",
        setup_ns as f64 / 1_000_000.0,
        DISK_BENCH_IOBUFFER_CREATE_OPS
    );

    let create_timer = Stopwatch::start();
    for _ in 0..DISK_BENCH_IOBUFFER_CREATE_OPS {
        let io_buffer = io_backing.create_bidirectional(0, max_size);

        let io_buffer = match io_buffer {
            Ok(buffer) => buffer,
            Err(e) => {
                println!("[disk-bench] I/O buffer creation benchmark failed: {:?}", e);
                let _ = file.close().await;
                return None;
            }
        };
        black_box(&io_buffer);
        drop(io_buffer);
    }
    let create_ns = create_timer.elapsed_nanos() as u128;

    let create_ops_per_sec = if create_ns == 0 {
        0.0
    } else {
        DISK_BENCH_IOBUFFER_CREATE_OPS as f64 * 1_000_000_000.0 / create_ns as f64
    };
    let create_avg_ns = create_ns as f64 / DISK_BENCH_IOBUFFER_CREATE_OPS as f64;
    println!(
        "[disk-bench] iobuffer creation: {:.2} buffers/s, {:.2} ns/buffer ({} buffers, {:.3} ms total)",
        create_ops_per_sec,
        create_avg_ns,
        DISK_BENCH_IOBUFFER_CREATE_OPS,
        create_ns as f64 / 1_000_000.0
    );

    println!(
        "{:>10} {:>12} {:>12} {:>12} {:>12} {:>12} {:>12}",
        "size", "wr MiB/s", "wr ops/s", "wr ns/op", "rd MiB/s", "rd ops/s", "rd ns/op",
    );

    let mut sizes = Vec::new();
    let mut write_ns_per_op = Vec::new();
    let mut read_ns_per_op = Vec::new();
    let mut results = Vec::with_capacity(DISK_BENCH_SIZES.len());

    let mut block_sizes = DISK_BENCH_SIZES.to_vec();
    for index in (1..block_sizes.len()).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        block_sizes.swap(index, seed as usize % (index + 1));
    }
    let capture = capture_enabled(handle).then_some(handle);
    for &(size, write_label, flush_label, read_label) in &block_sizes {
        let mut write_bytes = 0u64;
        let mut write_ops = 0u64;
        let mut write_ns = 0u128;
        let mut flush_ns = 0u128;

        let mut read_bytes = 0u64;
        let mut read_ops = 0u64;
        let mut read_ns = 0u128;
        let mut write_samples = Vec::with_capacity(passes);
        let mut read_samples = Vec::with_capacity(passes);

        if let Err(e) = file.flush().await {
            println!("[disk-bench] pre-write flush failed: {:?}", e);
            let _ = file.close().await;
            return None;
        }
        if !write_through {
            let mut offset = 0u64;
            let mut ops = 0u64;

            while offset < bench_len {
                let remaining = (bench_len - offset) as usize;
                let len = min(if cache_resident { 64 * 1024 } else { size }, remaining);
                let tag = (ops ^ offset ^ 0xfeed_beef).to_le_bytes();
                let tag_len = min(tag.len(), len);

                let mut edit = match io_backing.create_bidirectional(0, len) {
                    Ok(buffer) => buffer,
                    Err(e) => {
                        println!("[disk-bench] warm buffer lease failed: {:?}", e);
                        let _ = file.close().await;
                        return None;
                    }
                };
                edit.try_as_mut_slice()
                    .expect("benchmark backing is contiguous")[..tag_len]
                    .copy_from_slice(&tag[..tag_len]);
                drop(edit);

                let io_buffer = match io_backing.create_to_device(0, len) {
                    Ok(buffer) => buffer,
                    Err(e) => {
                        println!("[disk-bench] warm write lease failed: {:?}", e);
                        let _ = file.close().await;
                        return None;
                    }
                };

                let result = file.write_iobuffer_at(offset, io_buffer).await;
                if !matches!(result, Ok(written) if written == len) {
                    println!(
                        "[disk-bench] warm write failed size={} offset={}: {:?}",
                        size, offset, result
                    );
                    let _ = file.close().await;
                    return None;
                }

                offset += len as u64;
                ops += 1;
            }
        }

        for pass in 0..passes {
            let pass_len = (total_bytes - pass * bytes_per_pass).min(bytes_per_pass) as u64;
            let region = capture.map(|handle| bench_region(handle, write_label, pass));
            let write_timer = Stopwatch::start();
            let mut offset = 0u64;
            let mut ops = 0u64;

            while offset < pass_len {
                let remaining = (pass_len - offset) as usize;
                let len = min(size, remaining);
                let tag = (ops ^ offset ^ ((pass as u64 + 1) << 32)).to_le_bytes();
                let tag_len = min(tag.len(), len);

                let mut edit = match io_backing.create_bidirectional(0, len) {
                    Ok(buffer) => buffer,
                    Err(e) => {
                        println!("[disk-bench] write buffer lease failed: {:?}", e);
                        let _ = file.close().await;
                        return None;
                    }
                };
                edit.try_as_mut_slice()
                    .expect("benchmark backing is contiguous")[..tag_len]
                    .copy_from_slice(&tag[..tag_len]);
                drop(edit);

                let io_buffer = match io_backing.create_to_device(0, len) {
                    Ok(buffer) => buffer,
                    Err(e) => {
                        println!("[disk-bench] write lease failed: {:?}", e);
                        let _ = file.close().await;
                        return None;
                    }
                };

                let result = {
                    let _span = capture.map(|_| bench_span_guard("File::write_iobuffer_at"));
                    file.write_iobuffer_at(offset, io_buffer).await
                };
                if !matches!(result, Ok(written) if written == len) {
                    println!(
                        "[disk-bench] write failed size={} offset={}: {:?}",
                        size, offset, result
                    );
                    let _ = file.close().await;
                    return None;
                }

                offset += len as u64;
                ops += 1;
            }

            let pass_write_ns = write_timer.elapsed_nanos() as u128;
            drop(region);
            write_ns += pass_write_ns;
            write_bytes += offset;
            write_ops += ops;
            write_samples.push((pass_write_ns / ops.max(1) as u128) as u64);

            let region = capture.map(|handle| bench_region(handle, flush_label, pass));
            let flush_timer = Stopwatch::start();
            let result = {
                let _span = capture.map(|_| bench_span_guard("File::flush"));
                file.flush().await
            };
            if let Err(e) = result {
                println!(
                    "[disk-bench] post-write flush failed size={}: {:?}",
                    size, e
                );
                let _ = file.close().await;
                return None;
            }
            flush_ns += flush_timer.elapsed_nanos() as u128;
            drop(region);

            let region = capture.map(|handle| bench_region(handle, read_label, pass));
            let read_timer = Stopwatch::start();
            let mut offset = 0u64;
            let mut ops = 0u64;
            let mut checksum = 0u64;
            let mut valid = true;

            while offset < pass_len {
                let remaining = (pass_len - offset) as usize;
                let len = min(size, remaining);

                let io_buffer = match io_backing.create_from_device(0, len) {
                    Ok(buffer) => buffer,
                    Err(e) => {
                        println!("[disk-bench] read lease failed: {:?}", e);
                        let _ = file.close().await;
                        return None;
                    }
                };

                let result = {
                    let _span = capture.map(|_| bench_span_guard("File::read_iobuffer_at"));
                    file.read_iobuffer_at(offset, io_buffer).await
                };
                if !matches!(result, Ok(read) if read == len) {
                    println!(
                        "[disk-bench] read failed size={} offset={}: {:?}",
                        size, offset, result
                    );
                    let _ = file.close().await;
                    return None;
                }

                let inspect = io_backing
                    .create_to_device(0, len)
                    .expect("completed read released its benchmark lease");
                let bytes = inspect
                    .try_as_slice()
                    .expect("benchmark backing is contiguous");
                let expected = (ops ^ offset ^ ((pass as u64 + 1) << 32)).to_le_bytes();
                let tag_len = expected.len().min(len);
                valid &= bytes[..tag_len] == expected[..tag_len];
                checksum ^= bytes[0] as u64;
                drop(inspect);
                offset += len as u64;
                ops += 1;
            }

            black_box(checksum);

            let pass_read_ns = read_timer.elapsed_nanos() as u128;
            drop(region);
            if !valid {
                println!("[disk-bench] read data mismatch size={}", size);
                let _ = file.close().await;
                return None;
            }
            read_ns += pass_read_ns;
            read_bytes += offset;
            read_ops += ops;
            read_samples.push((pass_read_ns / ops.max(1) as u128) as u64);
        }

        let wr_ns_op = if write_ops == 0 {
            0
        } else {
            write_ns / write_ops as u128
        };

        let rd_ns_op = if read_ops == 0 {
            0
        } else {
            read_ns / read_ops as u128
        };

        let wr_ops_s = if write_ns == 0 {
            0.0
        } else {
            write_ops as f64 * 1_000_000_000.0 / write_ns as f64
        };

        let rd_ops_s = if read_ns == 0 {
            0.0
        } else {
            read_ops as f64 * 1_000_000_000.0 / read_ns as f64
        };

        println!(
            "{:>8}K {:>12.2} {:>12.2} {:>12} {:>12.2} {:>12.2} {:>12}",
            size / 1024,
            mib_per_sec(write_bytes, write_ns),
            wr_ops_s,
            wr_ns_op,
            mib_per_sec(read_bytes, read_ns),
            rd_ops_s,
            rd_ns_op,
        );

        sizes.push(size as u64);
        write_ns_per_op.push(wr_ns_op);
        read_ns_per_op.push(rd_ns_op);
        results.push(CDriveSizeResult {
            size_bytes: size,
            write_ns_per_op: write_samples,
            read_ns_per_op: read_samples,
        });
        println!(
            "[disk-bench-sample] mode={} size={} file_bytes={} passes={} write_bytes={} write_ns={} read_bytes={} read_ns={} flush_ns={}",
            mode,
            size,
            bytes_per_pass,
            passes,
            write_bytes,
            write_ns,
            read_bytes,
            read_ns,
            flush_ns,
        );
    }

    if let Some((intercept, slope)) = lin_regress_overhead(&sizes, &write_ns_per_op) {
        println!(
            "[disk-bench] write fit: ns/op ~= {:.2} + {:.6} * bytes",
            intercept, slope
        );
    }

    if let Some((intercept, slope)) = lin_regress_overhead(&sizes, &read_ns_per_op) {
        println!(
            "[disk-bench] read  fit: ns/op ~= {:.2} + {:.6} * bytes",
            intercept, slope
        );
    }

    let _ = file.close().await;
    Some(CDriveBenchResult { sizes: results })
}
