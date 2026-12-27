#![no_std]
#![no_main]

use c_drive_bench::{CASES, DIRECTORY, MAX_SIZE, REPORT_PATH, Report};
use core::cmp::min;
use core::fmt::{self, Write};
use core::hint::black_box;
use core::panic::PanicInfo;
use core::slice::{from_raw_parts, from_raw_parts_mut};
use user_api::Error;
use user_api::fs::{File, OpenFlags};
use user_api::io::{BlockingQueue, IoDomain, Operation, Registration, UserBufferAccess};
use user_api::memory::Reservation;
use user_api::process::{ProcessStartup, Startup, exit};
use user_api::system::{monotonic, print};
use user_types::status::{FileStatus, IO_STATUS_FILE_ERROR_BASE};

struct Console;

impl Write for Console {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        print(text).map_err(|_| fmt::Error)
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let _ = writeln!(Console, "[user-io] {info}");
    exit(2)
}

fn bench_c_drive_io(startup: Startup<'_>) -> Result<(), Error> {
    let [index, seed @ ..] = startup.arguments else {
        return Err(Error::InvalidArgument);
    };
    let case = *CASES.get(*index as usize).ok_or(Error::InvalidArgument)?;
    let seed = u64::from_le_bytes(seed.try_into().map_err(|_| Error::InvalidArgument)?);
    let write_through = case.flags.contains(OpenFlags::WriteThrough);
    let cache_resident = case.name == "cached";
    let bytes_per_pass = case.file_bytes;
    let total_bytes = bytes_per_pass * case.passes;
    let passes = total_bytes.div_ceil(bytes_per_pass);
    let domain = IoDomain::new(0)?;
    let mut queue = BlockingQueue::new(&domain)?;
    match queue.execute(Operation::create_dir(DIRECTORY)?) {
        Err(Error::Io { status, .. })
            if status == IO_STATUS_FILE_ERROR_BASE | FileStatus::AlreadyExists as u64 => {}
        result => {
            result?;
        }
    }

    let file = File::open(&mut queue, case.path, case.flags)?;
    let bench_len = bytes_per_pass as u64;
    let initialize = file.metadata(&mut queue)?.size != bench_len;
    if initialize {
        queue.execute(Operation::set_len(file.handle(), bench_len))?;
        queue.execute(Operation::flush(file.handle()))?;
    }

    let memory = Reservation::reserve(MAX_SIZE, MAX_SIZE)?;
    let ptr = memory.as_ptr();
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for b in unsafe { from_raw_parts_mut(ptr, MAX_SIZE) } {
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x = x.wrapping_mul(0x2545_f491_4f6c_dd1d);
        *b = (x >> 56) as u8;
    }
    let io_backing = unsafe { Registration::new(ptr, MAX_SIZE, UserBufferAccess::ReadWrite)? };

    if initialize {
        let mut offset = 0;
        while offset < bench_len {
            let len = min(MAX_SIZE, (bench_len - offset) as usize);
            let op = Operation::write(file.handle(), &io_backing, 0..len, Some(offset))?;
            if queue.execute(op)?.result != len as u64 {
                return Err(Error::InvalidData);
            }
            offset += len as u64;
        }
        queue.execute(Operation::flush(file.handle()))?;
    }

    let mut report = Report {
        workload: case.workload(seed),
        ..Report::default()
    };
    let block_sizes = report.workload.ordered_sizes();
    for (sample, size) in report.sizes.iter_mut().zip(block_sizes) {
        sample.size = size as u64;
        queue.execute(Operation::flush(file.handle()))?;
        if !write_through {
            let mut offset = 0u64;
            let mut ops = 0u64;
            while offset < bench_len {
                let remaining = (bench_len - offset) as usize;
                let len = min(if cache_resident { 64 * 1024 } else { size }, remaining);
                let tag = (ops ^ offset ^ 0xfeed_beef).to_le_bytes();
                let tag_len = min(tag.len(), len);
                unsafe { from_raw_parts_mut(ptr, tag_len) }.copy_from_slice(&tag[..tag_len]);

                let op = Operation::write(file.handle(), &io_backing, 0..len, Some(offset))?;
                if queue.execute(op)?.result != len as u64 {
                    return Err(Error::InvalidData);
                }
                offset += len as u64;
                ops += 1;
            }
        }

        for pass in 0..passes {
            let pass_len = (total_bytes - pass * bytes_per_pass).min(bytes_per_pass) as u64;
            let write_timer = monotonic()?;
            let mut offset = 0u64;
            let mut ops = 0u64;

            while offset < pass_len {
                let remaining = (pass_len - offset) as usize;
                let len = min(size, remaining);
                let tag = (ops ^ offset ^ ((pass as u64 + 1) << 32)).to_le_bytes();
                let tag_len = min(tag.len(), len);
                unsafe { from_raw_parts_mut(ptr, tag_len) }.copy_from_slice(&tag[..tag_len]);

                let op = Operation::write(file.handle(), &io_backing, 0..len, Some(offset))?;
                if queue.execute(op)?.result != len as u64 {
                    let _ = writeln!(Console, "[user-io] short write size={size} offset={offset}");
                    return Err(Error::InvalidData);
                }
                offset += len as u64;
                ops += 1;
            }

            sample.write_ns[pass] = (monotonic()? - write_timer).as_nanos() as u64;
            sample.write_bytes += offset;
            sample.write_blocks += ops;

            let flush_timer = monotonic()?;
            queue.execute(Operation::flush(file.handle()))?;
            sample.flush_ns += (monotonic()? - flush_timer).as_nanos() as u64;

            let read_timer = monotonic()?;
            let mut offset = 0u64;
            let mut ops = 0u64;
            let mut checksum = 0u64;
            let mut valid = true;

            while offset < pass_len {
                let remaining = (pass_len - offset) as usize;
                let len = min(size, remaining);
                let op = Operation::read(file.handle(), &io_backing, 0..len, Some(offset))?;
                if queue.execute(op)?.result != len as u64 {
                    let _ = writeln!(Console, "[user-io] short read size={size} offset={offset}");
                    return Err(Error::InvalidData);
                }

                let bytes = unsafe { from_raw_parts(ptr, len) };
                let expected = (ops ^ offset ^ ((pass as u64 + 1) << 32)).to_le_bytes();
                let tag_len = expected.len().min(len);
                valid &= bytes[..tag_len] == expected[..tag_len];
                checksum ^= bytes[0] as u64;
                offset += len as u64;
                ops += 1;
            }

            black_box(checksum);
            sample.read_ns[pass] = (monotonic()? - read_timer).as_nanos() as u64;
            if !valid {
                let _ = writeln!(
                    Console,
                    "[user-io] read data mismatch size={size} pass={pass}"
                );
                return Err(Error::InvalidData);
            }
            sample.read_bytes += offset;
            sample.read_blocks += ops;
        }
    }
    drop(file);
    drop(io_backing);
    drop(memory);

    let output = File::open(
        &mut queue,
        REPORT_PATH,
        OpenFlags::Create | OpenFlags::WriteOnly,
    )
    .inspect_err(|e| {
        let _ = writeln!(Console, "[user-io] report open failed {e:?}");
    })?;
    let written = output
        .write_at(&mut queue, report.bytes(), 0)
        .inspect_err(|e| {
            let _ = writeln!(Console, "[user-io] report write failed {e:?}");
        })?;
    if written != size_of::<Report>() {
        return Err(Error::InvalidData);
    }
    queue
        .execute(Operation::flush(output.handle()))
        .inspect_err(|e| {
            let _ = writeln!(Console, "[user-io] report flush failed {e:?}");
        })?;
    Ok(())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn c_drive_entry(pointer: *const ProcessStartup) -> ! {
    match unsafe { Startup::from_raw(pointer) }.and_then(bench_c_drive_io) {
        Ok(()) => exit(0),
        Err(error) => {
            let _ = writeln!(Console, "[user-io] {error:?}");
            exit(1)
        }
    }
}
