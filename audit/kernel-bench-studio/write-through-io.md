# Write-through I/O on the C drive

[Verification](results.md) · [Control report](../../target/bench/kbs-write-control/results.json) · [Profiled report](../../target/bench/kbs-write-profile/results.json) · [First pack](../../target/bench/kbs-write-profile/packs/run-18f1638ef2ba32d8-1236-1-1.benchpack) · [Second pack](../../target/bench/kbs-write-profile/packs/run-18f16391ef77bd68-1236-1-2.benchpack) · [Speedscope selection](../../target/bench/kbs-write-profile/write-1k.speedscope.json)

All five boots passed on 15 December 2026. The x86-64 release kernel ran under QEMU WHPX on a Windows host with an Intel Core i9-13900K. The guest had one CPU and 2 GiB of RAM. All boots used the same optimized image with debug information. The control and profile logs show `mode=write-through`. The case name in the report is `read-write`.

**Storage limit.** [The file opens with `OpenFlags::WriteThrough`](../../kernel/src/benchmarking/c_drive.rs#L148). [FAT32 calls `flush_file` after the write](../../drivers/fat32/src/volume.rs#L477). The volume manager waits for the cache flush. [`virtio_pdo_flush_impl`](../../drivers/virtio/src/io.rs#L581) returns `DriverStep::Complete` without issuing `VIRTIO_BLK_T_FLUSH`. The measurements cover the current guest code and virtual device completion. They do not establish persistence after power loss. No driver flush behavior was changed.

## Where the time went

- **1 KiB requests dominated.** They consumed 85.2% to 86.1% of the time in the control write loops. Every size transferred 50 MiB. The smallest size required 51,200 writes per boot. The largest required 25.
- **The file owner flush dominated each write.** In both profile boots, exactly two `volmgr::handler(FlushOwner)` spans were inside each of the 114,350 writes. [`flush_file`](../../drivers/fat32/src/volume.rs#L334) first sends the file owner, flushes the file state under the metadata lock and then sends the metadata owner. The first handler took 27.676 µs at the median and 39.029 µs at p95. The second took 0.665 µs and 0.761 µs. This attribution uses the call order and verified containment. The span tag itself does not include the owner ID.
- **VirtIO occupied most of the write interval.** The VirtIO write handler took 3.097 s across both profiles. That is 82.5% of the 3.755 s inside `File::write_iobuffer_at`. The handler includes its callees and any wait for completion. The write handler, disk handler, owner flush and file call overlap. Do not add their times.
- **Readback used the cache.** Both profiles contain 114,350 file reads. No VirtIO read handler ran inside the measured read regions. The two VirtIO read handlers in the table occurred during writes. The short read times do not measure sustained device read speed.

## Block size and time per write

All times in this table are in microseconds. The control is the median of three per-boot loop means. The range is the smallest and largest of those three means. The profile loop column is the mean of the two per-boot loop means. Both loops include buffer leases and tag updates. The last four columns use individual `File::write_iobuffer_at` spans from both profile boots.

| KiB | Control | Control range | Profile loop | Calls in profiles | File mean | File median | File p95 | File p99 |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 30.97 | 30.44–31.27 | 31.66 | 102,400 | 31.45 | 29.98 | 38.78 | 58.73 |
| 16 | 35.00 | 34.04–35.81 | 36.03 | 6,400 | 35.79 | 33.70 | 47.95 | 68.15 |
| 32 | 39.24 | 37.72–39.87 | 39.43 | 3,200 | 39.18 | 37.17 | 54.45 | 68.93 |
| 64 | 45.65 | 45.40–48.44 | 46.34 | 1,600 | 46.14 | 42.52 | 61.94 | 96.84 |
| 256 | 79.44 | 76.52–90.63 | 85.26 | 400 | 85.01 | 80.78 | 112.83 | 157.30 |
| 512 | 132.03 | 127.77–135.15 | 127.22 | 200 | 126.95 | 124.57 | 158.94 | 210.41 |
| 1024 | 247.87 | 235.76–267.13 | 242.13 | 100 | 241.75 | 224.06 | 304.06 | 384.75 |
| 2048 | 463.69 | 418.89–510.27 | 450.51 | 50 | 450.15 | 431.82 | 557.32 | 649.18 |

## Capture cost and variation

Each boot wrote 400 MiB and read 400 MiB. Each size used a 10 MiB file for five passes. Every pass had one write loop, one explicit post-write flush and one read loop. The workload checked the transferred length and the tag in each read buffer. The setup, warmup and final trace serialization were outside these timers.

| Boot | Write loops, ms | Read loops, ms | Post-write flushes, ms |
|---|---:|---:|---:|
| Control 1 | 1,821.351 | 42.295 | 0.108 |
| Control 2 | 1,858.798 | 41.859 | 0.101 |
| Control 3 | 1,860.427 | 43.335 | 0.112 |
| Profile 1 | 1,876.229 | 52.895 | 0.119 |
| Profile 2 | 1,903.389 | 54.067 | 0.137 |

The profile midpoint was 1.7% above the control median for writes and 26.4% above it for reads. The difference includes run variation, trace overhead and host scheduling. The controls ran first. The small number of boots does not support a confidence interval or a regression claim. For the individual 2 MiB calls there are only 50 observations. The p99 is the maximum.

## Direct function spans

The [measurement loop](../../kernel/src/benchmarking/c_drive.rs#L445) opens a span immediately before the asynchronous file call and closes it on return. The [driver macro](../../libs/kernel_macros/src/lib.rs#L1023) opens each request-handler span when the future runs. The label identifies the module, function, request type and source line of the attribute. These are inclusive elapsed times. A handler can process multiple requests. The counts are handler invocations.

Each start and end uses the guest [cycle counter and calibrated frequency](../../kernel/src/structs/stopwatch.rs#L51). Nanoseconds are the storage unit. The clock conversion does not imply single-nanosecond accuracy. The table uses the arithmetic median, nearest-rank p95 and p99, and the maximum. A short handler such as the VirtIO flush includes the cost of observation. The 2.477 ms maximum file write is an observed outlier. Its cause is unknown.

| Phase | Span | Calls | Sum, ms | Mean, µs | Median, µs | p95, µs | p99, µs | Max, µs |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| write | `File::write_iobuffer_at` | 114,350 | 3754.876 | 32.837 | 30.241 | 42.773 | 76.630 | 2476.711 |
| write | `fat32::volume::write(Fs):620` | 114,350 | 3707.934 | 32.426 | 29.840 | 42.306 | 75.948 | 2476.264 |
| write | `volmgr::handler(FlushOwner):132` | 228,700 | 3505.427 | 15.328 | 21.890 | 33.518 | 52.525 | 2473.970 |
| write | `partmgr::handler(Write):155` | 114,350 | 3182.613 | 27.832 | 25.603 | 36.450 | 66.638 | 2471.051 |
| write | `disk::handler(Write):91` | 114,350 | 3139.064 | 27.451 | 25.232 | 36.017 | 65.980 | 2470.589 |
| write | `virtio::io::handler(Write):38` | 114,350 | 3097.100 | 27.084 | 24.877 | 35.579 | 65.522 | 2470.143 |
| write | `partmgr::handler(Flush):177` | 228,700 | 113.300 | 0.495 | 0.511 | 0.607 | 0.723 | 67.847 |
| read | `File::read_iobuffer_at` | 114,350 | 92.086 | 0.805 | 0.575 | 1.408 | 2.745 | 151.424 |
| read | `fat32::volume::read(Fs):556` | 114,350 | 76.908 | 0.673 | 0.448 | 1.259 | 2.545 | 149.680 |
| write | `volmgr::handler(Write):86` | 114,350 | 57.775 | 0.505 | 0.283 | 1.066 | 2.451 | 147.981 |
| write | `disk::handler(Flush):109` | 228,700 | 53.093 | 0.232 | 0.236 | 0.295 | 0.350 | 67.555 |
| read | `volmgr::handler(Read):60` | 127,070 | 40.712 | 0.320 | 0.164 | 0.763 | 1.762 | 144.910 |
| write | `virtio::io::handler(Flush):48` | 228,700 | 6.340 | 0.028 | 0.027 | 0.031 | 0.036 | 51.351 |
| write | `volmgr::handler(Read):60` | 12,720 | 2.297 | 0.181 | 0.159 | 0.336 | 0.660 | 82.444 |
| flush | `File::flush` | 80 | 0.249 | 3.112 | 2.999 | 4.048 | 5.069 | 5.069 |
| flush | `fat32::volume::flush(Fs):641` | 80 | 0.152 | 1.903 | 1.799 | 2.473 | 2.887 | 2.887 |
| write | `partmgr::handler(Read):132` | 2 | 0.129 | 64.540 | 64.540 | 71.604 | 71.604 | 71.604 |
| write | `disk::handler(Read):72` | 2 | 0.127 | 63.581 | 63.581 | 70.626 | 70.626 | 70.626 |
| write | `virtio::io::handler(Read):28` | 2 | 0.125 | 62.688 | 62.688 | 69.731 | 69.731 | 69.731 |
| flush | `volmgr::handler(FlushOwner):132` | 160 | 0.099 | 0.619 | 0.578 | 0.997 | 1.087 | 1.434 |
| flush | `partmgr::handler(Flush):177` | 160 | 0.060 | 0.377 | 0.344 | 0.590 | 0.672 | 0.987 |
| flush | `disk::handler(Flush):109` | 160 | 0.028 | 0.175 | 0.160 | 0.288 | 0.331 | 0.396 |
| flush | `virtio::io::handler(Flush):48` | 160 | 0.004 | 0.023 | 0.022 | 0.030 | 0.032 | 0.032 |

## CPU sampling

LLVM resolved all 7,547 interrupted instruction pointers in the write regions. The symbol image and PDB digests matched the boot snapshot. Address lookup subtracts the loaded base and adds the preferred image base. The table groups the interrupted instruction by its containing function. The percentages are sample shares. They cannot establish the elapsed time of one invocation.

| Function in the VirtIO driver | Write samples | Share |
|---|---:|---:|
| [`wait_completion_hybrid`](../../drivers/virtio/src/lib.rs#L260) | 3,116 | 41.3% |
| [`submit_block_ops_to_queue`](../../drivers/virtio/src/io.rs#L336) | 1,709 | 22.6% |
| [`drain_queue_completions`](../../drivers/virtio/src/lib.rs#L743) | 1,214 | 16.1% |

The total for these three functions is 80.0%. `wait_completion_hybrid` can poll the completion queue, yield or await a token. The samples show where execution stopped during interrupts. They do not separate host I/O latency from polling cost. The read regions contained 205 samples. The explicit flush regions had none. There were 115 samples with an unknown frame somewhere in the call chain. This does not affect the direct elapsed times or the resolved interrupted instruction. The separate Speedscope export preserves the remaining frames.

## Verification and reproduction

Each embedded pack contains 120 regions and 985,098 spans. The first has 3,848 samples and 4,088 memory rows. The second has 3,904 samples and 4,144 memory rows. Neither reported a dropped sample, lost memory row, dropped span or unmatched span. Every span stayed inside its region. The host and guest event lists matched for all five boots. Each contained 80 measurements. The per-pass averages agreed with the serial nanosecond totals to within one nanosecond per operation after integer division.

The published Studio assembly opened region 76 of the first pack. This is the first 1 KiB write pass. The full selection gave 630 samples, 143,519 spans and 632 memory points. The half-open interval [830210019, 1146262766) ns on CPU 0 retained 629 samples, 143,364 spans and 629 memory points. All leaves resolved. A project reopen restored the same values. The Speedscope JSON has 629 unit weights, 264 shared frames and only valid indices.

The fixture directories and the linked artifacts above are local. Build a new image for a new case. The case is selected at kernel compile time. Use fresh paths for capture. The original build used the same environment and exported its optimized image during the multi-file verification. The following commands build the image while capturing the drive suite and then reuse it for the control.

```powershell
$env:RUSTOS_QEMU_MEMORY = '2048M'
$env:RUSTOS_BENCH_C_DRIVE_CASE = 'write-through'
$run = Join-Path 'target/bench' ([guid]::NewGuid().ToString('N'))
$base = @('--platform','x86_64-uefi','--launch','qemu-x86_64-q35-whpx','--release','--suite','io.c-drive','--cpus','1')
cargo xtask bench @base --benchpack --symbols embedded --max-repetitions 2 --export-boot-image "$run/profile/boot.img" --output "$run/profile/results.json"
cargo xtask bench @base --boot-image "$run/profile/boot.img" --max-repetitions 3 --output "$run/control/results.json"
```

To reproduce the original order with the local boot image, use `--boot-image target/bench/kbs-compact/boot.img` for both commands. Run the control first and omit `--export-boot-image`. The image companion and the adjacent symbols directory must stay together.

| Local artifact | SHA-256 |
|---|---|
| Boot image | `218f605a313e7908d13ca2e8cc0fa6a9037220ae0161057ceeb90ef3f75e7ca4` |
| Control report | `2108f0bce8052ca6b35d9d2d7e06d332ae24e4893b95b96fc323276c56fd1049` |
| Profile report | `bda15fc895161a461f666c3a623366c664a3f07d9a2d204361eb7bcbe4710715` |
| Embedded pack 1 | `f7a659440695f0ffc19aba6d54903829975329d7c8301d2e8582ed35c4f9271c` |
| Embedded pack 2 | `578f74a927e4666ed73961ddfae237c4b803c221ce27b038dfc7552c7391a27f` |
| Filtered profile | `0df0efc4fec0acc841ce6c5caa5e76f8b018587649acf43e021d657e919b905f` |
