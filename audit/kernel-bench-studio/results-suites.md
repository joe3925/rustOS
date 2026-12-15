# Kernel build and suite verification

[Verification checklist](08-verification-plan.md) · [Suite design](04a-suite-regions.md) · [Host checks](results-xtask.md) · [Other x86-64 suites](results-x86.md) · [ARM64](results-arm.md)

## K01 · x86-64 builds without capture

Both debug builds returned 0. Each produced the kernel, SDK, driver packages, stub, boot image and artifact manifest. I inspected the binaries without booting these two images.

```powershell
cargo xtask build --platform x86_64-uefi --offline
cargo xtask build --platform x86_64-uefi --offline --kernel-feature kernel-correctness
```

I repeated both builds with `target/debug/xtask.exe` after the feature gate changes. Local logs and binary copies are in `target/kbs-suites-k01/`. The kernel binary produced 226 warnings in `ordinary-gated.log` and 234 in `correctness-gated.log`. The logs include unexpected `irq_check` configuration, unused items, unnecessary `unsafe` blocks, FFI type warnings and a future compatibility warning for nightly `core`.

The first ordinary build still checked a sample pointer on entry to `bench_kernel_submit_rip_sample`. The feature gates now exclude `capture.rs` and `c_drive.rs` from both builds. The static handlers keep the driver ABI. In both rebuilt kernels, `llvm-objdump` showed the following instructions.

| Kernel entry | x86-64 instructions |
| --- | --- |
| `bench_kernel_region_begin`, `bench_kernel_region_end`, `bench_kernel_span_begin` | `xorl %eax, %eax` then `retq` |
| `bench_kernel_span_end`, `bench_kernel_submit_rip_sample` | `retq` |

Neither binary contained the capture marker strings `rustos.bench-disk.v1`, `opt/rustos/bench-pack`, `benchpack_version`, `capture_status`, `trace.bin` or `trace.json`. Only the correctness image contained `RUSTOS_CORRECTNESS`. All benchmark controls contained all six capture strings.

I compared each `kernel.def` name with the `__imp_` entries from `llvm-nm --defined-only` on `kernel.lib`. I compared all driver imports from `llvm-readobj --coff-imports` with the same definitions. The name comparison was case sensitive.

| Image | Driver DLLs | SDK names | Matching import entries | Distinct driver imports | Missing names |
| --- | ---: | ---: | ---: | ---: | ---: |
| x86-64 ordinary debug | 12 | 102 | 102 | 56 | 0 |
| x86-64 correctness debug | 12 | 102 | 102 | 56 | 0 |
| x86-64 benchmark release, `kbs-first-1215` | 12 | 102 | 102 | 56 | 0 |
| x86-64 benchmark release, `kbs-final-build` | 12 | 102 | 102 | 56 | 0 |
| AArch64 benchmark debug, `kbs-arm-1215` | 10 | 102 | 102 | 56 | 0 |

The SDK retained 15 `bench_kernel_*` names. The published drivers used only the span begin and end calls from this group. These checks cover the import library and the inactive entry points. They do not exercise the runtime driver loader.

## Critical paths in the built-in suites

The suite selects each interval. The runner checks the active handle and case. It assigns a unique ordinal. The marker guard closes on drop. The suite keeps its original stopwatch for reported metrics. For example, `executor_queue_stress` in `kernel/src/benchmarking/suites.rs` uses the following sequence inside the measured loop.

```rust
let region = bench_region(handle, "batch", trial);
let timer = Stopwatch::start();
let checksum = run_task_batch(task_count, queue_value).await.checksum;
let elapsed = timer.elapsed_nanos();
drop(region);
black_box(checksum);
```

The guard stays live across the await. The stopwatch excludes the marker calls. The region contains all admitted activity across CPUs, including concurrent tasks. A region alone cannot identify the owner of every sample.

The following counts are the expected regions for a successful four-CPU invocation. Paths start at `kernel/src/benchmarking/`. The two wake suites require x86-64. The other ten suites are registered on both architectures.

| Suite and file | Regions | Start and end |
| --- | ---: | --- |
| `executor.runtime` · `suites.rs` | 15 | One `batch` per trial 0–14. Skip the warmup and its CPU counts. Close after the timer read. |
| `executor.spawn` · `spawn.rs` | 60 | Four submission modes, trials 1–15. End `submit` before waits, joins and completion checks. |
| `executor.spawn-latency` · `spawn.rs` | 15 | Each `spawn-to-run` batch includes 256 sequential spawns and awaits. Exclude calibration, trial 0 and sorting. |
| `io.iobuffer` · `suites.rs` | 135 | Six lease sizes plus split, scratch and virtual loops, each with trials 0–14. Read elapsed time before converting the metric name to a string. |
| `io.c-drive` · `c_drive.rs` | 384 | Write, flush and read have separate intervals for each of eight block sizes. Trial is the zero-based pass. Buffered has one pass, cached has ten and read-write has five. |
| `io.multi-file` · `multi_file.rs` | 1 | Open `mixed-load` after readiness. Close after the two timed barriers and elapsed read, before cleanup and joins. |
| `heap.mimalloc` · `heap.rs` | 2 | One `allocate-free` region per size distribution. The last worker at the first measured barrier opens it outside the waiters lock. The last worker to finish seven rounds closes it before its result send. Exclude physical heap statistics. |
| `scheduler.dispatch` · `scheduler/dispatch.rs` | 100 | Twenty cases, trials 1–5. Open after readiness. Include worker release, completion, wall and tick reads. Close before retirement. |
| `scheduler.handoff` · `scheduler/handoff.rs` | 55 | Six round-trip and two request cases skip 32 exchanges, then mark 256 exchanges. Three contention cases cover producer release through completion. Each case has trials 1–5. A single CPU skips two remote cases. |
| `scheduler.lifecycle` · `scheduler/lifecycle.rs` | 35 | Four serial or batch cases cover creation through retirement. Three fanout cases start with all tasks blocked and end on receipt of the results. Each case has trials 1–5. |
| `scheduler.wake` · `scheduler_wake.rs` | 1,792 | Seven modes, each with 32 warmups and trials 0–255. Mark each wake after any waiter is ready through the completion and order checks. |
| `irq.wake` · `irq_wake.rs` | 1,056 | Skip 128 warmup requests in each case. Mark 1,024 single requests and 32 bursts of 32. Start after waiter registration. Close after joins and IRQ completion. |

`RUSTOS_BENCH_C_DRIVE_CASE=write-through` selects the existing `read-write` case. This gives 120 regions. Capture adds spans around each measured `File::write_iobuffer_at`, `File::flush` and `File::read_iobuffer_at` await. For five 10 MiB passes at each size, the expected direct calls are 57,175 writes, 40 flushes and 57,175 reads. These counts exclude internal driver spans. Setup, warmup and validation outside each file call do not contribute to that call's span. The workload checks capture once before the size loop.

## K06 · x86-64 scheduler and IRQ runs

Each directory `target/bench/kbs-sched-<suite>/` holds the report and pack for one four-CPU release boot. All five reports had `complete=true` and `status=passed`. The boot image SHA-256 was `b77829906ce20ba758472b98544406258b4d1b673b9843b14a3879ad18561ab6`.

I independently decoded the region commits and protobuf samples. I checked the boot digest, output ID, suite, CPU count, case order, trial sequence, ordinal, time bounds and the `trace_ready` region count against the report and the suite loops. Every sample timestamp was within its region. The calibration case `clock` occurred in the three scheduler reports that use it. No pack contained a calibration region.

All 22,066 host events matched the guest reports. The 190,658 memory rows contained each region's start time, all sample times in order and the end time. These checks cover x86-64. I did not run the three portable scheduler suites on ARM64.

| Suite | Cases | Regions | Samples kept | Samples dropped | Regions with zero samples | Regions with loss |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `scheduler.dispatch` | 20 | 100 | 147,172 | 51,741 | 23 | 28 |
| `scheduler.handoff` | 11 | 55 | 7,222 | 0 | 4 | 0 |
| `scheduler.lifecycle` | 7 | 35 | 4,760 | 0 | 5 | 0 |
| `scheduler.wake` | 7 | 1,792 | 25,174 | 0 | 447 | 0 |
| `irq.wake` | 2 | 1,056 | 254 | 0 | 878 | 0 |

All five packs reported zero dropped and unmatched spans. The short wake regions can finish between sample ticks. Their commits retain time bounds even when no sample arrives. Use the per-region `samples_dropped` values to distinguish these intervals from full buffers. The corresponding `metrics_dropped` counts refer to missing memory observations for the same lost samples.

### Dispatch buffer limit

The first dispatch capture kept exactly 36,793 samples per CPU. Loss started at ordinal 73, `preempt.spread` trial 3. From ordinal 78 through 100, every region lost every sample. The last four cases had no retained samples. The guest completed the workload, but this pack underrepresents the later cases.

The original `prepare_trace` gave samples one third of the per-CPU buffer budget. The updated allocation gives scheduler and IRQ suites seven eighths. The sample and span buffers now have separate locks. The total budget stays at the smaller of one sixth of usable memory and 256 MiB, before fixed metadata. Larger workloads can still exceed that limit.

### Dispatch repeat after the buffer change

The second four-CPU release capture is in `target/bench/kbs-final-build/`. The boot image SHA-256 is `97378ce28412a373078b3aaf436cd3eab96b849b6ca74d8aac65b37d1e5bc4e6`. The report and pack use `run-18f1631a2ad13984-14848-4-1`.

All 20 cases retained trials 1–5. Each region held 1,644 to 2,004 samples. The 100 regions contained 199,137 samples and 199,337 memory rows. No sample, metric or span loss was recorded. All 13,094 host events matched the guest report. The final four cases retained 9,996, 10,001, 9,560 and 9,993 samples in order. This verifies the four-CPU case.

At the 256 MiB ceiling, the current x86-64 layout reserves approximately 96,582 samples per CPU for four CPUs and 47,930 per CPU for eight. The repeat used 49,766 to 49,803 samples per CPU. An eight-CPU run at the same rate could still lose the last trials. This is a capacity estimate. No eight-CPU run was made here. For longer captures, consider a preallocated frame buffer with an offset and length for each sample. The repeat averaged 2.8 frames and reached 11. Each `Sample` currently reserves 64 frame slots.
