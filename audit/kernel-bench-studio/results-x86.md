# K06 · Five x86-64 capture suites

[Region definitions](04a-suite-regions.md) · [Verification checklist](08-verification-plan.md) · [Executor runtime](results-xtask.md)

All five suites passed on 15 December 2026. The `io.multi-file` capture lost some trace data. The other four captures reported no loss.

I ran one release boot per suite in sequence on Windows with QEMU WHPX, 4 virtual CPUs and 2048 MiB of memory. Other verification jobs ran on this host at the same time. Use these results to check correctness only. The boot image SHA-256 was `b77829906ce20ba758472b98544406258b4d1b673b9843b14a3879ad18561ab6`.

## Region and row counts

| Suite | Measurements | Regions | Regions without samples | CPU samples | Memory rows | Spans |
|---|---:|---:|---:|---:|---:|---:|
| `executor.spawn` | 64 | 60 | 40 | 26 | 146 | 0 |
| `executor.spawn-latency` | 61 | 15 | 12 | 4 | 34 | 0 |
| `io.iobuffer` | 135 | 135 | 12 | 1,261 | 1,531 | 0 |
| `io.multi-file` | 12 | 1 | 0 | 73,588 | 73,590 | 2,277,937 |
| `heap.mimalloc` | 46 | 2 | 0 | 17,034 | 17,038 | 0 |

An independent decoder compared each host report with its guest report. All 369 events matched. Each report had `complete=true`. The five `trace_ready` events declared 213 regions in total. All 213 commits had the expected output ID, suite, ordinal, CPU count, status and data record count. Their intervals were in time order, without overlap.

All sample timestamps and memory timestamps were inside their regions. Each span started and ended inside its region. Each region had memory rows at both endpoints. The other memory timestamps matched the CPU sample timestamps in order. This includes the 64 short regions with only two memory rows. The sample count for these regions was zero.

| Suite | Observed case and trial boundaries |
|---|---|
| `executor.spawn` | `spawn_join_owned`, `spawn_detached`, `spawn_blocking` and `spawn_blocking_many` each had 15 `submit` regions for trials 1 through 15. The four timer calibrations had no regions. |
| `executor.spawn-latency` | `spawn_owned_to_run` had 15 `spawn-to-run` regions for trials 1 through 15. The timer calibration had no region. |
| `io.iobuffer` | Each of six `create_drop` sizes and the `split`, `scratch` and `virtual` operations had trials 0 through 14. |
| `io.multi-file` | One `mixed-load` region covered trial 0. The serial log reported four workers, eight files, 71,516 operations and 10,003,602,714 ns of timed work. |
| `heap.mimalloc` | `fixed-64` and `mixed-16-4096` each had one `allocate-free` region with trial ID 0. There was no separate region for physical heap measurements. |

## Partial I/O capture

This boot image predates the change to separate locks for span and sample buffers. The `io.multi-file` region started at 6,018,559,833 ns and ended at 16,022,163,552 ns. Each CPU retained 18,397 samples. The final sample occurred at 15,418,823,204 ns. The memory endpoint remained present for the final 603,340,348 ns without CPU samples.

| CPU | Ring full | Ring lock busy | Dropped samples |
|---:|---:|---:|---:|
| 0 | 1,182 | 170 | 1,352 |
| 1 | 1,185 | 187 | 1,372 |
| 2 | 1,267 | 123 | 1,390 |
| 3 | 1,230 | 161 | 1,391 |
| Total | 4,864 | 641 | 5,505 |

The sample chunks repeated the same counter snapshot. I counted it once and compared it with the region commit. The commit recorded 5,505 dropped samples, 5,505 dropped memory metrics, 212 dropped spans, 487 unmatched spans, zero overwritten samples and `sampling_truncated=true`. A successful workload can therefore have incomplete telemetry. Use this pack to check how Studio shows the loss.

## Local evidence

In each output directory, `results.json` holds the host report and `4cpu-repetition-1.files/results.json` holds the guest report. The pack is at `packs/<output ID>.benchpack`.

| Suite | Output ID | Pack bytes | Pack SHA-256 |
|---|---|---:|---|
| `executor.spawn` | `run-18f162a574317294-6804-4-1` | 439,834 | `965e861b4daf13864acc49cc572b96ce54d3aa218737951dc29300803540e25b` |
| `executor.spawn-latency` | `run-18f162a95c355904-18028-4-1` | 109,208 | `c9be539c2026ba6f2d8b6da98dcafc3e80e010cbed3f52eaee5325672b331d53` |
| `io.iobuffer` | `run-18f162acb64f854c-3212-4-1` | 1,209,573 | `cc1149a2adc74a0b298c6b86e7710a31732c55b960e200e2b1529f2c8ef4d947` |
| `io.multi-file` | `run-18f162b1791ded94-35556-4-1` | 94,398,284 | `23e674542cf89cad01c96a0f9541a9af73397a6a9cb9cbe69f32eea8bdc599f7` |
| `heap.mimalloc` | `run-18f162bcec17d250-20404-4-1` | 2,649,603 | `daf92f8ce8aa5bd4120eb9a9f37233ee2c7005a39899894feb88729050bc2912` |

Use a new output directory for each repeat. These commands show the original paths.

```powershell
$env:RUSTOS_QEMU_MEMORY = '2048M'
foreach ($suite in 'executor.spawn','executor.spawn-latency','io.iobuffer','io.multi-file','heap.mimalloc') {
    $out = "target/bench/kbs-K06-$suite/results.json"
    & 'target/kbs-host/debug/xtask.exe' bench --platform x86_64-uefi --launch qemu-x86_64-q35-whpx --release --boot-image target/bench/kbs-first-1215/boot.img --suite $suite --cpus 4 --benchpack --symbols none --max-repetitions 1 --output $out
}
```

## Multi-file reruns and final buffer layout

The first 4-CPU rerun used `kbs-multi-final`. Separate locks let the timer record 79,253 samples without loss. Higher I/O throughput saturated the span buffers. The report retained 5,519,008 spans, dropped 2,078,787 and identified 300 unmatched ends. This run is unsuitable for a full timing distribution.

The [capture implementation](../../kernel/src/benchmarking/capture.rs) now reserves fixed slots before the region. It stores the 9-bit tag index in the low bits of a 64-bit start word and preserves the full nanosecond value up to the checked 55-bit limit. A separate atomic end time lets the task return on another CPU without locking the span writer. The following excerpt shows the storage operations. The actual code also checks the region token, slot index, start time, tag limit and boundary.

```rust
core.slots[spans.count]
    .start_and_tag
    .store((start << TAG_BITS) | tag as u64, Ordering::Release);
spans.count += 1;
```

```rust
let start = span.start();
if start != 0 && now >= start && ACTIVE_REGION.load(Ordering::Acquire) == token {
    let _ = span.end.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed);
}
```

Each slot now uses 16 bytes. The single `io.multi-file` interval can use all reserved slots. It receives three quarters of the event memory for spans. The total capture allocation remains capped at 256 MiB. A multi-region suite keeps part of its remaining capacity available for later regions.

The final 4-CPU WHPX run, [kbs-compact](../../target/bench/kbs-compact/results.json), passed. The 454,080,969-byte linked pack retained 8,327,164 spans, 79,313 samples and 79,315 memory rows. The commit had zero dropped samples, zero dropped metrics, zero dropped spans and zero unmatched spans. The [drive measurements](write-through-io.md) reused this optimized image. A release build with linked or embedded symbols now enables debug information for both the kernel and drivers when the environment has no override.
