# 04a • Suite API audit and critical regions

[Kernel plan](04-kernel-plan.md) · [Verification](08-verification-plan.md)

## A1 · Remove independent capture authority

`libs/kernel_api/src/benchmark.rs:15–53` exposes a free `BenchWindow` constructor. `kernel/src/static_handlers.rs:653–703` allocates handles in `BENCH_WINDOWS` without a suite check. `kernel/src/benchmarking/capture.rs:174–176` sets `BENCH_ENABLED` to true. A CLI check alone cannot enforce a suite-only rule.

- [ ] Retire the public constructor, window registry and direct kernel re-export at `kernel/src/benchmarking.rs:46`. Keep the five old ABI signatures at `libs/kernel_abi/src/exports.rs:180–184` during migration. Return invalid handle 0, false, or an immediately ready false future. An old driver cannot start or publish a capture. Preserve existing wire types while these signatures exist.
- [ ] Keep `BenchSuiteDescriptor`, callback signature, metrics, `SuiteContext`, passive `span` and sample calls. `libs/kernel_macros/src/lib.rs:1013` can emit spans from driver handlers. A passive call cannot create a pack. Retain the non-suite C-drive workload without capture.
- [ ] Add matching begin and end operations in the ABI export list and static handlers. Add `SuiteContext::region` for registered drivers and `bench_region` for built-ins. Scope both to the same runner state. Validate the live handle on each transition. Outside `kernel-bench` the ABI must refuse capture. Rebuild generated `kernel_sys` imports, kernel exports, SDK definition and library, and drivers together.
- [ ] No tracked driver registers a suite today. For a driver callback, retain its module from registration through removal from the registry. Keep the returned future’s code alive through the final poll and capture cleanup. Follow `static_handlers.rs:535–569` and `executable/program.rs:805–841`. Copy bounded region labels before the module can unload.

## A2 · Keep time control inside the suite

Prepare capture once before the selected callback. Use a non-copyable guard. A disabled call returns an inert guard with no allocation, timestamp or ring initialization. On an invalid transition, record a trace error and return an inert guard so the suite can still release workers. A failed capture must fail the requested command. Continue required workload cleanup.

Proposed change inside `executor_queue_stress` in `kernel/src/benchmarking/suites.rs:320–370`, after the warmup and its per-CPU counts. Keep the existing checks and metric calls after `black_box`.

```rust
for trial in 0..QUEUE_TRIALS {
    let region = bench_region(handle, "batch", trial);
    let timer = Stopwatch::start();
    let checksum = run_task_batch(task_count, queue_value).await.checksum;
    let elapsed = timer.elapsed_nanos();
    drop(region);
    black_box(checksum);
    if elapsed == 0 {
        bench_case_fail(handle, "platform timer returned a zero duration".into());
        bench_case_end(handle);
        return false;
    }
    bench_measure_with_tolerance(
        handle,
        "duration".into(),
        elapsed as f64,
        BenchMetricUnit::Nanoseconds,
        BenchMetricDirection::LowerIsBetter,
        Some(QUEUE_DURATION_TOLERANCE_PERCENT),
    );
    bench_measure_with_tolerance(
        handle,
        "throughput".into(),
        task_count as f64 * 1_000_000_000.0 / elapsed as f64,
        BenchMetricUnit::OperationsPerSecond,
        BenchMetricDirection::HigherIsBetter,
        Some(THROUGHPUT_TOLERANCE_PERCENT),
    );
}
```

The guard encloses an await. It must remain valid if the task moves to another CPU. Its drop closes the event gate synchronously. Only the runner can flush data. Region duration includes marker overhead around the stopwatch. Keep the reported `elapsed` as the benchmark measurement.

| Transition | Required operation |
|---|---|
| Off → armed | Validate the xtask request in `run_configured_suites`. Allocate state before the callback. Store it on the matching `RunState` at `runner.rs:52–71,417–444`. |
| Armed → open | Check invocation, active case, label, trial and capacity. Reject nesting. Reserve a nonzero, nonreused token and ordinal. Publish start time and token after preparation. |
| Open → armed | Require the same invocation and token. Close the gate, record end time and retire in-flight writers. Mark the interval complete. Do not reset shared buffers yet. |
| Armed → finalizing | Reject new markers when the callback ends. Quiesce writers. Seal the buffers. Stage the completed regions and release the capture before VM exit. |
| Abnormal exit | On case change with an open marker, leaked guard, stale token, cancellation or callback failure, stop admission and mark the trace failed. Invalidate tokens before reuse. Do not label an incomplete interval complete. |

Keep the disabled path cheap. Do not take the suite registry lock in an IRQ. Publish the active region with release ordering. A writer loads the token with acquire ordering, registers itself, then rechecks the token after it acquires the ring. Reject a changed token before writing. Keep ring storage alive until old writers retire. Use unique span IDs or a generation check to prevent a delayed `BenchSpanGuard` from closing a later span. Remove independent timeout, auto-persist and asynchronous drop writers at `capture.rs:2064–2108,2439–2498`. Do not hold a spin lock across an await or wait for workers inside a barrier lock.

## A3 · Initial placement for each built-in suite

Paths start in `kernel/src/benchmarking`. `suites.rs:45–141` registers 12 descriptors on x86-64 and 10 on AArch64. These are proposed placements. The suite owns future changes to these boundaries.

| Suite | Source | Start and stop |
|---|---|---|
| `executor.runtime` | `suites.rs:320–370` | Use the 15 batches above. Exclude warmup. |
| `executor.spawn` | `spawn.rs:133–180` | Mark each submission batch after setup. Stop before completion counts, detached waits and joins. Skip trial 0. |
| `executor.spawn-latency` | `spawn.rs:76–107` | Mark the sequential spawn and first-poll batch through its awaits. Exclude calibration, trial 0, sorting and reporting. |
| `io.iobuffer` | `suites.rs:171–303` | Mark each timed lease size, split, scratch and virtual loop. Read elapsed into a local before closing. Keep setup and warmup outside. |
| `io.c-drive` | `suites.rs:382–413`, `capture.rs:2851,2915–3035` | Pass the suite handle through the workload. Separate writes, flush and reads by mode, block size and pass. Disable markers at the non-suite caller near `2585`. |
| `io.multi-file` | `multi_file.rs:302–314` | Open after ready and before the timer. Close after the second timed barrier and elapsed read. Always release the final barrier and join workers. |
| `heap.mimalloc` | `heap.rs:37–66,91–125`, `heap/workload.rs:40–58` | For each allocation workload, open once when all workers finish warmup, before releasing trial 1. Close when the last worker finishes trial 7. Exclude physical-heap reports. Keep shared host workload code independent of the kernel. |
| `scheduler.dispatch` | `scheduler/dispatch.rs:211–230` | Open before worker release. Close after wall time and tick reads, before retirement. |
| `scheduler.handoff` | `scheduler/handoff.rs:102–164,246–305,392–398` | Exclude the first 32 exchanges. Mark each measured block of 256 exchanges and the timed contention burst separately. |
| `scheduler.lifecycle` | `scheduler/lifecycle.rs:49–142` | Mark creation through retirement for lifecycle cases. In the fanout case mark release through completion after waiter setup. Do not nest the regions. |
| `scheduler.wake` | `scheduler_wake.rs:198–282` | x86-64 only. Skip 32 warmup entries. Open after readiness before trigger. Close after completion and order checks. Track mode and index. |
| `irq.wake` | `irq_wake.rs:113–173` | x86-64 only. Skip 128 warmup entries. Mark each measured burst after readiness through waiter completion. Keep handlers unchanged. |

Skip scheduler clock calibration and outer trial 0 where present. Use coordinator markers for parallel work. Never open one capture per worker or allocation. Record the ordinal even for identical labels, repeated trial numbers and sub-tick durations. A region identifies a time interval across cores. It does not prove that every sampled task belongs to the suite.
