# 04 • Make xtask the only benchpack writer

[Work order](README.md) · [Suite boundaries](04a-suite-regions.md) · [Symbol packaging](04b-symbols-plan.md) · [Reader](05-import-analysis-plan.md)

**Proposed interface.** The suite selects the measured code. The runner authorizes the capture. The kernel records events. `xtask` owns output names, file format, symbols, verification and publication. Keep the existing metric path when capture is off.

```powershell
$run = Join-Path 'target/bench' ([guid]::NewGuid().ToString('N'))
cargo xtask bench --platform x86_64-uefi --launch qemu-x86_64-q35-whpx --debug --suite executor.runtime --cpus 1,4 --max-repetitions 1 --benchpack --symbols linked --output "$run/results.json"
```

`--benchpack` and `--symbols` are proposed flags. This example requests two boots. Each boot produces one pack with 15 measured regions for the suite. The warmup has no region. The boot report still contains warmup metrics.

## K6 · Request and acknowledge capture

- [ ] Update `tooling/xtask/src/bench.rs` in `BenchOptions::parse`, `run`, `RunSelection`, `run_topology` and `read_disk_output`. Update help in `tooling/xtask/src/main.rs`. Default to capture off. For the initial interface, require one distinct explicit `--suite` after the existing name deduplication. Keep all CPU and repetition options. Reject empty or multiple distinct suite names, tag or all selection, duplicate CPU values, correctness, PGO training and merge. Reject `--symbols` without capture. Keep existing multi-suite metric commands unchanged.
- [ ] Use `--symbols linked` by default. Support `embedded` and `none`. Select a fresh output directory for the command. Refuse collisions before launching QEMU. Preserve the existing host report, guest report and serial log locations.
- [ ] `bench.rs:389–422` normally reuses a disk for all repetitions on one topology. Create a fresh temporary guest copy per captured boot so large traces cannot fill the next boot’s disk. Preserve the seed, the metric-only path and the disk retained for diagnosis on a runner error. Check host and guest capacity before starting.
- [ ] In `run_topology` send `opt/rustos/bench-pack=1` through the same QEMU `-fw_cfg` mechanism as `bench-output` and `bench-suites`. In `kernel/src/benchmarking/runner.rs:501–553` read it only in `run_configured_suites` for `kernel-bench`. Require the validated host output ID, exact registered suite, current repetition and one selected descriptor. The direct `run_selected_suites` path stays unarmed.
- [ ] Echo `benchpack_version: 1`, suite and capture status in `run_start` when requested. Check serial and disk metadata against the request. An old `--boot-image` that ignores the flag must fail the request. Do not advertise trace support on a metrics-only report.
- [ ] Require a matching live `BenchRunHandle` and one open region at most. Follow [the suite state transitions](04a-suite-regions.md). Disable free-standing window creation. A callback with no marked region must report an unsupported capture. A closed region with zero samples remains useful.
- [ ] Flag captured runs as instrumented. Reject their use in `compare` at `bench.rs:1178–1207`, baseline promotion and PGO training. Check `.github/scripts/benchmark-artifacts.py` and existing baseline acceptance paths. Keep CI command lines metrics-only. Do not add serial sample traffic.

```rust
if benchpack {
    args.push("-fw_cfg".into());
    args.push("name=opt/rustos/bench-pack,string=1".into());
}
```

In `run_topology` bind `benchpack` in the existing `RunSelection` destructuring. Check the new field inside the existing comparison loop after validating the first event.

```rust
if run.events[0].payload.get("benchpack_version").is_some() {
    return Err("Captured runs cannot be used for baseline comparison".into());
}
```

## K7 · Separate measurement from disk I/O

- [ ] Allocate rings, region slots and loss counters before the callback. Compute required memory from CPU count, `size_of::<BenchEvent>()`, capacity, marker storage and scratch buffers with checked arithmetic. Set a documented per-boot limit based on the launch memory. Fail preparation clearly if the allocation cannot fit. Do not allocate the legacy ring and spill arrays twice.
- [ ] Replace the reset per `BenchWindow::start` with a reset per authorized invocation. Associate each accepted event with a numeric region ID. Keep the existing timer hooks, passive spans and manual sample sources. See [04a](04a-suite-regions.md) for IRQ races, error cleanup and worker barriers.
- [ ] Stop accepting events before finalization. Quiesce writers. Move initialized buffers out instead of cloning them at `capture.rs:574–576,1672–1697`. Keep the per-core sort and heap merge by time, core and sequence. Produce one bounded chunk at a time. Use aggregate output only for new captures. Keep core IDs in the rows.
- [ ] Reuse `sample_proto_from_event`, `encode_sample_chunk_proto`, memory and span encoders. Pass the suite invocation ID, region bounds and zero-based chunk ID. Encode only completed spans within the same region. Count incomplete spans. Escape commas, quotes and line breaks in tags. Preserve the current column order. Include optional debug data and actual capture flags. Align sampling, span and memory gates to the region.
- [ ] Keep the event buffer bounded. Start with `DropAndCount` for suite capture. Account for rejected samples, spans, metrics, lock contention and full buffers. Keep deltas per region and per core. Do not put a suite total on every region. Reserve capacity for later intervals within the preallocated event budget. Keep the per-region loss counters available even when the event buffer fills. Distinguish a naturally empty interval from one that lost all its events. Do not silently switch to a pause or drain policy. Preserve import of all historical policies. Retain existing policy behavior only where it has an active caller.
- [ ] Complete the async stage in the runner after the callback, before `persist_output` emits the final report. A failed suite can still supply closed regions for diagnosis. Label those results failed. Never publish an unterminated region. No spin lock may cross an await.

## K8 · Transfer one boot through the existing disk transport

The proposed staging contract uses two guest files under `C:\bench\<output_id>`. It avoids one FAT file per measured interval. The guest never writes a `.benchpack`.

| File | Producer contract |
|---|---|
| `trace.bin` | Concatenate bounded protobuf, CSV and debug payloads. Never serialize raw `BenchEvent` memory. Its span tags contain pointers. Write with checked partial writes, flush and close. |
| `trace.json` | Write a versioned index last. Include output ID, CPU count, repetition, suite, run ID, capture flags, status, quality and ordered regions. Include a list of typed payload descriptors for each region. Store the module snapshot once where identical. |
| `results.json` | Add one small `trace_ready` event with version, index size, index hash, payload size and region count after both files close. Use `output_error` or a trace failure event on error. Keep the current 16 MiB report limit. |

Each region has ordinal, case, label, trial, start and end ns, quality and record descriptors. A descriptor has kind, chunk ID when applicable, offset, length, timestamp and FNV-1a. Use contiguous offsets and numeric IDs. Separate shared metadata from event chunks. Do not accept guest-supplied host paths. Bound index size, region count, chunk size and total bytes independently. Derive the limits from the agreed capture budget and record them in both readers.

- [ ] Reuse the checked `write_at` loop from `runner.rs:289–310` for staging, profiles and report output. Keep chunk bytes out of `OUTPUT_EVENTS`. Write files only after timing ends. Close all handles on failure. The runner must wait for success or failure before VM exit.
- [ ] Check the exact version and byte counts at `bench.rs:795–925` after existing GPT/MBR, output ID, topology and completion checks. Read only the two fixed staging names. Reject arithmetic overflow, gaps, overlap, out-of-range offsets, unexpected kinds, duplicate keys, invalid clocks and mismatched identifiers. Stream from the read-only guest filesystem before temporary disk cleanup.
- [ ] If QEMU panics, times out or fails before a valid index, return a capture error with serial log and boot ID. Preserve any existing host packs. Do not infer completion from payload bytes. The staging design does not recover a running region after a crash. Retain the old reader's recovery of committed prefixes in existing files.

## K9 · Assemble and publish the final archive on the host

- [ ] Move the pure header, constants and FNV code from `libs/kernel_types/src/bench_archive.rs` to `libs/kernel_abi/src/bench_archive.rs`. Both `xtask` and `kernel_types` already depend on `kernel_abi`. Re-export the module at the old path. Keep the wire bytes and enum values. Remove the independent guest writer in `kernel/src/structs/bench_archive.rs` and its module declaration after all producers migrate.
- [ ] In `tooling/xtask/src/bench.rs` use one host writer for every suite. Write `packs/<output_id>.benchpack` under the report directory. Use the generated host ID only. Suite names can contain slashes. Add a relative pack link to the host report for that boot. Copy the guest report byte-for-byte. Only the host report gets the relative link.
- [ ] Use a unique numeric component such as `region_000001` per interval. Emit `windows/region_000001/runs/run_000001/persists/persist_000001/...` with the actual run and persist IDs. Each region has one persist. Store the numeric component as `window`. Put suite, case, region label, ordinal, trial, output ID, CPUs, repetition and success state in additive `capture` metadata in the v2 commit. A label is never a path or a primary key.
- [ ] Write the v1 file header once. Emit debug metadata for each region from the matching snapshot. Emit aggregate chunks. Write the v2 commit last with an exact count of all preceding records in that persist, including manifests. Preserve zero-sample regions. Append a separate final symbol persist as specified in [04b](04b-symbols-plan.md). Exclude that persist from trace statistics.
- [ ] Use the following pattern for a bounded payload. The caller checks the size, path, kind and source bounds first. Import the format types and I/O traits at module scope.

```rust
source.read_exact(&mut bytes)?;
let hash = BENCH_ARCHIVE_FORMAT.hash_bytes(&bytes);
if hash != expected_hash {
    return Err(Error::from(ErrorKind::InvalidData));
}
let meta = BenchArchiveRecordMeta {
    kind,
    flags: 0,
    path_len: path.len().try_into().map_err(|_| ErrorKind::InvalidInput)?,
    data_len: bytes.len() as u64,
    sequence,
    timestamp_ns,
    path_hash: BENCH_ARCHIVE_FORMAT.hash_bytes(path.as_bytes()),
    data_hash: hash,
};
output.write_all(&BENCH_ARCHIVE_FORMAT.record_header(meta))?;
output.write_all(path.as_bytes())?;
output.write_all(&bytes)?;
```

- [ ] Check sequence increments, record counts, hashes and total bytes. Stream large symbol records from the verified snapshot. Flush, sync, close and read back the temporary archive. Use an OS no-replace rename or create a same-volume hard link to the synced file before unlinking the temporary name. A plain Unix rename can replace a result. Write the host link only after publication. On error remove only the temporary output owned by this operation.
- [ ] Keep metrics and captured runs distinct in Studio. A trace without usable symbols still provides raw events. A trace without measured regions is an error.

**Exit criteria.** Run checks K01–K12 and Y01–Y08 in the [verification plan](08-verification-plan.md). Confirm one writer by searching for writes of the file magic and extension. Confirm that ordinary runs retain their prior report structure, command line and benchmark boundaries.
