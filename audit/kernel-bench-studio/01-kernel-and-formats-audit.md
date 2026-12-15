# 01 • Kernel and format audit

[Work order](README.md) · [Kernel changes](04-kernel-plan.md) · [Studio readers](05-import-analysis-plan.md)

## K1 · The normal benchmark command produces metrics only

**P0 for end-to-end use.** The two paths have different owners and output types.

| Path | Producer in rustOS | Output and consequence |
|---|---|---|
| Suite run | `kernel/src/file_system/file.rs:400–406` and `kernel/src/benchmarking/runner.rs:323–444` | `run_selected_suites_for_repetition` calls `(suite.callback)(handle).await`. It creates a `BenchRunHandle`. No call starts a capture window. |
| Guest report | `runner.rs:256–319`, `persist_output` | `C:\bench\<output_id>\results.json` uses `rustos.bench-disk.v1`. It contains one boot and its events. PGO can add `.profraw` files. |
| Host report | `tooling/xtask/src/bench.rs:387–419,495–516,841–925` | `read_disk_output` copies the guest report and profiles to `<cpus>cpu-repetition-<n>.files`. The host removes the temporary disk. The output JSON uses `rustos.bench-run.v1`, protocol 1, with a `runs` array. |
| CI | `.github/workflows/kernel-benchmarks.yml:199–204,293–306` | The workflow collects reports and logs. It does not request a trace. |
| Trace | `libs/kernel_api/src/benchmark.rs:19–53`, `kernel/src/static_handlers.rs:661–697`, `kernel/src/benchmarking/capture.rs:1228–1261,2019–2159` | The ABI exposes `BenchWindow`. The first persist selects `session_<n>.benchpack` per output root. The default root is `C:\system\logs`. No tracked suite starts this API. |

`BenchWindow::start` takes exclusive capture ownership. `stop` stops sampling. A successful final `persist` releases ownership at `capture.rs:2411–2425`. Drop can queue work after the suite returns. A VM exit can preempt that work. Timer samples need the `kernel-bench` feature in `arch/x86/drivers/timer_driver.rs:54–57,123` and `arch/aarch64/interrupts/entry.rs:352–355`. The constant `BENCH_ENABLED` alone does not enable the timer hooks.

Studio currently consumes a manifest, trace files and legacy resources. Its manifest loader has no benchmark report reader. A report has no instruction pointers or stack frames. It cannot supply a flame graph. A trace has no suite measurement series unless an independent report supplies the series.

## K2 · Three independent versions control a trace

| Layer | Evidence | Current producer | Studio result |
|---|---|---|---|
| Archive | `libs/kernel_types/src/bench_archive.rs:13–54,109–169`, `Infrastructure/Benchpacks/BenchpackArchiveReader.cs:10–20,237–284` | v1, little endian. File magic `RSBPAK1\0`, 32 bytes. Record magic `RSBPRC1\0`, 64 bytes. Kinds 1, 2, 3. Separate FNV-1a 64-bit hashes for path and payload. | The constants and hashes agree. Keep this layout. |
| Persist | `capture.rs:2225–2238,2317,2375–2411` | `rustos.benchpack.persist.v2` carries IDs, bounds, stream flags, record count, loss and pause data. | `ReadAsync` discards the commit JSON and accepts all pending records when it sees kind 3. |
| Sample | `libs/kernel_types/src/benchmark.rs:22,63–136`, `Protos/bench_samples.proto:7–40` | Protobuf schema 2. Chunk tags 1–11, sample tags 1–10 and counter tags 1–5 match. | `BenchSampleProtobufReader.cs:8–50` declares 1 without checking it. Shared fields decode. New fields are absent from the Studio model. |
| Span | `capture.rs:1520–1533,2293` | `run_id,tag,span_id,core,start_ns,duration_ns`. The kernel assigns a decimal `u32`. The tag is interpolated without CSV escaping. | `MainWindowViewModel.cs:3612–3645` and `CsvImporters.cs:73–124` look for `object_id`. A current ID can disappear. A comma in a tag can shift columns. |
| Memory | `capture.rs:725–749,1503–1518,2310` | Row fields are run, timestamp, core, used and total physical bytes, used and total heap bytes, scheduler ns and switches. | Studio knows the column names. The active Memory view displays a row count in the time column. |
| Debug | `capture.rs:1584–1635`, `libs/kernel_types/src/benchmark.rs:185–205` | Optional `debug_metadata.json` per persist. Defaults disable metadata and memory. | `BenchpackArchiveReader.CreateSession:289–345` depends on debug data for bounds. A real run can appear as `0..0`. A commit with no streams can disappear. |

**History.** Rust revision `3d29b28f` writes persist v1 and `samples.csv` with `run_id,timestamp_ns,core,rip,depth,frame0…`. Revision `d493dcd2` already has protobuf v2, persist v2, ELF kind 1, status bit 7 and a hexadecimal 64-bit `object_id`. Revision `099b1037` changes the span column without changing the persist version. Detect the span layout from the header. Retain the two identifiers as different fields. Do not derive a sample schema from an archive version.

## K3 · Commit and stream identity determine the correct totals

`kernel/src/structs/bench_archive.rs:75–87,118–185` serializes appends and can truncate a failed append on retry. Persist IDs can have gaps. Each record has a sequence number. The writer uses this virtual layout.

```text
windows/<component>/runs/run_<id>/persists/persist_<id>/
    debug_metadata.json
    chunks/chunk_<id>/avg/{samples.pb,spans.csv,memory.csv}
    chunks/chunk_<id>/core/<cpu>/{samples.pb,spans.csv,memory.csv}
    persist_commit.json
```

- `allocate_window_name` and `archive_component` at `capture.rs:1265–1295` use different strings. The commit retains the display name. The path replaces each character outside ASCII letters, digits, dot, hyphen and underscore with an underscore. Two names can produce one component.
- `data_record_count` counts all preceding records in that persist, including the optional debug manifest. It excludes the commit. The writer can commit zero records.
- `build_exports_for_window` at `capture.rs:1661–1794` merges per-core events by timestamp, core and sequence. It emits the same sample, span or memory row in `avg` and its core stream when per-core output is enabled. This is the default. `avg` is a complete aggregate. It is not an arithmetic mean. Empty streams can be absent.
- `encode_sample_chunk_proto` at `capture.rs:1383–1406` uses `aggregate = true` and `target_core_id = u32::MAX` for the aggregate. Individual samples retain their core ID. Chunk numbers restart at the next persist. Runs can restart at 1 in another window.
- `ReadAsync` at `BenchpackArchiveReader.cs:95–151,200–226` uses a replacement decoder for UTF-8 and creates cache files before it verifies the payload and commit. Its single list lets a commit for B publish pending entries for A. The final discard clears records in memory only. The existing hash check is useful but insufficient.

## K4 · Clocks, loss and stack semantics

- `capture.rs:1430–1460,1483–1501,1683,1772–1793` includes events at `to_ns`. Commit bounds and the original sample clock use wall time. Optional sample tag 11 carries `adjusted_timestamp_ns`. Memory and span CSV times already include logical shifts. Applying a second shift to CSV corrupts correlation.
- `capture.rs:521–543,1399–1402,1721–1736,1992–2006,2318–2404` resets counters on start and copies cumulative snapshots to multiple chunks and targets. Tags 6–10 carry dropped, overwritten, stopped, flush count and pause ns. Pause duration also appears on each core. Adding these copies exaggerates loss and time.
- `kernel/src/profiling/backtrace.rs:117,198` and `capture.rs:754–774,1063–1085` put the interrupted IP first. A separate RIP can repeat that first frame. Equal addresses deeper in a stack can represent recursion. `bench_unwind_status` maps flags explicitly. The current map omits `MODULE_LOOKUP_UNAVAILABLE`. Preserve unknown bits and historical bit 7.
- `capture.rs:1584–1635` serializes PID 0's loaded modules. `kernel/src/util.rs:133–145` stores the kernel PE on the program itself. `kernel/src/executable/pe_loadable.rs:315` adds loaded modules separately. The serializer does not explicitly include the primary image range. `bench_frame_kind:147–171` also inspects modules only. Verify this difference on a fresh boot. Historical cache files contain a `kernel.exe` entry with a base and null PE data.

## K5 · Symbol inputs moved

`tooling/xtask/src/main.rs:723–738,870–948` publishes `target/rustos/<platform>/<profile>/artifacts.json` with schema 2. It uses relative kernel and driver paths. A null `kernel.debug` is valid. Both kernel target descriptions use DWARF. Drivers can use PDB files. Release builds can omit debug data.

**Observed locally.** LLVM 22.1.0 found embedded `.debug_info` and `.debug_line` in the x86-64 debug PE. Its preferred base was `0xffff800000000000`. The entry RVA was `0x170020`. LLVM mapped `0xffff800000170020` to `kernel/src/main.rs:87`. This checks that binary only. Cached older metadata uses a different base.

The published debug `drivers/root.dll` has no adjacent `root.pdb` here. Four build-output candidates have that name. Only one matches the DLL's RSDS GUID `B672FAD6-F151-96BD-4C4C-44205044422E` and age 1. `tooling/xtask/src/artifacts.rs:69–75` searches beside the binary and in `deps`. `driver.rs:377,468–489` selects the DLL. Confirm the PDB location on a fresh build before changing publication. A recursive basename search can select a stale PDB.
