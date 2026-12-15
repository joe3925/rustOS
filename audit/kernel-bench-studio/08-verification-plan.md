# 08 • Verification and release checklist

[Work order](README.md) · [Measured inputs](00-baseline.md) · [Suite map](04a-suite-regions.md)

**Status.** See the [verification record](results.md) for results and limits by ID. The [baseline](00-baseline.md) records the initial state. The checks used existing tests, disposable inputs and an isolated application profile. No test source was added.

## Setup and reproducible commands

Use a disposable OS profile for Studio until R1 passes. Use copies of manifests, captures and outputs. Record the original file hashes. Never use the user's SQLite database as a fixture. Verify OS, CPU architecture, display scale, memory, available disk space, SDK, Rust toolchain, LLVM, QEMU, firmware and seed disk. Use the xtask copy of the disk. Keep an unmodified seed.

Run from the rustOS root with the adjacent Studio checkout. The two builds exercise the specified target feature. Repeat in release mode and without the benchmark feature. Verify the separate `kernel-correctness` feature build too. Stop on a failing native command and keep its output.

```powershell
$studio = Join-Path (Split-Path -Parent (Get-Location).Path) 'Kernel-Bench-Studio'
$solution = Join-Path $studio 'Kernel Bench Studio.slnx'
$app = Join-Path $studio 'Kernel Bench Studio/Kernel Bench Studio.csproj'
$work = Join-Path $env:TEMP ("kbs-check-" + [guid]::NewGuid().ToString('N'))
dotnet build $solution -c Debug --artifacts-path "$work/debug"
dotnet build $solution -c Release --artifacts-path "$work/release"
dotnet publish $app -c Release --artifacts-path "$work/publish"
cargo test -p xtask
cargo xtask build --platform x86_64-uefi --kernel-feature kernel-bench
cargo xtask build --platform aarch64-uefi --kernel-feature kernel-bench
```

Run a metrics-only control first. The second and third commands require the proposed options. Use a fresh output directory for each invocation. The main Windows profile is WHPX. Use `qemu-x86_64-q35-ci` on a compatible Linux KVM host or `qemu-x86_64-q35-tcg-ci` for functional checks on Linux. Use ARM TCG for functional coverage. Do not infer native performance from emulation.

```powershell
$run = Join-Path 'target/bench' ([guid]::NewGuid().ToString('N'))
$base = @('--platform','x86_64-uefi','--launch','qemu-x86_64-q35-whpx','--debug','--suite','executor.runtime','--cpus','1,4','--max-repetitions','1')
cargo xtask bench @base --output "$run/control/results.json"
cargo xtask bench @base --benchpack --symbols linked --output "$run/linked/results.json"
cargo xtask bench --platform aarch64-uefi --launch qemu-aarch64-virt-tcg --debug --suite executor.runtime --cpus 1 --max-repetitions 1 --boot-timeout-secs 480 --benchpack --symbols embedded --output "$run/arm/results.json"
```

For a numerical cross-check, count only the validated aggregate or its validated core fallback for each logical stream. Decode a small pack with an independent wire reader. Compare the source, disk index, packed bytes, Studio selection and exported JSON by stable ID. Change one property at a time in copies. Recompute outer hashes for cases that target inner validation.

## Kernel, ABI and transport

| ID | Action | Pass condition |
|---|---|---|
| K01 | Build and run existing xtask tests. Build kernel, drivers, SDK and import library for both targets. | Record each diagnostic. Generated exports and imports agree. Benchmark and correctness feature builds remain separate. |
| K02 | Run unmodified metrics, suite lists, tags, correctness and PGO paths. | No pack, capture files or trace fields. Preserve metric keys, samples, metadata and normal baseline behavior. |
| K03 | Request capture with no suite, unknown suite, two distinct suites, tags, PGO, invalid mode or duplicate CPU. Boot an old image. | Reject invalid combinations before launch where possible. Reject absent or wrong guest acknowledgement. |
| K04 | Call the retired API, invalid handle, wrong case, stale guard, nested start, double stop and late end. | No independent output. Invalid operations cannot close another region. A subsequent valid capture succeeds. |
| K05 | Capture `executor.runtime` on 1 and 4 CPUs. Repeat two boots. | One pack per CPU configuration per boot. Exactly 15 batch regions each. The warmup and serialization lie outside the intervals. |
| K06 | Run every [built-in suite](04a-suite-regions.md) on supported targets. Compare case and trial logs. | Match every declared boundary. No extra calibration, setup, reporting or unsupported ARM wake suite. Respect multi-CPU preconditions. Record a separate result per suite and architecture. |
| K07 | Run a registered driver suite in a disposable image. Exercise callback suspension, migration, early return and unload. | Code and labels stay valid. No registry leak or use after unload. A failed callback releases ownership. |
| K08 | Run a suite without markers, a zero-sample interval and a failed case with prior closed intervals. | Missing markers fail. Zero samples preserve bounds. Failed traces have explicit status. No invented frames or partial region success. |
| K09 | Saturate event and marker capacity. Stop while IRQ writers and a span guard are active. Start a later region. | No cross-region event. Exact loss by type and interval. Empty and all-lost differ. No stuck worker or wait under a spin lock. |
| K10 | Break the index version, identity, length, offsets, hash, CPU or repetition. Truncate payload. Simulate full disk or timeout. | No final pack or link for invalid staging. Surface the cause and log. Respect the existing retained-disk error path. |
| K11 | Interrupt host publication, repeat the command at the same path and run two builds concurrently. | Preserve prior outputs and snapshots. Publish no partial file. Host IDs and relative links stay unique. |
| K12 | Compare ordinary reports with `cargo xtask bench compare --base <base> --head <head> --output <fresh-file>`. Try a captured report. | Existing comparison accepts valid controls. Captured runs cannot enter baseline comparison or promotion. |

## Archive, project and report import

| ID | Action | Pass condition |
|---|---|---|
| I01 | Open a fresh xtask trace, a pre-change trace and a persist v1 CSV trace. | Read valid groups in numeric order. Keep schema distinctions and legacy identifiers. |
| I02 | Truncate at file header, record header, path, data and commit boundaries. End exactly at a record boundary. | Reject invalid file header. Keep every earlier committed group. Clean EOF has no false warning. |
| I03 | Change magic, length, version, flags, kind, reserved bytes, sequence, path hash or data hash. | Stop at the first invalid physical record with the location and cause. |
| I04 | Interleave A and B, commit B only, replay a commit, skip a persist ID and change a count. | Only B is visible until A commits. Accept ID gaps. Reject duplicate or inconsistent commits. Include manifest counts. |
| I05 | Supply invalid UTF-8, malformed components, traversal, links, long paths, two sanitized names or large declarations. | No path escapes, alias overwrites or unbounded allocations. Explain conflicts. |
| I06 | Use a metadata-free run, a commit with zero records and an optional symbol-only group. | Use commit bounds, retain the empty region and exclude the symbol group from all counts. |
| I07 | Open protobuf v1, v2, unknown version and malformed data. Vary frame kinds, status bits, limits and core IDs. | Read and count agree. Preserve supported fields. Report unsupported or malformed chunks. |
| I08 | Use current decimal spans, old hex object IDs, quoted tags, BOM, mixed line endings and bad numeric fields. | Correct typed IDs and durations. Diagnose malformed rows without shifting columns. |
| I09 | Supply a raw timestamp of 150 ns, a shifted pause of 20 ns before it and a CSV time of 130 ns. Repeat with adjusted time zero. | Both events align at 130 ns in logical time. Raw time remains 150 ns. Preserve an explicitly present zero. |
| I10 | Repeat loss snapshots 2, 2, 5 on multiple targets and start a new run. | Report 5 for the first run. Reset on the next run. Never multiply pause duration by core count. |
| I11 | Open the local host and guest report copies together. | One 4-CPU PGO boot, 12 suites, 67 cases, 22,530 measurements. No fake trace or double import. |
| I12 | Load failed, incomplete, duplicate or conflicting boots and invalid units, directions and tolerances. | Explain exclusions. Preserve raw events. Disable inappropriate comparison. |
| I13 | Use unequal measurement counts per boot, missing metric keys and an ordinary pair of comparable reports. | Group by CPU, suite, case and metric. Match xtask medians and units. Keep missing data distinct from zero. |
| I14 | Open report only, pack only, linked pair and a link to the wrong boot. | Both inputs work independently. A related trace opens only for matching identity. |

## Analysis and selection

| ID | Action | Pass condition |
|---|---|---|
| M01 | Supply 3 aggregate rows plus 2 core-0 and 1 core-1 copies for each stream. Repeat with only aggregate and only shards. | Totals are 3, 2 and 1 for All, CPU 0 and CPU 1. Report incomplete coverage where applicable. |
| M02 | Repeat the same timestamp in two samples. Restart chunk 0 at the next persist. | Keep both samples and both chunks. Stable ordering across reload. |
| M03 | Use RIP A with `[A,B,B,C]` and RIP D with `[D]`. Include a missing RIP, no frames and an unresolved module separately. | A and D each have 50% self share in the two-sample case. Preserve recursion. Show unknown counts. |
| M04 | Open the two measured cache subsets from [00](00-baseline.md). Symbolize, export and reopen. | Preserve 1,393 and 29,824 samples respectively. The larger export retains 62,655 frame positions for unchanged input. |
| M05 | Split adjacent ranges at one tick. Include a final event at `to_ns`, zero duration, large unsigned values and a crossing span. | Assign a boundary point once. Keep the final event. Clip only the displayed span total. No overflow. |
| M06 | Use known byte series, a zero total and a scheduler reset on one core. | Actual memory and heap values. No negative or cross-core delta. Mark missing ratios. |
| M07 | Group by function, address, source, module and root. Repeat before and after symbolization. | Self total plus unknown equals selected count. Inclusive membership counts recursion once per group. Top-N includes Other. |
| M08 | Open 501 unresolved entries, 1,001 addresses and 2,001 spans. Search and sort the last record. | All records are reachable. Numeric ordering is correct. Global totals do not change on page transitions. |
| M09 | Select a run, core and derived range. Highlight equal timestamps in two windows. Save and reopen. | Scope and parent survive. Tables, timeline, summary and export agree. No cross-window highlight. |

## Symbols and export

| ID | Action | Pass condition |
|---|---|---|
| Y01 | Resolve the x86-64 and ARM64 debug kernel entry points with LLVM and Studio. Use the measured image bases. | Both agree on input VA and source. Embedded DWARF works with null companion. Frame kind 2 alone never selects architecture. |
| Y02 | Supply the four `root.pdb` candidates from [04b](04b-symbols-plan.md), then remove the one matching GUID and age. | Resolve the correct instance only. Report a mismatch or absence on retry. |
| Y03 | Move a linked directory and rebuild the same platform. Then move only the pack. | Old mapping stays correct with the snapshot. Missing snapshot offers Locate and raw inspection. No newest-build fallback. |
| Y04 | Move one embedded pack to a clean profile. Repeat with a truncated symbol tail and a changed blob digest. | Resolve without the build tree. Each unique blob exists once. Invalid optional data leaves committed events readable with a warning. |
| Y05 | Use `none`, stripped output, a prebuilt image with and without its companion and a mismatched image digest. | No fabricated lines or automatic unverified pairing. Report symbol coverage and preserve raw data. |
| Y06 | Exercise relocated PE, legacy ELF, absent size, range edges, unsigned wrap, overlapping modules and reused addresses in two runs. | Correct VA, RVA and module identity. No cross-run cache hit. Unknown remains unknown. |
| Y07 | Simulate a missing, slow, canceled or failing LLVM process and malformed output. Repair and retry. | Distinct error states. No shifted records, stuck process, cached transient failure or UI hang. |
| Y08 | Change a link to an external target and duplicate a basename. Inspect index and cache. | Reject unsafe paths. Use digest identities. No absolute build paths in the generated index or arbitrary program execution. |
| E01 | Export raw, mixed and resolved stacks. Parse the JSON and inspect it in Speedscope with a disposable capture. | Valid frame indices, root first, full recursion, correct file and line, one weight per selected sample. |
| E02 | Export a core and range after switching windows. Include equal labels and filename collisions. | Output matches the selected data. Prior files remain intact. |
| E03 | Cancel export, deny write access or exhaust available space in a scratch volume. | No partial final file, false success or incorrect Open target. |
| E04 | Exercise explicit browser open, local reveal, offline use, browser failure and a second open. | The export remains available locally. The previous listener and client tasks stop. |
| E05 | Check the listener's allowed path, origin, methods, transfer completion, timeout and shutdown. | Only the intended profile can be read during the active session. No lingering listener. |

## Project integrity and UI

| ID | Action | Pass condition |
|---|---|---|
| P01 | Start and exit twice in a disposable profile with a copy of an existing DB and recents. | DB and companion files retain their original hashes. Startup does not depend on the DB. |
| P02 | Create a project beside target JSON, reports and an existing canonical project. | Never replace another file. Ambiguous open requires a valid choice. |
| P03 | Open flat, nested, legacy, missing, malformed and read-only projects. Include aliases and unknown keys. | Open is read-only. Explicit edits preserve unaffected content. Useful errors remain visible. |
| P04 | Import two distinct `session_1` packs, add symbols, remove one reference, then reload. | Unique identities, correct focus, preserved sibling and no source deletion or alias resurrection. |
| P05 | Edit simultaneously in two instances and externally during save. Interrupt publication. | Detect conflicts, retain a recoverable complete revision and reconcile the UI. |
| P06 | Cancel a batch, include an invalid item and replace a file while retaining size and modification time. | No hidden partial save. Invalidate stale cache content. |
| P07 | Create, rename, remove and restore a derived range. Remove or relocate its parent. | Correct dependency warning and relink. Undo respects current revision. |
| P08 | Make recents corrupt, unavailable or stale. Move the project between folders. | Open and recovery still work. Relative paths resolve against the correct project. |
| P09 | Close a tab or application during import, saving, symbolization and export. | No late mutation in a new project, invalid pending files or leaked resources. |
| U01 | Run welcome, new, recent, open, drop, import and error recovery with mouse and keyboard. | Every path reaches the intended source. No abandoned tab. |
| U02 | Open ten sessions with duplicate labels and long paths. Close middle, last, inactive and all tabs. | Correct neighbor and reopen behavior. No manifest write on close. |
| U03 | Zoom A off-screen and click B. Right-click a blank lane and a grid row. | Select B only. No unrelated removal action. |
| U04 | Pan, zoom, fit, resize, reverse drag, cancel, lose pointer capture and type exact time bounds. | Cursor stays anchored. Fit preserves the selection. Only Save range writes a change. |
| U05 | Exercise every group, filter, sort, search, clear, drill-down, copy and highlight action. | Counts and states match the selected scope. Search and zoom do not alter export scope. |
| U06 | Inspect overview and plots with real values, constant values, zero, missing data and truncation. | Correct labels, units, scales, totals, visual warnings and empty states. |
| U07 | Open each Details section, repair symbols and retry. Use a report without a trace. | Correct diagnostics and enabled actions. No inert controls or misleading tooltip. |
| U08 | Check 1024 × 680, 1180 × 760, 1440 × 900 and wide layouts at 100%, 125%, 150% and 200% where the screen permits. | No clipped critical action or overlapping text. Record actual DIP dimensions. Keep five data rows at the compact target. |
| U09 | Use dark, light and high contrast, keyboard only and a screen reader. | Visible focus, accessible names, logical order and non-color status. Charts have table equivalents. |
| U10 | Check every shortcut in [U8](07-ui-plan.md), including text entry and modal dialogs. | A single action per shortcut. No shortcut steals text editing or bypasses confirmation. |
| U11 | Restore layout after changing screen, scale and monitor count. Reset layout. | Window stays on screen. Settings changes leave project files unchanged. |
| U12 | Inspect four or more windows, 16 or more CPU lanes and a large region list. | Correct hit targets, scrolling, tick labels, selected heat map and keyboard navigation. |

## Performance, packaging and sign-off

| ID | Action | Pass condition |
|---|---|---|
| Q01 | Build Debug and Release. Publish and launch the packaged app on a clean Windows profile. | No new diagnostics, missing generated messages, native library failures or runtime binding errors. License and NOTICE files remain. |
| Q02 | Compare identical cold and warm runs on the same host. Measure startup, first rows, import, selection, symbolization and export. | Record at least five runs and medians, source bytes, CPU and peak working set. Investigate each regression. Warm selection performs no redundant full decode. |
| Q03 | Repeat the large input with constrained cache and one very large payload. | Stay within the declared cache budget. Memory does not scale with every tab. No truncated results. |
| Q04 | Run 50 open, switch, cancel and close cycles, including A → B → A. | No stale completion, unhandled exception, orphan process, listener, monotonic handle growth or growing retained session list. |
| Q05 | Run a long capture and repeated boots with explicit disk and memory budgets. | No leak across boots. Loss and capacity limits are visible. Compare metrics-only resource use with the original build separately. |
| Q06 | Run available desktop smoke checks on supported secondary hosts and both guest architectures. Inspect final diff and status. | Record host-specific gaps explicitly. No unrelated changes, generated binaries, private symbols, machine paths or benchmark data in the change set. |

## Result record

Use one row for each check, applicable suite, host and input variant. Attach exact reproduction commands, hashes, logs, timings and before/after screenshots to the local run directory. Keep private binaries and data out of source control.

| ID and variant | Revisions and host | Input hash | Expected | Actual and evidence | State | Defect and rerun |
|---|---|---|---|---|---|---|
| See [results](results.md) | Windows x64 | Per input | Per ID | Linked evidence | Per variant | Per ID |

Use **Pass**, **Fail**, **Blocked** or **Not run**. Record why a variant does not apply. Reproduce failures, isolate the cause, fix it and rerun the failed check and its dependent checks. Recheck the full fresh boot → pack → Studio → symbols → filtered export → reopen path after the last change. Report remaining failures and unavailable environments. A successful build alone cannot close this checklist.
