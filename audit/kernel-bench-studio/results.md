# Kernel Bench Studio verification

[Work order](README.md) · [Checklist](08-verification-plan.md) · [Write-through I/O timings](write-through-io.md)

These checks used the working copies of rustOS at `db201a15` and Kernel Bench Studio at `427fe8f` on 15 December 2026. The host was Windows x64 with an Intel Core i9-13900K, 32 logical processors, .NET SDK 10.0.302, LLVM 22.1.0 and the repository Rust nightly. The original rustOS checkout contained local changes. The results include those changes. No branch or commit was created.

The tables identify the cases that ran. A pass applies to the named input and host. The linked records give the exact counts and the untested variants. No new test source is part of the changes. Private data, images, logs, symbols and binaries stay in local build directories or disposable profiles.

## Kernel and host

| Check | Result | Evidence and limits |
|---|---|---|
| K01 | Pass for the listed builds | [Host](results-xtask.md), [x86-64](results-suites.md), [ARM64](results-arm.md). All 10 existing host tests passed again on the final host build. The kernel and drivers still issue warnings. |
| K02 | Pass for metrics and correctness | WHPX boots in `kbs-list`, `kbs-tag` and `kbs-correctness` under `target/bench`. The list selects executor runtime and spawn. The tag selects heap. The separate correctness image checks 15 executor batch checksums. The [report checks](results-reports.md) use a historical PGO pair. Fresh PGO training and promotion were not run. |
| K03 | Pass for CLI and staged acknowledgement | [Host validation](results-xtask.md). The replay changed the version, request, suite and identity. No legacy boot image was needed for these checks. Actual legacy boot not run. |
| K04 | Not run for invalid driver calls | Inspected the runner. It checks the active handle and token, rejects nested starts, records invalid stops, and closes the gate on failure. [Inactive ABI checks](results-suites.md) cover the no-op exports. |
| K05 | Pass | Four WHPX boots. All 60 ordered executor batches had the correct suite, case and trial. [Host readback](results-xtask.md). |
| K06 | Pass for all 12 x86-64 suites and ARM64 executor | [Scheduler and IRQ](results-suites.md), [executor, I/O and heap](results-x86.md), [drive](write-through-io.md), [ARM](results-arm.md). Nine other ARM suites were not booted. Scheduler wake and IRQ wake are x86-64 only. |
| K07 | Not run | No separate driver suite exercised migration and unload during a registered callback. The built-in suite runs and driver imports do not prove unload safety. |
| K08 | Pass for empty sample intervals | The [x86 runs](results-x86.md) retained memory at both boundaries. Missing markers and a failing live driver after a complete interval were not injected. |
| K09 | Pass for observed overload and recovery | The first 4-CPU dispatch run lost 51,741 samples. The new allocation retained 199,137 across all 100 regions with zero reported loss. The [suite checks](results-suites.md) give the limits at higher CPU counts. No forced marker exhaustion or intentionally stale guard. |
| K10 | Pass for malformed input and timeout | [Host replay](results-xtask.md) rejected 37 malformed inputs and an injected read timeout. An ARM boot timeout kept a cloned disk without a pack. Disk exhaustion was not attempted. |
| K11 | Pass for publish race, restart and reuse | [Host replay](results-xtask.md) published one complete archive with two concurrent writers. Forced interruption left a temporary file. The retry matched the expected digest. Concurrent full builds of the same capture were not run. |
| K12 | Pass | [Comparison checks](results-xtask.md) accepted the control. Both positions rejected an instrumented report. Local CI validation rejected captures. No remote operation ran. |

## Studio data and export

| Check | Result | Evidence and limits |
|---|---|---|
| I01 | Pass for fresh and reconstructed data. Blocked for original archives | All 141 historical chunks decoded. The two reconstructed archives use the original bytes and synthetic commit records. No intact historical pack was available. |
| I02–I10 | Pass for the tested variants | The [archive checks](results-archives.md) include 44 damaged tails, mixed persists, paths, schema versions, quoting, clocks and loss counters. |
| I11–I14 | Pass | [Report checks](results-reports.md). Host and guest values agree on new runs. One floating-point step is allowed for equivalent older guest and host records. The boot link checks the identity before opening. |
| M01–M09 | Pass at the model and collection level | [Analysis](results-analysis.md) and [workspace](results-workspace.md). Seven cached inputs produced 139,483 samples and 2,183,262 frame positions. Repeated addresses and equal timestamps survived. |
| Y01–Y08 | Pass for the listed symbol inputs | [Publication](results-symbols.md) and [Studio resolution](results-symbol-reader.md). The checks include relocated PE, ELF, DWARF, an RSDS mismatch, a stripped PDB, corrupted data, absent tools and timeout. |
| E01–E03 | Pass for JSON, selection and interrupted writes | [Export results](results-symbol-reader.md). The historical comparison checked every frame position. No private file was sent to the public viewer. No full scratch volume was used. |
| E04–E05 | Pass for local transport | [Listener](results-reports.md). Origin, path, host, method, request size, timeout, transfer, replacement and shutdown were checked. Opening an external browser and native file reveal were not run. |
| P01–P09 | Pass at the file and workspace APIs | [Project integrity](results-projects.md) and [workspace](results-workspace.md). Two startups preserved copies of an existing database and recents. Uncooperative writers can still race the final OS replace. No power loss was simulated. |

## Desktop

| Check | Result | Evidence and limits |
|---|---|---|
| U01–U02 | Pass for the exercised actions | [UI](results-ui.md) and [tabs](results-workspace.md). Launched the published app with a pack path in an isolated profile. Ten duplicate labels retained independent identities. Native pickers and file drops were not exercised. |
| U03–U05 | Pass for routed controls | Tested pointer and keyboard events in Avalonia. Reverse drag selected 340 samples and 75 spans. Escape and loss of pointer capture restored 317 samples and 71 spans. Zoom kept the cursor at 5,734,934,567 ns. Fit kept the selection. A populated bin selected three samples and one span. Native clipboard transfer was not checked. |
| U06–U08 | Pass for the measured layouts | On the first desktop launch, the welcome graphic overlapped the trace, both plots were gray and the Group column collapsed to 19 DIP. On the next 1440 × 900 ARM trace, both charts and function names were visible. Selecting trial 5 changed 11 samples to 14. Escape closed Details. [Six local renders](results-ui.md) include the compact layout with six rows. |
| U09–U12 | Pass for themes, tested shortcuts and viewport restore | [UI](results-ui.md) and [settings](results-workspace.md). A 16-CPU timeline scrolled 364 DIP to show CPUs 12–15. Light, dark and high contrast were rendered. No screen reader, physical monitor switch or full OS display-scale matrix. |

## Resource limits and packaging

| Check | Result | Evidence and limits |
|---|---|---|
| Q01 | Pass on Windows x64 | Debug and Release builds each gave zero warnings and zero errors. The published app started with a fresh profile. The release directory contains `KernelBenchStudio.exe`, `LICENSE.txt` and `NOTICE`. |
| Q02 | Pass for five cold and five warm model runs | [Measurements](results-workspace.md). Median import to first rows was 377 ms cold and 140 ms warm. CPU selection took 13 and 15 ms after reuse of resolved frames. No old UI startup comparison. |
| Q03 | Pass for three real packs | [Cache measurements](results-projects.md). The first reader allocated a fresh allowance for each pack. The corrected project retained an estimated 100,663,210 bytes under the shared 96 MiB limit. The 1 MiB run retained 1,048,541 bytes and the same 3,718,773 rows. The limit applies to reusable decoded data. Active analysis and temporary allocations also use memory. |
| Q04 | Pass for 50 model cycles | [Lifetime checks](results-workspace.md). After explicit disposal of the LLVM output streams, all five checkpoints gave 517 process handles and zero stale results. |
| Q05 | Pass for the listed repeated boots | See the dispatch, multi-file and write-through records. Longer traces can still fill the buffers. No long-duration soak or resource comparison to an unmodified original build. |
| Q06 | Pass on this Windows host | Both guest architectures booted. Both repository diffs passed the whitespace check. No second desktop OS was available. The final compact span change was exercised on x86-64. ARM64 runtime results precede that change. |

## Local reproduction

Build and launch from the Studio checkout. The published copy below uses the installed .NET 10 runtime. The launch check used a disposable `KBS_PROFILE_DIR`. Omit that environment variable for normal use.

```powershell
dotnet build "Kernel Bench Studio.slnx" -c Debug
dotnet build "Kernel Bench Studio.slnx" -c Release
dotnet publish "Kernel Bench Studio/Kernel Bench Studio.csproj" -c Release -o "Kernel Bench Studio/bin/kbs-1215"
& ".\Kernel Bench Studio\bin\kbs-1215\KernelBenchStudio.exe"
```

The verified application assembly has SHA-256 `5284429a7fe162545a98506c373c7e4cc9270f8ea7ba78b012a39ecafeb0acfc`. Both the validation publish and the local launch copy have this digest.

Run the host controls from rustOS. Use a fresh output directory. The correctness and benchmark commands use different images.

```powershell
$base = @('--platform','x86_64-uefi','--launch','qemu-x86_64-q35-whpx')
$run = Join-Path 'target/bench' ([guid]::NewGuid().ToString('N'))
cargo xtask correctness @base --debug --cpus 1 --output "$run/correctness/results.json"
cargo xtask bench @base --release --suite executor.runtime,executor.spawn --cpus 1 --max-repetitions 1 --output "$run/list/results.json"
cargo xtask bench @base --release --tag heap --cpus 4 --max-repetitions 1 --output "$run/tag/results.json"
```

The local controls reused exported images with `--boot-image`. The three reports contain 6, 111 and 56 events respectively. All three runs passed. No report links to a capture.

## Local files

Keep the embedded packs private. They contain executable code and debug paths. The linked packs need their matching `symbols` directory. All bench output directories are relative to `rustOS/target/bench`. An interrupted ARM run left a cloned disk and log in `kbs-arm-1215-fixed` for diagnosis.

Automatic command review rejected removal of temporary verification files. The reason supplied was “blocked by policy”. Build cleanup removed some temporary build products. Remaining scratch data includes `%TEMP%/kbs-sym-238516992`, `%TEMP%/kbs-Math-1797325886935`, `%TEMP%/kbs-timeline-31c3a469635c4ea2af7a0ca010079d01`, `target/kbs-symbol-inspection.*` and `target/kbs-host-verification/replay-1797326534323`. These files stay outside source control.
