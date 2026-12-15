# 00 • Evidence from the current checkouts

[Work order](README.md) · [Audit of the producer](01-kernel-and-formats-audit.md) · [Verification plan](08-verification-plan.md)

Inspected on 2026-12-15. Local files under `target` and `.kbs` are historical evidence. They do not establish that the current kernel can produce a valid capture.

## Source and build

| Item | Observed state |
|---|---|
| rustOS | `db201a1580242a9fb0408d8c776461e918062c9b` on `main`. The working tree already had 34 tracked modifications and an untracked `libs/kernel_types/src/device/routing.rs`. Findings include local source changes. |
| Studio | Adjacent `Kernel-Bench-Studio` checkout, `427fe8f0193eac39d35f5207d6c550ee7670aaa3` on `main`. Solution `Kernel Bench Studio.slnx` contains one application project. |
| App | .NET 10, Avalonia 11.3.4, CommunityToolkit.Mvvm 8.4.2, ScottPlot.Avalonia 5.1.58, Google.Protobuf 3.34.1 and Grpc.Tools 2.80.0. |
| Build | .NET SDK 10.0.302. Release build passed with zero warnings and zero errors. Output went to a unique temporary directory. NuGet vulnerability audit was disabled for that build. No dependency safety assessment is implied. |
| Host | Windows. LLVM 22.1.0. QEMU x86-64, AArch64 and image tools exist under Program Files. Their presence does not establish that acceleration, firmware or a guest boot works. Rust pins `nightly-2026-11-01`. |
| Local project | The ignored `kernel-bench-studio.json` points at `D:/system/logs/session_4.benchpack`, `session_1.benchpack`, `target/rustos/x86_64-q35/debug/kernel/kernel.exe` and `drivers/target/x86_64-rustos-driver/debug/deps`. Those paths are unavailable. Both checkouts lack an intact `.benchpack`. |

The baseline build used the following command from the Studio repository.

```powershell
$artifacts = Join-Path $env:TEMP ("kbs-audit-" + [guid]::NewGuid().ToString('N'))
dotnet build 'Kernel Bench Studio.slnx' -c Release --artifacts-path $artifacts -p:NuGetAudit=false --nologo -v:minimal
```

The audit loaded `BenchSampleProtobufReader` from the built assembly without starting the GUI. The host printed a first-use .NET SDK notice that it installed a development HTTPS certificate. The audit did not trust it or change certificate settings.

## Cached protobuf data

The Studio reader decoded all 141 `samples.pb` files in `.kbs/cache/benchpacks`. Total size was 31,353,494 bytes. All chunks were aggregate schema 2. The observed rows were on CPU 0. The seven directories are cache entries. Several use the same session name. Do not infer seven independent boots.

| Cache entry | Chunks | Samples | Frame entries | Adjacent repeats after frame 0 |
|---|---:|---:|---:|---:|
| `session_1-3c22e63c7909c896` | 2 | 1,393 | 15,025 | 0 |
| `session_1-4e9f1873dcfff0e4` | 56 | 57,225 | 1,588,343 | 460 |
| `session_1-a43e22a22d220a01` | 13 | 12,317 | 142,251 | 0 |
| `session_1-e1a85c356fe8f1c2` | 11 | 10,516 | 275,746 | 0 |
| `session_2-974dd5fe137f075c` | 16 | 15,783 | 73,297 | 40 |
| `session_3-21c4e01437af012e` | 13 | 12,425 | 25,945 | 37 |
| `session_4-64c1a3d7697efd61` | 30 | 29,824 | 62,655 | 144 |
| **Total** | **141** | **139,483** | **2,183,262** | **681** |

All 139,483 samples have `sampled_rip == frames[0]`. A separate count found 681 adjacent repeats inside 362 stacks. These are different cases. Treat the first equality as the same recorded IP. Preserve the deeper repeats.

The existing `.kbs/exports/speedscope/session_4_iter0.speedscope.json` contains 29,824 samples with a total weight of 29,824 and 62,511 frame positions. The difference of 144 from the corresponding cache agrees with `BuildStackAddresses` removing all adjacent repeats. The old export has no input hash. Use a fresh export to confirm the causal link.

The cache also has seven `debug_metadata.json` files. It has no file headers, record hashes, commit records, spans or memory CSV. It cannot validate recovery, per-core deduplication, clock compaction or complete capture identity. Keep these files private. Copy them into a disposable directory for repeat analysis.

## Measurement report and image evidence

The existing `target/bench/x86_64-uefi/release/results.json` and `4cpu-repetition-1.files/results.json` beneath the same directory describe one PGO boot. They share an output ID. Each has 22,701 events. Each includes 12 suite starts and ends, 67 case starts and ends, 22,530 measurements, 11 PGO file records and one run start and end. Use these files to check report import. Exclude their PGO measurements from timing comparisons.

The debug kernel PE contains DWARF. The inspected driver requires a matching PDB. LLVM located `root::DriverEntry` with one of four same-name candidates. The [symbol plan](04b-symbols-plan.md) gives the file identity and comparison procedure.

## Unverified

No fresh kernel build, VM boot, complete archive round trip, rendered UI review, project migration, browser integration or full test run occurred in this planning phase. The source audit found unconditional table drops at application startup. Use a disposable profile for the first live baseline. The [checklist](08-verification-plan.md) records the outstanding work.
