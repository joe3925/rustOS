# Studio workspace verification

[Checklist](08-verification-plan.md) · [Project verification](results-projects.md) · [Symbol packages](results-symbols.md)

## Scope

On 15 December 2026, I built the Studio working tree based on `427fe8f` with .NET SDK 10.0.302 on Windows build 26300. The rustOS working tree was based on `db201a15`. Debug and Release builds completed with zero warnings and zero errors. The original restore gave NU1903 for `SQLitePCLRaw.lib.e_sqlite3` 2.1.11. After the storage removal, the restore graph lost exactly eight DuckDB and SQLite packages. No new package was necessary.

I loaded the application assemblies in PowerShell 7.7 on .NET 11. I called the public view model APIs with an isolated `KBS_PROFILE_DIR` and temporary project folders. These checks did not render windows. The UI, host and storage results cover different parts of the checklist.

| Capture | Bytes | SHA-256 |
|---|---:|---|
| x86-64 release, linked symbols, `kbs-first-1215` | 140886 | `12b936a0d660eafadfd36bb0de95508eaadc3a535b60a069af26facbc065f0b1` |
| ARM64 debug, embedded symbols, `kbs-arm-1215` | 102309129 | `6473f2c9039716623f5685ccfe171d37bafbbc3e6b3a81f2c0f8ba7562462cc5` |

## Lifecycle and selection

| ID | Scope and result | Evidence |
|---|---|---|
| P01 | Pass for view model startup and shutdown | Two cycles preserved the SHA-256 digests of a 110,592-byte database copy and a 244-byte recent list. The list loaded one record each time. Only `settings.json` was created. The source had no WAL or SHM files. |
| P07 | Pass for create, rename, remove and undo | I saved a 1.956 ms interval in `run_000001`. The shell selected its new ID and retained four samples and five memory points after rename. Delete removed the ID. Undo restored it and disabled a second undo. |
| P09 | Pass for the operations exercised | I canceled a two-source import and repeated the import during shutdown. I closed a tab during a symbol refresh and shut down during export and during a range save. Canceled import and save kept the project digest. No temporary files, lock files, new export links or open tabs remained. |
| U02 | Pass for tab commands | I imported ten copies of a pack at different paths under the same filename. Studio created ten distinct IDs and initially opened one tab. Close selected the next tab in the middle and the previous tab at the end. Closing an inactive tab left the selection unchanged. After closing all tabs, I reopened the fifth item from the inventory. The project digest did not change. |
| M09, E02 | Pass for selection and export | The x86-64 first region had six samples and eight memory points. CPU 0 and the half-open interval [268810855, 270767338) ns selected four samples and five memory points. Speedscope contained one profile, four samples, four unit weights and an end value of four. |
| I14 | Pass for linked navigation | The corresponding report showed one successful captured boot, three metrics and 31 measurements. Opening its validated trace selected the same session ID. |
| M09, U11 | Pass for persisted data selection | After shutdown and reopen, CPU 0, the same four samples and five memory points and the viewport [268910855, 271667338] ns returned. This check covers selection and viewport only. |
| Q04 | Pass for 50 view model cycles | I selected region A, then B and A, canceled on alternate cycles, closed and reopened the session. All 50 final IDs and sample counts matched. The Release rerun had 517 handles after each group of ten. |

The first Q04 run showed a leak. The handle count grew from 528 after 10 cycles to 609 after 50. The same run without LLVM went from 506 to 507. `LlvmSymbolizerProcess.SymbolizeAsync` now disposes both redirected readers. A Debug rerun went from 505 to 506. The Release rerun stayed at 517. Managed memory after collection went from 5.57 MB to 5.69 MB over the measured Release blocks. These figures cover the host process, which also loaded PowerShell.

The x86-64 release PDB did not supply function names for the six leaves with LLVM's short function mode. Studio kept the unresolved rows. With the ARM64 debug pack, Studio resolved all 11 leaves in the first region. Restricting CPU 0 to the first 12.938 ms retained ten samples and 11 memory points. A search string stayed active. The selection referred to the same decoded `TraceData` instance before and after the filters.

## Q02 · Release measurements at the view model boundary

Each of five PowerShell processes ran twice on the x86-64 source. The first run used a fresh profile. The second run reused the process and profile with a new project. The operating system file cache was not flushed.

All elapsed times are in milliseconds. Startup starts at construction and includes loading the settings and recent list. Import measures `ImportAsync` until it returns. Ready uses the same start and waits for the first analysis. Select changes the CPU selector from All to 0. Symbol forces a refresh. Export writes a new local profile. CPU is total host process CPU time over the sequence, including project creation. Peak is the process peak working set in MiB. The second run shares this high-water mark with the first.

| Run | Startup | Import | Ready | Select | Symbol | Export | CPU | Peak |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| cold 1 | 12 | 164 | 408 | 13 | 77 | 13 | 640.6 | 116.68 |
| cold 2 | 9 | 329 | 584 | 13 | 81 | 13 | 578.1 | 116.3 |
| cold 3 | 9 | 127 | 372 | 12 | 75 | 14 | 578.1 | 115.65 |
| cold 4 | 9 | 136 | 377 | 13 | 82 | 11 | 515.6 | 114.78 |
| cold 5 | 9 | 122 | 355 | 13 | 71 | 12 | 484.4 | 115.11 |
| **cold median** | 9 | 136 | 377 | 13 | 77 | 13 | 578.1 | 115.65 |
| warm 1 | 9 | 126 | 206 | 15 | 79 | 8 | 421.9 | 120.25 |
| warm 2 | 10 | 71 | 136 | 15 | 76 | 8 | 484.4 | 121.17 |
| warm 3 | 10 | 62 | 143 | 15 | 77 | 9 | 328.1 | 120.72 |
| warm 4 | 8 | 62 | 140 | 15 | 70 | 4 | 453.1 | 119.8 |
| warm 5 | 8 | 58 | 123 | 15 | 68 | 4 | 296.9 | 118.57 |
| **warm median** | 9 | 62 | 140 | 15 | 76 | 8 | 421.9 | 120.25 |

All ten selections reused the decoded source. All ten exports completed with six selected samples. The first implementation repeated symbol lookup on each CPU filter. The selection now checks the source instance, run, tool configuration and every requested frame key before it reuses the current symbol result. Explicit refresh still runs the resolver. In the initial five pairs, median CPU selection elapsed time was 88 ms cold and 93 ms warm. The rerun measured 13 ms and 15 ms. The wait loop polls the shell busy flag and can add a scheduler interval. Concurrent build activity and file cache state limit comparisons. This is a partial Q02 result. A full native startup and render comparison against the old application is still unmeasured.
