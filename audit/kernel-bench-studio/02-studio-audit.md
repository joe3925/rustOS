# 02 • Studio code and data audit

[Work order](README.md) · [Reader and analysis changes](05-import-analysis-plan.md) · [Refactor](06-studio-refactor-plan.md)

`VM` means `Presentation/ViewModels/MainWindowViewModel.cs`. All line numbers refer to the inspected source. A source finding describes a reachable code path. It does not imply that the user lost data.

## S1 · Project and profile writes · P0

| Source | Current operation | Failure |
|---|---|---|
| `App.axaml.cs:21–26`, `Infrastructure/Storage/SqliteDatabase.cs:22–65` | Startup blocks on `InitializeAsync().GetAwaiter().GetResult()`. The migration drops `hotspot_cache`, `sample_frames`, `samples`, `symbols` and `modules` on every launch. | An existing profile can lose tables before the user opens a project. The active view model uses the database path for a badge. It does not use the two repository classes for analysis. |
| `VM:192–222,1396–1416` and `Infrastructure/Projects/ProjectManifestLoader.cs:36–65,148–162,322–343` | New Project and directory open can select the first JSON file. Missing project properties cause a warning. | A clean rustOS directory contains target specifications. A report directory contains `results.json`. Subsequent edits can overwrite either file. |
| `VM:907–980,1027–1200` | Five edit paths read JSON, mutate a tree, then write the destination directly. Window creation and removal change the UI first at `345–403`. | A failed write can leave stale UI or incomplete JSON. Concurrent edits can discard data. Switching projects during import can change the destination. |
| `ProjectManifestLoader:209–261,748–798`, `VM:1168–1184,1251–1262,1328–1344,1622` | Load supports multiple aliases and can restore a declared name after choosing a unique one. Tab lookup and some edits use names. Removal handles fewer aliases than loading. | Two folders can contain `session_1.benchpack`. One tab can hide another. A removed source can return after reload. |
| `Platform/RecentProjectsService.cs:10–52`, `VM:148–170,593–606` | Recents use direct file creation. The failure path resets start-screen state after setting the error. | A profile error can hide the reason for failure. Recents are ancillary data and must not control project validity. |

## S2 · Repeated work and stale results · P0

1. `ImportBenchpackAsync` at `VM:225–270` reads the candidate, modifies the manifest and reopens the project. `ProjectManifestLoader:179–215,820–838` reads the packs again. Cache directory identity uses path, size and modification time. A same-size replacement can reuse a path. An import success message can hide a reload error.
2. `LoadManifest` and workspace initialization at `VM:612–643,1793–1797,1872–1905` select a window for each session. `LoadManifestRows:2766–2831` calls `PopulateSelectedRows` and `PopulateUnresolvedRows`. Both decode samples. `SymbolizeManifestRowsAsync:2557–2568` repeats work and computes address statistics. Export reads the samples again at `2720–2764`.
3. `ResymbolizeSelectedWindowAsync:1732–1746` starts with window A. It resumes after a selection change and uses the current `SelectedWindowName` to store the result. `SymbolizeManifestRowsAsync:2663` already modified the rows. A check only at the outer command cannot fix this. Export also updates the active state after an await at `793–804`.
4. `VM:2599–2673` builds a dictionary, then searches the result array twice per address statistic. This can require two full passes per item. The cache can retain failed lookups. A repaired tool can appear broken after retry.

## S3 · Analysis and export disagree · P0

| Mechanism | Observed source behavior | Consequence |
|---|---|---|
| Identity | `BenchpackArchiveReader:375–421` has persist and chunk IDs. `ProjectManifestLoader:278–306` drops typed IDs. `VM:2488–2496,2778–2789,2963–2971` selects distinct paths. | The aggregate and per-core copies have different paths. Totals can double. |
| Scope | `VM:1696,1778–1786,1814–1824,1874–1940` stores core selection, builds options from resource labels, and adds a time interval without source data. `ProjectManifestLoader:237–250` merges declarations by name. | The core choice cannot reliably filter rows. A saved selection can lack samples, symbols and export. Editing a time label does not filter events. |
| Stacks | `VM:2864–2891,2991–3014` counts RIP and each frame. `BuildStackAddresses:3561–3585` removes all adjacent repeats. | Hotspots overcount the first frame. Speedscope can remove real recursion. `VM:2091–2097` also collapses simultaneous hits by timestamp. |
| Denominator | `VM:3076–3124` uses total address occurrences for a sample percentage. `MiniPlotControl.cs:124–145` normalizes a displayed subset again. | A deeper stack changes a leaf's share. A truncated list can appear to represent 100% of all samples. |
| Rows | `VM:3399–3518,3653–3686` projects counts into sample and memory rows. The protobuf path drops sequence, task, bounds and flags. It can silently skip a bad file. | The user cannot inspect actual times or memory. A partial analysis can appear complete. |
| Limits | `VM:2891,3085,3463` selects 500 unresolved entries, 1,000 address statistics and 2,000 spans. | Sorting, search and inspection can miss the rest. |
| Export | `Infrastructure/Export/SpeedscopeExporter.cs:22–75` uses a sampled profile, unit `none` and weight 1 per stack. It uses `File.Create` on a sanitized display name. | Preserve the weight model. Two selections can overwrite one file. Identical labels can also merge distinct symbol identities. |

## S4 · Symbols and process lifetime · P1

- `VM:2923–2961` passes run 0 and merges runtime modules across runs. `Infrastructure/Import/DebugMetadataImporter.cs:8,220–239` can supply a 512 MiB fallback range. `ModuleAddressMap.cs:20–23` and `VM:3165–3202` implement overlapping lookup logic. A stale range can produce a plausible wrong symbol.
- `Infrastructure/Symbolication/SymbolFileResolver.cs:75–134` indexes by basename. The last duplicate wins. `SymbolizationService.cs:74–99` reports `PdbMissing` even for a missing image. It passes only the image path to LLVM. Finding a PDB in another folder does not ensure that LLVM loaded it.
- `AddressNormalizer.cs:10–51` uses the runtime VA for historical ELF and the preferred PE base plus offset for PE. Retain these conventions for verified mappings. Add bounds and overflow checks.
- `LlvmSymbolizerProcess.cs:55–107,141–154` reads both output streams but lacks a timeout and child termination on cancellation. A record count mismatch falls back to line pairs. Misaligned output can attach names to the wrong addresses.
- `Platform/SpeedscopeOpenService.cs:28–46,74–145` starts background tasks and exposes the selected file on loopback for up to ten minutes. It accepts any request path and sends a wildcard origin. The app does not await the server at exit. Keep export local until the user selects Open.

## S5 · Refactor inventory · P1

At `427fe8f` the 38 tracked C# files contain 10,053 lines. `VM` contains 4,137 lines and 38 top-level classes or records. It owns file editing, parsing, symbol search, charts and window state. `ProjectManifestLoader.cs` has 1,075 lines. `BenchpackArchiveReader.cs` has 925. File size identifies inspection targets. The repeated operations above justify the changes.

| Active implementation | Parallel or unused code to reconcile |
|---|---|
| Manifest and extracted files | `Infrastructure/Storage`, SQLite and the DuckDB stub. No active repository path supplies grid rows. |
| `VM` readers and statistics | `Infrastructure/Import/CsvImporters.cs`, `Infrastructure/Analysis/Analyzers.cs`. The unused memory analyzer groups by core alone. |
| `SymbolFileResolver` and view-model cache | `PdbResolver`, `SymbolCache`, executable discovery in `ToolLocatorService` and `VM:985–1026`. |
| Live pickers and timeline | `Presentation/Dialogs/DialogViewModels.cs`, `OutputFolderScanner`, `ImportValidator`, `ImportModels`, placeholder commands and old tick labels. Check bindings and references before removal. |

The Release build succeeded with .NET SDK 10.0.302. The project disables compiled bindings by default. This build cannot prove runtime binding correctness. Studio was not launched against the user's database.
