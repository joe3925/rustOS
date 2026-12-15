# Studio project verification

[Checklist](08-verification-plan.md) · [Project changes](06-studio-refactor-plan.md)

## Scope

On 15 December 2026, the Studio Debug build completed with zero warnings and zero errors. The host ran Windows build 26300 and .NET SDK 10.0.302. PowerShell 7.7 loaded the compiled assembly and called the public methods in `ProjectManifestLoader`, `ProjectManifestEditor`, `RecentProjectsService` and `TraceAnalyzer`. The PowerShell process used .NET 11. These calls did not launch Avalonia.

The checks used a temporary project directory and a separate `KBS_PROFILE_DIR`. The source packs were copies of two reconstructed archives with cached sample data and synthetic v2 commits. The report check used copies of actual xtask output. No test files were added to the application.

## Results

| ID | Storage result | Evidence |
|---|---|---|
| P01 | Pass at the view model | Two isolated initialization and shutdown cycles preserved the SHA-256 digests of a 110,592-byte database copy and a 244-byte recent list. The input had no WAL or SHM files. See [workspace results](results-workspace.md). |
| P02 | Pass | `CreateAsync` created only `kernel-bench-studio.json` beside unrelated target JSON. A second creation and a Save As to an existing file returned conflicts. The original digests stayed the same. `FindManifests` returned the two valid choices in an ambiguous folder. Target JSON and kernel debug metadata did not qualify. |
| P03 | Pass | Flat, nested and resource-only projects opened. A malformed windows value failed validation. An edit to a read-only project failed without a byte change. A nested edit retained unknown fields, the disabled source and the symbol folder alias. Both numeric IDs retained their numeric JSON type. A missing source remained available for relinking. |
| P04 | Pass | Two different paths ending in `session_1.benchpack` produced distinct session IDs. The sessions contained 1,393 and 29,824 samples. The first import received focus. Adding a symbol, removing the second session and reopening preserved the first ID, the symbol and both input digests. Removing a reference also removed its `archives[].value` and `sessionArchive` aliases. |
| P05 | Pass at the file API | Of two overlapping edits, one succeeded. The stale edit returned a conflict. A second process held the cooperative lock and Studio refused the edit. An external write during candidate preparation caused a conflict and retained the external bytes. A file handle that denied replacement caused a save error. The original digest remained valid with no temporary or lock file left. |
| P06 | Pass | Cancellation during a pending two-source operation raised `OperationCanceledException` and retained the prior digest. A valid pack paired with a malformed sample frame or unrelated JSON caused no partial save. The failure identified the other file for retry. Two 1,029-byte inputs with the same modification time produced different source digests. |
| P07 | Pass at the file API | Create, rename, remove, reopen, undo and relink retained the selected source and range IDs. A second range in `drive` contained exactly 300 samples after reopen. Removing the parent removed both dependent ranges. Undo restored the previous three-window manifest byte for byte. |
| P08 | Pass | A corrupt recent list returned zero entries. The next update saved the original bytes in a unique `.corrupt` file and wrote a valid list. Removing the stale entry returned the count to zero. A locked recent list did not block project open. A copied project loaded its relative source in its new directory. Save As rebased relative resource paths. Settings survived a save and read. |
| P09 | Pass for storage cancellation | Canceling while the manifest lock was held retained the original bytes and released the lock. No operation-owned temporary files remained. The [workspace checks](results-workspace.md) cover tab close and shutdown during background work. |

## Numerical evidence

For the `drive` source, the reader selected `run_000001`. The independent count used the entire parent and the saved logical half-open bounds.

```powershell
$rows = [KernelBenchStudio.Infrastructure.Analysis.TraceAnalyzer]::Read($parent, $token).Samples
$expected = ($rows | Where-Object {
    $_.TimestampNs -ge 524998362 -and $_.TimestampNs -lt 680148908
}).Count
$actual = [KernelBenchStudio.Infrastructure.Analysis.TraceAnalyzer]::Read($reopenedRange, $token).Samples.Count
```

Both counts were 300. The first timestamp was 524,998,362 ns. The last was 679,651,922 ns. The parent contained 1,393 samples.

| Input | SHA-256 |
|---|---|
| First source before and after session removal | `bfff0487430205ee6869bca08f78bc1d2e17c75819bb889007870ef4ea76ca97` |
| Second source before and after session removal | `c1518abbdbce14de59f6abe99f72eb18160d7fe91ba791e5fec360f1736431c9` |
| Invalid and stale edit destination before and after failures | `db7da85e3a91933b56a87a7f82f9cab89589869b8431af15feeffa8938c23b9f` |
| Same-size source before replacement | `d42431c304f028f7f1a3727f0b4bcfabebb87bbac93987d2f35fdfa18bd76ad6` |
| Same-size source after replacement | `ebb2c102210411b9f7338dfb347d978484f5e1cbc576cfda330c9e0c9ad43bcb` |

## Report and trace links

A temporary workspace opened the host report in `target/bench/x86_64-uefi/release`. A second import opened the guest copy. The host retained one boot. The duplicate guest retained zero boots. Studio reported 415 values with a difference of one floating-point step. Adding a trace in memory left the source report unchanged. Reopening the same sources with different Windows path case reproduced both session IDs.

The fresh host report in `target/bench/kbs-first-1215` linked to `run-18f1624441bb2b54-37124-1-1`. Importing the linked pack provided 15 regions. Save As and reopen produced the report and pack sessions with no warnings. Replacing the temporary pack with an unrelated capture produced an identity error and preserved the manifest digest.

## Limits

The concurrency check used a second process that held the same lock as Studio. It did not run a second desktop window. The failed replacement check simulated access denial. No power failure or forced system restart was attempted. A writer that ignores the cooperative lock can still modify a file between the final byte comparison and the OS replacement call.

## Q03 · Decoded cache limits and large inputs

**Pass for the three live packs.** In the first run, each `BenchpackArchiveReader.ReadAsync` call started with 96 MiB. One project held an estimated 301,988,885 bytes in decoded records. `ProjectManifestLoader.ReadAsync` now gives each reader the remaining project budget. A record that does not fit stays available in the validated file cache. `TraceAnalyzer.Read` reads it when the user opens the region. Undo keeps the previous JSON document without the decoded sessions.

The Release check opened the three packs together. It used one logical CPU at below-normal priority. Each pass read all 221 windows and compared the selected source row counts with the analyzed rows. Both cache settings produced the same totals and zero analysis issues.

| Source directory in `target/bench` | Pack bytes | Regions | Samples | Spans | Memory points | Total |
|---|---:|---:|---:|---:|---:|---:|
| `kbs-K06-io.multi-file` | 94,398,284 | 1 | 73,588 | 2,277,937 | 73,590 | 2,425,115 |
| `kbs-check-io` | 151,811,047 | 120 | 6,888 | 985,098 | 7,128 | 999,114 |
| `kbs-sched-scheduler.dispatch` | 23,602,828 | 100 | 147,172 | 0 | 147,372 | 294,544 |

| Limit in bytes | Charged bytes | Records read outside the decoded cache | Retained managed bytes after import | Retained managed bytes after selection and collection |
|---:|---:|---:|---:|---:|
| 100,663,296 | 100,663,210 | 2,745 | 60,151,200 | 60,614,728 |
| 1,048,576 | 1,048,541 | 2,967 | 5,130,512 | 5,512,256 |

The check counted three times the payload byte count plus 160 bytes per row for each retained record. This is the admission estimate in `BenchpackGroup.Accept`. The managed byte figures are changes from the same process before import. These limits apply to decoded cache entries. The active window, transient allocations, OS file cache, extracted files and PowerShell host use separate storage. The process reached a peak working set of 617,484,288 bytes during the constrained run on the 2.4-million-row region.

The second pack contained 25 binary records with 112,007,680 bytes in total. The largest was 54,353,408 bytes. The archive reader streamed the binary data and kept offsets and digests. I also interrupted symbol extraction in this pack during view model shutdown. The pending temporary file disappeared. A separate linked capture created `kernel.exe` and `kernel.pdb` in the private symbol directory. Shutdown removed both files. A pre-existing file in another cache directory kept its digest in both runs.

`SymbolBundle.ReleaseCache` runs after pending operations finish. It checks the directory chain and deletes only published files from this process. Empty directories may remain. A forced exit before shutdown can leave files behind. See the [workspace checks](results-workspace.md) for tab lifetime and the 50-cycle handle check.
