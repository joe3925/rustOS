# Benchpack import verification

[Checks](08-verification-plan.md) · [Import and analysis](05-import-analysis-plan.md) · [Symbol resolution](results-symbols.md)

## Method

On 15 December 2026, the Studio Debug build completed with zero errors and zero warnings. PowerShell 7.7 on Windows loaded the compiled `KernelBenchStudio.dll` and called `BenchpackArchiveReader.ReadAsync` and `BenchSampleProtobufReader` directly. The application targets .NET 10. The PowerShell process used .NET 11. These checks covered file import and data validation. They did not start Avalonia.

I used a separate temporary cache. The reader calculated SHA-256 while it read each source. I compared `BenchpackSession.SourceId` with the result from `Get-FileHash`. All 17 live packs and all 70 accepted temporary archives matched.

## Live captures

All 17 files opened without an archive warning. Each row identifies a directory under `target/bench`. The pack files are in its `packs` subdirectory. The four `kbs-host-roundtrip` rows use the CPU count and repetition suffix of the output ID. Counts include the selected trace streams. They exclude the optional symbol persist.

| Directory or boot | Regions | Samples | Spans | Memory rows | Symbols |
|---|---:|---:|---:|---:|---|
| `kbs-first-1215` | 15 | 87 | 0 | 117 | 26 linked |
| `kbs-arm-1215` | 15 | 226 | 0 | 256 | 21 embedded |
| `kbs-host-roundtrip` 1-1 | 15 | 88 | 0 | 118 | 26 linked |
| `kbs-host-roundtrip` 1-2 | 15 | 88 | 0 | 118 | 26 linked |
| `kbs-host-roundtrip` 4-1 | 15 | 505 | 0 | 535 | 26 linked |
| `kbs-host-roundtrip` 4-2 | 15 | 970 | 0 | 1,000 | 26 linked |
| `kbs-check-io` | 120 | 6,888 | 985,098 | 7,128 | 25 embedded |
| `kbs-K06-executor.spawn` | 60 | 26 | 0 | 146 | None |
| `kbs-K06-executor.spawn-latency` | 15 | 4 | 0 | 34 | None |
| `kbs-K06-heap.mimalloc` | 2 | 17,034 | 0 | 17,038 | None |
| `kbs-K06-io.iobuffer` | 135 | 1,261 | 0 | 1,531 | None |
| `kbs-K06-io.multi-file` | 1 | 73,588 | 2,277,937 | 73,590 | None |
| `kbs-sched-scheduler.dispatch` | 100 | 147,172 | 0 | 147,372 | None |
| `kbs-sched-scheduler.handoff` | 55 | 7,222 | 0 | 7,332 | None |
| `kbs-sched-scheduler.lifecycle` | 35 | 4,760 | 0 | 4,830 | None |
| `kbs-sched-scheduler.wake` | 1,792 | 25,174 | 0 | 28,758 | None |
| `kbs-sched-irq.wake` | 1,056 | 254 | 0 | 2,366 | None |

The multi-file capture reported **truncated sampling**. Its commit reported 5,505 lost samples, 5,505 lost memory events, 212 lost spans and 487 unmatched spans. The last four CPU snapshots reported 1,352, 1,372, 1,390 and 1,391 lost samples. Their sum was 5,505. The reader retained this loss information even though the suite status was `passed`.

## Temporary inputs

The manual checks used 80 temporary archives. The reader accepted 20 without a warning, opened 50 with warnings and rejected 10. The rejected inputs had no valid trace commit. The 50 recoverable cases included 44 damaged tails. Each of these 44 cases retained the preceding valid trace data. No test source or fixture was added to either repository.

| ID | Observed result |
|---|---|
| I01 | All 141 cached protobuf chunks decoded. They contained 139,483 samples. Two reconstructed archives used the original chunk and debug payloads from `session_1-3c22e63c7909c896` and `session_4-64c1a3d7697efd61`. Synthetic v2 commits gave 1,393 and 29,824 samples. A separate synthetic v1 commit carried legacy sample, memory and span CSV data. |
| I02–I03 | An incomplete file header, a bad version and a nonzero file reservation failed. Short record headers, paths, data and commits stopped the scan. Bad magic, version, header size, kind, sequence, flags, reservation, path hash and data hash produced byte offsets. A clean record boundary gave no warning. |
| I04 | With interleaved A and B and a commit for B only, the reader returned B only. With both commits it returned both. It retained skipped and seven-digit IDs. Numeric order was 999999, then 1000000. A duplicate target, replayed commit, conflicting IDs, missing manifest count, invalid JSON, duplicate JSON property, unsupported schema, inconsistent clocks or incompatible stream flags stopped the scan. |
| I05 | Invalid UTF-8, absolute paths, dot components, backslashes, empty components, an oversized path declaration and a maximum unsigned data length stopped the scan. Two names that map to the same component produced a conflict. A cache directory junction failed before any file reached the target. |
| I06 | An empty committed region survived with no stream records. A metadata-only region and a zero-width interval also survived. A header and uncommitted data alone failed. The symbol group did not add a region. |
| I07 | Nine protobuf inputs gave the same result through both `Read` and `CountSamples`, for both byte arrays and files. Schema 1 and 2 decoded. Unsupported schema 3, bad wire data, invalid core or target, excessive depth and a missing kind vector in schema 2 failed. Unknown frame kind 79 and unwind bit 8192 survived. |
| I08 | The quoted span tag retained a newline, double quotes and a comma. Decimal span ID 7 remained distinct from legacy object ID `0xffff800000000001`. The BOM, CRLF, LF and final line without a newline were accepted. A malformed field reported CSV line 2 and `start_ns`. |
| I09 | Raw time 150 ns produced 130 ns after a 20 ns pause. A separate input retained adjusted time zero. Overlapping and adjacent shifted intervals with a 30 ns union gave 120 ns. The unsigned upper clock bound retained 18446744073709551615. |
| I10 | The repeated core snapshots 2, 2, 5 on aggregate and per-core targets yielded 5 for the first persist. The next persist retained 5. The next run reported 1. Each snapshot retained a single 20 ns pause. |
| M01–M02 | Three aggregate spans and their three per-core copies produced three selected spans. The two shard files alone gave three spans with a coverage warning. Repeated timestamps and chunk 0 in two different persists survived. |
| Y03–Y04 | A different output ID in the symbol index left 15 linked regions visible. A truncated embedded blob and a blob with a valid FNV hash but a different SHA-256 each left all 15 ARM64 regions visible with a symbol warning. A changed output ID in the second region retained only region 1. |

## Recovery and limits

The first checksum fault exposed a reader defect. The failed record left bytes in the incremental SHA-256 state. Extraction of the previous valid record then failed. The reader now resets the hash before it checks the FNV result. The repeated checks preserved the earlier rows for both a damaged commit and a damaged data record.

Reopening the 29,824-sample input reused the same 31 cache files. A one-byte edit to an extracted copy caused a cache checksum error. The source digest stayed the same. A pre-canceled call raised `TaskCanceledException`. Cancellation during the embedded I/O import raised `OperationCanceledException` and left zero cache files. Four overlapping imports of the first linked pack all completed. The cache contained one copy of each of its 45 trace records.

An intact historical archive was unavailable. The reconstructed archives verify the old payloads and synthetic framing. They cannot establish the exact state of the missing original commits. These checks did not exhaust every memory limit or simulate a power failure during a file move.
