# Trace analysis verification

[Verification plan](08-verification-plan.md) · [Archive results](results-archives.md) · [Workspace results](results-workspace.md) · [Symbol results](results-symbols.md)

On 15 December 2026, the Studio Release build completed with zero warnings and zero errors. PowerShell on Windows loaded the compiled assembly and called `ProjectManifestLoader.LoadFromFileAsync`, `TraceAnalyzer.Read`, `TraceData.Select` and `AnalysisViewModel`. All input copies, generated data and exports were in temporary directories. These checks used public methods and Avalonia collections. They did not open a desktop window.

## Cached sample data

I copied all 141 cached protobuf chunks into seven temporary projects. I counted the normalized frames in Studio. I then opened each Speedscope JSON file with Python and counted the sample arrays, unit weights and frame positions. Each sample had one unit of weight. The sample and frame counts agreed with Studio for all seven projects.

| Cache directory | Chunks | Samples | Frame positions | Adjacent repeated addresses |
|---|---:|---:|---:|---:|
| `session_1-3c22e63c7909c896` | 2 | 1,393 | 15,025 | 0 |
| `session_1-4e9f1873dcfff0e4` | 56 | 57,225 | 1,588,343 | 460 |
| `session_1-a43e22a22d220a01` | 13 | 12,317 | 142,251 | 0 |
| `session_1-e1a85c356fe8f1c2` | 11 | 10,516 | 275,746 | 0 |
| `session_2-974dd5fe137f075c` | 16 | 15,783 | 73,297 | 40 |
| `session_3-21c4e01437af012e` | 13 | 12,425 | 25,945 | 37 |
| `session_4-64c1a3d7697efd61` | 30 | 29,824 | 62,655 | 144 |
| **Total** | **141** | **139,483** | **2,183,262** | **681** |

The 681 adjacent repeats occurred in 362 samples. The previous export for the last project had 62,511 positions and no input hash. The new export preserved all 144 repetitions in the current cache.

## Selection, counting and export

| ID | Result | Observation |
|---|---|---|
| M01 | Pass | For samples, spans and memory, I loaded aggregate and shard copies together, aggregate only and shards only. All three layouts gave 3 rows for All, 2 for CPU 0 and 1 for CPU 1. The shard-only import warned about incomplete coverage. |
| M02 | Pass | Two persists each began at chunk 0. Two opens gave the same six samples in the same order. Four samples at time 0 retained persist IDs 1, 1, 2, 2. |
| M03 | Pass | The leaves A and D each had 50% self share. B had two positions and one inclusive hit. Speedscope stored `[C,B,B,A]` and `[D]`. Missing RIP, an empty stack, an omitted leaf and a leading zero produced normalized depths 1, 0, 2 and 1. The empty sample retained one unknown hit. |
| M04 | Pass for counts and export | I ran symbol lookup and export twice on each of two reconstructed archives. Both opens preserved the sample counts of 1,393 and 29,824. The exported frame tables and stacks matched across opens. All indices were valid. See the image limitation below. |
| M05 | Pass | Adjacent ranges assigned the 50 ns point once. A crossing span of 110 ns contributed 50 ns and 60 ns. Its full duration stayed at 110 ns. The complete region retained the sample and zero-duration span at 200 ns. A second split at `ulong.MaxValue - 1` retained the last tick without overflow. |
| M06 | Pass | 50 of 100 physical bytes and 50 of 200 heap bytes gave 50% and 25%. Both zero denominators gave null. CPU 0 reported a reset and then deltas of 20 ns and four switches. CPU 1 retained 50 ns and two switches. A new run had no predecessor. |
| M07 | Pass | With raw addresses and with a supplied symbol map, function, source line, module, address and stack root each gave three self hits including unknowns. The recursive function retained one inclusive hit. The module had two inclusive hits across five positions. The top seven functions, Other and Unresolved totaled 100% in the larger input. |
| M08 | Pass for collections | With a page size of 250, the last pages were 3 for 501 unresolved entries, 5 for 1,001 addresses and 9 for 2,001 spans. Numeric sort gave address 1,001 and duration 2,001 ns at the end. The final address and tag each matched one row. Filtering and paging preserved the source totals. |
| M09 | Pass for public methods | The project editor saved the range [1, 5) ns for `run_1`. Reopening retained the ID, parent, run and bounds. With CPU 0 selected, the summary, sample lane, CPU lane, highlight lane and export each counted two samples at 1 ns. Changing the timeline window cleared the old highlight. |
| I09 | Pass | A sample at raw time 150 ns and a CSV span both displayed 130 ns after a 20 ns pause. The second input had explicit adjusted time 0. Both rows displayed 0 and the raw sample time stayed at 150 ns. |
| I10 | Pass | The repeated loss snapshots gave 5 dropped samples for the first run and 1 for the second. Each run reported a single pause of 20 ns. The separate truncated capture displayed sample, overwrite, span, memory and unmatched-span counts. |

The two M04 inputs used original cached sample and module records with reconstructed commit records. The first lookup returned 240 missing-image results and 96 addresses outside known module ranges. The second returned 310 addresses outside known module ranges. This check verifies that missing symbols do not remove samples. The [symbol results](results-symbols.md) cover verified images.

## Live captures

I loaded temporary copies of the [17 live captures](results-archives.md) and processed 3,461 regions. Studio counted **285,347 samples, 3,263,035 spans and 292,269 memory points**. Each capture's self-hit total equaled its sample count. The CPU selections summed to the same sample and span totals as All. The largest region, `io.multi-file`, contained 2,277,937 spans. The trace reader reported no decode issues.

The mixed-run check exposed a difference between the timeline and a saved range. The range used the run filter, but the timeline could still receive rows from another run in the same loose file. `TraceAnalyzer.Read` now applies the saved run before it builds either collection. It also retains the last memory counter before the range for each run and CPU. After reopening, the first scheduler delta remained 100 ns and the following reset remained visible.
