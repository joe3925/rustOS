# Report and local profile checks • 15 December 2026

**Scope** — Windows, .NET 10. Built Kernel Bench Studio with a temporary artifacts directory and NuGet audit disabled. The build produced zero warnings and zero errors. PowerShell called the compiled report reader, view model, archive reader and local profile server. Temporary JSON inputs exercised the data paths. No browser or external service received data.

## Report import

| Check | Result | Evidence |
| --- | --- | --- |
| I11 | Pass | Opened `target/bench/x86_64-uefi/release/results.json` and its `4cpu-repetition-1.files/results.json` guest copy, with the guest first. The host retained one 4-CPU PGO boot, 12 suites, 67 cases, 22,530 measurements and 3,454 metric groups. The guest retained zero duplicate boots. Neither report produced a trace. |
| I12 | Pass | A six-boot input included two ordinary boots and one each of failed, incomplete, PGO and captured boots. Only the two ordinary boots contributed to the performance median. All six remained available for inspection. A repeated ID with identical data produced a warning and one boot. Conflicting data for an ID, conflicting CPU counts and a conflicting capture suite each failed import. Two older boots without IDs remained distinct by source and ordinal. |
| I12 | Pass | Direction 3, unit 10, negative tolerance, duplicate sample index and a text value each excluded the affected metric. Valid sibling metrics remained visible. The reader retained unsupported numeric codes in measurements and invalid value or tolerance payloads in events. A unit change between two boots excluded that metric from the combined result. |
| I13 | Pass | The Studio median and `xtask bench compare` agreed on both temporary reports. The first 1-CPU series had samples [1, 2, 3] and [90] ns. Its boot medians were 2 and 90 ns. Studio showed 46 ns, four samples and two boots. The second series had [1, 4, 5] and [88] ns and also gave 46 ns. The separate 4-CPU series gave 98 ns. The baseline alone contained a 32 B size metric. No value replaced the missing metric. xtask reported insufficient boots for the repeated cost comparison. |
| I13 | Pass | `target/bench/irq-wake/results.json` gave 10 boots, 52 groups and 64,180 measurements. For 1 CPU and `irq.wake/uncontended`, five boots gave 5,120 samples per latency metric. Medians were 538 ns for `isr_to_resume`, 118 ns for `signal_call` and 1,339 ns for `request_to_resume`. Selection of one boot and this case reduced the display to 10 groups and 3,206 measurements. |
| I14 | Pass | Loaded the standalone report and pack from `target/bench/kbs-first-1215`. The captured `executor.runtime` boot contained 31 measurements and 15 trace windows. `OpenTraceCommand` sent exactly one request for its matching file. Changing the report output ID produced zero requests and a mismatch message. A parent-directory link and a missing target each disabled opening. |
| I14 | Pass for status matching | A temporary failed report retained its link and remained outside performance results. The identity check rejected the real passed capture. It accepted a copy with the status changed to failed in memory. No failed boot was run for this check. |

The historical host and guest PGO reports differed by one floating-point step in 415 samples. The first captured report pair differed by one step in one sample. The reader accepts this difference only between host and guest copies and reports the count. It keeps the host values. Metadata and same-schema numeric values must agree.

## Local profile transfer

| Check | Result | Evidence |
| --- | --- | --- |
| E04 | Partial | A second open with a missing local file returned `FileNotFoundException`. It canceled the previous listener with a client waiting on an incomplete request. The task completed and the original socket and file closed. The input file remained available. Browser startup, browser failure after startup and operating system file reveal were outside this check. |
| E05 | Pass for the local server | Called `ServeAsync` on IPv4 loopback with a temporary JSON file and an HTTP client with proxy use disabled. Missing origin, wrong origin, wrong path, wrong Host and POST each returned 404 with zero bytes. Correct OPTIONS returned 204 and HEAD returned 200, both with zero body bytes. GET returned 200 and 2,475 bytes. The SHA-256 matched the source file. A second connection was refused. |
| E05 | Pass for limits and cancellation | An incomplete 16,384-byte header closed the client. A shorter incomplete header closed after about five seconds. A short cancellation deadline, replacement and service disposal each completed the server task and closed its file and socket. The deadline check used 250 ms in place of the production two-minute lifetime. |

These checks cover the data paths and command events. They do not measure desktop rendering, assistive technologies, browser CORS behavior or network policy on a different host.
