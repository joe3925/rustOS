# Host capture verification

[Verification checklist](08-verification-plan.md) · [Kernel plan](04-kernel-plan.md)

These checks used Windows, the local Rust nightly and QEMU WHPX. The paths below are relative to the rustOS checkout. The generated files are local build outputs.

## K01 · Host builds and existing tests

```powershell
cargo test -p xtask --offline
cargo test -p xtask --offline --target-dir target/kbs-host-verification
cargo build -p xtask --offline --profile test --target-dir target/kbs-host-verification
$xtask = '.\target\kbs-host-verification\debug\xtask.exe'
```

Both test runs passed all 10 existing tests. The separate executable let the host checks run during other kernel builds. The tests cover existing argument parsing, profile selection, configuration, image lookup, launch substitution and console failures. The checks below exercised the new capture path.

## K03 · Selection and option order

All 12 invalid commands returned exit code 1 before a build or VM launch.

| Operation | Rejected input |
| --- | --- |
| `bench --benchpack` | Missing suite, two distinct suites, suite with `--tag`, suite with `--all`, or duplicate CPU values `4,4` |
| `bench --suite executor.runtime --benchpack` | `--pgo`, `--merge`, unknown symbol mode, or two symbol modes |
| Other commands | `--symbols linked` without capture, `correctness --benchpack`, or `train-and-build --benchpack --suite executor.runtime` |

Five valid option orders reached the output directory check. They covered all three symbol modes, the default, repeated identical suite flags, and repeated identical names in a comma-separated list. I used an occupied directory for this check. All five commands stopped before the VM launch. The four boots below exercised a valid command to completion.

## K05 · One and four CPUs with two boots each

The following command used the exported release image and its companion symbol index. Select a new report directory for a repeat run.

```powershell
$run = 'target/bench/kbs-host-roundtrip'
& $xtask bench --platform x86_64-uefi --launch qemu-x86_64-q35-whpx --release --boot-image target/bench/kbs-first-1215/boot.img --suite executor.runtime --cpus 1,4 --max-repetitions 2 --benchpack --symbols linked --output "$run/results.json"
```

The command returned 0. All four boots reported `passed` and `complete=true`. WHPX warned about unsupported ACPI and SVM feature bits and an ignored interrupt vector. These runs verify capture behavior. Do not use their wall times for baseline comparison.

| CPUs | Repetition | Output ID | Pack bytes | Samples per core in CPU order | Memory rows | Report events |
| ---: | ---: | --- | ---: | --- | ---: | ---: |
| 1 | 1 | `run-18f162990ad422d0-16336-1-1` | 140708 | 88 | 118 | 38 |
| 1 | 2 | `run-18f1629b5f0ebaac-16336-1-2` | 140809 | 88 | 118 | 38 |
| 4 | 1 | `run-18f1629e35c31938-16336-4-1` | 227788 | 127, 126, 126, 126 | 535 | 41 |
| 4 | 2 | `run-18f162a272291fcc-16336-4-2` | 321104 | 244, 217, 263, 246 | 1000 | 41 |

I used an independent Python decoder to read the v1 headers, record lengths, sequence numbers, FNV-1a checksums, commit identities and counts. Each pack had 62 records. The 15 trace commits covered trials 0 through 14 in time order. Each had one debug manifest, one aggregate sample chunk and one memory chunk. A separate symbol commit covered the linked index. Each report retained one warmup measurement per CPU. The packs had no warmup region.

The decoder read 1651 schema 2 samples. All timestamps were inside their chunk bounds. The 1771 memory rows included the start and end of each of the 60 regions. The commits reported zero dropped samples. All 158 host events matched the decoded guest events exactly. No temporary system disk remained after the four boots.

The pinned image and the original image had the same SHA-256 digest, `b77829906ce20ba758472b98544406258b4d1b673b9843b14a3879ad18561ab6`. All four packs referenced one symbol set, `66cb0964468c868efd3a24cddf8814fd49c3f6752f2b39ec29404ae587405e9c`. The decoder verified the size and SHA-256 digest of all 26 linked files. They occupied 8716288 bytes.

## Report precision and independent pack checks

The first x86 and ARM captures exposed one rounding error each in `measurement.payload.value`. In the x86 report, zero-based event 15 changed from `1420345.1965908941` on disk to `1420345.196590894` on the host. In the ARM report, event 23 changed from `165640.17744851043` to `165640.17744851045`. Both changes were one unit in the last place. Enabling `serde_json`'s `float_roundtrip` feature in xtask fixed the host decode. The four later boots above showed zero differences.

The independent wire check also passed on the two original captures. The x86 linked pack in `target/bench/kbs-first-1215` had 62 records and 140886 bytes. The ARM embedded pack in `target/bench/kbs-arm-1215` had 83 records and 102309129 bytes. All 21 embedded blobs matched their SHA-256 names. Both packs had 15 regions and zero reported sample drops.

## K06 and K09 · I/O capture with recorded loss

The later `io.c-drive` run in `target/bench/kbs-check-io` had 87 matching host and guest events. The embedded pack had 151811047 bytes and 1259 records. I verified every record checksum, the 121 commit counts and all 25 symbol blob digests. Eight block sizes each had five write, flush and read trials, for 120 measured regions. The pack held 302 sample chunks, 345 span chunks and 345 memory chunks.

The guest marked 31 regions as truncated. Their commits reported 273 dropped samples and 273 missing memory measurements. They reported zero dropped or unmatched spans. These are the recorded loss counters. This check did not independently count timer interrupts or force every buffer to overflow.

## K11 · Output collisions

Repeating the K05 command with the same directory returned exit code 1. All 40 original file digests stayed unchanged. Three additional calls rejected a report named `pinned-boot.img` during image import, a shared report and image export path, and a collision between the report and the companion index.

## K03, K10 and K11 · Direct host replay

I reconstructed `trace.json`, `trace.bin` and `trace_ready` from the first K05 pack and its report. I kept the 15 regions and their sample and memory bytes, used one shared debug record and set the symbol mode to `none`. A temporary executable under `target/kbs-host-verification` called the production `Capture::check_start` and `Capture::publish` functions. The valid input produced one 128173-byte pack.

All 37 invalid inputs returned 1. Each output directory had zero files. For changes inside the index I recalculated the index length and checksum so that validation could reach the changed field.

| Input | Cases | Faults |
| --- | ---: | --- |
| `run_start` | 7 | Absent or incorrect version, inactive capture, wrong suite, output ID, CPU count or PGO state |
| `trace_ready` | 8 | Wrong version, hash or index length, excessive index or payload length, zero, excessive or mismatched region count |
| Trace identity | 6 | Wrong schema, CPU count, repetition, output ID, suite or run ID |
| Region | 4 | Wrong ordinal, reversed interval, unknown case or empty label |
| Records and bytes | 12 | Unknown kind, wrong hash, oversized record, overlapping offset, negative chunk, gap, offset overflow, duplicate chunk, truncated or extra payload byte, removed descriptors with bytes left in place, or wrong hash on the last record |

I then supplied a reader that returned `ErrorKind::TimedOut` in place of the last payload byte. Publication returned the timeout and left no files. This check covered the host read failure. It did not fill a disk, boot an old image, or exercise VM timeout and disk retention.

Repeating publication at the same path returned 1 and preserved the original SHA-256 digest. Two simultaneous writer processes with the same output ID produced one file identical to the control. One writer returned 0 and the other reported `AlreadyExists`. This check covered simultaneous publication only. I also stopped a writer after the temporary file appeared. A 128173-byte `.tmp` file remained and no final pack existed. A retry produced a pack identical to the control. The retry left the old temporary file in place.

## K12 · Comparison and promotion

```powershell
$control = 'target/bench/ci-regression-20261125/affinity-bounded-4-performance-1/results.json'
$capture = 'target/bench/kbs-host-roundtrip/results.json'
$out = Join-Path $env:TEMP ([guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $out
& $xtask bench compare --base $control --head $control --output "$out/control.md"
& $xtask bench compare --base $control --head $capture --output "$out/head.md"
& $xtask bench compare --base $capture --head $control --output "$out/base.md"
```

The control returned 0 and wrote Markdown. Both captured inputs returned 1 and produced no Markdown. A control copy with only `benchpack_version` added to `run_start` was also rejected. The local `validate_report` function in `.github/scripts/benchmark-artifacts.py` accepted the control and rejected all three captured reports. No remote workflow or baseline promotion ran.
