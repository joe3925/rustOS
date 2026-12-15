# Kernel Bench Studio • Audit and implementation plan

**Implemented and checked on Windows · 15 December 2026**

Read the [verification record](results.md) for the checks, failures, fixes and limits. The [write-through I/O report](write-through-io.md) separates direct function timings from CPU samples. The numbered audit and plan files describe the initial state and the design.

The target workflow is one command, one registered suite and one pack per boot. The suite marks its critical regions. The kernel captures those intervals. `xtask` verifies the data, attaches the exact symbol identities and creates the final file. Studio reads new and historical captures. Ordinary benchmark runs retain their current metric path.

## Capture one suite

Use `--benchpack` to capture the measured regions of one suite. The default symbol mode is `linked`. Add `--symbols embedded` to carry the verified images and debug files in one file. Use `--symbols none` for raw analysis. New linked and embedded release builds enable debug information for the kernel and drivers unless you set `CARGO_PROFILE_RELEASE_DEBUG`. The optimizer stays on. A prebuilt image needs its matching symbol index and files for verified lookup.

```powershell
$run = Join-Path 'target/bench' ([guid]::NewGuid().ToString('N'))
cargo xtask bench --platform x86_64-uefi --launch qemu-x86_64-q35-whpx --debug --suite executor.runtime --cpus 4 --max-repetitions 1 --benchpack --output "$run/results.json"
```

The suite marks only the work it wants to capture. This excerpt shows one measured iteration in `executor_queue_stress`. Keep the warmup before the loop and reporting after the region.

```rust
let region = bench_region(handle, "batch", trial);
let timer = Stopwatch::start();
let checksum = run_task_batch(task_count, queue_value).await.checksum;
let elapsed = timer.elapsed_nanos();
drop(region);
black_box(checksum);
```

```text
<run>/
  results.json
  4cpu-repetition-1.serial.log
  4cpu-repetition-1.files/results.json
  packs/
    <output_id>.benchpack
    symbols/<set_id>/
```

Open `results.json` to inspect suite measurements. Follow the boot link to see the measured regions. Open a pack directly to inspect samples, spans, memory, symbols and losses. A linked pack travels with its `symbols` directory. An embedded pack travels alone.

## Evidence and audit files

| File | Decision it supports |
|---|---|
| [00 · Measured baseline](00-baseline.md) | Separate observed build and data results from pending tests. |
| [01 · Kernel and formats](01-kernel-and-formats-audit.md) | Preserve v1 framing, repair commit handling and support current sample, span and symbol data. |
| [02 · Studio internals](02-studio-audit.md) | Protect projects and profiles. Remove repeated decoding and incorrect aggregation. |
| [03 · Interface and workflows](03-ui-audit.md) | Fix destructive tab behavior, timeline targeting, incorrect labels and inert controls. |

## Work order

Execute each row in order unless the dependency column permits parallel work. Each linked plan contains implementation examples and acceptance criteria. Source paths in the kernel plans start at `rustOS/`. Studio paths start at `../Kernel-Bench-Studio/Kernel Bench Studio/` unless the text names the solution or repository. Priorities use P0 for integrity and compatibility blockers and P1 for remaining release work.

| Step | Work and owner | Dependency and completion gate |
|---|---|---|
| 1 | **Protect existing work.** [06 · R1–R2](06-studio-refactor-plan.md) and the tab binding in [07 · U6](07-ui-plan.md). | First take a visual baseline in an isolated profile. Guard JSON discovery, persistence, startup and close actions. Pass P01–P09 as the related UI becomes available. |
| 2 | **Set the contract.** [04 · Kernel and xtask](04-kernel-plan.md), [04a · Suite API and all critical regions](04a-suite-regions.md), [04b · Symbols](04b-symbols-plan.md). | Agree on request, identity, timing, record order, loss scope and linked or embedded symbol index. Build one vertical slice with `executor.runtime`, then cover every suite. Keep the existing metrics-only route. |
| 3 | **Restore compatibility.** [05 · I1–I4](05-import-analysis-plan.md). | Develop in parallel with step 2 after the contract is set. Read legacy and current inputs. Compare a fresh xtask pack and its independent record counts. |
| 4 | **Make results consistent.** [05 · I5–I6](05-import-analysis-plan.md) and [06 · R3–R4](06-studio-refactor-plan.md). | Use one filtered selection for all views. Move parsing, symbols, background work and export out of the shell. Retire redundant code after proving parity. |
| 5 | **Polish the workspace.** [07 · UI, navigation and quality of life](07-ui-plan.md). | Implement the control map with real data. Check the compact layout, accessibility, failure states and user settings. |
| 6 | **Verify and release.** [08 · 75 verification checks](08-verification-plan.md). | Run each relevant group during development. Repeat the full workflow on the final build. Record failures, repairs, retests and any unavailable coverage. |

## Design decisions

- **Capture authority.** Require one distinct explicit suite in capture mode. Preserve multi-suite metrics. A suite with no markers gets a clear error. A region with zero samples remains visible. Retire generic window creation while old ABI imports fail safely.
- **Symbol transport.** Freeze the actual boot inputs. Use a shared, hash-verified symbol snapshot by default and an optional embedded copy. Never guess a PDB from a matching filename or the latest build.
- **Compatibility.** Keep the archive container at v1 and trace commits at v2. Add capture metadata and a final optional symbol group. Keep legacy data readable. Fail visibly on missing or ambiguous identity.
- **Studio.** Retain Avalonia and the file-based workflow. Remove the unused destructive database startup. Keep reports read-only. Keep one timeline, five main trace views and a details drawer. The user can always inspect physical files and raw events.
- **Validation.** The new captures opened in Studio. The original legacy archives are missing. The [archive checks](results-archives.md) use their original cached data and reconstructed commit records.

## Change control and recovery

1. Check both worktrees before each phase. Preserve existing user edits, especially in `tooling/xtask/src/main.rs`, `cargo_data.rs`, `kernel/src/static_handlers.rs`, `libs/kernel_abi/src/exports.rs` and `libs/kernel_types/src/lib.rs`. Do not replace the ignored local project or its cache.
2. Keep source moves and behavior fixes reviewable separately. Use module-level imports and direct implementations. Do not add source comments or test files in this planning phase. Format only changed files. Do not create branches, commits, pushes or pull requests.
3. If the capture route fails, disable the opt-in mode and retain ordinary metrics. Keep verified packs and snapshots immutable. If a Studio update fails, reopen the last complete manifest revision and rebuild only disposable cache entries. Never repair an archive in place.
4. Close implementation only after a clean build, a fresh suite-to-export run, legacy checks, data-integrity checks and UI review. Report every unresolved defect or blocked environment. A passing checklist cannot guarantee that software has no bugs.
