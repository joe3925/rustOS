# ARM64 build and capture verification

[Verification matrix](08-verification-plan.md) · [Symbol verification](results-symbols.md)

These checks used the Windows working tree based on `db201a15` on 15 December 2026. QEMU ran the ARM64 UEFI image with one emulated CPU. Each benchmark used a fresh output directory and an xtask disk copy. These measurements establish functional behavior only.

## Commands

```powershell
$env:RUSTOS_QEMU_MEMORY = '1536M'
cargo xtask bench --platform aarch64-uefi --launch qemu-aarch64-virt-tcg --debug --suite executor.runtime --cpus 1 --max-repetitions 1 --benchpack --symbols embedded --output target/bench/kbs-arm-1215/results.json
cargo xtask build --platform aarch64-uefi --kernel-feature kernel-correctness
cargo xtask bench --platform aarch64-uefi --launch qemu-aarch64-virt-tcg --debug --suite executor.runtime --cpus 1 --max-repetitions 1 --benchpack --symbols embedded --output target/bench/kbs-arm-1215-fixed/results.json
cargo xtask bench --platform aarch64-uefi --launch qemu-aarch64-virt-tcg --debug --suite executor.runtime --cpus 1 --max-repetitions 1 --benchpack --symbols embedded --boot-timeout-secs 480 --timeout-secs 900 --export-boot-image target/bench/kbs-arm-1215-retry/boot.img --output target/bench/kbs-arm-1215-retry/results.json
cargo xtask build --platform aarch64-uefi
```

## Defects in the first capture

The first run passed the suite. The decoded sample records and PE metadata exposed two defects.

* `kernel_pe_info` in `kernel/src/executable/kernel_metadata.rs` set `entry_rva` to zero. LLVM read RVA `0x97f0c` from the first kernel image. The boot stub already supplies the absolute PE entry in `BootInfo.kernel_entry`. The kernel now subtracts the image base and checks the image bounds and the 32-bit RVA limit.
* All 226 unwinds stopped at `task_return_trampoline` with `BAD_STACK_READ`. The terminal address was `0xffff800000017918`. The ARM64 scheduler puts the trampoline address into register X30 when it creates a task. The unwinder treated this value as a return from a call. It subtracted four bytes and used the unwind data for `allocate_kernel_stack` at `0xffff800000017914`. That unwind tried to read past the task stack. `Aarch64Platform::unwind_next` now stops at the synthetic return address before the control PC adjustment. It keeps the terminal frame and the checks for all other stack reads.

```rust
if context.pc_is_return_address && context.pc == task_return_trampoline as *const () as u64 {
    return UnwindStep {
        pc: None,
        status: BacktraceStatus::empty(),
    };
}
```

## Boot timeout

The first repeat in `target/bench/kbs-arm-1215-fixed` reached the 120-second boot limit. The serial log stopped at the UEFI `Boot0002` start message, before the kernel stub. xtask returned exit code 1, kept the copied disk and serial log, and published no pack or results file. The retry used a 480-second boot limit.

## Capture results

The first capture and the retry passed `executor.runtime`. Each guest acknowledged version 1 and the armed state. Each disk report contained one `suite_end`, one `trace_ready` and one `run_end` in that order.

| Inspection | First capture | Retry after the fixes |
|---|---|---|
| Directory under `target/bench` | `kbs-arm-1215` | `kbs-arm-1215-retry` |
| Pack under `packs/` | `run-18f1625e09e87dac-1896-1-1.benchpack` | `run-18f16336948eb8f8-13980-1-1.benchpack` |
| Pack size in bytes | 102,309,129 | 102,324,707 |
| Trace index / payload bytes | 7,397 / 54,179 | 7,419 / 41,967 |
| Committed `queue-stress` regions | 15 | 15 |
| Unique sample sequence numbers | 226 | 163 |
| Samples outside their region | 0 | 0 |
| Dropped or overwritten samples | 0 | 0 |
| Unwind failures | 226 | 0 |
| Frames by recorded kind | 1,638 of kind 2 | 1,206 of kind 3 (ARM64 PE) |
| Runtime entry RVA / PE entry RVA | `0x0` / `0x97f0c` | `0x9821c` / `0x9821c` |
| Embedded SHA-256 matches | 21 of 21 | 21 of 21 |

I read the archive record headers and decoded the sample protobuf fields. Each archive had 83 records. The 15 `batch` commits covered trials 0 through 14. Each region had a sample chunk, a memory CSV and module metadata. The last commit contained the symbol index and 21 distinct blobs. No pack contained a separate warmup region.

The first report changed one throughput value from `165640.17744851043` to `165640.17744851045` during host JSON import. This is one unit in the last place. On retry, xtask used `serde_json` with `float_roundtrip`. All 38 host and guest events matched, including 15 durations, 15 throughput measurements and one warmup count.

All 163 retry call chains reached `task_return_trampoline` at `0xffff80000000a824`. Of these, 142 had status 64 (PE unwind) and 21 had status 98 (PE unwind with a leaf fallback). No sample had the bad stack read flag. The different sample counts are observations from two emulated boots.

LLVM identified ARM64 machine `0xaa64` and embedded DWARF sections. The retry kernel base was `0xffff800000000000`. LLVM resolved `0xffff80000009821c` to `kernel_pe_entry` in `kernel/src/main.rs` at line 88. All ten driver RSDS GUIDs and ages matched the PDB summaries. The build index contained one kernel and ten drivers. The guest loaded nine of those drivers. Only `devicetree.dll` was absent from the runtime module list.

| Retry artifact | SHA-256 |
|---|---|
| Pack | `988692f931712a4c565db142b78ff4344bd3c4a15d80b572bd729efdedf0b601` |
| Exported boot image | `c4b99731b8258fa47e1da4489f03d51948877d9b67c569baf281a35ef5acc3e3` |
| Kernel | `b3e7639100b5cc4c78ab80d75a4836e068ddabbd7839c74677ea122eb309aeed` |

All 15 retry commits had the same boot digest and symbol set ID as the exported image companion and the embedded index. All 21 companion files matched their SHA-256 digests.

## K01 build checks

All three ARM64 debug configurations produced a schema 2 artifact manifest, ten drivers, a kernel, an SDK, a boot stub and a UEFI image. I compared each SDK definition with the corresponding `__imp_` name from `llvm-nm`. All 102 names matched in each configuration. The 15 benchmark imports include five inert window functions and both region functions.

| Configuration | Result | Kernel warnings | Log under `target/bench/kbs-arm-1215` |
|---|---|---:|---|
| Separate `kernel-correctness` build | Build passed | 380 | `correctness-build.log` |
| `kernel-bench` retry | Build and capture passed | 363 | `kbs-arm-1215-retry.log` |
| Ordinary build | Build passed | 371 | `ordinary-build.log` |

Warnings included unused imports, unused code and FFI diagnostics. The logs contain the individual diagnostics. The correctness build preceded the entry RVA and trampoline changes. The benchmark retry and ordinary build included both changes.

In the correctness and ordinary images, `llvm-objdump` showed a single `ret` in `bench_kernel_submit_rip_sample` and `bench_kernel_span_end`. These paths perform no stack slice construction. `bench_kernel_span_begin`, `bench_kernel_region_begin` and `bench_kernel_region_end` return zero immediately.

This check covered the ARM64 build portion of K01 and a single-CPU `executor.runtime` capture. No correctness or ordinary VM, multi-CPU ARM64 run, other ARM64 suite, or native ARM64 hardware run was part of this check.
