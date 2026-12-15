# Symbol publication and package verification

[Symbol plan](04b-symbols-plan.md) · [Verification matrix](08-verification-plan.md)

These checks used the Windows working tree based on `db201a15` on 15 December 2026. The host had Rust `1.101.0-nightly (f9ceb4a4d)` and LLVM 22.1.0. Each result covers the named host operation. The Studio UI and its cache require separate checks.

## Captures

Both boots ran `executor.runtime` with one CPU. Each archive contains 15 committed regions and one symbol group. I read the records from the archives, calculated the SHA-256 digests independently, and compared all 15 capture identities with each symbol index.

| Check | x86-64 release | ARM64 debug |
|---|---|---|
| Local output under `target/bench` | `kbs-first-1215` | `kbs-arm-1215` |
| Boot ID | `run-18f1624441bb2b54-37124-1-1` | `run-18f1625e09e87dac-1896-1-1` |
| Package mode | Linked | Embedded |
| Pack bytes | 140,886 | 102,309,129 |
| Symbol file bytes | 8,716,288 | 102,147,584 |
| File digest matches | 26 of 26 | 21 of 21 |
| Unique blobs in pack | 0 | 21 |
| Verified PE and PDB pairs | 13 of 13 | 10 of 10 |
| Kernel debug format | RSDS with `kernel.pdb` | DWARF in `kernel.exe` |
| Recalculated set ID | Pass | Pass |
| Boot, set and output ID matches | 15 of 15 | 15 of 15 |

For x86-64, all 26 files had the same size and digest in the build, the exported image's companion directory and the pack's linked snapshot. The export and the input boot image had the same SHA-256 digest. For ARM64, the pack contained the kernel image, ten driver images and ten driver PDBs. The driver inventory includes boot packages that were not loaded when the kernel took its runtime snapshot.

| Input | SHA-256 |
|---|---|
| x86-64 boot | `b77829906ce20ba758472b98544406258b4d1b673b9843b14a3879ad18561ab6` |
| x86-64 pack | `12b936a0d660eafadfd36bb0de95508eaadc3a535b60a069af26facbc065f0b1` |
| ARM64 boot | `0529760cd430c329f3a0138bffc49da5e10688001ed7cfa605778ad8686f963d` |
| ARM64 pack | `6473f2c9039716623f5685ccfe171d37bafbbc3e6b3a81f2c0f8ba7562462cc5` |

## Host checks

| Case | State | Evidence |
|---|---|---|
| Y01 · ARM64 debug | Pass | The PE header has machine `0xaa64`, base `0xffff800000000000` and entry RVA `0x97f0c`. LLVM resolved `0xffff800000097f0c` to `kernel_pe_entry` at `kernel/src/main.rs`, line 88. The manifest has `kernel.debug = null`. |
| Y02 · PDB selection | Pass | On copies of the original x86-64 driver files, `find_pdb` selected the candidate in `fd7e9de471d9e803/out` with GUID `B672FAD6-F151-96BD-4C4C-44205044422E`, age 1. After I hid this copy, the resolver rejected the other candidates. The original files stayed intact. |
| Y03 · Snapshot identity | Pass | I copied the exported x86-64 image and its companion to a fresh temporary directory. Reimport retained set ID `66cb0964468c868efd3a24cddf8814fd49c3f6752f2b39ec29404ae587405e9c`. |
| Y04 · Embedded inventory | Pass | I read each ARM64 blob, recalculated its digest and matched it to the file descriptor. The set ID was `90e6315abd5d458430fa8c947ab75e3d9d55f6afc32a9ff21a877d0126eae667`. |
| Y05 · Imported boot image | Pass | I called `symbols::prepare` with temporary copies of the exported image. An intact companion supplied 26 embedded files. A missing companion, a changed boot image and a one-byte change in a linked DLL each produced a warning and mode `none`. Explicit mode `none` supplied no blobs. |
| Y05 · Release source lines | Pass | The x86-64 release kernel PDB matched the image. LLVM returned an empty function and `??:0:0` for entry VA `0xffff800000112c60`. A matching PDB does not guarantee source lines. |
| Y01 · x86-64 release with debug level 2 | Pass for the kernel image | The 52,445,696-byte PE in `kbs-final-build/build/x86_64-uefi/release/kernel` contained `.debug_info`, `.debug_line` and an RSDS entry for `kernel.pdb`. The kernel directory contained only `kernel.exe`. LLVM resolved the entry at `0xffff800000112df0` to `kernel_pe_entry` in `kernel/src/main.rs`, line 88. |
| Y08 · Host path checks | Pass | I changed a copied companion link to `../elsewhere.pdb`. The importer rejected the descriptor and selected raw mode. The generated links contain relative names and digests. |

Use the PE's current entry RVA after a rebuild. The following commands apply to the recorded ARM64 and x86-64 images.

```powershell
$base = 'target/bench/kbs-arm-1215/build/aarch64-uefi/debug'
llvm-readobj --file-headers --sections "$base/kernel/kernel.exe"
llvm-symbolizer --functions=short --demangle --inlining=false --obj "$base/kernel/kernel.exe" 0xffff800000097f0c
llvm-readobj --coff-debug-directory "$base/drivers/root.dll"
llvm-pdbutil dump -summary "$base/drivers/root.pdb"
$kernel = 'target/bench/kbs-final-build/build/x86_64-uefi/release/kernel/kernel.exe'
llvm-readobj --file-headers --sections --coff-debug-directory $kernel
llvm-symbolizer --functions=linkage --demangle --inlining=false --obj $kernel 0xffff800000112df0
```

The kernel and driver workspaces set `debug = false` in their release profiles. For a release capture with debug information, set `CARGO_PROFILE_RELEASE_DEBUG=2` before the build. The profile name stays `release`. The boot digest and file digests identify this image. For a PE with both DWARF and RSDS, `SymbolModule::inspect` selects DWARF. The linked snapshot includes the image with its debug sections. It omits the separate PDB for this image.

These checks do not establish the Studio results for missing files, damaged archive tails, source lookup, cancellation, cache isolation or UI recovery. See Y01–Y08 in the verification matrix for those operations.
