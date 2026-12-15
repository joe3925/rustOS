# Studio symbol and export verification

[Checklist](08-verification-plan.md) · [Host symbol checks](results-symbols.md) · [Archive checks](results-archives.md) · [Workspace checks](results-workspace.md)

On 15 December 2026 I used Windows, .NET SDK 10.0.302 and LLVM 22.1.0. The working trees were based on Studio `427fe8f` and rustOS `db201a15`. The Studio Debug build completed with zero warnings and zero errors. PowerShell loaded the compiled infrastructure types and the application assembly. These checks used a temporary `KBS_PROFILE_DIR` and copies for all file changes.

## Inputs and counts

Each row uses a capture in `target/bench/<directory>/packs`. The address count is the sum of distinct addresses per region, run and persist. A frame with a function and no source line contributes to the name count.

| Directory | Scope | Samples | Addresses | Names | Names with line |
|---|---|---:|---:|---:|---:|
| `kbs-first-1215` | x86-64 release, all 15 regions, linked, stripped PDB | 87 | 201 | 0 | 0 |
| `kbs-arm-1215` | ARM64 debug, all 15 regions, embedded | 226 | 283 | 283 | 247 |
| `kbs-check-io` | x86-64, first `io.c-drive` region, `write.16k`, embedded | 87 | 79 | 79 | 78 |

[Host checks](results-symbols.md) give both executor pack hashes. The I/O pack SHA-256 was `6288b2121f0371bd97615e197632eb4681a2d431a9f07ef3e512af9eed1131d9`. The I/O lookup used DWARF for 16 kernel addresses and matching PDBs for 16 virtio, 4 disk, 7 partmgr, 21 volmgr and 15 fat32 addresses. Its Speedscope output had 87 samples, 87 weights, 79 shared frames and an end value of 87.

## Symbol reader

| Check | State | Observation |
|---|---|---|
| Y01 | Pass | The Studio LLVM adapter and the CLI resolved both debug PE entries to `kernel_pe_entry`. The x86-64 debug VA was `0xffff80000013b880` at `kernel/src/main.rs` line 88. The standalone ARM64 debug VA was `0xffff8000000b62e0` at line 87. The embedded ARM64 kernel used VA `0xffff800000097f0c` at line 88. All three preferred bases were `0xffff800000000000`. |
| Y01, optimized build | Pass | The release build with debug information in `kbs-final-build` had both a COFF long section name for `.debug_info` and an RSDS record. Studio used DWARF without requiring a PDB. VA `0xffff800000112df0` resolved to `kernel_pe_entry` at line 88. Its image SHA-256 was `8d52db23c7e2d615c18c9163393946f0d2a863bd620014f3fdac6f3dd734b268`. |
| Y02 | Pass | I supplied the four PDBs from [the audit](04b-symbols-plan.md) to a copy of the original DLL. Only GUID `b672fad6-f151-96bd-4c4c-44205044422e`, age 1 matched. Studio resolved `root::DriverEntry` at `drivers/root/src/lib.rs` line 32. Three incorrect files gave `IdentityMismatch`. Zero files gave `PdbMissing`. Restoring the four files resolved the same function again. |
| Y03 | Pass | The copied x86-64 pack and its snapshot verified after the platform output changed. The pack alone gave `ImageMissing` and a prompt to locate the directory. Declaring the original symbol directory restored verification. Changing one byte of a copied kernel with the same file size caused 13 identity mismatches on refresh even with a valid cached image. |
| Y04 | Pass | An ARM64 pack copied alone to a new profile contained 21 unique blobs. Its first region resolved 18 of 18 addresses. Changing a blob byte or removing the final 100 bytes preserved all 15 trace regions with warnings. [Archive checks](results-archives.md) also cover the case with a valid outer checksum and an incorrect SHA-256. |
| Y05 | Pass for the reader variants | The stripped x86-64 PDB matched the PE. LLVM linkage lookup returned distant public symbols. The DIA short-name lookup returned empty names and no lines. Studio retained raw addresses. Removing the symbol group in memory and selecting `none` gave 13 missing images in the first region. [Host checks](results-symbols.md) cover prebuilt boot inputs. |
| Y06 | Pass for the address calculations | A relocated driver at `0xffffa00010000000` with no stated size used the verified PE size of 65,536. Runtime VA `0xffffa00010002050` gave RVA `0x2050` and PE VA `0x180002050`. The legacy ELF branch kept the runtime VA. The map included the first and last byte, excluded the next byte and rejected overlapping ranges and preferred-base overflow. A range starting at UINT64_MAX − 5 excluded zero. The same VA in two runs produced one resolved symbol and one identity mismatch. |
| Y07 | Pass for failure, cancellation and repair | An absent tool, a process with nonzero exit, malformed JSON from `echo.exe` and zero records from `true.exe` each gave 18 lookup failures. Restoring LLVM resolved all 18 addresses in the same service. Canceling a live 4,096-address call terminated the call in 144 ms. A subsequent call succeeded. Explicit disposal of both redirected readers stopped handle growth in [Q04](results-workspace.md). |
| Y08 | Pass | A junction outside the pack directory was rejected. A modified relative link and a changed profile field failed inventory checks. Two distinct DLLs with the same basename, GUID and age gave an ambiguity diagnostic. |
| Y06, ELF | Pass | I compiled the existing `kernel/c/rustos_libc.c` with Clang for `x86_64-none-elf` and linked a temporary ELF executable with the entry symbol `strnlen`. The image base was `0x200000`. Manual selection resolved VA `0x201160` to line 10. Studio marked the manual image as an unverified build. |
| Y07, timeout | Pass | A local named pipe accepted the LLVM object read and supplied no bytes. The real process exceeded its 45-second deadline. The call returned `TimeoutException` after 45.56 seconds. |
| Y01, E01, optimized linked pack | Pass | Region 1 of the four-CPU `kbs-final-build` scheduler capture had 1,998 samples and 18 addresses. Studio resolved 15 with source lines and three by name. Export retained 1,998 samples and unit weights. Pack SHA-256 was `f0ef53869ea2c794f09990f530e44403c266d49ace4256ae1bc22bedaffa06a0`. |

The first PDB failure check returned `NoModuleForAddress` when the runtime record omitted the size. The resolver now retains the verified PE range if the PDB is missing or incorrect. The rerun kept the RVA and the specific PDB state. The reader also checks COFF long section names through the string table. The PE section header itself can contain an offset such as `/58`.

## Speedscope

| Check | State | Observation |
|---|---|---|
| E01, raw | Pass | I loaded all 30 aggregate protobuf chunks from the historical `session_4-64c1a3d7697efd61` cache. I compared each exported frame index with the reversed normalized input. All 62,655 frame occurrences matched. The profile had 310 shared frames, 29,824 samples, a weight sum of 29,824 and an end value of 29,824. |
| E01, mixed and resolved | Pass for JSON | Two runs with the same address produced separate frames. The recursive sample retained both occurrences of `root::DriverEntry` with source line 32. The second run kept `root.dll+0x2050`. The fully resolved ARM64 export preserved a source path and line 85 for `task_return_trampoline`. |
| E02 | Pass | After switching to ARM64 region 2 I selected CPU 0 and the interval ending at the seventh sample. The export contained six samples, six unit weights and 17 shared frames. Reusing the same title produced a distinct file and preserved the SHA-256 of the first export. |
| E03 | Pass for cancellation and I/O error | Cancellation before the export and cancellation during the legacy export both raised `OperationCanceledException`. A file used as the destination directory raised `IOException`. No partial final profile or temporary file remained. |
| E01, E03 | Not run here | Rendering the private profiles in the public web application, an access-control denial and a full scratch volume. |

## Reproduction

Build the Studio application in a separate output directory. In PowerShell, set `$bin` to its output directory, `$pack` to an absolute input path and `$scratch` to a new temporary directory. Use the following sequence for one region. Change the window index for the other regions.

```powershell
$env:KBS_PROFILE_DIR = Join-Path $scratch 'profile'
Add-Type -LiteralPath (Join-Path $bin 'Google.Protobuf.dll')
[void][Reflection.Assembly]::LoadFrom((Join-Path $bin 'KernelBenchStudio.dll'))
$token = [Threading.CancellationToken]::None
$loader = [KernelBenchStudio.Infrastructure.Projects.ProjectManifestLoader]::new()
$result = $loader.LoadFromFileAsync($pack, $token).GetAwaiter().GetResult()
if (!$result.Succeeded) { throw $result.Error }
$project = $result.Manifest
$session = $project.Sessions[0]
$window = $session.Windows[0]
$data = [KernelBenchStudio.Infrastructure.Analysis.TraceAnalyzer]::Read($window, $token)
$selection = $data.Select([System.Management.Automation.Language.NullString]::Value, $null, $null, $null, $token)
$tool = [KernelBenchStudio.Platform.ToolLocatorService]::new().FindLlvmSymbolizer()
$service = [KernelBenchStudio.Infrastructure.Symbolication.SymbolizationService]::new()
$symbols = $service.SymbolizeAsync($project, $session, $window, $selection, $tool, $token, $false).GetAwaiter().GetResult()
$symbols.Symbols.Values | Group-Object State | Format-Table Count, Name
$writer = [KernelBenchStudio.Infrastructure.Export.SpeedscopeExporter]::new()
$path = $writer.ExportAsync($scratch, $window.Name, $selection, $symbols, $token).GetAwaiter().GetResult()
$profile = (Get-Content -Raw -LiteralPath $path | ConvertFrom-Json).profiles[0]
$profile.samples.Count
$profile.weights | Measure-Object -Sum
```
