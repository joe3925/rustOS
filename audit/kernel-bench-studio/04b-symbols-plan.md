# 04b • Bind symbols to the image that ran

[Kernel plan](04-kernel-plan.md) · [Symbol lookup in Studio](05-import-analysis-plan.md) · [Verification](08-verification-plan.md)

**Decision.** Use one symbol index inside each capture. `xtask` supplies either relative links to an immutable snapshot or the matching file bytes. Studio can open a verified capture without a manual symbol search. These are proposed options.

| Option with `--benchpack` | Contents | Use |
|---|---|---|
| `--symbols linked` (default) | Index and relative paths to files in `packs/symbols/<set-id>/`. Copy the matching files once for all CPU counts and repetitions. | Move the `packs` directory as a unit. A later rebuild cannot change the snapshot. |
| `--symbols embedded` | Index and one record for each unique image or debug file. | Move one pack. This can include private binaries and source paths in debug data. Show the size and selected mode in the command output. |
| `--symbols none` | Keep runtime ranges, build identity, capture metadata and available CodeView IDs. Omit external links and embedded bytes. | Use raw addresses or supply symbols later. |

The inspected debug `kernel.exe` is 45,619,200 bytes before driver images and PDBs. A shared snapshot avoids that cost per boot. A path to `target/rustos/.../debug` can change on the next build.

## Y1 · Prove the build identity

- [ ] In `tooling/xtask/src/main.rs:576–655` retain the actual outputs from `prepare_stub_inputs` through `build_stub`, `create_uefi_image` and `publish_artifact_manifest`. `build_platform` currently returns only `BootArtifact { image }`. Pass the exact manifest path and resolved outputs to the capture path. Use the actual `BuildContext.artifact_base`. Do not rediscover a default directory after QEMU exits.
- [ ] Snapshot the boot input and symbols together before boot. Build in a unique staging root or serialize publication so another build cannot change the files between stub creation and snapshot. Boot the pinned image. Verify bytes after copy. `boot/kernel_stub/src/main.rs:35–36` and `boot/kernel_stub/build.rs:116–126` embed kernel and driver data. Debug companions stay on the host.
- [ ] Reuse the schema 2 checks from `main.rs:1179–1281`. Keep resolved `kernel.image`, optional `kernel.debug`, `boot_packages[].binary`, optional `debug_info` and `debug_search_paths`. Preserve the platform and profile. Exclude package source paths, SDK files, unrelated directory contents and the boot disk from the symbol payload.
- [ ] Compute SHA-256 over the boot image and each selected file with a streaming Rust digest implementation. Add the host dependency only in `tooling/xtask/Cargo.toml` if needed. Compute `set_id` from a versioned, sorted, length-delimited inventory of boot digest, platform, profile, module IDs, roles, machine types, names and file digests. Omit output IDs and paths from this digest so identical inputs share a set. Record the boot digest, set ID and output ID in the capture. Verify each reused snapshot before use.
- [ ] `bench.rs:345–375` skips the build for `--boot-image`. Export a companion index and its snapshot with `--export-boot-image` when symbols are requested. For an imported image verify the companion's boot hash and file hashes. Without a match, report the reason and keep raw analysis. Never claim a complete portable bundle if verification failed. Do not attach the latest local build.
- [ ] In `capture.rs:147–171,1584–1635` include PID 0's primary `kernel.exe` mapping once. Use `program.image_base` and `program.pe_info` from `util.rs:133–145` and `executable/kernel_metadata.rs:35–64`. Carry machine, loaded base, preferred base, image size and module identity. Retain current driver records. Resolve ranges against the snapshot for that region. Flag an ambiguous module load or unload. Do not infer AMD64 from the 64-bit frame tag. Preserve historical ELF hints.

## Y2 · Publish the correct driver PDB

The inspected published `root.dll` and one Cargo output have this SHA-256 digest.

```text
1D61EC2BDE4D5B9F94CD6176ABA0DE637224D285EE2ED3A5C04BABF9B30C499D
```

LLVM 22.1.0 reported missing `root.pdb` on the published file. At VA `0x180002050` the identical DLL next to its matching PDB resolved to `root::DriverEntry` in `drivers/root/src/lib.rs:32`. Four local PDB candidates had age 1 and different GUIDs. See [K5](01-kernel-and-formats-audit.md).

- [ ] Reproduce on a clean build. Inspect `driver.rs:373–377,468–489` and `cargo_data.rs:93–107`. Retain candidate debug files from the same package, target and build invocation. Check compiler filenames, adjacent outputs and the matching package's reported output directory where applicable. A build-script directory alone does not establish identity.
- [ ] Compare the PE CodeView RSDS GUID and age with the PDB internal GUID and age. For a fallback Cargo output require an identical DLL digest too. Deduplicate identical candidates. Report missing, conflicting or unsupported NB10 data. Use the existing LLVM tools for audit evidence. Select a host parser or pinned tool for the implementation and verify its byte order against the four files.
- [ ] Pass only verified PDBs to `publish_drivers` and `publish_artifact_manifest`. Keep the image even with no companion. Check for embedded DWARF first on the kernel. Some release files have no debug data. Report coverage per module without fabricating source locations.

## Y3 · Add one optional symbol group

Use the existing kinds and zero flags. A new kind would stop the old reader at `BenchpackArchiveReader.cs:237–284`. Add one final persist under the first real region and run, with a fresh persist ID. Set `purpose` to `symbols` in its v2 commit. Keep the same window, run and bounds as its parent. Include `data_record_count` for the index and blobs. Do not count this group as a second trace, time interval, loss snapshot or measurement.

```text
.../persists/persist_<id>/symbols/index.json
.../persists/persist_<id>/symbols/blobs/<sha256>.bin
.../persists/persist_<id>/persist_commit.json
```

Use kind 2 for the index and kind 1 for each embedded blob. Linked packs omit blobs. Mode `none` omits the complete symbol group and retains the runtime metadata on each region. The schema is `rustos.benchpack.symbols.v1`. The index contains output ID, boot SHA-256, set ID, platform, profile, mode, modules and files. A module maps the runtime identity to image and optional debug digests. Each file has role, canonical basename, size, SHA-256 and either a relative link or blob key. Store PE machine, debug format and available CodeView identity. Use deterministic order. Preserve all committed trace data if an optional symbol tail is incomplete.

Use binary mode and bounded streaming for blobs. Verify FNV-1a for the archive record and SHA-256 for the file. FNV detects damage. A matching digest in a supplied pack does not establish the author's identity.

## Y4 · Resolve once, then reuse

In Studio restrict linked files to the approved snapshot beneath the pack directory. Validate all path components and resolved filesystem targets. Reject absolute paths, parent traversal and escaping links. For embedded content use the validated record offsets. Never run a supplied file. Use only the host's configured symbolizer.

```csharp
await using var input = File.OpenRead(candidate);
if (input.Length != entry.Size)
    throw new InvalidDataException("Symbol file size differs from the index.");

var actual = await SHA256.HashDataAsync(input, cancellationToken);
if (!actual.AsSpan().SequenceEqual(Convert.FromHexString(entry.Sha256)))
    throw new InvalidDataException("Symbol file does not match this capture.");

input.Position = 0;
await input.CopyToAsync(stagedFile, cancellationToken);
```

Before publication, check the staged digest, machine type and debug identity. Put the image and matching PDB together in a private cache directory keyed by the hash pair. Give the PDB the validated basename that the PE references. Resolve only needed modules. A missing linked directory offers **Locate symbols**. A mismatch stays unresolved. For old packs with insufficient identity, require explicit manual selection and display the unverified state.

**Exit criteria.** Run Y01–Y08. Move a linked directory. Move an embedded pack alone. Rebuild the same platform and reopen the old capture. All three must retain the correct mapping or show an explicit missing or mismatched state.
