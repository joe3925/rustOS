# Portable application packages

The proposed `.app` format describes the files a publisher delivers. Any manager that supports the same format version can read the same package. Each distribution chooses its installer, repository, trust policy, storage layout and update mechanism. A launcher can also run a package directly.

## Compatibility and conversion

Check the package format and the application's runtime requirements separately.

| Situation | Action |
| --- | --- |
| The manager supports the format and the system meets the runtime requirements | Use the original package. The publisher can distribute it directly or through a repository. |
| Only the package format differs | A converter can translate the metadata and rearrange the files. Preserve the executable, DLL bindings, resources and runtime requirements. No rebuild is necessary. |
| The system lacks a required DLL or named export | Report the missing requirement. Supply a compatible dependency or use a compatible application build. |
| The system cannot execute the PE machine type | Select a build for the target CPU. |

Report an unsupported format version before interpreting its fields. If a converter cannot preserve a required feature, report which feature prevented conversion.

For example, two distributions can install the same Paint executable and resolve its [directory requests](user_std.md#application-directories) differently.

| Request | Desktop bundle | Distribution with a system package manager |
| --- | --- | --- |
| `ApplicationResources` | `C:\Applications\Paint.app\resources` | `C:\Share\Paint` |
| `ApplicationConfig` | `C:\Applications\Paint.app\sandbox\config` | `C:\Users\Sam\Config\Paint` |

## Build an application

The smallest package is `Paint.app/bin/paint.exe`. A package without a manifest uses the format 1 defaults. The launcher uses the only executable in `bin/` and takes the display name from the directory. A plain executable can still run directly.

With the [SDK compiler](libs/user/sdk/build/driver.rs) on `PATH`, build a program that implements [`user_main`](libs/user/sdk/user_main.in) directly into the package. Use `--arch arm64` for AArch64.

```powershell
New-Item -ItemType Directory -Path Paint.app/bin
leeward-cc --arch x64 paint.c -o Paint.app/bin/paint.exe
```

If Paint needs a DLL, build it into the same directory and link Paint against its import library. In this example, `render.c` exports `render_init` and `paint.c` calls it.

```powershell
leeward-cc --arch x64 -shared -DLEEWARD_BUILD_DLL render.c -o Paint.app/bin/render.dll -Xlinker /implib:render.lib
leeward-cc --arch x64 paint.c render.lib -o Paint.app/bin/paint.exe
```

Keep `render.lib` on the build machine. The linker writes the import of `render_init` from `render.dll` into `paint.exe`. A second application can link the same import library and copy the same DLL into its own `bin/`. Any build system that produces these files can use this layout.

```text
Paint.app/
    bin/
        paint.exe
        render.dll
    resources/
        icon.png
    manifest.toml
```

Add `manifest.toml` for desktop metadata, runtime requirements or an explicit entry point. If `bin/` contains more than one executable, specify the entry point. Resolve paths relative to the package root and reject paths that leave it.

```toml
format = 1

[application]
id = "org.example.paint"
version = "1.0.0"
executable = "bin/paint.exe"
icon = "resources/icon.png"
```

`format` selects the package schema. `application.version` identifies the publisher's release. If Paint calls `user_known_directory`, its PE import table identifies the [named export](user_std.md#direct-dll-exports) and `user_std.dll`. The package manager can check this dependency directly.

## Resolve dependencies

Use the PE import tables as the list of required DLLs. A package check starts at the entry point, visits each imported DLL once and reports the full chain for a missing file or export. For example, `paint.exe -> render.dll -> png.dll` identifies the dependency that needs `png.dll`. Copy optional DLLs loaded by name and resources explicitly. The import tables cannot identify those files.

The kernel resolves [reserved system imports](user_std.md#kernel-loader) such as `user_std.dll` and their dependencies from the protected system directory. Supply other required DLLs in `bin/`. A manager that moves these files must preserve which DLL each import selects. Never search the writable sandbox.

Two applications can use different versions of `render.dll`. Within one process, the [loader](kernel/src/executable/program.rs) compares module names without the directory or `.dll` suffix. Use distinct import names such as `render-1.dll` and `render-2.dll` if one process needs both ABIs.

## Reuse libraries across applications

Build `render.dll` once. Paint and Editor both link against `render.lib` and ship the same `render.dll`. Each package remains complete when copied to another machine. The manager and kernel can share identical content without a global DLL registry or a second dependency list.

| Operation | Effect on two applications that use `render.dll` |
| --- | --- |
| Install Paint and Editor with identical DLLs | Use a content hash to find a candidate. Compare the bytes. Where the filesystem supports hard links, both paths can refer to one immutable file. Otherwise keep separate files. |
| Run both applications | Share eligible read-only pages. Keep writable pages, relocation targets, import slots and TLS private. |
| Update Paint with a different DLL | Stage the new files and replace Paint's references. Editor keeps its original DLL. Never modify a shared file in place. |
| Remove Editor | Remove its references. Release storage after the last reference and open mapping are gone. |

Two files with the same name and version can contain different code. Share only identical immutable files. Each publisher selects fixes for its bundled DLLs. The distribution can update system ABI libraries centrally.

## Example desktop installation

This distribution copies the package to an applications directory and rebuilds its index from that directory. Installation runs no application code. An application ID alone gives no authority to replace a package or inherit its permissions.

The launcher creates `sandbox/` inside a per-user package before the first launch. For a shared installation, give each user a separate directory under `sandbox/`. Set the desktop application's working directory to that user's directory. A command-line invocation keeps the caller's working directory.

```rust
let child = Launch::new(executable)?
    .working_directory(sandbox)?
    .spawn(queue)?;
```

The distribution maps `ApplicationConfig`, `ApplicationData`, `ApplicationCache` and `ApplicationTemp` to `config/`, `data/`, `cache/` and `temp/` under the user's sandbox. It maps `ApplicationResources` to `resources/` under the package root. These mappings also apply to command-line launches of the bundle.

Preserve the sandbox on update. Exclude it from distribution archives, package signatures and file sharing. The desktop can open the sandbox or clear temporary files directly from the application menu.

## Current support

The SDK can build the PE files today. The package launcher, installation policy and sharing across package paths are proposed changes.

- [Process launch](libs/user/user_api/src/process.rs) accepts a working directory. [File access checks](kernel/src/syscalls/syscall_impl.rs) need a separate rule to restrict writes to the application's sandbox and explicitly granted files.
- [Module lookup](kernel/src/executable/program.rs) currently searches inherited library paths after the executable directory. To enforce the bundle policy, let a launcher restrict the process's DLL search directories for direct, transitive and dynamic imports. The kernel needs only the search restrictions. It has no reason to identify a bundle.
- [The image cache](kernel/src/memory/user_pins/image.rs) currently selects candidates by path. Use a content identifier for immutable DLLs across paths. Retain the checks on page bytes, permissions and which pages can be shared. Disk sharing also requires filesystem support.
