use artifacts::{
    ArtifactManifest, BootArtifact, DriverPackageArtifact, KernelArtifact, KernelSdkArtifact,
    PublishedKernel, LoaderArtifact, find_pdb,
};
use bench::BenchCommand;
use cargo_data::{CargoMessage, CargoOutput};
use config::{
    BuildPlan, HostPlan, LaunchPlan, load_host, load_launch, load_platform,
};
use driver::{cargo_artifact, cargo_manifest, resolve_all, ResolvedComponent, TargetKind};
use disk::SystemDisk;
use dunce::canonicalize;
use pgo::{configure, execute, PgoMode};
use std::collections::BTreeMap;
use leeward_boot_image::{ImageOutput, ImageRequest, create_uefi_image};
use leeward_build_support::{CompilerInfo, path_with_rust_linkers, find_tool_in_augmented_path};
use serde_json::{from_str, json, to_vec_pretty};
use std::{env, fs};
use std::env::{split_paths, var, var_os};
use std::env::consts::{ARCH, OS};
use std::ffi::{OsStr, OsString};
use std::fs::{File, copy, create_dir_all, read_to_string, remove_file, write};
use std::io::{Read, Seek, SeekFrom, Write, stdout};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio, exit};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

mod artifacts;
mod bench;
mod benchpack;
mod cargo_data;
mod config;
mod disk;
mod driver;
mod ide;
mod pgo;
mod symbols;

#[derive(Default)]
struct BuildContext {
    pgo: PgoMode,
    artifact_base: Option<PathBuf>,
    staging_dir: Option<PathBuf>,
    kernel_environment: BTreeMap<String, String>,
    release_symbols: bool,
    reuse_boot_image: bool,
}

const DEFAULT_GDB_PORT: u16 = 1234;
const DEFAULT_SERIAL_PORT: u16 = 4321;

fn main() {
    if let Err(err) = try_main() {
        eprintln!("error: {err}");
        exit(1);
    }
}

fn try_main() -> Result<(), String> {
    let root = workspace_root();
    let mut context = BuildContext::default();
    let command = CliCommand::parse(env::args_os().skip(1))?;

    match command {
        CliCommand::Ide { offline } => ide::refresh(&root, offline, &[]),
        CliCommand::Build(options) => {
            let platform = &options.platform;
            let mut plan = load_platform(&root, platform)?;
            plan.configure_initial_process()?;
            plan.drivers.boot_drivers = options.boot_drivers;
            if let Some(dir) = options.staging_dir {
                if options.pgo || var_os("LEEWARD_DISK").is_some() {
                    return Err("--staging-dir cannot be combined with --pgo or LEEWARD_DISK".into());
                }
                context.artifact_base = Some(root.join("target/leeward-staging"));
                context.staging_dir = Some(dir);
            }
            let disk = SystemDisk::configured()?;
            if let Some(disk) = &disk {
                if plan.drivers.boot_drivers.is_some() {
                    return Err("--boot-drivers requires a new registry. LEEWARD_DISK only replaces EFI files.".into());
                }
                let output = artifact_root(&root, &plan, options.release, &context);
                let image = output.join("image").join(&plan.bootloader.output);
                context.reuse_boot_image = canonicalize(&image).is_ok_and(|path| path == disk.path);
                if options.pgo && canonicalize(&output).is_ok_and(|dir| disk.path.starts_with(dir)) {
                    return Err("LEEWARD_DISK is inside the directory that the PGO build replaces".into());
                }
            }
            if options.pgo {
                execute(&root, &plan, options.release, options.offline,
                    &options.kernel_features, options.pgo_profile.as_deref())?;
            } else {
                build_platform(
                    &root,
                    &plan,
                    &context,
                    options.release,
                    options.offline,
                    &options.kernel_features,
                )?;
            }
            if let Some(disk) = disk {
                let artifacts = load_artifact_manifest(&root, &plan, options.release)?;
                println!("==> replacing the entire EFI filesystem on {}", disk.path.display());
                disk.replace_efi(&root, &plan.bootloader.target, &artifacts.loader, &plan.initial_process)
                    .map_err(|err| format!("cannot replace EFI filesystem on {}: {err}", disk.path.display()))?;
            }
            Ok(())
        }
        CliCommand::IrqCheck { options, build_output } => {
            let platform = &options.platform;
            let plan = load_platform(&root, platform)?;
            let output = root.join("target/irq-check").join(&plan.id).join(profile(options.release));
            create_dir_all(&output)
                .map_err(|error| format!("failed to create {}: {error}", output.display()))?;
            write(output.join("results.json"), b"{\"schema\":\"leeward.irq-check.v1\",\"complete\":false,\"results\":[]}")
                .map_err(|error| format!("failed to initialize IRQ results: {error}"))?;
            let checker = probe_irq_check()?;
            let (mut kernel, _) = kernel_command(
                &root, &plan, &context, options.release, options.offline, &options.kernel_features, "check",
            )?;
            configure_irq_check(&mut kernel, &root, &plan, "kernel", &checker)?;
            let mut checks = vec![("kernel".to_string(), plan.kernel.target.clone(), kernel)];
            let sdk = create_kernel_sdk(&root, &plan, &context, options.release)?;
            for source in &plan.drivers.packages {
                let Some(manifest) = cargo_manifest(&root, source, options.offline)? else { continue };
                let component = ResolvedComponent::resolve(&manifest, None, plan.drivers.target.as_os_str(),
                    driver::cargo_target_dir(&root, &plan.id, &manifest), TargetKind::Driver, options.offline)?;
                let mut command = component.command(&root, "check", options.release, options.offline);
                component.configure_simd(&mut command)?;
                command.env("LEEWARD_KERNEL_IMPORT_LIBRARY", &sdk.import_library);
                configure_irq_check(&mut command, &root, &plan, "drivers", &checker)?;
                checks.push((component.package.info.name.clone(), plan.drivers.target.clone(), command));
            }
            let mut results = Vec::new();
            let mut failed = 0;
            let total = checks.len();
            for (component, target, mut command) in checks {
                let started = Instant::now();
                let step = format!("checking IRQ paths for {component}");
                let result = if !build_output {
                    println!("Checking IRQ paths for {component}");
                    command.args(["--quiet", "--message-format=json", "--color=never"]);
                    match command.output() {
                        Ok(output) => {
                            for line in String::from_utf8_lossy(&output.stdout).lines() {
                                match from_str::<CargoMessage>(line) {
                                    Ok(CargoMessage::CompilerMessage { message }) => {
                                        if matches!(message.level.as_str(), "error" | "failure-note") {
                                            if let Some(rendered) = message.rendered {
                                                eprint!("{rendered}");
                                            } else {
                                                eprintln!("{line}");
                                            }
                                        }
                                    }
                                    Ok(_) => {}
                                    Err(_) => eprintln!("{line}"),
                                }
                            }
                            let mut warning = false;
                            for line in String::from_utf8_lossy(&output.stderr).lines() {
                                let text = line.trim_start();
                                if text.starts_with("warning:") || text.starts_with("warning[") {
                                    warning = true;
                                    continue;
                                }
                                if warning && (line.is_empty() || line.starts_with(char::is_whitespace)) {
                                    continue;
                                }
                                warning = false;
                                if !text.starts_with("irq-check:") {
                                    eprintln!("{line}");
                                }
                            }
                            check_status(output.status, &step)
                        }
                        Err(error) => Err(format!("failed to start {step}: {error}")),
                    }
                } else {
                    run(command, &step)
                };
                if !build_output {
                    if let Err(error) = &result {
                        eprintln!("error: {error}");
                    }
                }
                if result.is_err() { failed += 1; }
                results.push(json!({
                    "component": component, "target": target,
                    "passed": result.is_ok(), "error": result.err(),
                    "seconds": started.elapsed().as_secs_f64(),
                }));
                let report = json!({
                    "schema": "leeward.irq-check.v1", "platform": plan.id,
                    "profile": profile(options.release), "complete": results.len() == total,
                    "passed": results.len() == total && failed == 0, "results": results,
                });
                let bytes = to_vec_pretty(&report).map_err(|error| error.to_string())?;
                write(output.join("results.json"), bytes)
                    .map_err(|error| format!("failed to write IRQ results: {error}"))?;
            }
            if build_output {
                println!("IRQ results: {}", output.join("results.json").display());
            }
            if failed == 0 { Ok(()) } else { Err(format!("IRQ checks failed for {failed} component(s)")) }
        }
        CliCommand::Qemu {
            platform,
            launch,
            options,
            file_serial,
        } => {
            let plan = load_platform(&root, &platform)?;
            let launch = load_launch(&root, &launch)?;
            let host_selector = options.host.as_deref().unwrap_or(OS);
            let host = load_host(&root, host_selector)?;
            run_qemu(&root, &plan, &launch, &host, options, file_serial)
        }
        CliCommand::Bench(command) => bench::execute(&root, command),
        CliCommand::Cargo(options) => {
            let platform = &options.platform;
            let plan = load_platform(&root, platform)?;
            let release = options.args.iter().any(|arg| arg == "--release");
            let offline = options.args.iter().any(|arg| arg == "--offline");

            match options.component {
                CargoComponent::Kernel => {
                    let (mut command, _) = kernel_command(&root, &plan, &context, release, offline, &[], &options.args[0])?;
                    command.args(options.args.iter().skip(1).filter(|arg| *arg != "--release" && *arg != "--offline"));
                    run(command, "running Cargo for kernel")
                }
                CargoComponent::Drivers => {
                    let sdk = create_kernel_sdk(&root, &plan, &context, release)?;
                    let mut found = false;
                    for source in &plan.drivers.packages {
                        let Some(manifest) = cargo_manifest(&root, source, offline)? else { continue };
                        found = true;
                        let component = ResolvedComponent::resolve(&manifest, None, plan.drivers.target.as_os_str(),
                            driver::cargo_target_dir(&root, &plan.id, &manifest), TargetKind::Driver, offline)?;
                        let mut command = component.command(&root, &options.args[0], release, offline);
                        component.configure_simd(&mut command)?;
                        command.env("LEEWARD_KERNEL_IMPORT_LIBRARY", &sdk.import_library);
                        command.args(options.args.iter().skip(1).filter(|arg| *arg != "--release" && *arg != "--offline"));
                        run(
                            command,
                            &format!("running Cargo for {}", manifest.display()),
                        )?;
                    }
                    if found {
                        Ok(())
                    } else {
                        Err("platform has no Cargo drivers".to_string())
                    }
                }
                CargoComponent::Loader => {
                    let observations = Mutex::new(Vec::new());
                    let (mut command, _) = loader_command(
                        &root, &plan, release, offline, &options.args[0],
                    )?;
                    command.args(options.args.iter().skip(1).filter(|arg| *arg != "--release" && *arg != "--offline"));
                    let result = run(command, "running Cargo for UEFI bootloader");
                    if let Err(error) = ide::refresh(&root, offline, &observations.into_inner().unwrap_or_default()) {
                        eprintln!("warning: cannot update rust-analyzer project: {error}");
                    }
                    result
                }
            }
        }
    }
}

enum CliCommand {
    Ide { offline: bool },
    Build(BuildOptions),
    IrqCheck {
        options: BuildOptions,
        build_output: bool,
    },
    Qemu {
        platform: String,
        launch: String,
        options: QemuOptions,
        file_serial: Option<PathBuf>,
    },
    Bench(BenchCommand),
    Cargo(CargoOptions),
}

struct CargoOptions {
    platform: String,
    component: CargoComponent,
    args: Vec<OsString>,
}

enum CargoComponent { Kernel, Drivers, Loader }

struct BuildOptions {
    release: bool,
    pgo: bool,
    pgo_profile: Option<PathBuf>,
    offline: bool,
    platform: String,
    kernel_features: Vec<String>,
    staging_dir: Option<PathBuf>,
    boot_drivers: Option<Vec<String>>,
}

struct QemuOptions {
    release: bool,
    debug: bool,
    detach: bool,
    dry_run: bool,
    console_serial: bool,
    gdb_port: u16,
    lldb_meta: bool,
    host: Option<String>,
}

impl CliCommand {
    fn parse<I>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = OsString>,
    {
        let mut raw = args.into_iter().peekable();
        if raw.peek().is_some_and(|arg| arg == "cargo") {
            raw.next();
            let mut platform = None;
            while let Some(arg) = raw.next() {
                if arg == "--platform" {
                    platform = Some(raw.next().ok_or("--platform requires a name or TOML path")?
                        .into_string().map_err(|_| "Platform selector is not UTF-8")?);
                    continue;
                }
                let component = match arg.to_str() {
                    Some("kernel") => CargoComponent::Kernel,
                    Some("drivers") => CargoComponent::Drivers,
                    Some("loader") => CargoComponent::Loader,
                    _ => return Err("Expected cargo component kernel, drivers, or loader".into()),
                };
                if raw.next().as_deref() != Some(OsStr::new("--")) {
                    return Err("Cargo component must be followed by --".into());
                }
                let args = raw.collect::<Vec<_>>();
                if args.is_empty() { return Err("Cargo passthrough requires a command".into()); }
                return Ok(Self::Cargo(CargoOptions {
                    platform: platform.ok_or("cargo requires --platform NAME|FILE")?, component, args,
                }));
            }
            return Err(usage());
        }
        let values = raw.map(|arg| arg.into_string().map_err(|_| "Command option is not UTF-8".to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        let mut args = values.into_iter().peekable();

        match args.peek().map(String::as_str) {
            Some("ide") => {
                args.next();
                let offline = args.next_if(|arg| arg == "--offline").is_some();
                if args.next().is_some() {
                    return Err(usage());
                }
                Ok(Self::Ide { offline })
            }
            Some("build" | "irq-check") => {
                let command = args.next().unwrap();
                let mut release = false;
                let mut build_output = false;
                let mut offline = false;
                let mut platform = None;
                let mut kernel_features = Vec::new();
                let mut staging_dir = None;
                let mut boot_drivers = None;
                let mut pgo = false;
                let mut pgo_profile = None;

                while let Some(arg) = args.next() {
                    match arg.as_str() {
                        "--release" => release = true,
                        "--build-output" if command == "irq-check" => build_output = true,
                        "--pgo" if command == "build" => pgo = true,
                        "--staging-dir" if command == "build" => {
                            let dir = args.next().ok_or("--staging-dir requires an empty directory")?;
                            if dir.is_empty() || dir.starts_with("--") || staging_dir.replace(PathBuf::from(dir)).is_some() {
                                return Err("Specify one empty directory with --staging-dir".into());
                            }
                        }
                        "--boot-drivers" if command == "build" => {
                            if boot_drivers.is_some() {
                                return Err("Specify --boot-drivers only once".into());
                            }
                            let names = args.next().ok_or("--boot-drivers requires a comma-separated list")?;
                            let mut drivers = Vec::new();
                            for name in names.split(',').map(str::trim) {
                                if name.is_empty() || name.starts_with("--") || drivers.iter().any(|n| n == name) {
                                    return Err(format!("Invalid or duplicate boot driver '{name}'"));
                                }
                                drivers.push(name.to_owned());
                            }
                            boot_drivers = Some(drivers);
                        }
                        "--pgo-profile" if command == "build" => {
                            pgo_profile = Some(PathBuf::from(args.next().ok_or_else(||
                                "--pgo-profile requires a directory".to_string())?));
                        }
                        "--offline" => offline = true,
                        "--platform" => {
                            platform = Some(args.next().ok_or_else(|| {
                                "--platform requires a name or TOML path".to_string()
                            })?);
                        }
                        "--kernel-feature" => {
                            kernel_features.push(args.next().ok_or_else(|| {
                                "--kernel-feature requires a feature name".to_string()
                            })?);
                        }
                        "-h" | "--help" => return Err(usage()),
                        other => {
                            return Err(format!("unknown {command} argument `{other}`\n\n{}", usage()));
                        }
                    }
                }

                if pgo_profile.is_some() && !pgo {
                    return Err("--pgo-profile requires --pgo".to_string());
                }
                let platform = platform.ok_or_else(|| format!("{command} requires --platform NAME|FILE"))?;
                let options = BuildOptions {
                    release, pgo, pgo_profile, offline, platform, kernel_features, staging_dir, boot_drivers,
                };
                Ok(if command == "irq-check" {
                    CliCommand::IrqCheck { options, build_output }
                } else { CliCommand::Build(options) })
            }
            Some("qemu") => {
                args.next();
                let mut file_serial = None;
                let mut platform = None;
                let mut launch = None;
                let mut options = QemuOptions {
                    release: false,
                    debug: false,
                    detach: false,
                    dry_run: false,
                    console_serial: false,
                    gdb_port: DEFAULT_GDB_PORT,
                    lldb_meta: false,
                    host: None,
                };

                while let Some(arg) = args.next() {
                    match arg.as_str() {
                        "--release" => options.release = true,
                        "--debug" => options.debug = true,
                        "--detach" => options.detach = true,
                        "--dry-run" => options.dry_run = true,
                        "--console-serial" => options.console_serial = true,
                        "--file-serial" => {
                            file_serial =
                                Some(PathBuf::from(args.next().ok_or_else(|| {
                                    "--file-serial requires a path".to_string()
                                })?));
                        }
                        "--gdb-port" => {
                            let port = args
                                .next()
                                .ok_or_else(|| "--gdb-port requires a port".to_string())?;
                            options.gdb_port = port
                                .parse()
                                .map_err(|_| format!("invalid gdb port `{port}`"))?;
                        }
                        "--lldb-meta" => options.lldb_meta = true,
                        "--platform" => {
                            platform = Some(args.next().ok_or_else(|| {
                                "--platform requires a name or TOML path".to_string()
                            })?);
                        }
                        "--launch" => {
                            launch = Some(args.next().ok_or_else(|| {
                                "--launch requires a name or TOML path".to_string()
                            })?);
                        }
                        "--host" => {
                            options.host = Some(args.next().ok_or_else(|| {
                                "--host requires a name or TOML path".to_string()
                            })?);
                        }
                        "-h" | "--help" => return Err(usage()),
                        other => {
                            return Err(format!("unknown qemu argument `{other}`\n\n{}", usage()));
                        }
                    }
                }

                if options.detach && options.console_serial {
                    return Err("--console-serial cannot be used with --detach".to_string());
                }

                Ok(Self::Qemu {
                    platform: platform.ok_or("qemu requires --platform")?,
                    launch: launch.ok_or("qemu requires --launch")?,
                    options, file_serial,
                })
            }
            Some("train-and-build") => {
                args.next();
                match bench::parse(args.chain(["--pgo".to_string(), "--merge".to_string()]), false)? {
                    BenchCommand::Run(options) => Ok(Self::Bench(BenchCommand::TrainAndBuild(options))),
                    _ => Err("train-and-build does not support compare".into()),
                }
            }
            Some("bench" | "correctness") => {
                let command = args.next().unwrap();
                bench::parse(args, command == "correctness").map(Self::Bench)
            }
            Some("-h" | "--help") => Err(usage()),
            Some(other) => Err(format!("unknown command `{other}`\n\n{}", usage())),
            None => Err(usage()),
        }
    }
}

fn usage() -> String {
    [
        "usage:",
        "  cargo run -p xtask -- ide [--offline]",
        "  cargo run -p xtask -- build --platform NAME|FILE [--release] [--pgo [--pgo-profile DIR]] [--offline] [--kernel-feature NAME] [--boot-drivers NAME,NAME] [--staging-dir DIR]",
        "  --boot-drivers selects the drivers to start at boot from the installed platform packages.",
        "  --staging-dir writes EFI and system files to an empty directory. Set system.partition to the OS partition GUID when building the disk.",
        "  cargo run -p xtask -- irq-check --platform NAME|FILE [--release] [--offline] [--kernel-feature NAME] [--build-output]",
        "  cargo run -p xtask -- qemu --platform NAME|FILE --launch NAME|FILE [--host NAME|FILE] [--debug] [--detach] [--console-serial] [--file-serial PATH] [--dry-run] [--release] [--gdb-port PORT] [--lldb-meta]",
        "  cargo run -p xtask -- bench [--platform NAME] [--launch NAME] [--release|--debug] [--cpus 1,2,4] [--suite NAME,NAME] [--tag TAG,TAG] [--benchpack [--symbols linked|embedded|none]] [--pgo [--merge] [--pgo-output DIR]] [--boot-image FILE] [--export-boot-image FILE] [--output FILE] [--boot-timeout-secs N] [--timeout-secs N] [--max-repetitions N] [--offline]",
        "  cargo run -p xtask -- train-and-build --platform NAME --launch NAME [BENCH_OPTIONS...]",
        "  cargo run -p xtask -- bench compare --base FILE --head FILE [--output FILE]",
        "  cargo run -p xtask -- correctness [--cpus 1,2,4] [--suite NAME] [--tag TAG] [--output FILE]",
        "  cargo run -p xtask -- cargo --platform NAME|FILE kernel|drivers|loader -- CARGO_ARGS...",
        "  irq-check shows component names and errors by default; --build-output shows full build output",
        "  bench builds the selected platform/profile image before running; --boot-image skips building",
        "  bench --benchpack requires one explicit --suite and writes one pack per boot in a fresh output directory",
        "  --symbols linked (default) stores shared symbols next to the packs",
        "  --symbols embedded includes binaries and debug data in each pack. Use --symbols none for raw addresses.",
        "  Linked and embedded release builds enable debug information unless CARGO_PROFILE_RELEASE_DEBUG is set.",
        "  LEEWARD_BENCH_C_DRIVE_CASE selects buffered, cached or write-through for io.c-drive.",
        "  build --kernel-feature kernel-bench creates a benchmark image; LEEWARD_BENCH_TAGS and LEEWARD_BENCH_SUITES select its benchmarks",
        "",
        "  build --pgo applies the latest merged profiles for the selected platform and build profile",
        "  bench --pgo builds an instrumented image and writes raw profiles; add --merge to merge them",
        "  PGO defaults to one boot with 4 CPUs; --cpus and --max-repetitions override this",
        "environment:",
        "  LEEWARD_X86_SIMD   x86 kernel and drivers. Select x86-64-v2, x86-64-v3 (default), x86-64-v4, sse3, avx2 or avx512.",
        "                    ARM64 uses NEON and ignores this variable.",
        "  LEEWARD_QEMU       QEMU executable name or path; overrides launch and host discovery",
        "  LEEWARD_FIRMWARE   direct firmware path; bypasses candidate discovery",
        "  LEEWARD_FIRMWARE_CANDIDATES path-list prepended to host firmware discovery",
        "  LEEWARD_FIRMWARE_FILES_FROM_QEMU path-list overriding launch firmware filenames",
        "  LEEWARD_DISK       build reformats the entire EFI partition of this GPT image",
        "                    and erases all EFI files. The OS partition is unchanged.",
        "                    qemu boots this disk instead of the generated image.",
        "  LEEWARD_DISK_FORMAT disk format for LEEWARD_DISK, e.g. raw or vhdx",
        r"  INIT_PROCESS      guest executable path for boot.toml, e.g. C:\System\init.exe.",
        "                    Unset or empty skips userspace. The executable must be on the system partition.",
        "  LEEWARD_QEMU_MEMORY QEMU memory size, overrides launch defaults",
        "  LEEWARD_QEMU_SMP   QEMU CPU count",
        "  LEEWARD_QEMU_SERIAL QEMU serial backend override used unless --console-serial is passed",
        "",
        "serial ports:",
        "  COM1/UART0  kernel logs and debugger metadata; debug sessions stream to LLDB on TCP port 4321",
        "                --file-serial PATH additionally records COM1 at PATH",
        "                other runs use LEEWARD_QEMU_SERIAL and default to no output",
        "                --lldb-meta enables structured debugger metadata",
    ]
    .join("\n")
}

fn run_qemu(
    root: &Path,
    plan: &BuildPlan,
    launch: &LaunchPlan,
    host: &HostPlan,
    options: QemuOptions,
    file_serial: Option<PathBuf>,
) -> Result<(), String> {
    if options.detach && options.console_serial {
        return Err("--console-serial cannot be used with --detach".to_string());
    }

    validate_launch(plan, launch, host, &options)?;
    let artifacts = load_artifact_manifest(root, plan, options.release)?;
    let boot_image = artifacts.boot_image.clone();
    let qemu = find_qemu(launch, host)?;
    let firmware = find_firmware(launch, host, &qemu)?;
    let system_disk = SystemDisk::configured()?.unwrap_or_else(|| SystemDisk {
        path: boot_image.clone(),
        format: "raw".into(),
    });
    let args = qemu_args(
        root,
        launch,
        &firmware,
        &system_disk,
        &options,
        file_serial.as_deref(),
        None,
        None,
    )?;

    assert_exists(&boot_image, "boot image")?;

    if options.debug {
        write_lldb_commands(root, &artifacts, &options)?;
    }

    if options.dry_run {
        print_command(&qemu, &args);
        return Ok(());
    }

    if let Some(path) = file_serial.as_deref() {
        let path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            root.join(path)
        };
        if let Some(parent) = path.parent() {
            create_dir_all(parent).map_err(|err| {
                format!(
                    "failed to create file-serial directory {}: {err}",
                    parent.display()
                )
            })?;
        }
    }

    if options.detach {
        spawn_qemu_detached(root, &qemu, &args, options.debug, options.gdb_port)
    } else {
        run_qemu_foreground(root, &qemu, &args, options.console_serial)
    }
}

fn check_x86_fp_state(image: &Path, kernel: bool) -> Result<(), String> {
    let objdump = CompilerInfo::read()?.tool("llvm-objdump")
        .ok_or("Missing llvm-objdump from llvm-tools-preview")?;
    let output = Command::new(objdump)
        .args(["-d", "--no-show-raw-insn", "--x86-asm-syntax=att"])
        .arg(image).output().map_err(|error| format!("Cannot disassemble {}: {error}", image.display()))?;
    if !output.status.success() {
        return Err(format!("Cannot disassemble {}: {}", image.display(), String::from_utf8_lossy(&output.stderr)));
    }
    let mut startup = false;
    let mut decoded = false;
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        if line.ends_with(">:") {
            startup = kernel && line.ends_with(" <startup_ap>:");
            continue;
        }
        let Some((address, instruction)) = line.split_once(':') else { continue };
        if !address.bytes().all(|b| b.is_ascii_hexdigit()) { continue; }
        let Some(op) = instruction.split_ascii_whitespace().next() else { continue };
        decoded = true;
        if startup && op == "fninit" || kernel && matches!(op, "fxsave64" | "fxrstor64") {
            continue;
        }
        if op.starts_with('f') || matches!(op, "wait" | "emms") || instruction.contains("%mm")
            || !kernel && op.starts_with("xrstor")
        {
            return Err(format!("{} uses x87/MMX state reserved for the current thread: {line}", image.display()));
        }
    }
    if !decoded {
        return Err(format!("No instructions decoded for {}", image.display()));
    }
    Ok(())
}

fn build_kernel_and_drivers(
    root: &Path,
    plan: &BuildPlan,
    context: &BuildContext,
    release: bool,
    offline: bool,
    kernel_features: &[String],
    ide_output: &Mutex<Vec<CargoOutput>>,
) -> Result<(KernelArtifact, KernelSdkArtifact, Vec<DriverPackageArtifact>), String> {
    let output = artifact_root(root, plan, release, context);
    create_dir_all(&output).map_err(|error| error.to_string())?;
    println!("==> building kernel");
    let kernel_artifact = build_kernel(root, plan, context, release, offline, kernel_features, ide_output)?;

    println!("==> generating kernel SDK");
    let sdk = create_kernel_sdk(root, plan, context, release)?;

    println!("==> building drivers");
    let mut drivers = resolve_all(root, plan, context, &sdk, release, offline, ide_output)?;

    if plan.kernel.import_library_machine.eq_ignore_ascii_case("X64") {
        check_x86_fp_state(&kernel_artifact.pe, true)?;
        for driver in &drivers {
            check_x86_fp_state(&driver.binary, false)?;
        }
    }

    println!("==> publishing drivers");
    publish_drivers(&output, &mut drivers)?;

    Ok((kernel_artifact, sdk, drivers))
}

fn build_platform(
    root: &Path,
    plan: &BuildPlan,
    context: &BuildContext,
    release: bool,
    offline: bool,
    kernel_features: &[String],
) -> Result<Option<BootArtifact>, String> {
    let ide_output = Mutex::new(Vec::new());
    let result = (|| {
        let output = artifact_root(root, plan, release, context);
        create_dir_all(&output)
            .map_err(|err| format!("failed to create {}: {err}", output.display()))?;

        let (kernel_artifact, sdk, drivers) =
            build_kernel_and_drivers(root, plan, context, release, offline, kernel_features, &ide_output)?;
        let debug_search_paths = vec![output.join("drivers")];

        println!("==> building UEFI bootloader");
        let loader = build_loader(root, plan, context, release, offline, &ide_output)?;

        let image = output.join("image").join(&plan.bootloader.output);
        if !context.reuse_boot_image {
            let destination = if let Some(dir) = &context.staging_dir {
                println!("==> staging UEFI files in {}", dir.display());
                ImageOutput::Directory(dir)
            } else {
                println!("==> creating UEFI boot image");
                ImageOutput::Disk(&image)
            };
            create_uefi_image(ImageRequest {
                kernel: &kernel_artifact.pe,
                loader: &loader.executable,
                initial_process: &plan.initial_process,
                target: &plan.bootloader.target,
                output: destination,
                boot_drivers: plan.drivers.boot_drivers.as_deref(),
                drivers: drivers.iter().map(|pkg| (pkg.name.as_str(), pkg.configuration.as_path(), pkg.binary.as_path())).collect(),
            }).map_err(|error| error.to_string())?;
            if context.staging_dir.is_some() {
                return Ok(None);
            }
        }

        let boot = BootArtifact { image, manifest: output.join("artifacts.json") };

        println!("==> writing artifact manifest");
        publish_artifact_manifest(
            plan,
            release,
            &output,
            &kernel_artifact,
            &sdk,
            &drivers,
            &loader,
            &boot,
            &debug_search_paths,
        )?;

        let metadata = output.join("pgo.json");
        if metadata.exists() { remove_file(metadata).map_err(|error| error.to_string())?; }
        Ok(Some(boot))
    })();
    let observations = ide_output.into_inner().unwrap_or_default();
    if let Err(error) = ide::refresh(root, offline, &observations) {
        eprintln!("warning: cannot update rust-analyzer project: {error}");
    }
    result
}
fn artifact_root(root: &Path, plan: &BuildPlan, release: bool, context: &BuildContext) -> PathBuf {
    context.artifact_base.clone()
        .unwrap_or_else(|| root.join("target/leeward"))
        .join(&plan.id)
        .join(profile(release))
}

fn kernel_command(
    root: &Path,
    plan: &BuildPlan,
    context: &BuildContext,
    release: bool,
    offline: bool,
    extra_features: &[String],
    action: impl AsRef<OsStr>,
) -> Result<(Command, ResolvedComponent), String> {
    let component = ResolvedComponent::resolve(&plan.kernel.manifest, Some(&plan.kernel.package),
        plan.kernel.target.as_os_str(), root.join("target/cargo").join(&plan.id).join("kernel"),
        TargetKind::Binary { name: plan.kernel.binary.clone(), extension: "exe" }, offline)?;
    let mut kernel = component.command(root, action, release, offline);
    kernel.envs(&context.kernel_environment);
    if context.release_symbols {
        kernel.env("CARGO_PROFILE_RELEASE_DEBUG", "2");
    }

    if plan.kernel.no_default_features {
        kernel.arg("--no-default-features");
    }
    let mut features = plan.kernel.features.clone();
    if !extra_features.iter().any(|feature| feature == "kernel-correctness")
        && configure(&mut kernel, &context.pgo, "kernel", &plan.kernel.target)?
    {
        features.push("kernel-pgo".to_string());
        kernel.env("LEEWARD_BENCH_AUTORUN", if extra_features.iter().any(|feature| feature == "kernel-bench") { "1" } else { "0" });
    }
    for feature in extra_features {
        if !features.contains(feature) {
            features.push(feature.clone());
        }
    }
    if !features.is_empty() {
        kernel.arg("--features").arg(features.join(","));
    }
    component.configure_simd(&mut kernel)?;
    Ok((kernel, component))
}

fn build_kernel(
    root: &Path,
    plan: &BuildPlan,
    context: &BuildContext,
    release: bool,
    offline: bool,
    extra_features: &[String],
    ide_output: &Mutex<Vec<CargoOutput>>,
) -> Result<KernelArtifact, String> {
    let (mut kernel, component) = kernel_command(root, plan, context, release, offline, extra_features, "build")?;
    kernel.args(["--message-format", "json-render-diagnostics", "--color", "always"]);
    let (kernel_pe, reported) = cargo_artifact(
        kernel,
        &component,
        "building PE kernel",
        ide_output,
    )?;
    let output = artifact_root(root, plan, release, context).join("kernel");
    let published = output.join("kernel.exe");
    copy_artifact(&kernel_pe, &published, "kernel PE")?;

    let published_pdb = if let Some(pdb) = find_pdb(&kernel_pe, &reported, Some(&component.package.info.name)) {
        let destination = output.join("kernel.pdb");
        copy_artifact(&pdb, &destination, "kernel PDB")?;
        Some(destination)
    } else {
        None
    };

    Ok(KernelArtifact {
        pe: published,
        debug_info: published_pdb,
    })
}

fn loader_command(
    root: &Path,
    plan: &BuildPlan,
    release: bool,
    offline: bool,
    action: impl AsRef<OsStr>,
) -> Result<(Command, ResolvedComponent), String> {
    let component = ResolvedComponent::resolve(&plan.bootloader.manifest, Some(&plan.bootloader.package),
        OsStr::new(&plan.bootloader.target), root.join("target/cargo").join(&plan.id).join("loader"),
        TargetKind::Binary { name: plan.bootloader.binary.clone(), extension: "efi" }, offline)?;
    let loader = component.command(root, action, release, offline);
    Ok((loader, component))
}

fn build_loader(
    root: &Path,
    plan: &BuildPlan,
    context: &BuildContext,
    release: bool,
    offline: bool,
    ide_output: &Mutex<Vec<CargoOutput>>,
) -> Result<LoaderArtifact, String> {
    let (mut loader, component) = loader_command(root, plan, release, offline, "build")?;
    loader.args(["--message-format", "json-render-diagnostics", "--color", "always"]);
    let (executable, _) = cargo_artifact(
        loader,
        &component,
        "building UEFI bootloader",
        ide_output,
    )?;
    let published = artifact_root(root, plan, release, context)
        .join("loader")
        .join(&plan.bootloader.binary).with_extension("efi");
    copy_artifact(&executable, &published, "UEFI bootloader")?;
    Ok(LoaderArtifact {
        executable: published,
    })
}

macro_rules! export_names {
    ($( $(#[$attr:meta])* fn $name:ident $(<$($lt:lifetime),*>)? ($($arg:ident: $ty:ty),* $(,)?) -> $result:ty; )*) => {
        const EXPORT_NAMES: &[&str] = &[$(stringify!($name)),*];
    };
}

kernel_abi::kernel_exports!(export_names);

fn create_kernel_sdk(
    root: &Path,
    plan: &BuildPlan,
    context: &BuildContext,
    release: bool,
) -> Result<KernelSdkArtifact, String> {
    let target_dir = artifact_root(root, plan, release, context).join("sdk");
    let kernel_lib = target_dir.join("kernel.lib");
    let def_path = target_dir.join("kernel.def");
    let cache_path = target_dir.join("inputs.json");
    let mut definition = String::from("LIBRARY kernel\nEXPORTS\n");
    for name in EXPORT_NAMES {
        definition.push_str("    ");
        definition.push_str(name);
        definition.push('\n');
    }
    let lld_link = find_tool_in_augmented_path("lld-link").ok_or_else(|| {
        "could not find lld-link for kernel import library generation".to_string()
    })?;
    let linker_metadata = fs::metadata(&lld_link).map_err(|error| error.to_string())?;
    let linker_modified = linker_metadata.modified().map_err(|error| error.to_string())?
        .duration_since(std::time::UNIX_EPOCH).map_err(|error| error.to_string())?.as_nanos().to_string();
    let inputs = to_vec_pretty(&json!({
        "definition": definition,
        "machine": plan.kernel.import_library_machine,
        "target": plan.kernel.target,
        "linker": lld_link,
        "linker_length": linker_metadata.len(),
        "linker_modified": linker_modified,
    })).map_err(|error| error.to_string())?;
    if kernel_lib.is_file() && fs::read(&def_path).is_ok_and(|bytes| bytes == definition.as_bytes())
        && fs::read(&cache_path).is_ok_and(|bytes| bytes == inputs)
    {
        return Ok(KernelSdkArtifact { definition_file: def_path, import_library: kernel_lib });
    }
    create_dir_all(&target_dir).map_err(|error| error.to_string())?;
    if cache_path.exists() { remove_file(&cache_path).map_err(|error| error.to_string())?; }
    write(&def_path, definition).map_err(|error| error.to_string())?;
    let mut command = Command::new(lld_link);
    command.arg("/lib").arg("/NOLOGO")
        .arg(format!("/DEF:{}", def_path.display()))
        .arg(format!("/MACHINE:{}", plan.kernel.import_library_machine))
        .arg(format!("/OUT:{}", kernel_lib.display()))
        .current_dir(root);
    if let Some(path) = path_with_rust_linkers() { command.env("PATH", path); }
    run(command, "generating kernel import library")?;
    write(cache_path, inputs).map_err(|error| error.to_string())?;
    Ok(KernelSdkArtifact { definition_file: def_path, import_library: kernel_lib })
}

fn publish_drivers(
    output: &Path,
    packages: &mut [DriverPackageArtifact],
) -> Result<(), String> {
    let directory = output.join("drivers");
    create_dir_all(&directory)
        .map_err(|err| format!("failed to create {}: {err}", directory.display()))?;
    for package in packages {
        let binary = directory.join(package.binary.file_name().ok_or_else(|| {
            format!(
                "driver binary has no filename: {}",
                package.binary.display()
            )
        })?);
        let configuration = directory.join(format!("{}.toml", package.name));
        copy_artifact(&package.binary, &binary, "driver binary")?;
        copy_artifact(
            &package.configuration,
            &configuration,
            "driver configuration",
        )?;
        package.debug_info = if let Some(pdb) = &package.debug_info {
            let destination = directory.join(format!("{}.pdb", package.name));
            copy_artifact(pdb, &destination, "driver PDB")?;
            Some(destination)
        } else {
            None
        };
        package.binary = binary;
        package.configuration = configuration;
    }
    Ok(())
}

fn publish_artifact_manifest(
    plan: &BuildPlan,
    release: bool,
    output: &Path,
    kernel: &KernelArtifact,
    sdk: &KernelSdkArtifact,
    drivers: &[DriverPackageArtifact],
    loader: &LoaderArtifact,
    boot: &BootArtifact,
    debug_search_paths: &[PathBuf],
) -> Result<(), String> {
    let relative = |path: &Path| -> Result<PathBuf, String> {
        path.strip_prefix(output).map(Path::to_path_buf)
            .map_err(|_| format!("artifact path is outside {}: {}", output.display(), path.display()))
    };
    let manifest = ArtifactManifest {
        schema: 2,
        platform: plan.id.clone(),
        profile: profile(release).to_string(),
        kernel: PublishedKernel {
            image: relative(&kernel.pe)?,
            debug: kernel.debug_info.as_deref().map(relative).transpose()?,
        },
        sdk: KernelSdkArtifact {
            definition_file: relative(&sdk.definition_file)?,
            import_library: relative(&sdk.import_library)?,
        },
        loader: relative(&loader.executable)?,
        boot_image: relative(&boot.image)?,
        boot_packages: drivers
            .iter()
            .cloned()
            .map(|mut package| {
                package.configuration = relative(&package.configuration)?;
                package.binary = relative(&package.binary)?;
                package.debug_info = package.debug_info.as_deref().map(relative).transpose()?;
                Ok(package)
            })
            .collect::<Result<Vec<_>, String>>()?,
        debug_search_paths: debug_search_paths.iter().map(|path| relative(path)).collect::<Result<Vec<_>, _>>()?,
    };
    let encoded = serde_json::to_string_pretty(&manifest)
        .map_err(|err| format!("failed to encode artifact manifest: {err}"))?;
    let path = &boot.manifest;
    write(path, encoded).map_err(|err| format!("failed to write {}: {err}", path.display()))
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask should live under a tooling/ directory")
        .parent()
        .expect("tooling/ should live under workspace root")
        .to_path_buf()
}

fn cargo(dir: &Path) -> Command {
    let cargo = var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command.current_dir(dir);

    if let Some(path) = path_with_rust_linkers() {
        command.env("PATH", path);
    }

    command
}

fn probe_irq_check() -> Result<OsString, String> {
    let executable = var_os("IRQ_CHECK").unwrap_or_else(|| "irq-check".into());
    let instructions = format!("Install the interrupt checker from the Leeward repository root with the compiler selected by rust-toolchain.toml:\n  rustup component add rustc-dev llvm-tools-preview\n  cargo install --locked --force --git https://github.com/joe3925/irq-check.git --rev {} --bins irq-check\nAdd the Cargo bin directory to PATH, or set IRQ_CHECK to the full path of irq-check.", include_str!("../../../.github/irq-check-revision").trim());
    let output = Command::new(&executable)
        .arg("--version")
        .output()
        .map_err(|error| {
            format!(
                "Cannot start {}: {error}.\n{instructions}",
                Path::new(&executable).display()
            )
        })?;
    let version = String::from_utf8_lossy(&output.stdout);
    if !output.status.success()
        || !version.starts_with("irq-check 0.1.4 ")
    {
        return Err(format!(
            "The interrupt checker version is incompatible: {version}\n{instructions}"
        ));
    }
    let interface = Command::new(&executable)
        .arg("--interface")
        .output()
        .map_err(|error| {
            format!("Cannot check the irq-check interface: {error}.\n{instructions}")
        })?;
    if !interface.status.success()
        || String::from_utf8_lossy(&interface.stdout).trim() != "irq-contracts-5"
    {
        return Err(format!(
            "The interrupt checker does not support IRQ Boolean contracts. Rebuild it from the current source.\n{instructions}"
        ));
    }
    let readiness = Command::new(&executable)
        .arg("--self-check")
        .output()
        .map_err(|error| format!("Cannot check irq-check: {error}.\n{instructions}"))?;
    if !readiness.status.success()
        || !String::from_utf8_lossy(&readiness.stdout).contains("irq-contracts-5")
    {
        return Err(format!(
            "The interrupt checker cannot load its compiler driver: {}\n{instructions}",
            String::from_utf8_lossy(&readiness.stderr)
        ));
    }
    if let Some(wrapper) = var_os("RUSTC_WRAPPER") {
        if !wrapper.is_empty() && wrapper != executable {
            return Err(
                "RUSTC_WRAPPER is already set. Clear it so irq-check can check every dependency."
                    .into(),
            );
        }
    }
    Ok(executable)
}

fn configure_irq_check(
    command: &mut Command,
    root: &Path,
    plan: &BuildPlan,
    component: &str,
    executable: &OsStr,
) -> Result<(), String> {
    let mut checked = Command::new(&executable);
    checked
        .arg("--cargo")
        .args(command.get_args())
        .current_dir(command.get_current_dir().unwrap_or(root))
        .env("IRQ_CHECK_CARGO", command.get_program());
    for (name, value) in command.get_envs() {
        if let Some(value) = value {
            checked.env(name, value);
        } else {
            checked.env_remove(name);
        }
    }
    checked.env(
        "IRQ_CHECK_REQUIRED_CRATE",
        if component == "kernel" {
            plan.kernel.package.as_str()
        } else {
            ""
        },
    );
    checked.env("CARGO_TARGET_DIR", root.join("target/cargo").join(&plan.id).join(format!("irq-check-{component}")));
    for (name, value) in [
        ("IRQ_CHECK_QUERY_STEPS", "1000000"),
        ("IRQ_CHECK_SCALAR_STEPS", "1000000"),
        ("IRQ_CHECK_ALTERNATIVES", "160"),
    ] {
        if var_os(name).is_none() { checked.env(name, value); }
    }
    *command = checked;
    Ok(())
}


fn build_std_args() -> [&'static str; 4] {
    [
        "-Zbuild-std=core,alloc,compiler_builtins,panic_abort",
        "-Zbuild-std-features=compiler-builtins-mem",
        "-Zunstable-options",
        "-Zjson-target-spec",
    ]
}

fn profile(release: bool) -> &'static str {
    if release { "release" } else { "debug" }
}

fn copy_artifact(source: &Path, destination: &Path, what: &str) -> Result<(), String> {
    let destination_dir = destination.parent().ok_or_else(|| {
        format!(
            "stable {what} path has no parent: {}",
            destination.display()
        )
    })?;

    create_dir_all(destination_dir).map_err(|err| {
        format!(
            "failed to create stable {what} directory {}: {err}",
            destination_dir.display()
        )
    })?;

    copy(source, destination).map_err(|err| {
        format!(
            "failed to copy {what} from {} to {}: {err}",
            source.display(),
            destination.display()
        )
    })?;

    Ok(())
}


struct ResolvedArtifacts {
    kernel: PathBuf,
    loader: PathBuf,
    kernel_debug: Option<PathBuf>,
    drivers: Vec<(PathBuf, Option<PathBuf>)>,
    boot_image: PathBuf,
    debug_search_paths: Vec<PathBuf>,
}

fn validate_launch(
    plan: &BuildPlan,
    launch: &LaunchPlan,
    host: &HostPlan,
    options: &QemuOptions,
) -> Result<(), String> {
    if !launch
        .compatible_platforms
        .iter()
        .any(|platform| platform == &plan.id)
    {
        return Err(format!(
            "launch `{}` is not compatible with platform `{}`",
            launch.id, plan.id
        ));
    }
    if !launch.supported_hosts.iter().any(|name| name == &host.os) {
        return Err(format!(
            "launch `{}` does not support host OS `{}` selected by host configuration `{}`",
            launch.id, host.os, host.id
        ));
    }
    if !launch.supported_host_arches.is_empty()
        && !launch
            .supported_host_arches
            .iter()
            .any(|arch| arch == ARCH)
    {
        return Err(format!(
            "launch `{}` does not support host architecture `{}`",
            launch.id,
            ARCH
        ));
    }
    if options.debug && !launch.capabilities.debug {
        return Err(format!(
            "launch `{}` does not support debugging; select a debug-capable launch",
            launch.id
        ));
    }
    if options.lldb_meta && !launch.capabilities.lldb_metadata {
        return Err(format!(
            "launch `{}` does not support LLDB metadata",
            launch.id
        ));
    }
    Ok(())
}

fn load_artifact_manifest(
    root: &Path,
    plan: &BuildPlan,
    release: bool,
) -> Result<ResolvedArtifacts, String> {
    let output = artifact_root(root, plan, release, &BuildContext::default());
    resolve_artifact_manifest(&output.join("artifacts.json"), &plan.id, profile(release))
}

fn resolve_artifact_manifest(
    path: &Path,
    platform: &str,
    profile_name: &str,
) -> Result<ResolvedArtifacts, String> {
    let output = path.parent().ok_or("Artifact manifest has no parent")?;
    let build_command = format!(
        "cargo run -p xtask -- build --platform {}{}",
        platform,
        if profile_name == "release" { " --release" } else { "" }
    );
    let source = read_to_string(path).map_err(|err| {
        format!(
            "cannot load artifacts for platform `{}` profile `{}` from {}: {err}\nrun: {build_command}",
            platform,
            profile_name,
            path.display()
        )
    })?;
    let manifest: ArtifactManifest = from_str(&source).map_err(|err| {
        format!(
            "failed to parse artifact manifest {}: {err}\nrun: {build_command}",
            path.display()
        )
    })?;
    if manifest.schema != 2 {
        return Err(format!(
            "artifact manifest {} uses schema {}, expected 2\nrun: {build_command}",
            path.display(),
            manifest.schema
        ));
    }
    if manifest.platform != platform || manifest.profile != profile_name {
        return Err(format!(
            "artifact manifest {} describes platform `{}` profile `{}`, expected `{}` `{}`\nrun: {build_command}",
            path.display(),
            manifest.platform,
            manifest.profile,
            platform,
            profile_name
        ));
    }

    let resolve = |artifact: &Path| -> Result<PathBuf, String> {
        if artifact.as_os_str().is_empty() || artifact.components().any(|part| {
            matches!(part, Component::ParentDir | Component::RootDir | Component::Prefix(_))
        }) {
            return Err(format!("artifact path must remain relative to its manifest: {}", artifact.display()));
        }
        Ok(output.join(artifact))
    };
    let kernel = resolve(&manifest.kernel.image)?;
    let kernel_debug = manifest.kernel.debug.as_ref().map(|debug| resolve(debug)).transpose()?;
    let boot_image = resolve(&manifest.boot_image)?;
    let loader = resolve(&manifest.loader)?;
    let debug_search_paths: Vec<PathBuf> = manifest
        .debug_search_paths
        .iter()
        .map(|path| resolve(path))
        .collect::<Result<Vec<_>, _>>()?;

    let mut required = vec![
        ("kernel image", kernel.clone()),
        ("boot image", boot_image.clone()),
        (
            "kernel definition file",
            resolve(&manifest.sdk.definition_file)?,
        ),
        (
            "kernel import library",
            resolve(&manifest.sdk.import_library)?,
        ),
        ("UEFI bootloader", loader.clone()),
    ];
    if let Some(debug) = &kernel_debug {
        required.push(("kernel debug information", debug.clone()));
    }
    let mut drivers = Vec::with_capacity(manifest.boot_packages.len());
    for package in &manifest.boot_packages {
        required.push(("driver configuration", resolve(&package.configuration)?));
        let binary = resolve(&package.binary)?;
        let debug = package.debug_info.as_deref().map(resolve).transpose()?;
        required.push(("driver binary", binary.clone()));
        if let Some(path) = &debug {
            required.push(("driver debug information", path.clone()));
        }
        drivers.push((binary, debug));
    }
    for directory in &debug_search_paths {
        if !directory.is_dir() {
            return Err(format!(
                "artifact debug search directory is missing: {}\nrun: {build_command}",
                directory.display()
            ));
        }
    }
    for (what, path) in required {
        assert_exists(&path, what).map_err(|err| format!("{err}\nrun: {build_command}"))?;
    }

    Ok(ResolvedArtifacts {
        kernel,
        loader,
        kernel_debug,
        drivers,
        boot_image,
        debug_search_paths,
    })
}

fn find_qemu(launch: &LaunchPlan, host: &HostPlan) -> Result<PathBuf, String> {
    if let Some(executable) =
        var_os("LEEWARD_QEMU").filter(|value| !value.as_os_str().is_empty())
    {
        let executable = executable.to_string_lossy();
        return find_in_path(&executable)
            .ok_or_else(|| format!("LEEWARD_QEMU executable was not found: {executable}"));
    }

    if let Some(path) = find_in_path(&launch.executable) {
        return Ok(path);
    }

    for pattern in &host.executable_patterns {
        let rendered = pattern
            .to_string_lossy()
            .replace("{executable}", &launch.executable);
        let path = PathBuf::from(rendered);
        if path.is_file() {
            return Ok(path);
        }
    }

    Err(format!(
        "could not find QEMU executable `{}` for launch `{}` on host `{}`; set LEEWARD_QEMU",
        launch.executable, launch.id, host.id
    ))
}

fn find_firmware(launch: &LaunchPlan, host: &HostPlan, qemu: &Path) -> Result<PathBuf, String> {
    if let Some(path) = env_path("LEEWARD_FIRMWARE") {
        return require_file(path, "LEEWARD_FIRMWARE");
    }

    let firmware_files = env_path_list("LEEWARD_FIRMWARE_FILES_FROM_QEMU")
        .unwrap_or_else(|| launch.firmware_files.clone());
    let mut candidates = env_path_list("LEEWARD_FIRMWARE_CANDIDATES").unwrap_or_default();
    for directory in &host.data_directories {
        for file in &firmware_files {
            candidates.push(directory.join(file));
        }
    }
    candidates.extend(firmware_paths_from_qemu(qemu, &firmware_files));

    candidates
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| "could not find configured firmware; set LEEWARD_FIRMWARE".to_string())
}

fn firmware_paths_from_qemu(qemu: &Path, files: &[PathBuf]) -> Vec<PathBuf> {
    let mut paths = Vec::new();

    if let Some(directory) = qemu.parent() {
        for share in [
            directory.join("share"),
            directory.join("share").join("qemu"),
        ] {
            for file in files {
                paths.push(share.join(file));
            }
        }
    }

    for prefix in qemu_prefixes(qemu) {
        for share in [prefix.join("share"), prefix.join("share").join("qemu")] {
            for file in files {
                paths.push(share.join(file));
            }
        }
    }

    paths
}

fn env_path_list(name: &str) -> Option<Vec<PathBuf>> {
    let value = var_os(name).filter(|value| !value.as_os_str().is_empty())?;
    Some(split_paths(&value).collect())
}

fn qemu_prefixes(qemu: &Path) -> Vec<PathBuf> {
    let mut prefixes = Vec::new();

    if let Some(bin_dir) = qemu.parent() {
        if let Some(prefix) = bin_dir.parent() {
            prefixes.push(prefix.to_path_buf());
        }
    }


    prefixes
}

struct QemuSerialConfig {
    primary: String,
    prefix_args: Vec<String>,
}

fn qemu_args(
    root: &Path,
    launch: &LaunchPlan,
    firmware: &Path,
    system_disk: &SystemDisk,
    options: &QemuOptions,
    file_serial: Option<&Path>,
    cpus_override: Option<usize>,
    serial_override: Option<&str>,
) -> Result<Vec<OsString>, String> {
    let memory = var("LEEWARD_QEMU_MEMORY").unwrap_or_else(|_| launch.defaults.memory.clone());
    let cpus = cpus_override.map(|cpus| cpus.to_string())
        .unwrap_or_else(|| var("LEEWARD_QEMU_SMP").unwrap_or_else(|_| launch.defaults.cpus.clone()));
    let serial = match serial_override {
        Some(primary) => QemuSerialConfig { primary: primary.to_string(), prefix_args: Vec::new() },
        None => qemu_serial_config(root, options, file_serial)?,
    };
    let values = [
        ("memory", memory),
        ("cpus", cpus),
        ("firmware", portable_path(firmware)?),
        ("system_disk", portable_path(&system_disk.path)?.replace(',', ",,")),
        ("system_disk_format", system_disk.format.clone()),
        ("primary_serial", serial.primary),
        ("gdb_port", options.gdb_port.to_string()),
    ];

    let mut templates = serial.prefix_args;
    templates.extend(launch.args.iter().cloned());

    if options.debug {
        templates.extend(launch.debug_args.iter().cloned());
    }

    templates
        .iter()
        .map(|template| render_launch_arg(template, &values).map(OsString::from))
        .collect()
}

fn render_launch_arg(template: &str, values: &[(&str, String)]) -> Result<String, String> {
    let mut rendered = template.to_string();
    for (name, value) in values {
        rendered = rendered.replace(&format!("{{{name}}}"), value);
    }
    if rendered.contains('{') || rendered.contains('}') {
        return Err(format!(
            "launch argument contains an unknown or unmatched placeholder: `{template}`"
        ));
    }
    Ok(rendered)
}

fn portable_path(path: &Path) -> Result<String, String> {
    path_string(path).map(|path| path.replace('\\', "/"))
}

fn qemu_console_serial_log_path(root: &Path) -> PathBuf {
    root.join("target").join("qemu-console-serial.log")
}

fn qemu_serial_config(
    root: &Path,
    options: &QemuOptions,
    file_serial: Option<&Path>,
) -> Result<QemuSerialConfig, String> {
    let file_log = file_serial
        .map(|path| {
            let path = if path.is_absolute() {
                path.to_path_buf()
            } else {
                root.join(path)
            };
            qemu_path_string(root, &path)
        })
        .transpose()?;

    if options.console_serial {
        let console_log = qemu_path_string(root, &qemu_console_serial_log_path(root))?;

        if let Some(file_log) = file_log {
            return Ok(QemuSerialConfig {
                primary: "chardev:leeward_com1".to_string(),
                prefix_args: vec![
                    "-chardev".to_string(),
                    format!(
                        "file,id=leeward_com1,path={console_log},logfile={file_log},logappend=off"
                    ),
                ],
            });
        }

        return Ok(QemuSerialConfig {
            primary: format!("file:{console_log}"),
            prefix_args: Vec::new(),
        });
    }

    if options.debug {
        if let Some(file_log) = file_log {
            return Ok(QemuSerialConfig {
                primary: "chardev:leeward_com1".to_string(),
                prefix_args: vec![
                    "-chardev".to_string(),
                    format!(
                        "socket,id=leeward_com1,host=127.0.0.1,port={DEFAULT_SERIAL_PORT},server=on,wait=off,nodelay=on,logfile={file_log},logappend=off"
                    ),
                ],
            });
        }

        return Ok(QemuSerialConfig {
            primary: format!("tcp:127.0.0.1:{DEFAULT_SERIAL_PORT},server=on,wait=off,nodelay=on"),
            prefix_args: Vec::new(),
        });
    }

    if let Some(file_log) = file_log {
        return Ok(QemuSerialConfig {
            primary: format!("file:{file_log}"),
            prefix_args: Vec::new(),
        });
    }

    Ok(QemuSerialConfig {
        primary: var("LEEWARD_QEMU_SERIAL").unwrap_or_else(|_| "null".to_string()),
        prefix_args: Vec::new(),
    })
}

fn path_string(path: &Path) -> Result<String, String> {
    path.to_str()
        .map(str::to_string)
        .ok_or_else(|| format!("path is not valid UTF-8: {}", path.display()))
}

fn qemu_path_string(root: &Path, path: &Path) -> Result<String, String> {
    let path = path.strip_prefix(root).unwrap_or(path);
    path_string(path).map(|path| path.replace('\\', "/"))
}

fn write_lldb_commands(
    root: &Path,
    artifacts: &ResolvedArtifacts,
    options: &QemuOptions,
) -> Result<(), String> {
    let driver_dir = artifacts.debug_search_paths.first().ok_or_else(|| {
        "artifact manifest does not contain a driver debug search path".to_string()
    })?;
    let metadata_script = root.join(".zed").join("lldb").join("leeward_meta.py");

    assert_exists(&metadata_script, "LLDB integration script")?;

    let search_paths = artifacts
        .debug_search_paths
        .iter()
        .map(|path| lldb_quote_path(path))
        .collect::<Result<Vec<_>, _>>()?
        .join(" ");
    let mut commands = vec![
        format!(
            "settings set target.debug-file-search-paths {}",
            search_paths
        ),
        format!(
            "target modules load --file {} --slide 0",
            lldb_quote_path(&artifacts.kernel)?
        ),
    ];

    if let Some(kernel_debug) = &artifacts.kernel_debug {
        commands.push(format!(
            "target symbols add {}",
            lldb_quote_path(kernel_debug)?
        ));
    }

    commands.push(format!(
        "command script import {}",
        lldb_quote_path(&metadata_script)?
    ));

    if !options.console_serial {
        commands.push(format!(
            "leeward-serial-connect 127.0.0.1 {DEFAULT_SERIAL_PORT}"
        ));
    }

    if options.lldb_meta {
        commands.push(format!(
            "leeward-meta-connect {}",
            lldb_quote_path(&driver_dir)?
        ));
    }

    let output = root.join("target").join("leeward").join("debug.lldb");
    let parent = output
        .parent()
        .ok_or_else(|| format!("LLDB command file has no parent: {}", output.display()))?;
    create_dir_all(parent)
        .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    write(&output, format!("{}\n", commands.join("\n")))
        .map_err(|err| format!("failed to write {}: {err}", output.display()))?;
    println!("Wrote LLDB commands to {}", output.display());
    Ok(())
}

fn lldb_quote_path(path: &Path) -> Result<String, String> {
    let path = path_string(path)?.replace('\\', "/").replace('"', "\\\"");
    Ok(format!("\"{path}\""))
}

fn spawn_qemu_detached(
    root: &Path,
    qemu: &Path,
    args: &[OsString],
    debug: bool,
    gdb_port: u16,
) -> Result<(), String> {
    let mut command = Command::new(qemu);
    command
        .args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    #[cfg(windows)]
    {
        const DETACHED_PROCESS: u32 = 0x00000008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x00000200;

        command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }

    #[cfg(unix)]
    {
        command.process_group(0);
    }

    let mut child = command
        .spawn()
        .map_err(|err| format!("failed to launch QEMU {}: {err}", qemu.display()))?;

    if debug {
        wait_for_qemu_to_settle(&mut child)?;
        println!(
            "QEMU started with pid {} and GDB port {gdb_port}",
            child.id()
        );
    } else {
        println!("QEMU started with pid {}", child.id());
    }

    Ok(())
}

fn run_qemu_foreground(
    root: &Path,
    qemu: &Path,
    args: &[OsString],
    console_serial: bool,
) -> Result<(), String> {
    if !console_serial {
        let status = Command::new(qemu)
            .args(args)
            .current_dir(root)
            .status()
            .map_err(|err| format!("failed to launch QEMU {}: {err}", qemu.display()))?;

        return check_status(status, "running QEMU");
    }

    let serial_log = qemu_console_serial_log_path(root);

    if let Some(parent) = serial_log.parent() {
        create_dir_all(parent).map_err(|err| {
            format!(
                "failed to create serial log directory {}: {err}",
                parent.display()
            )
        })?;
    }

    write(&serial_log, [])
        .map_err(|err| format!("failed to clear {}: {err}", serial_log.display()))?;

    let stop = Arc::new(AtomicBool::new(false));
    let tail_stop = Arc::clone(&stop);
    let tail_path = serial_log.clone();
    let tail = spawn(move || tail_serial_file(&tail_path, &tail_stop));

    let status_result = Command::new(qemu).args(args).current_dir(root).status();

    stop.store(true, Ordering::Release);
    let _ = tail.join();

    let status =
        status_result.map_err(|err| format!("failed to launch QEMU {}: {err}", qemu.display()))?;

    check_status(status, "running QEMU")
}

fn tail_serial_file(path: &Path, stop: &AtomicBool) {

    let mut offset = 0u64;
    let mut buffer = [0u8; 4096];

    loop {
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(_) => {
                if stop.load(Ordering::Acquire) {
                    return;
                }

                sleep(Duration::from_millis(25));
                continue;
            }
        };

        if let Ok(metadata) = file.metadata() {
            if metadata.len() < offset {
                offset = metadata.len();
            }
        }

        if file.seek(SeekFrom::Start(offset)).is_err() {
            if stop.load(Ordering::Acquire) {
                return;
            }

            sleep(Duration::from_millis(25));
            continue;
        }

        match file.read(&mut buffer) {
            Ok(0) => {
                if stop.load(Ordering::Acquire) {
                    return;
                }

                sleep(Duration::from_millis(25));
            }
            Ok(read) => {
                offset += read as u64;
                let _ = stdout().write_all(&buffer[..read]);
                let _ = stdout().flush();
            }
            Err(_) => {
                if stop.load(Ordering::Acquire) {
                    return;
                }

                sleep(Duration::from_millis(25));
            }
        }
    }
}

fn wait_for_qemu_to_settle(child: &mut Child) -> Result<(), String> {
    let start = Instant::now();
    let settle_time = Duration::from_secs(1);

    while start.elapsed() < settle_time {
        if let Some(status) = child
            .try_wait()
            .map_err(|err| format!("failed to query QEMU status: {err}"))?
        {
            return Err(format!(
                "QEMU exited before the debugger could attach: {status}"
            ));
        }

        sleep(Duration::from_millis(100));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::render_launch_arg;

    #[test]
    fn renders_launch_arguments_without_splitting_values() {
        let values = [("firmware", "C:/Program Files/qemu/OVMF.fd".to_string())];
        assert_eq!(
            render_launch_arg("file={firmware},readonly=on", &values).unwrap(),
            "file=C:/Program Files/qemu/OVMF.fd,readonly=on"
        );
    }

    #[test]
    fn rejects_unknown_launch_placeholders() {
        let error = render_launch_arg("{unknown}", &[]).unwrap_err();
        assert!(error.contains("unknown"));
    }
}

fn print_command(qemu: &Path, args: &[OsString]) {
    print!("{}", qemu.display());

    for arg in args {
        let arg = arg.to_string_lossy();
        print!(" {}", shell_quote(arg.as_ref()));
    }

    println!();
}

fn shell_quote(value: &str) -> String {
    if value.chars().all(|ch| {
        ch.is_ascii_alphanumeric() || matches!(ch, '/' | '.' | '_' | '-' | ':' | ',' | '=')
    }) {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn env_path(name: &str) -> Option<PathBuf> {
    var_os(name)
        .filter(|value| !value.as_os_str().is_empty())
        .map(PathBuf::from)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let name_path = Path::new(name);

    if name_path.components().count() > 1 && name_path.is_file() {
        return Some(name_path.to_path_buf());
    }

    find_executable(name, var_os("PATH")?)
}

fn find_executable(name: &str, path: OsString) -> Option<PathBuf> {
    for dir in split_paths(&path) {
        let candidate = dir.join(name);

        if candidate.is_file() {
            return Some(candidate);
        }

        if cfg!(windows) && candidate.extension().is_none() {
            let exe = candidate.with_extension("exe");

            if exe.is_file() {
                return Some(exe);
            }
        }
    }

    None
}

fn require_file(path: PathBuf, name: &str) -> Result<PathBuf, String> {
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!(
            "{name} points to a missing file: {}",
            path.display()
        ))
    }
}

fn run(mut command: Command, step: &str) -> Result<(), String> {
    let status = command
        .status()
        .map_err(|err| format!("failed to start {step}: {err}"))?;

    check_status(status, step)
}

fn check_status(status: ExitStatus, step: &str) -> Result<(), String> {
    if status.success() {
        Ok(())
    } else {
        Err(format!("{step} failed with {status}"))
    }
}

fn assert_exists(path: &Path, what: &str) -> Result<(), String> {
    if path.exists() {
        Ok(())
    } else {
        Err(format!("expected {what} at {}", path.display()))
    }
}
