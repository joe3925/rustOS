use artifacts::{
    ArtifactManifest, BootArtifact, DriverPackageArtifact, KernelArtifact, KernelSdkArtifact,
    PublishedKernel, StubArtifact,
};
use bench::BenchCommand;
use config::{
    BootPackageSource, BuildPlan, HostPlan, LaunchPlan, load_host, load_launch, load_platform,
};
use driver::{cargo_artifact, cargo_package_identity, cargo_target_dir, checkout_git, resolve_all};
use dunce::canonicalize;
use pgo::{configure, execute};
use rustos_boot_image::{ImageRequest, create_uefi_image};
use serde::Serialize;
use serde_json::{Value, from_str, json, to_vec_pretty};
use std::{env, fs};
use std::env::{split_paths, var, var_os};
use std::env::consts::{ARCH, OS};
use std::ffi::{OsStr, OsString};
use std::fs::{File, copy, create_dir_all, read_to_string, remove_file, write};
use std::io::{Read, Seek, SeekFrom, Write, stdout};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio, exit};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant};
use toml::to_string_pretty;
#[cfg(unix)]
use std::os::unix::process::CommandExt;
#[cfg(windows)]
use std::os::windows::process::CommandExt;

mod artifacts;
mod bench;
mod config;
mod driver;
mod ide;
mod pgo;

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
    let cli = Cli::parse(env::args().skip(1))?;

    match cli.command {
        CliCommand::Build(options) => {
            let platform = options
                .platform
                .as_deref()
                .ok_or_else(|| "build requires --platform NAME|FILE".to_string())?;
            let plan = load_platform(&root, platform)?;
            if options.pgo {
                return execute(&root, &plan, options.release, options.offline,
                    &options.kernel_features, options.pgo_profile.as_deref()).map(|_| ());
            }

            build_platform(
                &root,
                &plan,
                options.release,
                options.offline,
                &options.kernel_features,
            )?;
            Ok(())
        }
        CliCommand::IrqCheck { options, build_output } => {
            let platform = options.platform.as_deref()
                .ok_or_else(|| "irq-check requires --platform NAME|FILE".to_string())?;
            let plan = load_platform(&root, platform)?;
            let output = root.join("target/irq-check").join(&plan.id).join(profile(options.release));
            create_dir_all(&output)
                .map_err(|error| format!("failed to create {}: {error}", output.display()))?;
            write(output.join("results.json"), b"{\"schema\":\"rustos.irq-check.v1\",\"complete\":false,\"results\":[]}")
                .map_err(|error| format!("failed to initialize IRQ results: {error}"))?;
            let mut kernel = kernel_command(
                &root, &plan, options.release, options.offline, &options.kernel_features, "check",
            )?;
            configure_irq_check(&mut kernel, &root, &plan, "kernel")?;
            let mut checks = vec![("kernel".to_string(), plan.kernel.target.clone(), kernel)];
            let sdk = create_kernel_sdk(&root, &plan, options.release)?;
            for source in &plan.drivers.boot_packages {
                let manifest = match source {
                    BootPackageSource::LocalCargo { manifest } => manifest.clone(),
                    BootPackageSource::GitCargo { repository, revision, manifest } => {
                        let checkout = checkout_git(&root, repository, revision, options.offline)?;
                        let checkout = canonicalize(&checkout)
                            .map_err(|error| format!("failed to resolve driver checkout: {error}"))?;
                        let manifest = canonicalize(checkout.join(manifest))
                            .map_err(|error| format!("failed to resolve driver manifest: {error}"))?;
                        if !manifest.starts_with(&checkout) || !manifest.is_file() {
                            return Err(format!("git driver manifest escapes its checkout: {}", manifest.display()));
                        }
                        manifest
                    }
                    BootPackageSource::LocalFiles { .. } => continue,
                };
                let (package_id, package_name) = cargo_package_identity(&manifest)?;
                let mut command = cargo(&root);
                command.arg("check")
                    .arg("--manifest-path").arg(&manifest)
                    .args(["-p", &package_id, "--target"]).arg(&plan.drivers.target)
                    .arg("--lib").args(build_std_args())
                    .env("RUSTOS_KERNEL_IMPORT_LIBRARY", &sdk.import_library);
                if options.release { command.arg("--release"); }
                if options.offline { command.arg("--offline"); }
                configure_irq_check(&mut command, &root, &plan, "drivers")?;
                checks.push((package_name, plan.drivers.target.clone(), command));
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
                                match from_str::<Value>(line) {
                                    Ok(message) if message["reason"] == "compiler-message" => {
                                        let diagnostic = &message["message"];
                                        if matches!(diagnostic["level"].as_str(), Some("error" | "failure-note")) {
                                            if let Some(rendered) = diagnostic["rendered"].as_str() {
                                                eprint!("{rendered}");
                                            } else {
                                                eprintln!("{diagnostic}");
                                            }
                                        }
                                    }
                                    Ok(message) if message["reason"].is_string() => {}
                                    _ => eprintln!("{line}"),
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
                    "schema": "rustos.irq-check.v1", "platform": plan.id,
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
            options,
            file_serial,
        } => {
            let platform = options
                .platform
                .as_deref()
                .ok_or_else(|| "qemu requires --platform NAME|FILE".to_string())?;
            let launch = options
                .launch
                .as_deref()
                .ok_or_else(|| "qemu requires --launch NAME|FILE".to_string())?;
            let plan = load_platform(&root, platform)?;
            let launch = load_launch(&root, launch)?;
            let host_selector = options.host.as_deref().unwrap_or(OS);
            let host = load_host(&root, host_selector)?;
            run_qemu(&root, &plan, &launch, &host, options, file_serial)
        }
        CliCommand::Bench(command) => bench::execute(&root, command),
        CliCommand::Cargo(options) => {
            let platform = options
                .platform
                .as_deref()
                .ok_or_else(|| "cargo requires --platform NAME|FILE".to_string())?;
            let plan = load_platform(&root, platform)?;
            let release = options.args.iter().any(|arg| arg == "--release");
            let offline = options.args.iter().any(|arg| arg == "--offline");

            match options.component.as_str() {
                "kernel" => {
                    let (package_id, package_name) =
                        cargo_package_identity(&plan.kernel.manifest)?;
                    if package_name != plan.kernel.package {
                        return Err(format!(
                            "kernel manifest contains package `{package_name}`, expected `{}`",
                            plan.kernel.package
                        ));
                    }
                    let mut command = cargo(&root);
                    command
                        .args(&options.args)
                        .args(["--manifest-path"])
                        .arg(&plan.kernel.manifest)
                        .args(["-p", &package_id, "--target"])
                        .arg(&plan.kernel.target)
                        .args(["--bin", &plan.kernel.binary])
                        .args(build_std_args())
                        .env(
                            "CARGO_TARGET_DIR",
                            root.join("target/cargo")
                                .join(&plan.id)
                                .join("kernel"),
                        );
                    if plan.kernel.no_default_features {
                        command.arg("--no-default-features");
                    }
                    if !plan.kernel.features.is_empty() {
                        command
                            .arg("--features")
                            .arg(plan.kernel.features.join(","));
                    }
                    run(command, "running Cargo for kernel")
                }
                "drivers" => {
                    let sdk = create_kernel_sdk(&root, &plan, release)?;
                    let mut found = false;
                    for source in &plan.drivers.boot_packages {
                        let BootPackageSource::LocalCargo { manifest } = source else {
                            continue;
                        };
                        found = true;
                        let (package_id, _) = cargo_package_identity(manifest)?;
                        let mut command = cargo(&root);
                        command
                            .args(&options.args)
                            .args(["--manifest-path"])
                            .arg(manifest)
                            .args(["-p", &package_id, "--target"])
                            .arg(&plan.drivers.target)
                            .arg("--lib")
                            .args(build_std_args())
                            .env(
                                "CARGO_TARGET_DIR",
                                cargo_target_dir(&root, &plan.id, manifest),
                            )
                            .env("RUSTOS_KERNEL_IMPORT_LIBRARY", &sdk.import_library);
                        run(
                            command,
                            &format!("running Cargo for {}", manifest.display()),
                        )?;
                    }
                    if found {
                        Ok(())
                    } else {
                        Err("platform has no local Cargo drivers".to_string())
                    }
                }
                "stub" => {
                    build_platform(&root, &plan, release, offline, &[])?;
                    let (package_id, package_name) =
                        cargo_package_identity(&plan.stub.manifest)?;
                    if package_name != plan.stub.package {
                        return Err(format!(
                            "stub manifest contains package `{package_name}`, expected `{}`",
                            plan.stub.package
                        ));
                    }
                    let output = artifact_root(&root, &plan, release);
                    let mut command = cargo(&root);
                    command
                        .args(&options.args)
                        .args(["--manifest-path"])
                        .arg(&plan.stub.manifest)
                        .args(["-p", &package_id, "--target", &plan.stub.target])
                        .args(["--bin", &plan.stub.binary])
                        .args(build_std_args())
                        .env(
                            "CARGO_TARGET_DIR",
                            root.join("target/cargo").join(&plan.id).join("stub"),
                        )
                        .env(stub_rustflags_env(&plan.stub.target), &plan.stub.rustflags)
                        .env("KERNEL_PE_PATH", output.join("kernel/kernel.exe"))
                        .env(
                            "RUSTOS_BOOT_PACKAGES_MANIFEST",
                            output.join("generated/boot-packages.toml"),
                        );
                    run(command, "running Cargo for kernel stub")
                }
                other => Err(format!(
                    "unknown cargo component `{other}`; expected kernel, drivers, or stub"
                )),
            }
        }
    }
}

struct Cli {
    command: CliCommand,
}

enum CliCommand {
    Build(BuildOptions),
    IrqCheck {
        options: BuildOptions,
        build_output: bool,
    },
    Qemu {
        options: QemuOptions,
        file_serial: Option<PathBuf>,
    },
    Bench(BenchCommand),
    Cargo(CargoOptions),
}

struct CargoOptions {
    platform: Option<String>,
    component: String,
    args: Vec<String>,
}

struct BuildOptions {
    release: bool,
    pgo: bool,
    pgo_profile: Option<PathBuf>,
    offline: bool,
    platform: Option<String>,
    kernel_features: Vec<String>,
}

struct QemuOptions {
    release: bool,
    debug: bool,
    detach: bool,
    dry_run: bool,
    console_serial: bool,
    gdb_port: u16,
    lldb_meta: bool,
    platform: Option<String>,
    launch: Option<String>,
    host: Option<String>,
}

impl Cli {
    fn parse<I>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = String>,
    {
        let mut args = args.into_iter().peekable();

        match args.peek().map(String::as_str) {
            Some("build" | "irq-check") => {
                let command = args.next().unwrap();
                let mut release = false;
                let mut build_output = false;
                let mut offline = false;
                let mut platform = None;
                let mut kernel_features = Vec::new();
                let mut pgo = false;
                let mut pgo_profile = None;

                while let Some(arg) = args.next() {
                    match arg.as_str() {
                        "--release" => release = true,
                        "--build-output" if command == "irq-check" => build_output = true,
                        "--pgo" if command == "build" => pgo = true,
                        "--pgo-profile" if command == "build" => {
                            pgo_profile = Some(PathBuf::from(args.next().ok_or_else(||
                                "--pgo-profile requires a directory".to_string())?));
                        }
                        "--drivers" => {}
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
                let options = BuildOptions { release, pgo, pgo_profile, offline, platform, kernel_features };
                Ok(Self { command: if command == "irq-check" {
                    CliCommand::IrqCheck { options, build_output }
                } else { CliCommand::Build(options) } })
            }
            Some("qemu") => {
                args.next();
                let mut file_serial = None;
                let mut options = QemuOptions {
                    release: false,
                    debug: false,
                    detach: false,
                    dry_run: false,
                    console_serial: false,
                    gdb_port: DEFAULT_GDB_PORT,
                    lldb_meta: false,
                    platform: None,
                    launch: None,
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
                            options.platform = Some(args.next().ok_or_else(|| {
                                "--platform requires a name or TOML path".to_string()
                            })?);
                        }
                        "--launch" => {
                            options.launch = Some(args.next().ok_or_else(|| {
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

                Ok(Self {
                    command: CliCommand::Qemu {
                        options,
                        file_serial,
                    },
                })
            }
            Some("bench" | "correctness") => {
                let command = args.next().unwrap();
                bench::parse(args, command == "correctness").map(|command| Self {
                    command: CliCommand::Bench(command),
                })
            }
            Some("cargo") => {
                args.next();
                let mut platform = None;
                while args.peek().is_some_and(|arg| arg != "--") {
                    match args.next().unwrap().as_str() {
                        "--platform" => {
                            platform = Some(args.next().ok_or_else(|| {
                                "--platform requires a name or TOML path".to_string()
                            })?);
                        }
                        component => {
                            if args.next().as_deref() != Some("--") {
                                return Err(format!(
                                    "cargo component `{component}` must be followed by `--`"
                                ));
                            }
                            let cargo_args = args.collect::<Vec<_>>();
                            if cargo_args.is_empty() {
                                return Err(
                                    "cargo passthrough requires a Cargo command after `--`"
                                        .to_string(),
                                );
                            }
                            return Ok(Self {
                                command: CliCommand::Cargo(CargoOptions {
                                    platform,
                                    component: component.to_string(),
                                    args: cargo_args,
                                }),
                            });
                        }
                    }
                }
                Err(usage())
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
        "  cargo run -p xtask -- build --platform NAME|FILE [--release] [--pgo [--pgo-profile DIR]] [--offline] [--kernel-feature NAME]",
        "  cargo run -p xtask -- irq-check --platform NAME|FILE [--release] [--offline] [--kernel-feature NAME] [--build-output]",
        "  cargo run -p xtask -- qemu --platform NAME|FILE --launch NAME|FILE [--host NAME|FILE] [--debug] [--detach] [--console-serial] [--file-serial PATH] [--dry-run] [--release] [--gdb-port PORT] [--lldb-meta]",
        "  cargo run -p xtask -- bench [--platform NAME] [--launch NAME] [--release|--debug] [--cpus 1,2,4] [--suite NAME,NAME] [--tag TAG,TAG] [--pgo [--merge] [--pgo-output DIR]] [--boot-image FILE] [--export-boot-image FILE] [--output FILE] [--boot-timeout-secs N] [--timeout-secs N] [--max-repetitions N] [--offline]",
        "  cargo run -p xtask -- bench compare --base FILE --head FILE [--output FILE]",
        "  cargo run -p xtask -- correctness [--cpus 1,2,4] [--suite NAME] [--tag TAG] [--output FILE]",
        "  cargo run -p xtask -- cargo --platform NAME|FILE kernel|drivers|stub -- CARGO_ARGS...",
        "  irq-check shows component names and errors by default; --build-output shows full build output",
        "  bench builds the selected platform/profile image before running; --boot-image skips building",
        "  build --kernel-feature kernel-bench creates a benchmark image; RUSTOS_BENCH_TAGS and RUSTOS_BENCH_SUITES select its benchmarks",
        "",
        "  build --pgo applies the latest merged profiles for the selected platform and build profile",
        "  bench --pgo builds an instrumented image and writes raw profiles; add --merge to merge them",
        "  PGO defaults to one boot with 4 CPUs; --cpus and --max-repetitions override this",
        "environment:",
        "  RUSTOS_QEMU       QEMU executable name or path; overrides launch and host discovery",
        "  RUSTOS_FIRMWARE   direct firmware path; bypasses candidate discovery",
        "  RUSTOS_FIRMWARE_CANDIDATES path-list prepended to host firmware discovery",
        "  RUSTOS_FIRMWARE_FILES_FROM_QEMU path-list overriding launch firmware filenames",
        "  RUSTOS_DISK       path to an existing system disk image",
        "  RUSTOS_DISK_FORMAT disk format for RUSTOS_DISK, e.g. raw or vhdx",
        "                    defaults to rustOS.vhdx on Windows, rustOS.dmg elsewhere",
        "  RUSTOS_QEMU_MEMORY QEMU memory size, overrides launch defaults",
        "  RUSTOS_QEMU_SMP   QEMU CPU count",
        "  RUSTOS_QEMU_SERIAL QEMU serial backend override used unless --console-serial is passed",
        "",
        "serial ports:",
        "  COM1/UART0  kernel logs and debugger metadata; debug sessions stream to LLDB on TCP port 4321",
        "                --file-serial PATH additionally records COM1 at PATH",
        "                other runs use RUSTOS_QEMU_SERIAL and default to no output",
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
    let system_disk = system_disk(root)?;
    let args = qemu_args_inner(
        root,
        launch,
        &firmware,
        &boot_image,
        &system_disk,
        &options,
        file_serial.as_deref(),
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

fn build_platform(
    root: &Path,
    plan: &BuildPlan,
    release: bool,
    offline: bool,
    kernel_features: &[String],
) -> Result<BootArtifact, String> {
    let ide_output = std::sync::Mutex::new(Vec::new());
    if let Err(error) = ide::refresh(root, offline, &[]) {
        eprintln!("warning: cannot update rust-analyzer project: {error}");
    }
    let result = (|| {
        let output = artifact_root(root, plan, release);
        create_dir_all(&output)
            .map_err(|err| format!("failed to create {}: {err}", output.display()))?;

        println!("==> building kernel");
        let kernel_artifact = build_kernel(root, plan, release, offline, kernel_features, &ide_output)?;

        println!("==> generating kernel SDK");
        let sdk = create_kernel_sdk(root, plan, release)?;

        println!("==> building drivers");
        let mut drivers = resolve_all(root, plan, &sdk, release, offline, &ide_output)?;

        println!("==> publishing drivers");
        publish_drivers(&output, &mut drivers)?;
        let debug_search_paths = vec![output.join("drivers")];

        println!("==> writing boot package manifest");
        let package_manifest = write_boot_package_manifest(&output, &drivers)?;

        println!("==> building bootloader-visible kernel stub");
        let stub = build_stub(root, plan, release, &kernel_artifact, &package_manifest, &ide_output)?;

        println!("==> creating UEFI boot image");
        let image_path = output.join("image").join(&plan.bootloader.output);
        let image = create_uefi_image(ImageRequest {
            workspace_root: root,
            platform_id: &plan.id,
            stub: &stub.executable,
            output: &image_path,
            release,
            offline,
            bootloader: &plan.bootloader.spec,
        })?;

        let boot = BootArtifact { image };

        println!("==> writing artifact manifest");
        publish_artifact_manifest(
            plan,
            release,
            &output,
            &kernel_artifact,
            &sdk,
            &drivers,
            &stub,
            &boot,
            &debug_search_paths,
        )?;

        let metadata = output.join("pgo.json");
        if metadata.exists() { remove_file(metadata).map_err(|error| error.to_string())?; }
        Ok(boot)
    })();
    let observations = ide_output.into_inner().unwrap_or_default();
    if let Err(error) = ide::refresh(root, offline, &observations) {
        eprintln!("warning: cannot update rust-analyzer project: {error}");
    }
    result
}
fn artifact_root(root: &Path, plan: &BuildPlan, release: bool) -> PathBuf {
    var_os("RUSTOS_PGO_ARTIFACT_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target/rustos"))
        .join(&plan.id)
        .join(profile(release))
}

fn kernel_command(
    root: &Path,
    plan: &BuildPlan,
    release: bool,
    offline: bool,
    extra_features: &[String],
    action: &str,
) -> Result<Command, String> {
    let (package_id, package_name) = cargo_package_identity(&plan.kernel.manifest)?;
    if package_name != plan.kernel.package {
        return Err(format!(
            "kernel manifest contains package `{package_name}`, expected `{}`",
            plan.kernel.package
        ));
    }
    let mut kernel = cargo(root);
    kernel
        .arg(action)
        .args(["--manifest-path"])
        .arg(&plan.kernel.manifest)
        .args(["-p", &package_id, "--target"])
        .arg(&plan.kernel.target)
        .args(["--bin", &plan.kernel.binary])
        .args(build_std_args())
        .env(
            "CARGO_TARGET_DIR",
            root.join("target/cargo")
                .join(&plan.id)
                .join("kernel"),
        );

    if plan.kernel.no_default_features {
        kernel.arg("--no-default-features");
    }
    let mut features = plan.kernel.features.clone();
    if !extra_features.iter().any(|feature| feature == "kernel-correctness")
        && configure(&mut kernel, root, plan, release, "kernel", &plan.kernel.target)?
    {
        features.push("kernel-pgo".to_string());
        kernel.env("RUSTOS_BENCH_AUTORUN", if extra_features.iter().any(|feature| feature == "kernel-bench") { "1" } else { "0" });
    }
    for feature in extra_features {
        if !features.contains(feature) {
            features.push(feature.clone());
        }
    }
    if !features.is_empty() {
        kernel.arg("--features").arg(features.join(","));
    }
    if release {
        kernel.arg("--release");
    }
    if offline {
        kernel.arg("--offline");
    }
    Ok(kernel)
}

fn build_kernel(
    root: &Path,
    plan: &BuildPlan,
    release: bool,
    offline: bool,
    extra_features: &[String],
    ide_output: &std::sync::Mutex<Vec<ide::CargoOutput>>,
) -> Result<KernelArtifact, String> {
    let mut kernel = kernel_command(root, plan, release, offline, extra_features, "build")?;
    kernel.args(["--message-format", "json-render-diagnostics", "--color", "always"]);
    let (package_id, _) = cargo_package_identity(&plan.kernel.manifest)?;
    let kernel_pe = cargo_artifact(
        kernel,
        &package_id,
        &plan.kernel.binary,
        "exe",
        "building PE kernel",
        ide_output,
    )?;
    let output = artifact_root(root, plan, release).join("kernel");
    let published = output.join("kernel.exe");
    copy_artifact(&kernel_pe, &published, "kernel PE")?;

    let published_pdb = if let Some(pdb) = find_pdb(&kernel_pe) {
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

fn build_stub(
    root: &Path,
    plan: &BuildPlan,
    release: bool,
    kernel: &KernelArtifact,
    boot_packages: &Path,
    ide_output: &std::sync::Mutex<Vec<ide::CargoOutput>>,
) -> Result<StubArtifact, String> {
    let (package_id, package_name) = cargo_package_identity(&plan.stub.manifest)?;
    if package_name != plan.stub.package {
        return Err(format!(
            "stub manifest contains package `{package_name}`, expected `{}`",
            plan.stub.package
        ));
    }
    let mut stub = cargo(root);
    stub.arg("build")
        .args(["--manifest-path"])
        .arg(&plan.stub.manifest)
        .args(["-p", &package_id, "--target", &plan.stub.target])
        .args(build_std_args())
        .args([
            "--message-format",
            "json-render-diagnostics",
            "--color",
            "always",
        ])
        .env(
            "CARGO_TARGET_DIR",
            root.join("target/cargo").join(&plan.id).join("stub"),
        )
        .env(stub_rustflags_env(&plan.stub.target), &plan.stub.rustflags)
        .env("KERNEL_PE_PATH", &kernel.pe)
        .env("RUSTOS_BOOT_PACKAGES_MANIFEST", boot_packages);

    if release {
        stub.arg("--release");
    }
    let executable = cargo_artifact(
        stub,
        &package_id,
        &plan.stub.binary,
        "",
        "building bootloader-visible kernel stub",
        ide_output,
    )?;
    let published = artifact_root(root, plan, release)
        .join("stub")
        .join(&plan.stub.binary);
    copy_artifact(&executable, &published, "kernel stub")?;
    Ok(StubArtifact {
        executable: published,
    })
}

fn create_kernel_sdk(
    root: &Path,
    plan: &BuildPlan,
    release: bool,
) -> Result<KernelSdkArtifact, String> {
    let target_dir = artifact_root(root, plan, release).join("sdk");
    let kernel_lib = target_dir.join("kernel.lib");
    let exports_path = root.join("kernel").join("src").join("exports.rs");
    let sdk_generator_path = root.join("tooling/xtask/src/main.rs");

    if kernel_lib.is_file()
        && !is_source_newer(&exports_path, &kernel_lib)?
        && !is_source_newer(&sdk_generator_path, &kernel_lib)?
    {
        return Ok(KernelSdkArtifact {
            definition_file: target_dir.join("kernel.def"),
            import_library: kernel_lib,
        });
    }

    create_dir_all(&target_dir).map_err(|err| {
        format!(
            "failed to create target directory {}: {err}",
            target_dir.display()
        )
    })?;

    let def_path = target_dir.join("kernel.def");
    generate_kernel_def(root, &def_path)?;
    let lld_link = find_tool_in_augmented_path("lld-link").ok_or_else(|| {
        "could not find lld-link for kernel import library generation".to_string()
    })?;
    let mut command = Command::new(lld_link);
    command
        .arg("/lib")
        .arg("/NOLOGO")
        .arg(format!("/DEF:{}", def_path.display()))
        .arg(format!("/MACHINE:{}", plan.kernel.import_library_machine))
        .arg(format!("/OUT:{}", kernel_lib.display()))
        .current_dir(root);

    if let Some(path) = path_with_rust_linkers() {
        command.env("PATH", path);
    }

    run(command, "generating kernel import library")?;
    Ok(KernelSdkArtifact {
        definition_file: def_path,
        import_library: kernel_lib,
    })
}

fn is_source_newer(source: &Path, artifact: &Path) -> Result<bool, String> {
    let source_modified = fs::metadata(source)
        .map_err(|err| format!("failed to stat {}: {err}", source.display()))?
        .modified()
        .map_err(|err| format!("failed to read mtime for {}: {err}", source.display()))?;
    let artifact_modified = fs::metadata(artifact)
        .map_err(|err| format!("failed to stat {}: {err}", artifact.display()))?
        .modified()
        .map_err(|err| format!("failed to read mtime for {}: {err}", artifact.display()))?;

    Ok(source_modified > artifact_modified)
}

fn generate_kernel_def(root: &Path, def_path: &Path) -> Result<(), String> {
    let exports_path = root.join("kernel").join("src").join("exports.rs");
    let contents = read_to_string(&exports_path)
        .map_err(|err| format!("failed to read {}: {err}", exports_path.display()))?;
    let export_macro = contents
        .find("export!")
        .ok_or_else(|| "missing `export!` macro".to_string())?;
    let start = contents[export_macro..]
        .find('{')
        .map(|offset| export_macro + offset)
        .ok_or_else(|| "missing opening `{` in export! macro".to_string())?;
    let end = contents
        .rfind('}')
        .ok_or_else(|| "missing closing `}` in export! macro".to_string())?;
    let export_body = &contents[start + 1..end];
    let mut lines = vec!["LIBRARY kernel".to_string(), "EXPORTS".to_string()];

    for line in export_body.lines() {
        let trimmed = line.trim().trim_end_matches(',');

        if !trimmed.is_empty() {
            let name = trimmed.split_once("::").map_or(trimmed, |(name, _)| name).trim();
            lines.push(format!("    {name}"));
        }
    }

    write(def_path, lines.join("\n"))
        .map_err(|err| format!("failed to write {}: {err}", def_path.display()))
}

#[derive(Serialize)]
struct EmbeddedPackageManifest<'a> {
    schema: u32,
    packages: &'a [DriverPackageArtifact],
}

fn write_boot_package_manifest(
    output: &Path,
    packages: &[DriverPackageArtifact],
) -> Result<PathBuf, String> {
    let generated = output.join("generated");
    create_dir_all(&generated)
        .map_err(|err| format!("failed to create {}: {err}", generated.display()))?;
    let path = generated.join("boot-packages.toml");
    let encoded = to_string_pretty(&EmbeddedPackageManifest {
        schema: 1,
        packages,
    })
    .map_err(|err| format!("failed to encode boot package manifest: {err}"))?;
    write(&path, encoded)
        .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    Ok(path)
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
    stub: &StubArtifact,
    boot: &BootArtifact,
    debug_search_paths: &[PathBuf],
) -> Result<(), String> {
    let relative = |path: &Path| path.strip_prefix(output).unwrap_or(path).to_path_buf();
    let manifest = ArtifactManifest {
        schema: 2,
        platform: plan.id.clone(),
        profile: profile(release).to_string(),
        kernel: PublishedKernel {
            image: relative(&kernel.pe),
            debug: kernel.debug_info.as_deref().map(relative),
        },
        sdk: KernelSdkArtifact {
            definition_file: relative(&sdk.definition_file),
            import_library: relative(&sdk.import_library),
        },
        stub: relative(&stub.executable),
        boot_image: relative(&boot.image),
        boot_packages: drivers
            .iter()
            .cloned()
            .map(|mut package| {
                package.configuration = relative(&package.configuration);
                package.binary = relative(&package.binary);
                package.debug_info = package.debug_info.as_deref().map(relative);
                package
            })
            .collect(),
        debug_search_paths: debug_search_paths.to_vec(),
    };
    let encoded = serde_json::to_string_pretty(&manifest)
        .map_err(|err| format!("failed to encode artifact manifest: {err}"))?;
    let path = output.join("artifacts.json");
    write(&path, encoded).map_err(|err| format!("failed to write {}: {err}", path.display()))
}

fn stub_rustflags_env(target: &str) -> String {
    format!(
        "CARGO_TARGET_{}_RUSTFLAGS",
        target
            .chars()
            .map(|ch| if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '_'
            })
            .collect::<String>()
    )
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

fn configure_irq_check(
    command: &mut Command,
    root: &Path,
    plan: &BuildPlan,
    component: &str,
) -> Result<(), String> {
    let executable = var_os("IRQ_CHECK").unwrap_or_else(|| "irq-check".into());
    let instructions = "Install the interrupt checker from the rustOS repository root with the compiler selected by rust-toolchain.toml:\n  rustup component add rustc-dev llvm-tools-preview\n  cargo install --locked --force --git https://github.com/joe3925/irq-check.git --rev 42737910be3ff1ed0293bc95b9af1a8bcbe5ee7f --bins irq-check\nAdd the Cargo bin directory to PATH, or set IRQ_CHECK to the full path of irq-check.";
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

fn path_with_rust_linkers() -> Option<OsString> {
    rustos_boot_image::path_with_rust_linkers()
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

fn find_pdb(binary: &Path) -> Option<PathBuf> {
    let filename = binary.with_extension("pdb").file_name()?.to_owned();
    let parent = binary.parent()?;
    [parent.join(&filename), parent.join("deps").join(filename)]
        .into_iter()
        .find(|path| path.is_file())
}

struct ResolvedArtifacts {
    kernel: PathBuf,
    kernel_debug: Option<PathBuf>,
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
    let output = artifact_root(root, plan, release);
    let path = output.join("artifacts.json");
    let build_command = format!(
        "cargo run -p xtask -- build --platform {}{}",
        plan.id,
        if release { " --release" } else { "" }
    );
    let source = read_to_string(&path).map_err(|err| {
        format!(
            "cannot load artifacts for platform `{}` profile `{}` from {}: {err}\nrun: {build_command}",
            plan.id,
            profile(release),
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
    if manifest.platform != plan.id || manifest.profile != profile(release) {
        return Err(format!(
            "artifact manifest {} describes platform `{}` profile `{}`, expected `{}` `{}`\nrun: {build_command}",
            path.display(),
            manifest.platform,
            manifest.profile,
            plan.id,
            profile(release)
        ));
    }

    let resolve = |artifact: &Path| {
        if artifact.is_absolute() {
            artifact.to_path_buf()
        } else {
            output.join(artifact)
        }
    };
    let kernel = resolve(&manifest.kernel.image);
    let kernel_debug = manifest.kernel.debug.as_ref().map(|debug| resolve(debug));
    let boot_image = resolve(&manifest.boot_image);
    let debug_search_paths: Vec<PathBuf> = manifest
        .debug_search_paths
        .iter()
        .map(|path| resolve(path))
        .collect();

    let mut required = vec![
        ("kernel image", kernel.clone()),
        ("boot image", boot_image.clone()),
        (
            "kernel definition file",
            resolve(&manifest.sdk.definition_file),
        ),
        (
            "kernel import library",
            resolve(&manifest.sdk.import_library),
        ),
        ("kernel stub", resolve(&manifest.stub)),
    ];
    if let Some(debug) = &kernel_debug {
        required.push(("kernel debug information", debug.clone()));
    }
    for package in &manifest.boot_packages {
        required.push(("driver configuration", resolve(&package.configuration)));
        required.push(("driver binary", resolve(&package.binary)));
        if let Some(debug_info) = &package.debug_info {
            required.push(("driver debug information", resolve(debug_info)));
        }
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
        kernel_debug,
        boot_image,
        debug_search_paths,
    })
}

fn find_qemu(launch: &LaunchPlan, host: &HostPlan) -> Result<PathBuf, String> {
    if let Some(executable) =
        var_os("RUSTOS_QEMU").filter(|value| !value.as_os_str().is_empty())
    {
        let executable = executable.to_string_lossy();
        return find_in_path(&executable)
            .ok_or_else(|| format!("RUSTOS_QEMU executable was not found: {executable}"));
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
        "could not find QEMU executable `{}` for launch `{}` on host `{}`; set RUSTOS_QEMU",
        launch.executable, launch.id, host.id
    ))
}

fn find_firmware(launch: &LaunchPlan, host: &HostPlan, qemu: &Path) -> Result<PathBuf, String> {
    if let Some(path) = env_path("RUSTOS_FIRMWARE") {
        return require_file(path, "RUSTOS_FIRMWARE");
    }

    let firmware_files = env_path_list("RUSTOS_FIRMWARE_FILES_FROM_QEMU")
        .unwrap_or_else(|| launch.firmware_files.clone());
    let mut candidates = env_path_list("RUSTOS_FIRMWARE_CANDIDATES").unwrap_or_default();
    for directory in &host.data_directories {
        for file in &firmware_files {
            candidates.push(directory.join(file));
        }
    }
    candidates.extend(firmware_paths_from_qemu(qemu, &firmware_files));

    candidates
        .into_iter()
        .find(|path| path.is_file())
        .ok_or_else(|| "could not find configured firmware; set RUSTOS_FIRMWARE".to_string())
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

    if qemu
        .components()
        .any(|component| component.as_os_str() == OsStr::new("Cellar"))
    {
        if let Some(version_dir) = qemu.parent().and_then(|bin_dir| bin_dir.parent()) {
            prefixes.push(version_dir.to_path_buf());
        }
    }

    prefixes
}

struct SystemDisk {
    path: PathBuf,
    format: String,
}

fn system_disk(root: &Path) -> Result<SystemDisk, String> {
    if let Some(path) = env_path("RUSTOS_DISK") {
        assert_exists(&path, "system disk from RUSTOS_DISK")?;
        return Ok(SystemDisk {
            format: disk_format(&path),
            path,
        });
    }

    let default_disk = default_system_disk(root);
    assert_exists(&default_disk.path, "default system disk")?;
    Ok(default_disk)
}

fn default_system_disk(root: &Path) -> SystemDisk {
    if cfg!(windows) {
        SystemDisk {
            path: root.join("rustOS.vhdx"),
            format: "vhdx".to_string(),
        }
    } else {
        SystemDisk {
            path: root.join("rustOS.dmg"),
            format: "raw".to_string(),
        }
    }
}

fn disk_format(path: &Path) -> String {
    if let Ok(format) = var("RUSTOS_DISK_FORMAT") {
        return format;
    }

    match path.extension().and_then(|extension| extension.to_str()) {
        Some("vhdx") => "vhdx".to_string(),
        Some("qcow2") => "qcow2".to_string(),
        Some("dmg") => "raw".to_string(),
        _ => "raw".to_string(),
    }
}

struct QemuSerialConfig {
    primary: String,
    prefix_args: Vec<String>,
}

fn qemu_args(
    root: &Path,
    launch: &LaunchPlan,
    firmware: &Path,
    boot_image: &Path,
    system_disk: &SystemDisk,
    options: &QemuOptions,
) -> Result<Vec<OsString>, String> {
    qemu_args_inner(
        root,
        launch,
        firmware,
        boot_image,
        system_disk,
        options,
        None,
    )
}

fn qemu_args_inner(
    root: &Path,
    launch: &LaunchPlan,
    firmware: &Path,
    boot_image: &Path,
    system_disk: &SystemDisk,
    options: &QemuOptions,
    file_serial: Option<&Path>,
) -> Result<Vec<OsString>, String> {
    let memory = var("RUSTOS_QEMU_MEMORY").unwrap_or_else(|_| launch.defaults.memory.clone());
    let cpus = var("RUSTOS_QEMU_SMP").unwrap_or_else(|_| launch.defaults.cpus.clone());
    let serial = qemu_serial_config(root, options, file_serial)?;
    let values = [
        ("memory", memory),
        ("cpus", cpus),
        ("firmware", portable_path(firmware)?),
        ("boot_image", portable_path(boot_image)?),
        ("system_disk", portable_path(&system_disk.path)?),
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
                primary: "chardev:rustos_com1".to_string(),
                prefix_args: vec![
                    "-chardev".to_string(),
                    format!(
                        "file,id=rustos_com1,path={console_log},logfile={file_log},logappend=off"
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
                primary: "chardev:rustos_com1".to_string(),
                prefix_args: vec![
                    "-chardev".to_string(),
                    format!(
                        "socket,id=rustos_com1,host=127.0.0.1,port={DEFAULT_SERIAL_PORT},server=on,wait=off,nodelay=on,logfile={file_log},logappend=off"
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
        primary: var("RUSTOS_QEMU_SERIAL").unwrap_or_else(|_| "null".to_string()),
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
    let metadata_script = root.join(".zed").join("lldb").join("rustos_meta.py");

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
            "rustos-serial-connect 127.0.0.1 {DEFAULT_SERIAL_PORT}"
        ));
    }

    if options.lldb_meta {
        commands.push(format!(
            "rustos-meta-connect {}",
            lldb_quote_path(&driver_dir)?
        ));
    }

    let output = root.join("target").join("rustos").join("debug.lldb");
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

fn find_tool_in_augmented_path(name: &str) -> Option<PathBuf> {
    find_executable(name, path_with_rust_linkers()?)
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
