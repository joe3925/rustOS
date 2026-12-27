use crate::{
    BuildContext, DEFAULT_GDB_PORT, QemuOptions, SystemDisk, assert_exists, build_platform, find_firmware,
    benchpack, find_qemu, find_tool_in_augmented_path, profile, qemu_args, symbols,
};
use crate::config::{LaunchPlan, load_host, load_launch, load_platform};
use crate::pgo::{self, check_merge_tool, collect, default_output, PgoMode};
use crate::symbols::SymbolSet;
use fatfs::{Dir, FatType, FileSystem, FormatVolumeOptions, FsOptions, ReadWriteSeek, format_volume};
use gpt::mbr::ProtectiveMBR;
use gpt::partition_types::{BASIC, EFI};
use std::error::Error;
use fs2::available_space;
use fscommon::StreamSlice;
use gpt::GptConfig;
use gpt::disk::LogicalBlockSize;
use bench_format::{MAX_TRACE_INDEX, MAX_TRACE_PAYLOAD};
#[cfg(target_os = "linux")]
use rustix::fs::{Advice, SeekFrom, fadvise, seek};
#[cfg(target_os = "linux")]
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use serde_json::{Value, from_slice, from_str, json, to_value, to_vec_pretty};
use std::{cmp, io, process};
use std::collections::{BTreeMap, BTreeSet};
use std::env::{var, var_os};
use std::env::consts::{EXE_SUFFIX, OS};
use std::fmt::Arguments;
use std::fs::{
    File, OpenOptions, copy, create_dir, create_dir_all, metadata, read, read_dir, read_to_string,
    remove_file, write,
};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener};
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::channel;
use std::thread::{sleep, spawn};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::NamedTempFile;

// Console output is optional: a closed pipe or non-blocking terminal must not
// abort a benchmark or discard the profiles being collected.
pub(super) fn best_effort_output(writer: &mut impl Write, args: Arguments<'_>) {
    let _ = writeln!(writer, "{args}");
}

macro_rules! print_status {
    ($($args:tt)*) => {
        $crate::bench::best_effort_output(&mut std::io::stdout().lock(), format_args!($($args)*))
    };
}
pub(crate) use print_status;

const MAX_ACTION_ANNOTATIONS: usize = 3;
static ACTION_ANNOTATIONS: AtomicUsize = AtomicUsize::new(0);

pub enum BenchCommand {
    Run(BenchOptions),
    TrainAndBuild(BenchOptions),
    Compare(CompareOptions),
}

pub struct BenchOptions {
    correctness: bool,
    benchpack: Option<String>,
    pgo: bool,
    merge: bool,
    pgo_output: Option<PathBuf>,
    release: bool,
    platform: String,
    launch: String,
    host: Option<String>,
    cpus: Vec<usize>,
    suites: Vec<String>,
    tags: Vec<String>,
    output: PathBuf,
    boot_image: Option<PathBuf>,
    export_boot_image: Option<PathBuf>,
    boot_timeout: Duration,
    timeout: Duration,
    offline: bool,
    max_repetitions: Option<usize>,
}

pub fn parse<I>(args: I, correctness: bool) -> Result<BenchCommand, String>
where
    I: IntoIterator<Item = String>,
{
    let mut args = args.into_iter().peekable();
    if args.peek().map(String::as_str) == Some("compare") {
        if correctness {
            return Err("this command does not support baseline comparison".to_string());
        }
        args.next();
        CompareOptions::parse(args).map(BenchCommand::Compare)
    } else {
        BenchOptions::parse(args, correctness).map(BenchCommand::Run)
    }
}

pub fn execute(root: &Path, command: BenchCommand) -> Result<(), String> {
    let annotations = match &command {
        BenchCommand::Run(_) | BenchCommand::TrainAndBuild(_) => true,
        BenchCommand::Compare(options) => options.annotations,
    };
    let result = match command {
        BenchCommand::Run(options) => run(root, options),
        BenchCommand::TrainAndBuild(mut options) => {
            let plan = load_platform(root, &options.platform)?;
            if options.boot_image.is_some() {
                return Err("train-and-build must build its training image".into());
            }
            let directory = options.pgo_output.as_ref().map(|path| resolve(root, path))
                .map(Ok).unwrap_or_else(|| default_output(root, &plan, options.release))?;
            options.pgo_output = Some(directory.clone());
            let (release, offline) = (options.release, options.offline);
            run(root, options)?;
            pgo::execute(root, &plan, release, offline, &[], Some(&directory)).map(|_| ())
        },
        BenchCommand::Compare(options) => compare(root, options),
    };
    if annotations {
        if let Err(err) = &result {
            annotate_error("Kernel command failed", err);
        }
    }
    result
}

impl BenchOptions {
    fn parse<I>(args: I, correctness: bool) -> Result<Self, String>
    where
        I: IntoIterator<Item = String>,
    {
        let mut platform = "x86_64-uefi".to_string();
        let mut release = true;
        let mut all = false;
        let mut benchpack = false;
        let mut symbols = None;
        let mut pgo = false;
        let mut merge = false;
        let mut pgo_output = None;
        let mut launch = "qemu-x86_64-q35-ci".to_string();
        let mut host = None;
        let mut cpus = vec![1, 2, 4];
        let mut cpus_explicit = false;
        let mut suites = Vec::new();
        let mut tags = Vec::new();
        let mut output = None;
        let mut boot_image = None;
        let mut export_boot_image = None;
        let mut boot_timeout = Duration::from_secs(2 * 60);
        let mut timeout = Duration::from_secs(15 * 60);
        let mut offline = false;
        let mut max_repetitions = None;
        let mut args = args.into_iter();

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--all" => all = true,
                "--benchpack" if !correctness => benchpack = true,
                "--symbols" if !correctness => {
                    let mode = next_value(&mut args, "--symbols")?;
                    if !matches!(mode.as_str(), "linked" | "embedded" | "none") || symbols.is_some() {
                        return Err("Select one --symbols mode from linked, embedded or none".into());
                    }
                    symbols = Some(mode);
                }
                "--pgo" if !correctness => pgo = true,
                "--merge" if !correctness => merge = true,
                "--pgo-output" if !correctness => pgo_output = Some(PathBuf::from(next_value(&mut args, "--pgo-output")?)),
                "--release" => release = true,
                "--debug" => release = false,
                "--platform" => {
                    platform = next_value(&mut args, "--platform")?;
                }
                "--launch" => {
                    launch = next_value(&mut args, "--launch")?;
                }
                "--host" => host = Some(next_value(&mut args, "--host")?),
                "--cpus" => {
                    cpus_explicit = true;
                    let value = next_value(&mut args, "--cpus")?;
                    cpus = value
                        .split(',')
                        .map(|cpu| {
                            cpu.parse::<usize>()
                                .map_err(|_| format!("invalid CPU count `{cpu}`"))
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    if cpus.is_empty() || cpus.iter().any(|cpu| *cpu == 0) {
                        return Err("--cpus requires positive comma-separated counts".to_string());
                    }
                }
                "--suite" | "--tag" => {
                    let value = next_value(&mut args, &arg)?;
                    let selection = if arg == "--suite" { &mut suites } else { &mut tags };
                    for name in value.split(',').map(str::trim) {
                        if name.is_empty() || name.len() > 128 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/')) {
                            return Err(format!("Invalid {arg} value `{name}`; expected comma-separated names"));
                        }
                        if !selection.iter().any(|existing| existing == name) {
                            selection.push(name.to_string());
                        }
                    }
                    if selection.join(";").len() > 4095 {
                        return Err(format!("{arg} selection is too long (maximum 4095 bytes)"));
                    }
                }
                "--output" => output = Some(PathBuf::from(next_value(&mut args, "--output")?)),
                "--boot-image" => {
                    boot_image = Some(PathBuf::from(next_value(&mut args, "--boot-image")?))
                }
                "--export-boot-image" => {
                    export_boot_image =
                        Some(PathBuf::from(next_value(&mut args, "--export-boot-image")?))
                }
                "--boot-timeout-secs" => {
                    let value = next_value(&mut args, "--boot-timeout-secs")?;
                    boot_timeout = Duration::from_secs(
                        value
                            .parse()
                            .map_err(|_| format!("invalid boot timeout `{value}`"))?,
                    );
                }
                "--timeout-secs" => {
                    let value = next_value(&mut args, "--timeout-secs")?;
                    timeout = Duration::from_secs(
                        value
                            .parse()
                            .map_err(|_| format!("invalid timeout `{value}`"))?,
                    );
                }
                "--offline" => offline = true,
                "--max-repetitions" => {
                    let value = next_value(&mut args, "--max-repetitions")?;
                    let count = value.parse::<usize>()
                        .map_err(|_| "Invalid repetition count".to_string())?;
                    if count == 0 {
                        return Err("Repetition count must be positive".to_string());
                    }
                    max_repetitions = Some(count);
                }
                other => return Err(format!("unknown bench argument `{other}`")),
            }
        }

        if benchpack {
            if suites.len() != 1 || !tags.is_empty() || all {
                return Err("--benchpack requires one explicit --suite without --all or --tag".into());
            }
            if pgo || merge || pgo_output.is_some() {
                return Err("--benchpack cannot be combined with PGO training or merge".into());
            }
            if cpus.iter().collect::<BTreeSet<_>>().len() != cpus.len() {
                return Err("--benchpack requires distinct CPU counts".into());
            }
            if output.is_none() {
                let id = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|e| e.to_string())?.as_nanos();
                output = Some(PathBuf::from(format!("target/bench/capture-{id:x}-{}/results.json", process::id())));
            }
            symbols.get_or_insert_with(|| "linked".to_string());
        } else if symbols.is_some() {
            return Err("--symbols requires --benchpack".into());
        }
        let output = output.unwrap_or_else(|| PathBuf::from(if correctness {
            "target/correctness/results.json"
        } else {
            "target/bench/results.json"
        }));
        if (merge || pgo_output.is_some()) && !pgo {
            return Err("--merge and --pgo-output require --pgo".to_string());
        }
        if all && (!suites.is_empty() || !tags.is_empty()) {
            return Err("Use --all without --suite or --tag".to_string());
        }
        if correctness && !all && suites.is_empty() && tags.is_empty() {
            tags.push("ci".to_string());
        }
        if pgo {
            if !cpus_explicit {
                cpus = vec![4];
            }
            max_repetitions.get_or_insert(1);
        }

        Ok(Self {
            correctness,
            benchpack: symbols,
            pgo,
            merge,
            pgo_output,
            release,
            platform,
            launch,
            host,
            cpus,
            suites,
            tags,
            output,
            boot_image,
            export_boot_image,
            boot_timeout,
            timeout,
            offline,
            max_repetitions,
        })
    }
}

fn next_value<I>(args: &mut I, option: &str) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    args.next()
        .ok_or_else(|| format!("{option} requires a value"))
}

#[derive(Deserialize, Serialize)]
struct BenchReport {
    schema: String,
    protocol_version: u32,
    runs: Vec<TopologyRun>,
}

#[derive(Deserialize)]
struct DiskReport {
    schema: String,
    output_id: String,
    events: Vec<ProtocolEvent>,
}

#[derive(Deserialize, Serialize)]
struct TopologyRun {
    cpus: usize,
    status: String,
    complete: bool,
    events: Vec<ProtocolEvent>,
    serial_log: PathBuf,
    panic: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    benchpack: Option<String>,
}

#[derive(Clone, Deserialize, Serialize)]
struct ProtocolEvent {
    kind: String,
    payload: Value,
}

fn run(root: &Path, options: BenchOptions) -> Result<(), String> {
    let mode = if options.correctness {
        "correctness"
    } else {
        "benchmark"
    };
    let protocol_prefix = if options.correctness {
        "RUSTOS_CORRECTNESS\t"
    } else {
        "RUSTOS_BENCH\t"
    };
    let platform = load_platform(root, &options.platform)?;
    if options.merge {
        check_merge_tool()?;
    }
    let pgo_output = if options.pgo {
        let directory = match &options.pgo_output {
            Some(path) => resolve(root, path),
            None => default_output(root, &platform, options.release)?,
        };
        if directory.exists() { return Err(format!("Use a new PGO output directory: {}", directory.display())); }
        Some(directory)
    } else { None };
    let launch = load_launch(root, &options.launch)?;
    let host = load_host(
        root,
        options.host.as_deref().unwrap_or(OS),
    )?;

    crate::validate_launch(&platform, &launch, &host, &QemuOptions {
        release: options.release,
        debug: false,
        detach: false,
        dry_run: false,
        console_serial: false,
        gdb_port: DEFAULT_GDB_PORT,
        lldb_meta: false,
        host: options.host.clone(),
    })?;

    let output = resolve(root, &options.output);
    let bench_dir = output
        .parent()
        .ok_or_else(|| format!("benchmark output has no parent: {}", output.display()))?;
    create_dir_all(bench_dir)
        .map_err(|err| format!("failed to create {}: {err}", bench_dir.display()))?;
    let export = options.export_boot_image.as_deref().map(|path| resolve(root, path));
    if options.benchpack.is_some() {
        if read_dir(bench_dir).map_err(|e| e.to_string())?.next().is_some() {
            return Err(format!("Use a fresh benchpack output directory: {}", bench_dir.display()));
        }
        for path in [Some(&output), export.as_ref()].into_iter().flatten() {
            if let Ok(relative) = path.strip_prefix(bench_dir)
                && let Some(name) = relative.iter().next().and_then(|s| s.to_str())
            {
                let name = name.to_ascii_lowercase();
                if matches!(name.as_str(), "build" | "packs" | "symbols")
                    || (options.boot_image.is_some() && name == "pinned-boot.img")
                    || (name.starts_with("system-") && name.ends_with("cpu.img"))
                    || (name.contains("cpu-repetition-") && (name.ends_with(".files") || name.ends_with(".serial.log")))
                {
                    return Err(format!("Reserved capture path: {}", path.display()));
                }
            }
        }
        if let Some(path) = &export {
            if path == &output || path.try_exists().map_err(|e| e.to_string())? {
                return Err(format!("Use a new path for the exported boot image: {}", path.display()));
            }
            if options.benchpack.as_deref() != Some("none") {
                let mut name = path.as_os_str().to_owned();
                name.push(".symbols.json");
                let companion = PathBuf::from(name);
                if companion == output || companion.try_exists().map_err(|e| e.to_string())? {
                    return Err(format!("Cannot replace the symbol index at {}", companion.display()));
                }
            }
        }
        create_dir(bench_dir.join("packs"))
            .map_err(|e| format!("Cannot reserve the benchpack output directory: {e}"))?;
    }
    let (boot_image, manifest) = if let Some(path) = &options.boot_image {
        (resolve(root, path), None)
    } else {
        let prefix = if options.correctness { "RUSTOS_CORRECTNESS" } else { "RUSTOS_BENCH" };
        let mut context = BuildContext {
            pgo: if options.pgo { PgoMode::Generate } else { PgoMode::Disabled },
            artifact_base: options.benchpack.as_ref().map(|_| bench_dir.join("build")),
            release_symbols: options.release
                && matches!(options.benchpack.as_deref(), Some("linked" | "embedded"))
                && var_os("CARGO_PROFILE_RELEASE_DEBUG").is_none(),
            ..BuildContext::default()
        };
        context.kernel_environment.insert(format!("{prefix}_SUITES"), options.suites.join(","));
        context.kernel_environment.insert(format!("{prefix}_TAGS"), options.tags.join(","));
        if !options.correctness {
            context.kernel_environment.insert("RUSTOS_BENCH_AUTORUN".into(), "1".into());
        }
        let feature = if options.correctness {
            "kernel-correctness"
        } else if (options.suites.is_empty() && options.tags.is_empty())
            || options.suites.iter().any(|suite| suite == "io.c-drive-user")
            || options.tags.iter().any(|tag| matches!(tag.as_str(), "io" | "userspace"))
        {
            "kernel-bench-user"
        } else {
            "kernel-bench"
        };
        let built = build_platform(root, &platform, &context, options.release, options.offline, &[feature.to_string()])?;
        (built.image, Some(built.manifest))
    };
    let qemu = find_qemu(&launch, &host)?;
    let firmware = find_firmware(&launch, &host, &qemu)?;
    assert_exists(&boot_image, "boot image")?;

    if let Some(export) = &export {
        if let Some(parent) = export.parent() {
            create_dir_all(parent)
                .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
        }
        if options.benchpack.is_some() {
            let mut image = File::open(&boot_image).map_err(|err| err.to_string())?;
            let mut destination = NamedTempFile::new_in(export.parent().ok_or("Missing export directory")?)
                .map_err(|err| format!("Cannot stage {}: {err}", export.display()))?;
            io::copy(&mut image, &mut destination).map_err(|err| err.to_string())?;
            destination.as_file().sync_all().map_err(|err| err.to_string())?;
            destination.persist_noclobber(export)
                .map_err(|err| format!("Cannot export {}: {err}", export.display()))?;
        } else {
            copy(&boot_image, export)
                .map_err(|err| format!("failed to export boot image to {}: {err}", export.display()))?;
        }
    }
    let symbols = options.benchpack.as_deref().map(|mode| symbols::prepare(
        bench_dir, &boot_image, manifest.as_deref(), export.as_deref(), mode,
        &platform.id, profile(options.release),
    )).transpose()?;
    let boot_image = symbols.as_ref().map_or(&boot_image, |set| &set.image);
    let unified = disk_partitions(boot_image)?.len() == 2;
    let seed_disk = if unified {
        SystemDisk { path: boot_image.clone(), format: "raw".to_string() }
    } else {
        SystemDisk::configured()?.ok_or("A legacy boot image requires RUSTOS_DISK")?
    };
    let image_tool = if options.correctness || unified {
        None
    } else {
        let sibling = qemu.with_file_name(format!("qemu-img{}", EXE_SUFFIX));
        Some(if sibling.is_file() {
            sibling
        } else {
            find_tool_in_augmented_path("qemu-img")
                .ok_or_else(|| "Install qemu-img to convert the benchmark disk to raw format".to_string())?
        })
    };

    let mut runs = Vec::new();
    for cpus in options.cpus {
        let disk = SystemDisk {
            path: bench_dir.join(format!("system-{cpus}cpu.img")),
            format: if options.correctness { seed_disk.format.clone() } else { "raw".to_string() },
        };
        let mut repetition = 1;
        let mut suite_boots = Vec::<(String, usize)>::new();
        loop {
            if repetition > 1 && !options.pgo && !suite_boots.iter().any(|(_, boots)| *boots >= repetition) {
                break;
            }
            if repetition == 1 || symbols.is_some() {
                if unified && !options.correctness {
                    create_benchmark_disk(boot_image, &disk.path)
                        .map_err(|error| format!("cannot create benchmark disk: {error}"))?;
                } else if let Some(tool) = &image_tool {
                    if symbols.is_some() && disk.path.try_exists().map_err(|e| e.to_string())? {
                        return Err(format!("Cannot replace a capture disk at {}", disk.path.display()));
                    }
                    let status = Command::new(tool)
                        .args(["convert", "-f", &seed_disk.format, "-O", "raw", "-S", "4k"])
                        .arg(&seed_disk.path).arg(&disk.path)
                        .status().map_err(|error| format!("Cannot convert the benchmark disk: {error}"))?;
                    if !status.success() {
                        let _ = remove_file(&disk.path);
                        return Err(format!("Benchmark disk conversion failed: {status}"));
                    }
                } else {
                    copy(&seed_disk.path, &disk.path).map_err(|err| format!(
                        "failed to clone benchmark disk {} to {}: {err}", seed_disk.path.display(), disk.path.display()
                    ))?;
                }
            }
            if let Some(set) = &symbols {
                if symbols::sha256(boot_image)? != set.boot_sha256 {
                    return Err("The captured boot image changed before launch".into());
                }
                let mut free = 0;
                for partition in disk_partitions(&disk.path)? {
                    if let Ok(fs) = FileSystem::new(partition, FsOptions::new().update_accessed_date(false)) {
                        let stats = fs.stats().map_err(|e| format!("Cannot read guest free space: {e}"))?;
                        free = free.max(u64::from(stats.free_clusters()) * u64::from(stats.cluster_size()));
                    }
                }
                let reserve = MAX_TRACE_PAYLOAD + MAX_TRACE_INDEX + 16 * 1024 * 1024;
                if free < reserve {
                    return Err(format!("Capture needs {reserve} bytes on a guest FAT volume, found {free}"));
                }
                let required = set.blobs.iter().try_fold(reserve * 2, |total, blob| total.checked_add(blob.size))
                    .ok_or("Embedded symbol size overflow")?;
                if available_space(bench_dir).map_err(|e| e.to_string())? < required {
                    return Err(format!("Insufficient disk space for capture, need {required} bytes"));
                }
            }
            OpenOptions::new().read(true).write(true).open(&disk.path)
                .and_then(|file| {
                    file.sync_all()?;
                    #[cfg(target_os = "linux")]
                    if repetition == 2 && !options.correctness && !options.pgo && symbols.is_none()
                        && suite_boots.iter().any(|(name, boots)| matches!(name.as_str(), "io.c-drive" | "io.c-drive-user") && *boots >= 2)
                    {
                        let mut buffer = vec![0; 4 * 1024 * 1024];
                        let mut offset = 0;
                        loop {
                            let start = match seek(&file, SeekFrom::Data(offset)) {
                                Ok(start) => start,
                                Err(Errno::NXIO) => break,
                                Err(Errno::INVAL | Errno::NOTSUP) if offset == 0 => {
                                    print_status!("==> host filesystem cannot locate disk extents, skipping cache reload");
                                    break;
                                }
                                Err(error) => return Err(error.into()),
                            };
                            let end = seek(&file, SeekFrom::Hole(start))?;
                            if offset == 0 {
                                print_status!("==> reloading allocated benchmark disk extents into the host page cache");
                                fadvise(&file, 0, None, Advice::DontNeed)?;
                            }
                            offset = start;
                            while offset < end {
                                let len = (end - offset).min(buffer.len() as u64) as usize;
                                file.read_exact_at(&mut buffer[..len], offset)?;
                                offset += len as u64;
                            }
                        }
                    }
                    Ok(())
                })
                .map_err(|error| format!("failed to prepare benchmark disk {}: {error}", disk.path.display()))?;
            print_status!("==> {mode} with {cpus} vCPU(s), repetition {repetition}");
            let serial_log =
                bench_dir.join(format!("{cpus}cpu-repetition-{repetition}.serial.log"));
            let topology = run_topology(
                root,
                RunInputs { launch: &launch, qemu: &qemu,
                    firmware: &firmware, legacy_image: (!unified).then_some(boot_image), disk: &disk },
                RunSelection { cpus, repetition, suite_names: &options.suites,
                    tags: &options.tags, pgo: options.pgo, symbols: symbols.as_ref() },
                RunLimits { boot_timeout: options.boot_timeout, timeout: options.timeout },
                serial_log,
                protocol_prefix,
            );
            let topology = match topology {
                Ok(topology) => topology,
                Err(error) => {
                    return Err(format!("{error}\nBenchmark disk kept at {}", disk.path.display()));
                }
            };
            if symbols.is_some() {
                remove_file(&disk.path).map_err(|e| format!("Cannot remove capture disk {}: {e}", disk.path.display()))?;
            }
            if repetition == 1 && !options.correctness {
                suite_boots = match suite_boot_plan(&topology) {
                    Ok(plan) => plan,
                    Err(error) => {
                        let _ = remove_file(&disk.path);
                        return Err(error);
                    }
                };
            }
            runs.push(topology);
            if options.max_repetitions.is_some_and(|limit| repetition >= limit) {
                break;
            }
            repetition += 1;
        }
        if symbols.is_none() && let Err(err) = remove_file(&disk.path) {
            eprintln!(
                "warning: failed to remove temporary benchmark disk {}: {err}",
                disk.path.display()
            );
        }
    }

    let report = BenchReport {
        schema: if options.correctness {
            "rustos.correctness-run.v1"
        } else {
            "rustos.bench-run.v1"
        }
        .to_string(),
        protocol_version: 1,
        runs,
    };
    let encoded = to_vec_pretty(&report)
        .map_err(|err| format!("failed to encode benchmark report: {err}"))?;
    if symbols.is_some() {
        let mut staged = NamedTempFile::new_in(bench_dir).map_err(|e| e.to_string())?;
        staged.write_all(&encoded).map_err(|e| e.to_string())?;
        staged.as_file().sync_all().map_err(|e| e.to_string())?;
        staged.persist_noclobber(&output).map_err(|e| format!("Cannot publish {}: {e}", output.display()))?;
    } else {
        write(&output, encoded).map_err(|err| format!("failed to write {}: {err}", output.display()))?;
    }

    if report
        .runs
        .iter()
        .all(|run| run.complete && run.status == "passed")
    {
        if let Some(directory) = &pgo_output {
            collect(&to_value(&report).map_err(|error| error.to_string())?, bench_dir, directory, &platform, options.release, options.merge)?;
        }
        print_status!("{mode} results: {}", output.display());
        Ok(())
    } else {
        let failures = report.runs.iter()
            .filter(|run| !run.complete || run.status != "passed")
            .map(|run| {
                let reason = run.events.iter()
                    .find(|event| event.kind == "case_failure")
                    .map(|event| format!("{} / {}: {}",
                        event.payload["suite"].as_str().unwrap_or("unknown suite"),
                        event.payload["case"].as_str().unwrap_or("unknown case"),
                        event.payload["reason"].as_str().unwrap_or("case failed")))
                    .unwrap_or_else(|| run.status.clone());
                format!("{} vCPU(s): {reason}; serial log: {}", run.cpus, run.serial_log.display())
            }).collect::<Vec<_>>().join("\n");
        Err(format!(
            "one or more {mode} CPU configurations failed:\n{failures}\npartial results: {}",
            output.display()
        ))
    }
}

struct RunInputs<'a> {
    launch: &'a LaunchPlan,
    qemu: &'a Path,
    firmware: &'a Path,
    legacy_image: Option<&'a Path>,
    disk: &'a SystemDisk,
}

struct RunSelection<'a> {
    cpus: usize,
    repetition: usize,
    suite_names: &'a [String],
    tags: &'a [String],
    pgo: bool,
    symbols: Option<&'a SymbolSet>,
}

struct RunLimits {
    boot_timeout: Duration,
    timeout: Duration,
}

fn run_topology(
    root: &Path,
    inputs: RunInputs<'_>,
    selection: RunSelection<'_>,
    limits: RunLimits,
    serial_log: PathBuf,
    protocol_prefix: &str,
) -> Result<TopologyRun, String> {
    let RunInputs { launch, qemu, firmware, legacy_image, disk } = inputs;
    let RunSelection { cpus, repetition, suite_names, tags, pgo, symbols } = selection;
    let RunLimits { boot_timeout, timeout } = limits;
    let qemu_options = QemuOptions {
        release: true,
        debug: false,
        detach: false,
        dry_run: false,
        console_serial: false,
        gdb_port: DEFAULT_GDB_PORT,
        lldb_meta: false,
        host: None,
    };
    let mut args = qemu_args(root, launch, firmware, disk, &qemu_options,
        None, Some(cpus), Some("stdio"))?;
    if let Some(path) = legacy_image {
        args.push("-drive".into());
        args.push(format!("file={},format=raw", path.display()).into());
    }
    let output_id = format!("run-{:x}-{}-{cpus}-{repetition}",
        SystemTime::now().duration_since(UNIX_EPOCH).map_err(|error| error.to_string())?.as_nanos(),
        process::id());
    let request = symbols.map(|symbols| benchpack::Capture {
        output_id: &output_id, suite: &suite_names[0], cpus, repetition, symbols,
    });
    if protocol_prefix == "RUSTOS_BENCH\t" {
        args.push("-fw_cfg".into());
        args.push(format!("name=opt/rustos/bench-output,string={output_id}").into());
        args.push("-fw_cfg".into());
        args.push(format!("name=opt/rustos/bench-repetition,string={repetition}").into());
        if request.is_some() {
            args.push("-fw_cfg".into());
            args.push("name=opt/rustos/bench-pack,string=1".into());
        }
        if pgo {
            args.push("-fw_cfg".into());
            args.push("name=opt/rustos/bench-pgo,string=1".into());
        }
        if !suite_names.is_empty() || !tags.is_empty() {
            for (key, values) in [("bench-suites", suite_names), ("bench-tags", tags)] {
                args.push("-fw_cfg".into());
                // QEMU rejects string= with no value. A separator encodes an
                // empty selection while still overriding the image defaults.
                let selection = if values.is_empty() { ";".to_string() } else { values.join(";") };
                args.push(format!("name=opt/rustos/{key},string={selection}").into());
            }
        }
    }

    let qmp = if protocol_prefix == "RUSTOS_BENCH\t" && suite_names == ["boot"] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|e| format!("Cannot bind QMP listener: {e}"))?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let address = listener.local_addr().map_err(|e| e.to_string())?;
        args.push("-S".into());
        args.push("-qmp".into());
        args.push(format!("tcp:{address}").into());
        Some(listener)
    } else {
        None
    };

    // Write each serial line as it arrives rather than waiting for QEMU to exit.
    let mut serial_output = File::create(&serial_log)
        .map_err(|err| format!("failed to create {}: {err}", serial_log.display()))?;
    let launched = Instant::now();
    let mut child = Command::new(qemu)
        .args(args)
        .current_dir(root)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|err| format!("failed to launch {}: {err}", qemu.display()))?;
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err("failed to capture QEMU serial output".to_string());
    };
    let (sender, receiver) = channel();
    let reader_thread = spawn(move || {
        let mut bds_start = None;
        let mut mounted = None;
        for line in BufReader::new(stdout).lines() {
            let line = line.and_then(|line| {
                if mounted.is_none() {
                    if line.starts_with("boot time:") {
                        mounted = Some(Instant::now());
                    } else if line.contains("BdsDxe: starting Boot") {
                        bds_start = Some(Instant::now());
                    }
                }
                writeln!(serial_output, "{line}")?;
                Ok(line)
            });
            let failed = line.is_err();
            if sender.send(line).is_err() || failed {
                break;
            }
        }
        (bds_start, mounted)
    });

    let started = Instant::now();
    let mut capture = RunCapture { status: "incomplete".to_string(), ..RunCapture::default() };
    let mut selection_error = None;
    let mut resumed = None;

    let outcome = (|| -> Result<(), String> {
        if let Some(listener) = qmp {
            let stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => return Err(format!("Cannot accept QMP connection: {e}")),
                }
                if child.try_wait().map_err(|e| e.to_string())?.is_some() {
                    return Err("QEMU exited before the QMP handshake".into());
                }
                if started.elapsed() >= boot_timeout.min(timeout) {
                    return Err("QMP connection timed out".into());
                }
                sleep(Duration::from_millis(1));
            };
            stream.set_nonblocking(false).map_err(|e| e.to_string())?;
            stream.set_nodelay(true).map_err(|e| e.to_string())?;
            let mut monitor = BufReader::new(stream);
            for command in [None, Some("qmp_capabilities"), Some("cont")] {
                if let Some(command) = command {
                    let message = format!("{{\"execute\":\"{command}\"}}\n");
                    if command == "cont" {
                        resumed = Some(Instant::now());
                    }
                    monitor.get_mut().write_all(message.as_bytes())
                        .map_err(|e| format!("Sending QMP {command}: {e}"))?;
                }
                let key = if command.is_some() { "return" } else { "QMP" };
                loop {
                    let remaining = boot_timeout.min(timeout).checked_sub(started.elapsed())
                        .ok_or("QMP handshake timed out")?;
                    monitor.get_mut().set_read_timeout(Some(remaining)).map_err(|e| e.to_string())?;
                    let mut line = String::new();
                    monitor.read_line(&mut line).map_err(|e| format!("Reading QMP: {e}"))?;
                    let reply: Value = from_str(&line).map_err(|e| format!("Invalid QMP reply: {e}"))?;
                    if reply.get("event").is_some() {
                        continue;
                    }
                    if reply.get(key).is_none() {
                        return Err(format!("Unexpected QMP response: {reply}"));
                    }
                    break;
                }
            }
        }
        loop {
            while let Ok(line) = receiver.try_recv() {
                let line = line.map_err(|err| format!("failed reading QEMU serial output: {err}"))?;
                // Profile payloads are transport data. Keep them in the serial log
                // and event stream, but only mirror progress records to the terminal.
                let profile_chunk = line
                    .strip_prefix(protocol_prefix)
                    .and_then(|record| record.split_once('\t'))
                    .is_some_and(|(_, record)| record.starts_with("pgo_chunk\t"));
                if !profile_chunk {
                    print_status!("{line}");
                }
                capture.record(&line, protocol_prefix, request.as_ref())?;
            }

            if protocol_prefix == "RUSTOS_BENCH\t" && (!suite_names.is_empty() || !tags.is_empty()) && capture.benchmark_started {
                if let Some(start) = capture.events.iter().find(|event| event.kind == "run_start") {
                    if start.payload.get("requested_suites") != Some(&json!(suite_names))
                        || start.payload.get("requested_tags") != Some(&json!(tags))
                    {
                        selection_error = Some("The image does not acknowledge the requested benchmark filter; rebuild it with runtime selection support".to_string());
                        let _ = child.kill();
                        break;
                    }
                }
            }

            if pgo && capture.benchmark_started {
                if let Some(start) = capture.events.iter().find(|event| event.kind == "run_start") {
                    if start.payload.get("pgo") != Some(&Value::Bool(true)) {
                        selection_error = Some("bench --pgo requires an instrumented image with runtime PGO support; omit --boot-image to build an instrumented image".to_string());
                        let _ = child.kill();
                        break;
                    }
                }
            }

            if capture.panic_seen_at.is_some_and(|seen| seen.elapsed() >= Duration::from_secs(1)) {
                if let Err(err) = child.kill() {
                    eprintln!("warning: failed to stop QEMU after kernel panic: {err}");
                }
                capture.status = "panicked".to_string();
                break;
            }
            if !capture.benchmark_started && started.elapsed() >= boot_timeout {
                let _ = child.kill();
                capture.status = "boot_timeout".to_string();
                break;
            }

            if child
                .try_wait()
                .map_err(|err| format!("failed waiting for QEMU: {err}"))?
                .is_some()
            {
                break;
            }
            if started.elapsed() >= timeout {
                let _ = child.kill();
                capture.status = "timeout".to_string();
                break;
            }
            sleep(Duration::from_millis(20));
        }
        Ok(())
    })();
    if outcome.is_err() {
        let _ = child.kill();
    }
    let waited = child.wait().map_err(|err| format!("failed waiting for QEMU: {err}"));
    if waited.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let joined = reader_thread.join()
        .map_err(|_| "QEMU serial reader thread panicked".to_string());
    outcome.map_err(|e| format!("{e}\nBoot {output_id}, serial log {}", serial_log.display()))?;
    waited?;
    let (bds_start, mounted) = joined?;
    while let Ok(line) = receiver.try_recv() {
        let line = line.map_err(|err| format!("failed reading QEMU serial output: {err}"))?;
        capture.record(&line, protocol_prefix, request.as_ref())
            .map_err(|e| format!("{e}\nBoot {output_id}, serial log {}", serial_log.display()))?;
    }

    if let Some(error) = selection_error { return Err(error); }

    let disk_output = capture.events.iter().any(|event| event.kind == "run_start"
        && event.payload["output_transport"] == "disk");
    let mut benchpack = None;
    if request.is_some() {
        if !capture.panic_lines.is_empty() || matches!(capture.status.as_str(), "timeout" | "boot_timeout") {
            return Err(format!("Capture {output_id} was interrupted ({}). See {}",
                if capture.panic_lines.is_empty() { &capture.status } else { "panic" }, serial_log.display()));
        }
        if !disk_output {
            return Err(format!("Capture {output_id} requires one run_start. See {}", serial_log.display()));
        }
    }
    if disk_output && capture.panic_lines.is_empty() && !matches!(capture.status.as_str(), "timeout" | "boot_timeout") {
        if let Some(error) = capture.events.iter().find(|event| event.kind == "output_error") {
            return Err(format!("The kernel could not save benchmark output: {}", error.payload["reason"]));
        }
        let (imported, link) = read_disk_output(&disk.path, &serial_log, &output_id, cpus, repetition,
            request.as_ref(), capture.complete.then_some(capture.status.as_str()))
            .map_err(|e| format!("{e}\nBoot {output_id}, serial log {}", serial_log.display()))?;
        benchpack = link;
        let end = imported.last().ok_or_else(|| "The disk report has no events".to_string())?;
        let disk_status = end.payload["status"].as_str().unwrap_or("failed").to_string();
        capture.events = imported;
        capture.complete = true;
        capture.status = disk_status;
    }

    let panic = (!capture.panic_lines.is_empty()).then(|| capture.panic_lines.join("\n"));
    if let Some(details) = &panic {
        report_panic(cpus, details);
        capture.status = "panicked".to_string();
    } else if capture.status == "timeout" {
        annotate_error(
            &format!("Kernel run timed out ({cpus} vCPUs)"),
            &format!("QEMU did not finish within {} seconds", timeout.as_secs()),
        );
    } else if capture.status == "boot_timeout" {
        annotate_error(
            &format!("Kernel boot timed out ({cpus} vCPUs)"),
            &format!(
                "The kernel did not emit run_start within {} seconds",
                boot_timeout.as_secs()
            ),
        );
    } else if capture.complete && capture.status != "passed" {
        annotate_error(
            &format!("Kernel run failed ({cpus} vCPUs)"),
            &format!("The kernel runner reported status `{}`", capture.status),
        );
    } else if !capture.complete {
        annotate_error(
            &format!("Incomplete kernel run ({cpus} vCPUs)"),
            "QEMU exited without emitting a run_end event",
        );
    }

    if pgo && !capture.events.iter().any(|event| matches!(event.kind.as_str(), "pgo_end" | "pgo_file") && event.payload["component"] == "kernel") {
        return Err("The benchmark did not finish collecting the kernel PGO profile".to_string());
    }

    if let Some(resume) = resumed && capture.complete && capture.status == "passed" {
        let end = mounted.ok_or("Boot suite completed without a boot time message")?;
        let index = capture.events.iter().position(|event| event.kind == "case_end"
            && event.payload["suite"] == "boot" && event.payload["case"] == "system-volume")
            .ok_or("Missing system-volume case in the boot report")?;
        let mut intervals = vec![
            ("host.launch-to-resume", resume.duration_since(launched)),
            ("host.resume-to-message", end.duration_since(resume)),
            ("host.launch-to-message", end.duration_since(launched)),
        ];
        if let Some(bds) = bds_start {
            intervals.push(("host.resume-to-bds", bds.duration_since(resume)));
            intervals.push(("host.bds-to-message", end.duration_since(bds)));
        }
        capture.events.splice(index..index, intervals.into_iter().map(|(metric, duration)| ProtocolEvent {
            kind: "measurement".into(),
            payload: json!({
                "suite": "boot", "case": "system-volume", "metric": metric, "sample": 0,
                "value": duration.as_nanos() as u64, "unit": 0, "direction": 1, "tolerance_percent": null,
            }),
        }));
    }
    Ok(TopologyRun {
        cpus,
        status: capture.status,
        complete: capture.complete,
        events: capture.events,
        serial_log,
        panic,
        benchpack,
    })
}

fn copy_directory<S: ReadWriteSeek, T: ReadWriteSeek>(
    src: &Dir<'_, S>, dst: &Dir<'_, T>,
) -> Result<(), Box<dyn Error>> {
    for entry in src.iter() {
        let entry = entry?;
        let name = entry.file_name();
        if name == "." || name == ".." {
            continue;
        }
        if entry.is_dir() {
            copy_directory(&entry.to_dir(), &dst.create_dir(&name)?)?;
        } else {
            io::copy(&mut entry.to_file(), &mut dst.create_file(&name)?)?;
        }
    }
    Ok(())
}

fn create_benchmark_disk(source: &Path, destination: &Path) -> Result<(), Box<dyn Error>> {
    let block = LogicalBlockSize::Lb512;
    let original = GptConfig::new().writable(false).logical_block_size(block).open(source)?;
    let mut partitions = original.partitions().clone();
    let esp = partitions.get(&1).filter(|p| p.part_type_guid == EFI).ok_or("missing EFI partition")?;
    let esp_start = esp.bytes_start(block)?;
    let esp_end = esp_start + esp.bytes_len(block)?;
    let os = partitions.get_mut(&2).filter(|p| p.part_type_guid == BASIC).ok_or("missing system partition")?;
    let start = os.bytes_start(block)?;
    let original_end = start + os.bytes_len(block)?;
    if esp_start < 34 * 512 || esp_end > start || original_end > metadata(source)?.len() {
        return Err("invalid GPT layout".into());
    }
    let end = start + 5 * 1024 * 1024 * 1024;
    os.last_lba = end / 512 - 1;
    let mut tmp = NamedTempFile::new_in(destination.parent().ok_or("missing benchmark directory")?)?;
    let disk = tmp.as_file_mut();
    let size = end + 1024 * 1024;
    disk.set_len(size)?;
    ProtectiveMBR::with_lb_size((size / 512 - 1) as u32).overwrite_lba0(disk)?;
    let mut table = GptConfig::new().writable(true).initialized(false)
        .logical_block_size(block).create_from_device(Box::new(&mut *disk), Some(*original.guid()))?;
    table.update_partitions(partitions)?;
    table.write()?;
    io::copy(&mut StreamSlice::new(File::open(source)?, esp_start, esp_end)?,
        &mut StreamSlice::new(&mut *disk, esp_start, esp_end)?)?;
    let src = FileSystem::new(StreamSlice::new(File::open(source)?, start, original_end)?, FsOptions::new())?;
    format_volume(StreamSlice::new(&mut *disk, start, end)?,
        FormatVolumeOptions::new().fat_type(FatType::Fat32).bytes_per_cluster(65536))?;
    let dst = FileSystem::new(StreamSlice::new(&mut *disk, start, end)?, FsOptions::new())?;
    copy_directory(&src.root_dir(), &dst.root_dir())?;
    dst.unmount()?;
    disk.sync_all()?;
    tmp.persist_noclobber(destination)?;
    Ok(())
}

fn disk_partitions(disk_path: &Path) -> Result<Vec<StreamSlice<File>>, String> {
    let disk_size = metadata(disk_path)
        .map_err(|error| format!("Cannot read {}: {error}", disk_path.display()))?.len();
    let mut partitions = Vec::new();
    for block_size in [LogicalBlockSize::Lb512, LogicalBlockSize::Lb4096] {
        if let Ok(disk) = GptConfig::new().writable(false).logical_block_size(block_size).open(disk_path) {
            let sector_size = u64::from(block_size);
            for partition in disk.partitions().values() {
                let start = partition.first_lba.checked_mul(sector_size);
                let end = partition.last_lba.checked_add(1).and_then(|lba| lba.checked_mul(sector_size));
                if let (Some(start), Some(end)) = (start, end) {
                    if start < end && end <= disk_size {
                        partitions.push((start, end));
                    }
                }
            }
            break;
        }
    }
    if partitions.is_empty() {
        let mut disk = File::open(disk_path).map_err(|error| error.to_string())?;
        let mut mbr = [0; 512];
        disk.read_exact(&mut mbr).map_err(|error| format!("Cannot read the disk header: {error}"))?;
        if mbr[510..] == [0x55, 0xaa] {
            for entry in mbr[446..510].chunks_exact(16) {
                if !matches!(entry[4], 0x01 | 0x04 | 0x06 | 0x0b | 0x0c | 0x0e) {
                    continue;
                }
                let start = u64::from(u32::from_le_bytes(entry[8..12].try_into().unwrap())) * 512;
                let length = u64::from(u32::from_le_bytes(entry[12..16].try_into().unwrap())) * 512;
                if length > 0 && start + length <= disk_size {
                    partitions.push((start, start + length));
                }
            }
        }
        if partitions.is_empty() {
            partitions.push((0, disk_size));
        }
    }

    partitions.into_iter().map(|(start, end)| {
        let disk = File::open(disk_path).map_err(|error| error.to_string())?;
        StreamSlice::new(disk, start, end).map_err(|error| error.to_string())
    }).collect()
}

fn read_disk_output(
    disk_path: &Path,
    serial_log: &Path,
    output_id: &str,
    cpus: usize,
    repetition: usize,
    request: Option<&benchpack::Capture<'_>>,
    serial_status: Option<&str>,
) -> Result<(Vec<ProtocolEvent>, Option<String>), String> {
    let report_path = format!("bench/{output_id}/results.json");
    let output_directory = serial_log.parent().ok_or_else(|| "The serial log has no parent directory".to_string())?;
    let files_directory = format!("{cpus}cpu-repetition-{repetition}.files");
    let destination = output_directory.join(&files_directory);
    for partition in disk_partitions(disk_path)? {
        let filesystem = match FileSystem::new(partition, FsOptions::new().update_accessed_date(false)) {
            Ok(filesystem) => filesystem,
            Err(_) => continue,
        };
        let root = filesystem.root_dir();
        let report_file = match root.open_file(&report_path) {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => continue,
            Err(error) => return Err(format!("Cannot open {report_path}: {error}")),
        };
        let mut encoded = Vec::new();
        report_file.take(16 * 1024 * 1024 + 1).read_to_end(&mut encoded)
            .map_err(|error| format!("Cannot read {report_path}: {error}"))?;
        if encoded.len() > 16 * 1024 * 1024 {
            return Err("The disk report exceeds 16 MiB".to_string());
        }
        let report: DiskReport = from_slice(&encoded)
            .map_err(|error| format!("Invalid disk report: {error}"))?;
        if report.schema != "rustos.bench-disk.v1" || report.output_id != output_id {
            return Err("The disk report does not match this boot".to_string());
        }
        let mut events = report.events;
        let first = events.first().ok_or_else(|| "The disk report has no events".to_string())?;
        if first.kind != "run_start" || first.payload["output_id"] != output_id
            || first.payload["output_transport"] != "disk"
            || first.payload["cpu_count"].as_u64() != Some(cpus as u64)
            || first.payload["repetition"].as_u64() != Some(repetition as u64)
        {
            return Err("The disk report has incorrect boot metadata".to_string());
        }
        let last = events.last().ok_or_else(|| "The disk report has no completion event".to_string())?;
        if last.kind != "run_end" || !matches!(last.payload["status"].as_str(), Some("passed" | "failed"))
            || events.iter().filter(|event| event.kind == "run_start").count() != 1
            || events.iter().filter(|event| event.kind == "run_end").count() != 1
        {
            return Err("The disk report is incomplete".to_string());
        }
        if serial_status.is_some_and(|status| last.payload["status"] != status) {
            return Err("The serial status does not match the disk report".into());
        }
        create_dir_all(&destination).map_err(|error| error.to_string())?;
        write(destination.join("results.json"), &encoded).map_err(|error| error.to_string())?;
        if let Some(request) = request {
            request.check_start(&first.payload)?;
            if let Some(error) = events.iter().find(|e| matches!(e.kind.as_str(), "trace_error" | "selection_error")) {
                return Err(format!("The kernel could not capture the suite: {}", error.payload));
            }
            let mut markers = events.iter().filter(|e| matches!(e.kind.as_str(), "suite_start" | "suite_end" | "trace_ready"));
            let start = markers.next().ok_or("Missing capture suite_start")?;
            let end = markers.next().ok_or("Missing capture suite_end")?;
            let trace = markers.next().ok_or("The selected suite did not stage a capture")?;
            let status = end.payload["status"].as_str().ok_or("Missing suite status")?;
            if start.kind != "suite_start" || end.kind != "suite_end" || trace.kind != "trace_ready"
                || start.payload["suite"] != request.suite || end.payload["suite"] != request.suite
                || markers.next().is_some()
                || !matches!(status, "passed" | "failed" | "skipped")
                || (status != "passed" && last.payload["status"] == "passed")
                || events.iter().any(|e| e.kind == "pgo_file"
                    || e.payload.get("suite").is_some_and(|suite| suite != request.suite))
            {
                return Err("Invalid capture report events".into());
            }
            let index = root.open_file(&format!("bench/{output_id}/trace.json"))
                .map_err(|e| format!("Cannot read trace.json: {e}"))?;
            let payload = root.open_file(&format!("bench/{output_id}/trace.bin"))
                .map_err(|e| format!("Cannot read trace.bin: {e}"))?;
            let cases = events.iter().filter(|e| e.kind == "case_start")
                .filter_map(|e| e.payload["case"].as_str()).collect();
            let status = if last.payload["status"] == "failed" && status == "passed" { "failed" } else { status };
            let link = request.publish(output_directory, index, payload, &trace.payload, status, &cases)
                .map_err(|e| format!("Cannot publish the benchpack: {e}"))?;
            print_status!("Benchpack: {}", output_directory.join(&link).display());
            return Ok((events, Some(link)));
        }
        if first.payload.get("benchpack_version").is_some() || first.payload["instrumented"] == true
            || events.iter().any(|e| e.kind == "trace_ready")
        {
            return Err("A metrics run produced an unexpected capture".into());
        }
        let mut components = BTreeSet::new();
        let mut total_bytes = 0u64;
        for event in &mut events {
            if event.kind != "pgo_file" {
                continue;
            }
            let component = event.payload["component"].as_str()
                .ok_or_else(|| "The profile has no component name".to_string())?;
            if component.is_empty() || component.len() > 128
                || !component.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                || !components.insert(component.to_string())
            {
                return Err("Invalid or duplicate profile component".to_string());
            }
            let file_name = format!("{component}.profraw");
            if event.payload["file"] != file_name {
                return Err(format!("Invalid profile filename for {component}"));
            }
            let expected = event.payload["bytes"].as_u64()
                .filter(|bytes| *bytes > 0 && *bytes <= 128 * 1024 * 1024)
                .ok_or_else(|| format!("Invalid profile size for {component}"))?;
            total_bytes += expected;
            if total_bytes > 512 * 1024 * 1024 {
                return Err("The boot profiles exceed 512 MiB".to_string());
            }
            let path = format!("bench/{output_id}/{file_name}");
            let profile = root.open_file(&path)
                .map_err(|error| format!("Cannot open {path}: {error}"))?;
            let mut bytes = Vec::new();
            profile.take(expected + 1).read_to_end(&mut bytes)
                .map_err(|error| format!("Cannot read {path}: {error}"))?;
            if bytes.len() as u64 != expected {
                return Err(format!("Incomplete profile for {component}"));
            }
            write(destination.join(&file_name), &bytes)
                .map_err(|error| format!("Cannot save {file_name}: {error}"))?;
            event.payload["file"] = json!(format!("{files_directory}/{file_name}"));
        }
        print_status!("Disk output: {}", destination.display());
        return Ok((events, None));
    }
    Err(format!("Cannot find {report_path} in {}", disk_path.display()))
}

fn suite_boot_plan(run: &TopologyRun) -> Result<Vec<(String, usize)>, String> {
    let Some(event) = run.events.iter().find(|event| event.kind == "run_start") else {
        return Err("benchmark run did not emit run_start metadata".to_string());
    };
    let Some(suites) = event.payload.get("suites").and_then(Value::as_array) else {
        return Ok(Vec::new());
    };
    suites
        .iter()
        .map(|suite| {
            let name = suite
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(|| "suite catalog entry missing `name`".to_string())?;
            let boots = suite
                .get("independent_boots")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    format!("suite catalog entry `{name}` missing `independent_boots`")
                })?;
            Ok((
                name.to_string(),
                usize::try_from(boots).unwrap_or(usize::MAX).max(1),
            ))
        })
        .collect()
}

#[derive(Default)]
struct RunCapture {
    events: Vec<ProtocolEvent>,
    complete: bool,
    status: String,
    panic_lines: Vec<String>,
    panic_seen_at: Option<Instant>,
    benchmark_started: bool,
}

impl RunCapture {
    fn record(&mut self, line: &str, protocol_prefix: &str, request: Option<&benchpack::Capture<'_>>) -> Result<(), String> {
        let Self { events, complete, status, panic_lines, panic_seen_at, benchmark_started } = self;
        if is_panic_start(line) {
            panic_seen_at.get_or_insert_with(Instant::now);
        }
        if panic_seen_at.is_some() {
            panic_lines.push(line.to_string());
        }

        if let Some(event) = parse_event(line, protocol_prefix)? {
            if event.kind == "run_start" {
                if let Some(request) = request {
                    if *benchmark_started {
                        return Err("Duplicate capture run_start".into());
                    }
                    request.check_start(&event.payload)?;
                }
                *benchmark_started = true;
            }
            if event.kind == "run_end" && !matches!(status.as_str(), "timeout" | "boot_timeout") {
                *complete = true;
                *status = event
                    .payload
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("failed")
                    .to_string();
            }
            events.push(event);
        }
        Ok(())
    }
}

fn is_panic_start(line: &str) -> bool {
    line.contains("=== KERNEL PANIC [")
        || line.contains("rustOS boot error:")
        || line.contains("kernel_stub panic:")
        || line.contains("panicked at ")
}

fn report_panic(cpus: usize, details: &str) {
    eprintln!();
    eprintln!("===== KERNEL PANIC ({cpus} vCPU(s)) =====");
    eprintln!("{details}");
    eprintln!("===== END KERNEL PANIC =====");

    let annotation = details.lines().take(8).collect::<Vec<_>>().join(" | ");
    annotate_error(&format!("Kernel panic ({cpus} vCPUs)"), &annotation);

    let Some(summary_path) = var_os("GITHUB_STEP_SUMMARY") else {
        return;
    };
    match OpenOptions::new()
        .create(true)
        .append(true)
        .open(&summary_path)
    {
        Ok(mut summary) => {
            let _ = writeln!(
                summary,
                "## Kernel panic ({cpus} vCPU(s))\n\n```text\n{details}\n```\n"
            );
        }
        Err(err) => eprintln!(
            "warning: failed to open GitHub step summary {}: {err}",
            Path::new(&summary_path).display()
        ),
    }
}

fn annotate_error(title: &str, message: &str) {
    if var("GITHUB_ACTIONS").as_deref() != Ok("true") {
        return;
    }
    if !reserve_action_annotation() {
        return;
    }

    let escape = |value: &str| {
        value
            .replace('%', "%25")
            .replace('\r', "%0D")
            .replace('\n', "%0A")
    };
    eprintln!("::error title={}::{}", escape(title), escape(message));
}

fn reserve_action_annotation() -> bool {
    let counter_path = var_os("RUNNER_TEMP")
        .map(PathBuf::from)
        .map(|dir| dir.join("rustos-bench-annotation-count"));
    let persisted = counter_path
        .as_deref()
        .and_then(|path| read_to_string(path).ok())
        .and_then(|count| count.trim().parse::<usize>().ok())
        .unwrap_or(0);
    ACTION_ANNOTATIONS.fetch_max(persisted, Ordering::Relaxed);

    let Ok(previous) =
        ACTION_ANNOTATIONS.try_update(Ordering::Relaxed, Ordering::Relaxed, |count| {
            (count < MAX_ACTION_ANNOTATIONS).then_some(count + 1)
        })
    else {
        return false;
    };

    if let Some(path) = counter_path {
        if let Err(err) = write(&path, (previous + 1).to_string()) {
            eprintln!(
                "warning: failed to persist annotation count {}: {err}",
                path.display()
            );
        }
    }
    true
}

fn parse_event(line: &str, protocol_prefix: &str) -> Result<Option<ProtocolEvent>, String> {
    let Some(rest) = line.strip_prefix(protocol_prefix) else {
        return Ok(None);
    };
    let mut fields = rest.splitn(3, '\t');
    let version = fields
        .next()
        .ok_or_else(|| "benchmark event missing protocol version".to_string())?
        .parse::<u32>()
        .map_err(|_| "benchmark event has invalid protocol version".to_string())?;
    if version != 1 {
        return Err(format!("unsupported benchmark protocol version {version}"));
    }
    let kind = fields
        .next()
        .filter(|kind| !kind.is_empty())
        .ok_or_else(|| "benchmark event missing kind".to_string())?
        .to_string();
    let payload = from_str(
        fields
            .next()
            .ok_or_else(|| "benchmark event missing JSON payload".to_string())?,
    )
    .map_err(|err| format!("invalid benchmark event JSON: {err}"))?;
    Ok(Some(ProtocolEvent { kind, payload }))
}

pub struct CompareOptions {
    base: PathBuf,
    head: PathBuf,
    output: PathBuf,
    title: String,
    annotations: bool,
}

impl CompareOptions {
    fn parse<I>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = String>,
    {
        let mut base = None;
        let mut head = None;
        let mut output = PathBuf::from("target/bench/comparison.md");
        let mut title = "Kernel benchmark comparison".to_string();
        let mut annotations = true;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--base" => base = Some(PathBuf::from(next_value(&mut args, "--base")?)),
                "--head" => head = Some(PathBuf::from(next_value(&mut args, "--head")?)),
                "--output" => output = PathBuf::from(next_value(&mut args, "--output")?),
                "--title" => title = next_value(&mut args, "--title")?,
                "--no-annotations" => annotations = false,
                other => return Err(format!("unknown bench compare argument `{other}`")),
            }
        }
        Ok(Self {
            base: base.ok_or_else(|| "bench compare requires --base".to_string())?,
            head: head.ok_or_else(|| "bench compare requires --head".to_string())?,
            output,
            title,
            annotations,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct MetricKey {
    cpus: usize,
    suite: String,
    case: String,
    metric: String,
}

#[derive(Default)]
struct MetricSamples {
    values: Vec<f64>,
    boot_medians: Vec<f64>,
    unit: u64,
    direction: u64,
    tolerance_percent: Option<f64>,
}

fn compare(root: &Path, options: CompareOptions) -> Result<(), String> {
    let base_path = resolve(root, &options.base);
    let head_path = resolve(root, &options.head);
    let output_path = resolve(root, &options.output);
    let base: BenchReport = from_slice(
        &read(&base_path)
            .map_err(|err| format!("failed to read {}: {err}", base_path.display()))?,
    )
    .map_err(|err| format!("failed to parse {}: {err}", base_path.display()))?;
    let head: BenchReport = from_slice(
        &read(&head_path)
            .map_err(|err| format!("failed to read {}: {err}", head_path.display()))?,
    )
    .map_err(|err| format!("failed to parse {}: {err}", head_path.display()))?;
    if base.schema != "rustos.bench-run.v1" || head.schema != "rustos.bench-run.v1" {
        return Err("bench compare only supports rustos.bench-run.v1".to_string());
    }

    for report in [&base, &head] {
        if report.protocol_version != 1 || report.runs.is_empty() {
            return Err("benchmark report has an unsupported protocol or no runs".to_string());
        }
        for run in &report.runs {
            if run.benchpack.is_some() || run.events.iter().any(|event| {
                event.kind == "trace_ready" || (event.kind == "run_start"
                    && (event.payload.get("benchpack_version").is_some() || event.payload["instrumented"] == true))
            }) {
                return Err("Captured runs cannot be used for baseline comparison".into());
            }
            if !run.complete || run.status != "passed" || run.panic.is_some()
                || run.events.first().is_none_or(|event| event.kind != "run_start")
                || run.events.last().is_none_or(|event| event.kind != "run_end" || event.payload["status"] != "passed")
                || run.events.iter().filter(|event| event.kind == "run_start").count() != 1
                || run.events.iter().filter(|event| event.kind == "run_end").count() != 1
            {
                return Err(format!("benchmark report contains an incomplete or failed run for {} CPUs", run.cpus));
            }
        }
    }
    let base_metrics = collect_metrics(&base)?;
    let head_metrics = collect_metrics(&head)?;
    if !base_metrics.keys().any(|key| head_metrics.contains_key(key)) {
        return Err("benchmark reports have no comparable metrics".to_string());
    }
    let mut markdown = format!(
        "## {}\n\n\
         Tolerance is the largest literal percentage slowdown considered practically unchanged. \
         A regression requires the entire 99% confidence interval to exceed that tolerance; an uncertain result names the direction of the measured change when the interval cannot confirm it. \
         Repeated suites independently resample baseline and current boot medians with 100,000 bootstrap draws; \
         single-pair suites apply their tolerance directly. MAD reports boot-to-boot variability. \
         Positive and negative changes are interpreted according to whether higher or lower values are better.\n\n\
         | CPUs | Suite | Case | Metric | Baseline median | Current median | Change | 99% CI | Boot MAD (baseline → current) | Tolerance | Result |\n\
         |---:|---|---|---|---:|---:|---:|---:|---:|---:|---|\n",
        options.title
    );

    let mut regressions = Vec::new();
    let mut compared = 0usize;
    let mut keys = base_metrics
        .keys()
        .chain(head_metrics.keys())
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    keys.sort_by(compare_metric_keys);
    for key in keys {
        let base_samples = base_metrics.get(&key);
        let head_samples = head_metrics.get(&key);
        let (Some(base_samples), Some(head_samples)) = (base_samples, head_samples) else {
            let samples = head_samples
                .or(base_samples)
                .expect("metric key has samples");
            let median = median(&samples.values);
            let (previous, current, result) = if head_samples.is_some() {
                ("—".to_string(), format!("{median:.3}"), "new metric")
            } else {
                (
                    format!("{median:.3}"),
                    "—".to_string(),
                    "missing from current run",
                )
            };
            let tolerance = samples
                .tolerance_percent
                .map(|value| format!("{value:.2}%"))
                .unwrap_or_else(|| "—".to_string());
            markdown.push_str(&format!(
                "| {} | `{}` | `{}` | `{}` | {} | {} | — | — | — | {} | {} |\n",
                key.cpus, key.suite, key.case, key.metric, previous, current, tolerance, result,
            ));
            continue;
        };
        if base_samples.unit != head_samples.unit || base_samples.direction != head_samples.direction
            || base_samples.tolerance_percent != head_samples.tolerance_percent
        {
            return Err(format!("metric metadata differs between reports: {} / {} / {} ({} CPUs)", key.suite, key.case, key.metric, key.cpus));
        }
        let base_median = median(&base_samples.boot_medians);
        let head_median = median(&head_samples.boot_medians);
        let Some(relative) = relative_change(base_median, head_median) else {
            markdown.push_str(&format!(
                "| {} | `{}` | `{}` | `{}` | {:.3} | {:.3} | — | — | — | — | relative change unavailable |\n",
                key.cpus, key.suite, key.case, key.metric, base_median, head_median,
            ));
            continue;
        };
        compared += 1;
        let tolerance = head_samples.tolerance_percent;
        let regression = match head_samples.direction {
            1 => relative,
            2 => -relative,
            _ => 0.0,
        };
        let confidence = bootstrap_change_interval(base_samples, head_samples);
        let confidence_text = if let Some(confidence) = confidence {
            format!("{:+.2}% to {:+.2}%", confidence.lower, confidence.upper)
        } else if base_samples.boot_medians.len() == 1 && head_samples.boot_medians.len() == 1 {
            "single boot per image".to_string()
        } else {
            "—".to_string()
        };
        let mad_text = format!(
            "{:.2}% → {:.2}%",
            relative_mad(&base_samples.boot_medians),
            relative_mad(&head_samples.boot_medians)
        );
        let regression_confidence_lower = confidence.map(|interval| match head_samples.direction {
            1 => interval.lower,
            2 => -interval.upper,
            _ => 0.0,
        });
        let regression_confidence_upper = confidence.map(|interval| match head_samples.direction {
            1 => interval.upper,
            2 => -interval.lower,
            _ => 0.0,
        });
        let direct_single_boot =
            base_samples.boot_medians.len() == 1 && head_samples.boot_medians.len() == 1;
        let result = match tolerance {
            Some(limit)
                if (direct_single_boot && regression > limit)
                    || regression_confidence_lower.is_some_and(|lower| lower > limit) =>
            {
                regressions.push((key.clone(), regression, limit));
                "🔴 regression"
            }
            Some(limit)
                if regression_confidence_upper.is_some_and(|upper| upper > limit) =>
            {
                if regression >= 0.0 {
                    "🟡 uncertain regression"
                } else {
                    "🔵 uncertain improvement (regression possible)"
                }
            }
            Some(limit)
                if (direct_single_boot && regression < -limit)
                    || regression_confidence_upper.is_some_and(|upper| upper < -limit) =>
            {
                "🟢 improvement"
            }
            Some(limit)
                if confidence.is_some()
                    && regression_confidence_lower.is_some_and(|lower| lower >= -limit)
                    && regression_confidence_upper.is_some_and(|upper| upper <= limit) =>
            {
                "statistically stable"
            }
            Some(_) if confidence.is_none() && !direct_single_boot => "insufficient boots",
            Some(_) if regression > 0.0 => "🟡 uncertain regression",
            Some(_) if regression < 0.0 => "🔵 uncertain improvement",
            Some(_) => "uncertain change",
            None => "informational",
        };
        let tolerance = tolerance
            .map(|value| format!("{value:.2}%"))
            .unwrap_or_else(|| "—".to_string());
        markdown.push_str(&format!(
            "| {} | `{}` | `{}` | `{}` | {:.3} | {:.3} | {:+.2}% | {} | {} | {} | {} |\n",
            key.cpus,
            key.suite,
            key.case,
            key.metric,
            base_median,
            head_median,
            relative,
            confidence_text,
            mad_text,
            tolerance,
            result,
        ));
    }

    if compared == 0 {
        return Err("benchmark reports have no metrics with a defined relative change".to_string());
    }
    if let Some(parent) = output_path.parent() {
        create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }
    write(&output_path, markdown)
        .map_err(|err| format!("failed to write {}: {err}", output_path.display()))?;
    print_status!("benchmark comparison: {}", output_path.display());
    if options.annotations {
        for (key, regression, tolerance) in &regressions {
            annotate_error(
                "Performance regression",
                &format!(
                    "{} vCPUs {}/{}/{} regressed by {:.2}% (tolerance {:.2}%)",
                    key.cpus, key.suite, key.case, key.metric, regression, tolerance
                ),
            );
        }
    }
    if regressions.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "{} benchmark metric(s) exceeded their tolerance",
            regressions.len()
        ))
    }
}

fn compare_metric_keys(left: &MetricKey, right: &MetricKey) -> cmp::Ordering {
    left.cpus
        .cmp(&right.cpus)
        .then_with(|| left.suite.cmp(&right.suite))
        .then_with(|| left.case.cmp(&right.case))
        .then_with(|| natural_cmp(&left.metric, &right.metric))
}

fn natural_cmp(left: &str, right: &str) -> cmp::Ordering {
    let mut left = left.as_bytes();
    let mut right = right.as_bytes();
    while !left.is_empty() && !right.is_empty() {
        let left_digits = left[0].is_ascii_digit();
        let right_digits = right[0].is_ascii_digit();
        if left_digits && right_digits {
            let left_len = left.iter().take_while(|byte| byte.is_ascii_digit()).count();
            let right_len = right
                .iter()
                .take_while(|byte| byte.is_ascii_digit())
                .count();
            let left_digits = &left[..left_len];
            let right_digits = &right[..right_len];
            let left_start = left_digits.iter().position(|byte| *byte != b'0').unwrap_or(left_len);
            let right_start = right_digits.iter().position(|byte| *byte != b'0').unwrap_or(right_len);
            let left_number = &left_digits[left_start..];
            let right_number = &right_digits[right_start..];
            match left_number.len().cmp(&right_number.len()).then_with(|| left_number.cmp(right_number)) {
                cmp::Ordering::Equal => {
                    left = &left[left_len..];
                    right = &right[right_len..];
                }
                ordering => return ordering,
            }
        } else {
            match left[0].cmp(&right[0]) {
                cmp::Ordering::Equal => {
                    left = &left[1..];
                    right = &right[1..];
                }
                ordering => return ordering,
            }
        }
    }
    left.len().cmp(&right.len())
}

fn resolve(root: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        root.join(path)
    }
}

fn collect_metrics(report: &BenchReport) -> Result<BTreeMap<MetricKey, MetricSamples>, String> {
    let mut metrics = BTreeMap::<MetricKey, MetricSamples>::new();
    for run in &report.runs {
        let mut boot_values = BTreeMap::<MetricKey, Vec<f64>>::new();
        for event in &run.events {
            if event.kind != "measurement" {
                continue;
            }
            if event.payload.get("suite").and_then(Value::as_str) == Some("executor.runtime")
                && event.payload.get("case").and_then(Value::as_str) == Some("correctness")
            {
                continue;
            }
            let text = |name: &str| {
                event
                    .payload
                    .get(name)
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .ok_or_else(|| format!("measurement missing string field `{name}`"))
            };
            let key = MetricKey {
                cpus: run.cpus,
                suite: text("suite")?,
                case: text("case")?,
                metric: text("metric")?,
            };
            let value = event
                .payload
                .get("value")
                .and_then(Value::as_f64)
                .ok_or_else(|| "measurement missing numeric `value`".to_string())?;
            let unit = event
                .payload
                .get("unit")
                .and_then(Value::as_u64)
                .ok_or_else(|| "measurement missing numeric `unit`".to_string())?;
            let direction = event
                .payload
                .get("direction")
                .and_then(Value::as_u64)
                .ok_or_else(|| "measurement missing numeric `direction`".to_string())?;
            let tolerance_percent = event
                .payload
                .get("tolerance_percent")
                .and_then(Value::as_f64);
            if !value.is_finite() || direction > 2
                || tolerance_percent.is_some_and(|value| !value.is_finite() || value < 0.0)
            {
                return Err("measurement contains invalid value, direction or tolerance".to_string());
            }
            let samples = metrics
                .entry(key.clone())
                .or_default();
            if !samples.values.is_empty()
                && (samples.unit != unit
                    || samples.direction != direction
                    || samples.tolerance_percent != tolerance_percent)
            {
                return Err("measurement metadata changed within a metric".to_string());
            }
            samples.unit = unit;
            samples.direction = direction;
            samples.tolerance_percent = tolerance_percent;
            samples.values.push(value);
            boot_values.entry(key).or_default().push(value);
        }
        for (key, values) in boot_values {
            if let Some(samples) = metrics.get_mut(&key) {
                samples.boot_medians.push(median(&values));
            }
        }
    }
    Ok(metrics)
}

#[derive(Clone, Copy)]
struct ChangeInterval {
    lower: f64,
    upper: f64,
}

fn bootstrap_change_interval(base: &MetricSamples, head: &MetricSamples) -> Option<ChangeInterval> {
    // Independent boots add evidence; resamples only make the estimated interval less granular.
    // Ten boots per image is the recommended minimum for a 99% interval.
    const MIN_BOOT_SAMPLES: usize = 10;
    // More resamples stabilize the reported tail endpoints but cost comparator CPU time.
    // 50,000–200,000 is a useful range at 99%; 100,000 is a balanced default.
    const RESAMPLES: usize = 100_000;
    if base.boot_medians.len() < MIN_BOOT_SAMPLES || head.boot_medians.len() < MIN_BOOT_SAMPLES {
        return None;
    }

    let mut random = XorShift64::new(0x6a09_e667_f3bc_c909);
    let mut base_resample = Vec::with_capacity(base.boot_medians.len());
    let mut head_resample = Vec::with_capacity(head.boot_medians.len());
    let mut changes = Vec::with_capacity(RESAMPLES);
    for _ in 0..RESAMPLES {
        base_resample.clear();
        head_resample.clear();
        for _ in 0..base.boot_medians.len() {
            base_resample.push(base.boot_medians[random.index(base.boot_medians.len())]);
        }
        for _ in 0..head.boot_medians.len() {
            head_resample.push(head.boot_medians[random.index(head.boot_medians.len())]);
        }
        changes.push(relative_change(
            median_in_place(&mut base_resample),
            median_in_place(&mut head_resample),
        )?);
    }
    changes.sort_by(f64::total_cmp);
    // Raising the confidence level widens this interval: false regression alarms
    // become less likely, while more borderline changes become variance warnings.
    // 99% is a useful default for a noisy CI host when each image has 10+ boots.
    Some(ChangeInterval {
        lower: percentile(&changes, 0.005),
        upper: percentile(&changes, 0.995),
    })
}

fn relative_change(base: f64, head: f64) -> Option<f64> {
    if !base.is_finite() || !head.is_finite() || base <= 0.0 || head <= 0.0 {
        return None;
    }
    Some((head / base).mul_add(100.0, -100.0))
}

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn index(&mut self, upper: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 as usize % upper
    }
}

fn relative_mad(values: &[f64]) -> f64 {
    let center = median(values);
    if center == 0.0 {
        return 0.0;
    }
    let deviations = values
        .iter()
        .map(|value| (value - center).abs())
        .collect::<Vec<_>>();
    median(&deviations) * 100.0 / center.abs()
}

fn percentile(sorted_values: &[f64], percentile: f64) -> f64 {
    if sorted_values.is_empty() {
        return 0.0;
    }
    let index = ((sorted_values.len() - 1) as f64 * percentile).round() as usize;
    sorted_values[index]
}

fn median(values: &[f64]) -> f64 {
    median_in_place(&mut values.to_vec())
}

fn median_in_place(values: &mut [f64]) -> f64 {
    values.sort_by(f64::total_cmp);
    match values.len() {
        0 => 0.0,
        len if len % 2 == 1 => values[len / 2],
        len => (values[len / 2 - 1] + values[len / 2]) / 2.0,
    }
}

#[cfg(test)]
mod image_tests {
    use crate::{load_artifact_manifest, profile};
    use crate::config::load_platform;
    use serde_json::{json, to_vec};
    use std::fs;
    use std::env::temp_dir;
    use std::fs::{create_dir_all, remove_dir_all};
    use std::io::{Error, ErrorKind, Result};
    use std::process::id;
    use std::time::{SystemTime, UNIX_EPOCH};
    use super::*;

    #[test]
    fn console_write_errors_do_not_abort_benchmarks() {
        struct FailingOutput(ErrorKind);
        impl Write for FailingOutput {
            fn write(&mut self, _: &[u8]) -> Result<usize> {
                Err(Error::from(self.0))
            }
            fn flush(&mut self) -> Result<()> { Ok(()) }
        }
        for kind in [ErrorKind::BrokenPipe, ErrorKind::WouldBlock] {
            best_effort_output(&mut FailingOutput(kind), format_args!("benchmark sample {}", 4));
        }
        let mut output = Vec::new();
        best_effort_output(&mut output, format_args!("benchmark sample {}", 4));
        assert_eq!(output, b"benchmark sample 4\n");
    }

    #[test]
    fn benchmark_names_are_optional_and_comma_separated() {
        assert!(BenchOptions::parse(Vec::new(), false).unwrap().suites.is_empty());
        let options = BenchOptions::parse([
            "--suite", "heap.mimalloc, io.iobuffer,heap.mimalloc", "--tag", "io,heap", "--tag", "ci"
        ].map(str::to_string), false).unwrap();
        assert_eq!(options.suites, ["heap.mimalloc", "io.iobuffer"]);
        assert_eq!(options.tags, ["io", "heap", "ci"]);
        for value in ["", "heap.mimalloc,", "bad;name"] {
            assert!(BenchOptions::parse(["--suite", value].map(str::to_string), false).is_err());
        }
    }

    #[test]
    fn benchmark_pgo_collection_is_opt_in() {
        assert!(!BenchOptions::parse(Vec::new(), false).unwrap().pgo);
        assert!(BenchOptions::parse(["--pgo".to_string()], false).unwrap().pgo);
    }

    #[test]
    fn pgo_defaults_to_one_training_boot_and_preserves_overrides() {
        let normal = BenchOptions::parse(Vec::new(), false).unwrap();
        assert_eq!(normal.cpus, [1, 2, 4]);
        assert_eq!(normal.max_repetitions, None);
        let pgo = BenchOptions::parse(["--pgo"].map(str::to_string), false).unwrap();
        assert_eq!(pgo.cpus, [4]);
        assert_eq!(pgo.max_repetitions, Some(1));
        for args in [
            vec!["--pgo", "--cpus", "1,4"],
            vec!["--cpus", "1,4", "--pgo"],
        ] {
            let options = BenchOptions::parse(args.into_iter().map(str::to_string), false).unwrap();
            assert_eq!(options.cpus, [1, 4]);
            assert_eq!(options.max_repetitions, Some(1));
        }
        let options = BenchOptions::parse(
            ["--max-repetitions", "2", "--pgo"].map(str::to_string), false
        ).unwrap();
        assert_eq!(options.max_repetitions, Some(2));
    }

    #[test]
    fn benchmark_accepts_build_and_collection_options() {
        let options = BenchOptions::parse([
            "--all", "--offline", "--pgo", "--merge"
        ].map(str::to_string), false).unwrap();
        assert!(options.offline && options.pgo && options.merge);
        assert!(options.boot_image.is_none());
    }

    #[test]
    fn existing_image_uses_platform_and_profile_without_building() {
        let repository = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
        let root = temp_dir().join(format!("rustos-bench-test-{}-{}", id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()));
        for platform in ["aarch64-uefi", "x86_64-uefi"] {
            let plan = load_platform(repository, platform).unwrap();
            for release in [false, true] {
                // A missing build must fail without creating any build output.
                assert!(load_artifact_manifest(&root, &plan, release).is_err());
                let directory = root.join("target/rustos").join(platform).join(profile(release));
                assert!(!directory.exists());
                create_dir_all(&directory).unwrap();
                for name in ["kernel.exe", "boot.img", "kernel.def", "kernel.lib", "stub"] {
                    fs::write(directory.join(name), b"existing artifact").unwrap();
                }
                let manifest = json!({
                    "schema": 2, "platform": platform, "profile": profile(release),
                    "kernel": {"image": "kernel.exe", "debug": null},
                    "sdk": {"definition_file": "kernel.def", "import_library": "kernel.lib"},
                    "stub": "stub", "boot_image": "boot.img", "boot_packages": [], "debug_search_paths": []
                });
                fs::write(directory.join("artifacts.json"), to_vec(&manifest).unwrap()).unwrap();
                assert_eq!(load_artifact_manifest(&root, &plan, release).unwrap().boot_image, directory.join("boot.img"));
            }
        }
        remove_dir_all(root).unwrap();
    }
}
