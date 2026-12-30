use crate::artifacts::{DriverPackageArtifact, DriverProvenance, KernelSdkArtifact, find_pdb};
use crate::cargo_data::{BuildOutputs, CargoMessage, CargoMetadata, CargoOutput, CargoPackage};
use crate::config::{BootPackageSource, BuildPlan};
use dunce::canonicalize;
use serde::Deserialize;
use serde_json::from_slice;
use std::{io, thread};
use std::collections::HashSet;
use std::collections::hash_map::DefaultHasher;
use std::env::{VarError, var, var_os};
use std::ffi::{OsStr, OsString};
use std::fs::{create_dir_all, read_to_string};
use std::hash::{Hash, Hasher};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread::{available_parallelism, spawn};
use super::{build_std_args, cargo, BuildContext};
use super::pgo::configure;
use toml::from_str;

pub enum TargetKind {
    Binary { name: String, extension: &'static str },
    Driver,
}

pub struct ResolvedComponent {
    pub manifest: PathBuf,
    pub package: CargoPackage,
    pub target_name: String,
    target: OsString,
    output_directory: PathBuf,
    kind: TargetKind,
}

impl ResolvedComponent {
    pub fn resolve(
        manifest: &Path,
        expected_package: Option<&str>,
        target: &OsStr,
        output_directory: PathBuf,
        kind: TargetKind,
        offline: bool,
    ) -> Result<Self, String> {
        let package = package_metadata(manifest, offline)?;
        if let Some(expected) = expected_package {
            if package.info.name != expected {
                return Err(format!("Manifest {} contains package `{}`, expected `{expected}`", manifest.display(), package.info.name));
            }
        }
        let (selected, crate_type) = match &kind {
            TargetKind::Binary { name, .. } => (Some(name.as_str()), "bin"),
            TargetKind::Driver => (
                package.metadata.as_ref()
                    .and_then(|meta| meta.driver.as_ref())
                    .and_then(|driver| driver.target.as_deref()),
                "cdylib",
            ),
        };
        let mut targets = package.targets.iter().filter(|target|
            target.crate_types.iter().any(|kind| kind == crate_type)
                && selected.is_none_or(|name| target.name == name));
        let target_name = targets.next().ok_or_else(||
            format!("Package `{}` has no selected {crate_type} target", package.info.name))?.name.clone();
        if targets.next().is_some() {
            return Err(format!("Package `{}` has more than one selected {crate_type} target", package.info.name));
        }
        Ok(Self { manifest: canonicalize(manifest).map_err(|error| error.to_string())?,
            package, target_name, target: target.to_owned(), output_directory, kind })
    }

    pub fn command(&self, root: &Path, action: impl AsRef<OsStr>, release: bool, offline: bool) -> Command {
        let mut command = cargo(root);
        command.arg(action).arg("--manifest-path").arg(&self.manifest)
            .args(["-p", &self.package.id, "--target"]).arg(&self.target)
            .args(build_std_args()).env("CARGO_TARGET_DIR", &self.output_directory);
        match self.kind {
            TargetKind::Binary { .. } => { command.args(["--bin", &self.target_name]); }
            TargetKind::Driver => { command.arg("--lib"); }
        }
        if release { command.arg("--release"); }
        if offline { command.arg("--offline"); }
        command
    }

    pub fn configure_simd(&self, command: &mut Command) -> Result<(), String> {
        let Some(target @ ("x86_64-leeward-kernel" | "x86_64-leeward-driver" | "x86_64-pc-windows-msvc")) =
            Path::new(&self.target).file_stem().and_then(OsStr::to_str)
        else {
            return Ok(());
        };
        let flags: &[&str] = match var("LEEWARD_X86_SIMD").as_deref() {
            Err(VarError::NotPresent) if target == "x86_64-pc-windows-msvc" => &["-Ctarget-cpu=x86-64-v3"],
            Err(VarError::NotPresent) => return Ok(()),
            Err(error) => return Err(format!("Invalid LEEWARD_X86_SIMD: {error}")),
            Ok("x86-64-v2") => &["-Ctarget-cpu=x86-64-v2"],
            Ok("x86-64-v3") => &["-Ctarget-cpu=x86-64-v3"],
            Ok("x86-64-v4") => &["-Ctarget-cpu=x86-64-v4"],
            Ok("sse3") => &["-Ctarget-cpu=x86-64"],
            Ok("avx2") => &["-Ctarget-cpu=x86-64", "-Ctarget-feature=+avx2,+fma,+f16c,+popcnt"],
            Ok("avx512") => &[
                "-Ctarget-cpu=x86-64",
                "-Ctarget-feature=+avx2,+fma,+f16c,+popcnt,+avx512f,+avx512bw,+avx512cd,+avx512dq,+avx512vl",
            ],
            Ok(value) => return Err(format!("Invalid LEEWARD_X86_SIMD={value}. Select x86-64-v2, x86-64-v3, x86-64-v4, sse3, avx2 or avx512.")),
        };
        let encoded = command.get_envs()
            .find(|(key, _)| *key == "CARGO_ENCODED_RUSTFLAGS")
            .and_then(|(_, value)| value.map(OsStr::to_owned))
            .or_else(|| var_os("CARGO_ENCODED_RUSTFLAGS"));
        if let Some(mut existing) = encoded {
            if !existing.is_empty() { existing.push("\x1f"); }
            existing.push(flags.join("\x1f"));
            command.env("CARGO_ENCODED_RUSTFLAGS", existing);
        } else if let Some(mut existing) = var_os("RUSTFLAGS") {
            if !existing.is_empty() { existing.push(" "); }
            existing.push(flags.join(" "));
            command.env("RUSTFLAGS", existing);
        } else {
            command.arg("--config").arg(format!("target.{target}.rustflags={flags:?}"));
        }
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct DriverConfiguration {
    image: String,
}

pub fn cargo_manifest(root: &Path, source: &BootPackageSource, offline: bool) -> Result<Option<PathBuf>, String> {
    match source {
        BootPackageSource::LocalCargo { manifest } => Ok(Some(manifest.clone())),
        BootPackageSource::LocalFiles { .. } => Ok(None),
        BootPackageSource::GitCargo { repository, revision, manifest } => {
            let checkout = canonicalize(checkout_git(root, repository, revision, offline)?)
                .map_err(|error| format!("failed to resolve driver checkout: {error}"))?;
            let local_manifest = canonicalize(checkout.join(manifest))
                .map_err(|error| format!("failed to resolve driver manifest: {error}"))?;
            if !local_manifest.starts_with(&checkout) || !local_manifest.is_file() {
                return Err(format!("git driver manifest escapes its checkout: {}", manifest.display()));
            }
            Ok(Some(local_manifest))
        }
    }
}

pub fn resolve_all(
    root: &Path,
    plan: &BuildPlan,
    context: &BuildContext,
    sdk: &KernelSdkArtifact,
    release: bool,
    offline: bool,
    ide_output: &Mutex<Vec<CargoOutput>>,
) -> Result<Vec<DriverPackageArtifact>, String> {
    let cpu_count = available_parallelism().map_or(1, usize::from);
    let worker_count = cpu_count.min(plan.drivers.packages.len());
    let jobs = cpu_count / worker_count.max(1);
    let sources = Mutex::new(plan.drivers.packages.iter().enumerate());
    let checkouts = Mutex::new(());
    let results = thread::scope(|scope| {
        let mut workers = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let sources = &sources;
            let checkouts = &checkouts;
            workers.push(scope.spawn(move || -> Result<Vec<_>, String> {
                let mut packages = Vec::new();
                loop {
                    let source = sources
                        .lock()
                        .map_err(|_| "driver build queue lock failed".to_string())?
                        .next();
                    let Some((index, source)) = source else {
                        break;
                    };
                    let package = match source {
                        BootPackageSource::LocalCargo { manifest } => build_cargo_driver(
                            root,
                            plan,
                            context,
                            manifest,
                            sdk,
                            release,
                            offline,
                            jobs,
                            ide_output,
                            DriverProvenance::LocalCargo {
                                manifest: manifest.clone(),
                            },
                        )?,
                        BootPackageSource::LocalFiles {
                            configuration,
                            binary,
                        } => resolve_files(configuration, binary, &[], None, DriverProvenance::LocalFiles)?,
                        BootPackageSource::GitCargo {
                            repository,
                            revision,
                            manifest,
                        } => {
                            let local_manifest = {
                                let _checkout = checkouts.lock()
                                    .map_err(|_| "driver checkout lock failed".to_string())?;
                                cargo_manifest(root, source, offline)?
                                    .ok_or_else(|| "Git driver has no Cargo manifest".to_string())?
                            };
                            build_cargo_driver(
                                root,
                                plan,
                                context,
                                &local_manifest,
                                sdk,
                                release,
                                offline,
                                jobs,
                                ide_output,
                                DriverProvenance::GitCargo {
                                    repository: repository.clone(),
                                    revision: revision.clone(),
                                    manifest: manifest.clone(),
                                },
                            )?
                        }
                    };
                    packages.push((index, package));
                }
                Ok(packages)
            }));
        }
        workers
            .into_iter()
            .map(|worker| {
                worker
                    .join()
                    .unwrap_or_else(|_| Err("driver build worker panicked".to_string()))
            })
            .collect::<Vec<_>>()
    });
    let mut packages = results
        .into_iter()
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    packages.sort_by_key(|(index, _)| *index);
    let mut names = HashSet::new();
    for (_, package) in &packages {
        if !names.insert(&package.name) {
            return Err(format!("duplicate boot package `{}`", package.name));
        }
    }
    Ok(packages.into_iter().map(|(_, package)| package).collect())
}

fn build_cargo_driver(
    root: &Path,
    plan: &BuildPlan,
    context: &BuildContext,
    manifest: &Path,
    sdk: &KernelSdkArtifact,
    release: bool,
    offline: bool,
    jobs: usize,
    ide_output: &Mutex<Vec<CargoOutput>>,
    provenance: DriverProvenance,
) -> Result<DriverPackageArtifact, String> {
    let component = ResolvedComponent::resolve(manifest, None, plan.drivers.target.as_os_str(),
        cargo_target_dir(root, &plan.id, manifest), TargetKind::Driver, offline)?;
    let package = &component.package;
    let driver_meta = package.metadata.as_ref()
        .and_then(|meta| meta.driver.as_ref())
        .ok_or_else(|| {
            format!(
                "driver package `{}` is missing [package.metadata.leeward-driver]",
                package.info.name
            )
        })?;
    let configuration = driver_meta
        .configuration
        .as_deref()
        .ok_or_else(|| {
            format!(
                "driver package `{}` is missing leeward-driver.configuration",
                package.info.name
            )
        })?;
    let configuration = canonicalize(
        manifest
            .parent()
            .expect("Cargo manifest should have a parent")
            .join(configuration),
    )
    .map_err(|err| format!("failed to resolve driver configuration: {err}"))?;
    let mut command = component.command(root, "build", release, offline);
    if context.release_symbols {
        command.env("CARGO_PROFILE_RELEASE_DEBUG", "2");
    }
    command.env("LEEWARD_KERNEL_IMPORT_LIBRARY", &sdk.import_library);
    command.arg("--jobs").arg(jobs.to_string())
        .args(["--message-format", "json-render-diagnostics", "--color", "always"]);
    configure(&mut command, &context.pgo, &component.target_name, &plan.drivers.target)?;
    component.configure_simd(&mut command)?;
    let (binary, reported) = cargo_artifact(
        command,
        &component,
        &format!("building driver `{}`", package.info.name),
        ide_output,
    )?;
    resolve_files(&configuration, &binary, &reported, Some(&package.info.name), provenance)
}

pub fn cargo_target_dir(root: &Path, platform: &str, manifest: &Path) -> PathBuf {
    let mut hasher = DefaultHasher::new();
    manifest.hash(&mut hasher);
    root.join("target/cargo")
        .join(platform)
        .join("drivers")
        .join(format!("{:016x}", hasher.finish()))
}

fn package_metadata(manifest: &Path, offline: bool) -> Result<CargoPackage, String> {
    let mut command = Command::new(var_os("CARGO").unwrap_or_else(|| "cargo".into()));
    command
        .args([
            "metadata",
            "--format-version",
            "1",
            "--no-deps",
            "--manifest-path",
        ])
        .arg(manifest);
    if offline { command.arg("--offline"); }
    let output = command.output()
        .map_err(|err| {
            format!(
                "failed to run cargo metadata for {}: {err}",
                manifest.display()
            )
        })?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata failed for {}:\n{}",
            manifest.display(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let metadata: CargoMetadata = from_slice(&output.stdout)
        .map_err(|err| format!("failed to parse cargo metadata: {err}"))?;
    let canonical = canonicalize(manifest).map_err(|err| {
        format!(
            "failed to canonicalize driver manifest {}: {err}",
            manifest.display()
        )
    })?;
    metadata
        .packages
        .into_iter()
        .find(|package| {
            canonicalize(&package.info.manifest_path).is_ok_and(|path| path == canonical)
        })
        .ok_or_else(|| {
            format!(
                "cargo metadata did not contain package at {}",
                manifest.display()
            )
        })
}

fn resolve_files(
    configuration: &Path,
    binary: &Path,
    reported: &[PathBuf],
    package: Option<&str>,
    provenance: DriverProvenance,
) -> Result<DriverPackageArtifact, String> {
    if !configuration.is_file() || !binary.is_file() {
        return Err(format!(
            "driver package files are missing: {} and {}",
            configuration.display(),
            binary.display()
        ));
    }
    let contents = read_to_string(configuration)
        .map_err(|err| format!("failed to read {}: {err}", configuration.display()))?;
    let parsed: DriverConfiguration = from_str(&contents)
        .map_err(|err| format!("failed to parse {}: {err}", configuration.display()))?;
    let expected = Path::new(&parsed.image)
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid driver image name `{}`", parsed.image))?;
    if expected != parsed.image {
        return Err(format!(
            "driver image must be a plain filename: `{}`",
            parsed.image
        ));
    }
    let actual = binary
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            format!(
                "driver binary filename is not valid UTF-8: {}",
                binary.display()
            )
        })?;
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!(
            "driver configuration expects `{expected}`, but Cargo produced `{actual}`"
        ));
    }
    let name = Path::new(expected)
        .file_stem()
        .and_then(|name| name.to_str())
        .ok_or_else(|| format!("invalid driver image name `{expected}`"))?
        .to_string();
    Ok(DriverPackageArtifact {
        name,
        configuration: configuration.to_path_buf(),
        binary: binary.to_path_buf(),
        debug_info: find_pdb(binary, reported, package),
        source: provenance,
    })
}


pub fn cargo_artifact(
    mut command: Command,
    component: &ResolvedComponent,
    step: &str,
    ide_output: &Mutex<Vec<CargoOutput>>,
) -> Result<(PathBuf, Vec<PathBuf>), String> {
    let package_id = component.package.id.as_str();
    let target_name = component.target_name.as_str();
    let extension = match component.kind {
        TargetKind::Binary { extension, .. } => extension,
        TargetKind::Driver => "dll",
    };
    let mut observation = CargoOutput {
        args: command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect(),
        env: command
            .get_envs()
            .map(|(key, value)| (
                key.to_string_lossy().into_owned(),
                value.map(|value| value.to_string_lossy().into_owned()),
            ))
            .collect(),
        outputs: BuildOutputs {
            target_dir: component.output_directory.clone(),
            scripts: Vec::new(),
            proc_macros: Vec::new(),
        },
    };
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .map_err(|err| format!("failed to start {step}: {err}"))?;

    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("failed to capture output for {step}"));
    };

    let stderr_thread = spawn(move || -> Vec<u8> {
        let mut reader = BufReader::new(stderr);
        let mut captured = Vec::new();
        let mut buffer = [0u8; 4096];

        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(read) => {
                    captured.extend_from_slice(&buffer[..read]);
                    let _ = io::stdout().write_all(&buffer[..read]);
                    let _ = io::stdout().flush();
                }
                Err(_) => break,
            }
        }

        captured
    });

    let mut artifact = None;
    let mut reported = Vec::new();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();

    let outcome = (|| -> Result<(), String> {
        loop {
            line.clear();

            let read = reader
                .read_line(&mut line)
                .map_err(|err| format!("failed to read cargo output for {step}: {err}"))?;

            if read == 0 {
                break;
            }

            let trimmed = line.trim_end_matches(['\r', '\n']);

            if trimmed.is_empty() {
                continue;
            }

            match from_slice::<CargoMessage>(trimmed.as_bytes()) {
                Ok(CargoMessage::CompilerArtifact(message)) => {
                    if message.package_id == package_id && message.target.name == target_name {
                        if let Some(path) = message.filenames.iter().find(|path| {
                            if extension.is_empty() {
                                path.file_name().and_then(|value| value.to_str()) == Some(target_name)
                            } else {
                                path.extension()
                                    .and_then(|value| value.to_str())
                                    .is_some_and(|value| value.eq_ignore_ascii_case(extension))
                            }
                        }) {
                            artifact = Some(path.clone());
                            reported.extend(message.filenames.iter().cloned());
                        }
                    }
                    if message.target.is_proc_macro() {
                        observation.outputs.proc_macros.push(message);
                    }
                }
                Ok(CargoMessage::BuildScriptExecuted(script)) => {
                    if script.package_id == package_id {
                        reported.push(script.out_dir.clone());
                    }
                    observation.outputs.scripts.push(script);
                }
                Ok(CargoMessage::CompilerMessage { message }) => {
                    if let Some(rendered) = message.rendered {
                        print!("{rendered}");
                        let _ = io::stdout().flush();
                    }
                }
                Ok(CargoMessage::Other) => {}
                Err(error) if error.is_data() => {
                    return Err(format!("Invalid Cargo message for {step}: {error}"));
                }
                Err(_) => println!("{trimmed}"),
            }
        }

        Ok(())
    })();
    drop(reader);
    if outcome.is_err() {
        let _ = child.kill();
    }
    let waited = child.wait().map_err(|err| format!("failed to wait for {step}: {err}"));
    if waited.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let joined = stderr_thread.join()
        .map_err(|_| format!("stderr forwarding thread panicked during {step}"));
    outcome?;
    let status = waited?;
    let stderr = joined?;

    if let Ok(mut observations) = ide_output.lock() {
        observations.push(observation);
    }

    if !status.success() {
        return Err(format!(
            "{step} failed with {}:\n{}",
            status,
            String::from_utf8_lossy(&stderr)
        ));
    }

    artifact.map(|path| (path, reported)).ok_or_else(|| {
        format!("{step} succeeded but did not report `{target_name}` as an artifact")
    })
}

fn verify_checkout(checkout: &Path, repository: &str, revision: &str) -> Result<(), String> {
    let output = Command::new("git").arg("-C").arg(checkout)
        .args(["rev-parse", "--verify", &format!("{revision}^{{commit}}")])
        .output().map_err(|error| error.to_string())?;
    if !output.status.success() {
        return Err(format!("cached driver revision cannot be resolved in {}", checkout.display()));
    }
    let head = Command::new("git").arg("-C").arg(checkout)
        .args(["rev-parse", "--verify", "HEAD"]).output().map_err(|error| error.to_string())?;
    let origin = Command::new("git").arg("-C").arg(checkout)
        .args(["remote", "get-url", "origin"]).output().map_err(|error| error.to_string())?;
    let clean = Command::new("git").arg("-C").arg(checkout)
        .args(["diff", "--quiet", "HEAD", "--"]).status().map_err(|error| error.to_string())?;
    if !head.status.success() || head.stdout != output.stdout || !origin.status.success()
        || String::from_utf8_lossy(&origin.stdout).trim() != repository || !clean.success()
    {
        return Err(format!("cached driver checkout does not match {repository}@{revision}: {}", checkout.display()));
    }
    Ok(())
}

pub(super) fn checkout_git(
    root: &Path,
    repository: &str,
    revision: &str,
    offline: bool,
) -> Result<PathBuf, String> {
    let mut hasher = DefaultHasher::new();
    repository.hash(&mut hasher);
    let repository_key = format!("{:016x}", hasher.finish());
    let revision_key = revision.as_bytes().iter().map(|byte| format!("{byte:02x}")).collect::<String>();
    let parent = root.join("target/leeward/sources/git").join(repository_key);
    let checkout = parent.join(revision_key);
    if checkout.exists() {
        verify_checkout(&checkout, repository, revision)?;
        return Ok(checkout);
    }
    if offline {
        return Err(format!("git driver {repository}@{revision} is not cached and --offline was requested"));
    }
    create_dir_all(&parent).map_err(|error| error.to_string())?;
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
        .map_err(|error| error.to_string())?.as_nanos();
    let staging = parent.join(format!("incoming-{}-{stamp}", std::process::id()));
    std::fs::create_dir(&staging).map_err(|error| error.to_string())?;
    let result = (|| -> Result<PathBuf, String> {
        let status = Command::new("git").args(["clone", "--no-checkout", repository])
            .arg(&staging).status().map_err(|error| error.to_string())?;
        if !status.success() {
            return Err(format!("git clone failed for {repository} with {status}; staging directory: {}", staging.display()));
        }
        let status = Command::new("git").arg("-C").arg(&staging)
            .args(["checkout", "--detach", revision]).status().map_err(|error| error.to_string())?;
        if !status.success() {
            return Err(format!("git checkout failed for {repository}@{revision} with {status}; staging directory: {}", staging.display()));
        }
        verify_checkout(&staging, repository, revision)?;
        if let Err(error) = std::fs::rename(&staging, &checkout) {
            if checkout.is_dir() {
                verify_checkout(&checkout, repository, revision)?;
            } else {
                return Err(format!("cannot publish checkout {}: {error}", staging.display()));
            }
        }
        Ok(checkout)

    })();
    let cleanup = (|| -> Result<(), String> {
        if staging.exists() {
            let parent = canonicalize(&parent).map_err(|error| error.to_string())?;
            let actual = canonicalize(&staging).map_err(|error| error.to_string())?;
            if actual.parent() != Some(parent.as_path()) {
                return Err(format!("staging directory moved outside its cache: {}", staging.display()));
            }
            std::fs::remove_dir_all(&staging).map_err(|error| error.to_string())?;
        }
        Ok(())
    })();
    if let Err(error) = cleanup {
        eprintln!("warning: cannot remove private Git staging directory {}: {error}", staging.display());
    }
    result
}
