use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, hash_map::DefaultHasher};
use std::env;
use std::fs::{self, OpenOptions};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;

const VERSION: u32 = 1;

pub struct CargoOutput {
    pub args: Vec<String>,
    pub env: BTreeMap<String, Option<String>>,
    pub messages: Vec<Value>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Context {
    manifest: PathBuf,
    packages: Vec<String>,
    target: String,
    binary: Option<String>,
    no_default_features: bool,
    features: Vec<String>,
    env: BTreeMap<String, String>,
    host: bool,
}

#[derive(Clone, Serialize, Deserialize)]
struct Resolved {
    context: Context,
    units: Vec<Value>,
    packages: BTreeMap<String, Value>,
    cfg: Vec<Vec<String>>,
    keys: Vec<String>,
}

#[derive(Serialize, Deserialize)]
struct GraphCache {
    version: u32,
    fingerprint: String,
    output_identity: String,
    tracked: BTreeSet<PathBuf>,
    host: String,
    sysroot: PathBuf,
    graphs: Vec<Resolved>,
}

#[derive(Default, Serialize, Deserialize)]
struct OutputCache {
    records: BTreeMap<String, Vec<Value>>,
    snapshots: BTreeMap<PathBuf, Snapshot>,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    stamp: (u64, u128),
    path: PathBuf,
}

fn digest(value: impl Serialize) -> Result<String, String> {
    let mut hasher = DefaultHasher::new();
    serde_json::to_vec(&value)
        .map_err(|error| error.to_string())?
        .hash(&mut hasher);
    Ok(format!("{:016x}", hasher.finish()))
}

fn path_string(path: impl AsRef<Path>) -> String {
    let path = path.as_ref();
    dunce::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .replace('\\', "/")
}

fn query(command: &mut Command) -> Result<Vec<u8>, String> {
    let output = command
        .output()
        .map_err(|error| format!("Cannot start {command:?}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "{command:?}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

fn publish(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if fs::read(path).ok().as_deref() == Some(bytes) {
        return Ok(());
    }
    let temporary = path.with_extension(format!("{}-tmp", std::process::id()));
    fs::write(&temporary, bytes)
        .map_err(|error| format!("Cannot write {}: {error}", temporary.display()))?;
    fs::rename(&temporary, path)
        .map_err(|error| format!("Cannot replace {}: {error}", path.display()))
}

fn fingerprint(
    root: &Path,
    tracked: &BTreeSet<PathBuf>,
    identity: &Value,
) -> Result<String, String> {
    let mut contents = BTreeMap::new();
    let mut entries = BTreeSet::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory)
            .map_err(|error| format!("Cannot read {}: {error}", directory.display()))?
        {
            let entry = entry.map_err(|error| error.to_string())?;
            let kind = entry.file_type().map_err(|error| error.to_string())?;
            let path = entry.path();
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if kind.is_dir() {
                if !matches!(
                    name.as_ref(),
                    "target" | ".git" | "node_modules" | "qemu" | ".cache"
                ) {
                    pending.push(path);
                }
            } else if kind.is_file() {
                if name.ends_with(".rs") {
                    entries.insert(path_string(&path));
                }
                if matches!(
                    name.as_ref(),
                    "Cargo.toml" | "Cargo.lock" | "rust-toolchain" | "rust-toolchain.toml"
                ) || (path
                    .parent()
                    .is_some_and(|parent| parent.ends_with(".cargo"))
                    && matches!(name.as_ref(), "config" | "config.toml"))
                    || (path.starts_with(root.join("platforms")) && name.ends_with(".toml"))
                    || (name.ends_with(".json")
                        && (directory == root || directory == root.join("drivers")))
                {
                    contents.insert(
                        path_string(&path),
                        digest(fs::read(&path).map_err(|error| error.to_string())?)?,
                    );
                }
            }
        }
    }
    for path in tracked {
        contents.insert(path_string(path), digest(fs::read(path).ok())?);
    }
    digest((VERSION, identity, contents, entries))
}

fn unit_key(
    index: usize,
    units: &[Value],
    cfg: &[Vec<String>],
    keys: &mut [Option<String>],
    visiting: &mut BTreeSet<usize>,
) -> Result<String, String> {
    if let Some(key) = &keys[index] {
        return Ok(key.clone());
    }
    if !visiting.insert(index) {
        return Err("Cargo returned a dependency cycle".into());
    }
    let unit = &units[index];
    let mut dependencies = Vec::new();
    for dependency in unit["dependencies"].as_array().into_iter().flatten() {
        let to = dependency["index"]
            .as_u64()
            .ok_or("Missing Cargo dependency index")? as usize;
        if to >= units.len() {
            return Err("Invalid Cargo dependency index".into());
        }
        dependencies.push((
            dependency["extern_crate_name"].clone(),
            unit_key(to, units, cfg, keys, visiting)?,
        ));
    }
    dependencies.sort_by_key(|dependency| dependency.0.to_string());
    let key = digest((
        &unit["pkg_id"],
        &unit["target"],
        &unit["platform"],
        &unit["mode"],
        &unit["profile"],
        &unit["features"],
        &cfg[index],
        dependencies,
    ))?;
    visiting.remove(&index);
    keys[index] = Some(key.clone());
    Ok(key)
}

fn resolve(
    root: &Path,
    context: Context,
    host: &str,
    offline: bool,
    tracked: &mut BTreeSet<PathBuf>,
) -> Result<Resolved, String> {
    let mut metadata = crate::cargo(root);
    metadata
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--manifest-path",
        ])
        .arg(&context.manifest)
        .args(["--filter-platform", &context.target]);
    if offline {
        metadata.arg("--offline");
    }
    if context.no_default_features {
        metadata.arg("--no-default-features");
    }
    if !context.features.is_empty() {
        metadata.args(["--features", &context.features.join(",")]);
    }
    let metadata: Value =
        serde_json::from_slice(&query(&mut metadata)?).map_err(|error| error.to_string())?;
    let mut packages = BTreeMap::new();
    for package in metadata["packages"]
        .as_array()
        .ok_or("Cargo metadata has no packages")?
    {
        if let Some(manifest) = package["manifest_path"].as_str() {
            tracked.insert(PathBuf::from(manifest));
        }
        packages.insert(
            package["id"]
                .as_str()
                .ok_or("Cargo package has no ID")?
                .to_owned(),
            package.clone(),
        );
    }
    if let Some(workspace) = metadata["workspace_root"].as_str() {
        tracked.insert(Path::new(workspace).join("Cargo.lock"));
    }
    let mut command = crate::cargo(root);
    command
        .args([
            "build",
            "--unit-graph",
            "-Z",
            "unstable-options",
            "--locked",
            "--manifest-path",
        ])
        .arg(&context.manifest)
        .args(["--target", &context.target]);
    for package in &context.packages {
        command.args(["-p", package]);
    }
    if let Some(binary) = &context.binary {
        command.args(["--bin", binary]);
    }
    if context.host {
        command.args(["-Z", "build-std=std,proc_macro"]);
    } else {
        command.args(crate::build_std_args());
    }
    if context.no_default_features {
        command.arg("--no-default-features");
    }
    if !context.features.is_empty() {
        command.args(["--features", &context.features.join(",")]);
    }
    if offline {
        command.arg("--offline");
    }
    command.envs(&context.env);
    let graph: Value =
        serde_json::from_slice(&query(&mut command)?).map_err(|error| error.to_string())?;
    if graph["version"] != 1 {
        return Err("Unsupported Cargo unit-graph version".into());
    }
    let mut units = graph["units"]
        .as_array()
        .ok_or("Cargo unit graph has no units")?
        .clone();
    for unit in &mut units {
        if let Some(platform) = unit["platform"].as_str() {
            unit["platform"] = json!(if platform.ends_with(".json") {
                path_string(platform)
            } else {
                platform.to_owned()
            });
        }
        if let Some(source) = unit["target"]["src_path"].as_str() {
            unit["target"]["src_path"] = json!(path_string(source));
        }
        let package_id = unit["pkg_id"]
            .as_str()
            .ok_or("Cargo unit has no package ID")?
            .to_owned();
        if !packages.contains_key(&package_id) {
            let source = Path::new(
                unit["target"]["src_path"]
                    .as_str()
                    .ok_or("Cargo target has no source")?,
            );
            let manifest = source
                .ancestors()
                .skip(1)
                .map(|parent| parent.join("Cargo.toml"))
                .find(|path| path.is_file())
                .ok_or_else(|| format!("Cannot find the manifest for {}", source.display()))?;
            let manifest_data: toml::Value =
                toml::from_str(&fs::read_to_string(&manifest).map_err(|error| error.to_string())?)
                    .map_err(|error| error.to_string())?;
            let package = manifest_data
                .get("package")
                .ok_or("Dependency manifest has no package")?;
            packages.insert(package_id.clone(), json!({
                "id": package_id,
                "name": package.get("name").and_then(toml::Value::as_str).unwrap_or(""),
                "version": package.get("version").and_then(toml::Value::as_str).unwrap_or("0.0.0"),
                "manifest_path": path_string(&manifest),
            }));
            tracked.insert(manifest);
        }
    }

    let mut target_query = crate::cargo(root);
    target_query
        .args([
            "rustc",
            "-Z",
            "unstable-options",
            "--print",
            "cfg",
            "--locked",
            "--manifest-path",
        ])
        .arg(&context.manifest)
        .args(["--target", &context.target]);
    if let Some(package) = context.packages.first() {
        target_query.args(["-p", package]);
    }
    if let Some(binary) = &context.binary {
        target_query.args(["--bin", binary]);
    } else {
        target_query.arg("--lib");
    }
    if context.no_default_features {
        target_query.arg("--no-default-features");
    }
    if !context.features.is_empty() {
        target_query.args(["--features", &context.features.join(",")]);
    }
    if offline {
        target_query.arg("--offline");
    }
    target_query.envs(&context.env);
    let target_cfg =
        String::from_utf8(query(&mut target_query)?).map_err(|error| error.to_string())?;
    let mut host_query = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
    host_query.current_dir(root).args([
        "-Z",
        "unstable-options",
        "--print",
        "cfg",
        "--target",
        host,
    ]);
    let host_cfg = String::from_utf8(query(&mut host_query)?).map_err(|error| error.to_string())?;
    let mut cfg = Vec::new();
    for unit in &units {
        let base = if unit["platform"].is_null() {
            &host_cfg
        } else {
            &target_cfg
        };
        let mut values: BTreeSet<String> = base
            .lines()
            .filter(|line| {
                !line.starts_with("feature=")
                    && !line.starts_with("panic=")
                    && !matches!(
                        *line,
                        "debug_assertions" | "overflow_checks" | "ub_checks" | "proc_macro"
                    )
            })
            .map(str::to_owned)
            .collect();
        for key in ["debug_assertions", "overflow_checks"] {
            if unit["profile"][key] == true {
                values.insert(key.into());
            }
        }
        if unit["profile"]["debug_assertions"] == true {
            values.insert("ub_checks".into());
        }
        if let Some(panic) = unit["profile"]["panic"].as_str() {
            values.insert(format!("panic={panic:?}"));
        }
        if unit["target"]["kind"]
            .as_array()
            .is_some_and(|kinds| kinds.iter().any(|kind| kind == "proc-macro"))
        {
            values.insert("proc_macro".into());
        }
        for feature in unit["features"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            values.insert(format!("feature={feature:?}"));
        }
        let flags: Vec<_> = unit["profile"]["rustflags"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        for (index, flag) in flags.iter().enumerate() {
            if let Some(value) = flag.strip_prefix("--cfg=").or_else(|| {
                (*flag == "--cfg")
                    .then(|| flags.get(index + 1).copied())
                    .flatten()
            }) {
                values.insert(value.into());
            }
        }
        cfg.push(values.into_iter().collect());
    }
    let mut keys = vec![None; units.len()];
    for index in 0..units.len() {
        unit_key(index, &units, &cfg, &mut keys, &mut BTreeSet::new())?;
    }
    Ok(Resolved {
        context,
        units,
        packages,
        cfg,
        keys: keys.into_iter().flatten().collect(),
    })
}

pub fn refresh(root: &Path, offline: bool, observations: &[CargoOutput]) -> Result<(), String> {
    let directory = root.join("target/ide");
    fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    let graph_path = directory.join("graph.json");
    let output_path = directory.join("outputs.json");
    let previous: Option<GraphCache> = fs::read(&graph_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok());
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let compiler = String::from_utf8(query(Command::new(&rustc).current_dir(root).arg("-vV"))?)
        .map_err(|error| error.to_string())?;
    let cargo_version = String::from_utf8(query(crate::cargo(root).arg("-vV"))?)
        .map_err(|error| error.to_string())?;
    let host = compiler
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .ok_or("rustc did not report its host")?
        .to_owned();
    let sysroot = PathBuf::from(
        String::from_utf8(query(
            Command::new(&rustc)
                .current_dir(root)
                .args(["--print", "sysroot"]),
        )?)
        .map_err(|error| error.to_string())?
        .trim(),
    );
    let environment: BTreeMap<_, _> = env::vars()
        .filter(|(key, _)| {
            key.starts_with("CARGO_")
                || key.starts_with("RUST")
                || matches!(key.as_str(), "CC" | "CFLAGS" | "AR")
        })
        .filter(|(key, _)| {
            !matches!(
                key.as_str(),
                "RUSTOS_PGO_ARTIFACT_ROOT"
                    | "RUSTOS_BENCH_AUTORUN"
                    | "CARGO_MAKEFLAGS"
                    | "CARGO_MANIFEST_DIR"
                    | "CARGO_MANIFEST_PATH"
            ) && !key.starts_with("CARGO_PKG_")
        })
        .collect();
    let executable = env::current_exe()
        .ok()
        .and_then(|path| fs::metadata(path).ok())
        .and_then(|meta| {
            meta.modified().ok().map(|modified| {
                (
                    meta.len(),
                    modified
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos(),
                )
            })
        });
    let identity = json!({ "compiler": compiler, "cargo": cargo_version, "sysroot": sysroot, "env": environment, "generator": executable });
    let mut tracked = previous
        .as_ref()
        .map(|cache| cache.tracked.clone())
        .unwrap_or_default();
    for parent in root.ancestors() {
        tracked.insert(parent.join(".cargo/config"));
        tracked.insert(parent.join(".cargo/config.toml"));
    }
    if let Some(cargo_home) = env::var_os("CARGO_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("USERPROFILE").map(|home| PathBuf::from(home).join(".cargo")))
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".cargo")))
    {
        tracked.insert(cargo_home.join("config"));
        tracked.insert(cargo_home.join("config.toml"));
    }
    let current = fingerprint(root, &tracked, &identity)?;
    let cache = if let Some(cache) =
        previous.filter(|cache| cache.version == VERSION && cache.fingerprint == current)
    {
        cache
    } else {
        println!("==> updating rust-analyzer crate graph");
        let mut contexts = Vec::new();
        let mut platforms: Vec<_> = fs::read_dir(root.join("platforms"))
            .map_err(|error| error.to_string())?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "toml")
            })
            .collect();
        platforms.sort();
        let plans = platforms
            .into_iter()
            .map(|platform| crate::config::load_platform(root, &path_string(platform)))
            .collect::<Result<Vec<_>, _>>()?;
        let mut driver_platforms: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for plan in &plans {
            for source in &plan.drivers.boot_packages {
                if let crate::config::BootPackageSource::LocalCargo { manifest } = source {
                    driver_platforms
                        .entry(path_string(manifest))
                        .or_default()
                        .insert(path_string(&plan.drivers.target));
                }
            }
        }
        let mut driver_metadata = crate::cargo(root);
        driver_metadata
            .args([
                "metadata",
                "--format-version",
                "1",
                "--no-deps",
                "--locked",
                "--manifest-path",
            ])
            .arg(root.join("drivers/Cargo.toml"));
        if offline {
            driver_metadata.arg("--offline");
        }
        let drivers: Value = serde_json::from_slice(&query(&mut driver_metadata)?)
            .map_err(|error| error.to_string())?;
        let members: BTreeSet<_> = drivers["workspace_members"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        for plan in plans {
            contexts.push(Context {
                manifest: plan.kernel.manifest,
                packages: vec![plan.kernel.package],
                target: path_string(plan.kernel.target),
                binary: Some(plan.kernel.binary),
                no_default_features: plan.kernel.no_default_features,
                features: plan.kernel.features,
                env: BTreeMap::new(),
                host: false,
            });
            for package in drivers["packages"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|package| {
                    package["id"]
                        .as_str()
                        .is_some_and(|id| members.contains(id))
                })
            {
                let manifest = package["manifest_path"]
                    .as_str()
                    .ok_or("Driver has no manifest")?;
                if driver_platforms
                    .get(&path_string(manifest))
                    .is_some_and(|targets| !targets.contains(&path_string(&plan.drivers.target)))
                {
                    continue;
                }
                contexts.push(Context {
                    manifest: PathBuf::from(manifest),
                    packages: vec![
                        package["id"]
                            .as_str()
                            .ok_or("Driver has no package ID")?
                            .into(),
                    ],
                    target: path_string(&plan.drivers.target),
                    binary: None,
                    no_default_features: false,
                    features: Vec::new(),
                    env: BTreeMap::new(),
                    host: false,
                });
            }
            for source in plan.drivers.boot_packages {
                if let crate::config::BootPackageSource::LocalCargo { manifest } = source {
                    if !contexts.iter().any(|context| {
                        context.manifest == manifest
                            && context.target == path_string(&plan.drivers.target)
                    }) {
                        contexts.push(Context {
                            manifest,
                            packages: Vec::new(),
                            target: path_string(&plan.drivers.target),
                            binary: None,
                            no_default_features: false,
                            features: Vec::new(),
                            env: BTreeMap::new(),
                            host: false,
                        });
                    }
                }
            }
            contexts.push(Context {
                manifest: plan.stub.manifest,
                packages: vec![plan.stub.package],
                target: plan.stub.target.clone(),
                binary: Some(plan.stub.binary),
                no_default_features: false,
                features: Vec::new(),
                env: BTreeMap::from([(
                    crate::stub_rustflags_env(&plan.stub.target),
                    plan.stub.rustflags,
                )]),
                host: false,
            });
        }
        contexts.push(Context {
            manifest: root.join("Cargo.toml"),
            packages: vec!["rustos_boot_image".into(), "xtask".into()],
            target: host.clone(),
            binary: None,
            no_default_features: false,
            features: Vec::new(),
            env: BTreeMap::new(),
            host: true,
        });
        contexts.sort_by_key(|context| (path_string(&context.manifest), context.target.clone()));
        contexts.dedup_by(|a, b| a.manifest == b.manifest && a.target == b.target);
        let mut graphs = Vec::new();
        for context in contexts {
            graphs.push(resolve(root, context, &host, offline, &mut tracked)?);
        }
        let fingerprint = fingerprint(root, &tracked, &identity)?;
        let output_identity = digest((&compiler, &cargo_version, &environment))?;
        GraphCache {
            version: VERSION,
            fingerprint,
            output_identity,
            tracked,
            host,
            sysroot,
            graphs,
        }
    };

    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(directory.join("lock"))
        .map_err(|error| error.to_string())?;
    lock.lock().map_err(|error| error.to_string())?;
    if fingerprint(root, &cache.tracked, &identity)? != cache.fingerprint {
        return Err(
            "Project configuration changed during IDE generation; the next build will retry".into(),
        );
    }
    let mut outputs: OutputCache = fs::read(&output_path)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    let mut valid_records = BTreeSet::new();
    for graph in &cache.graphs {
        let record_key = digest((&cache.output_identity, &graph.context, &graph.keys))?;
        valid_records.insert(record_key.clone());
        for observation in observations {
            let argument = |name: &str| {
                observation
                    .args
                    .windows(2)
                    .find(|pair| pair[0] == name)
                    .map(|pair| pair[1].as_str())
            };
            if observation
                .args
                .iter()
                .any(|arg| arg == "--release" || arg == "--all-features" || arg == "--profile")
                || argument("--manifest-path").is_none_or(|manifest| {
                    path_string(manifest) != path_string(&graph.context.manifest)
                })
                || argument("--target").is_none_or(|target| {
                    (if target.ends_with(".json") {
                        path_string(target)
                    } else {
                        target.to_owned()
                    }) != graph.context.target
                })
                || observation
                    .args
                    .iter()
                    .any(|arg| arg == "--no-default-features")
                    != graph.context.no_default_features
            {
                continue;
            }
            let mut features: Vec<_> = observation
                .args
                .windows(2)
                .filter(|pair| pair[0] == "--features")
                .flat_map(|pair| pair[1].split([',', ' ']))
                .filter(|feature| !feature.is_empty())
                .map(str::to_owned)
                .collect();
            features.sort();
            features.dedup();
            let mut expected_features = graph.context.features.clone();
            expected_features.sort();
            expected_features.dedup();
            if features != expected_features {
                continue;
            }
            if observation.env.iter().any(|(key, value)| {
                (key.contains("RUSTFLAGS")
                    || key.starts_with("CARGO_PROFILE_")
                    || matches!(key.as_str(), "RUSTC" | "RUSTUP_TOOLCHAIN" | "CFLAGS" | "AR"))
                    && value.as_ref() != graph.context.env.get(key).or_else(|| environment.get(key))
            }) {
                continue;
            }
            let mut records = observation.messages.clone();
            for record in &mut records {
                if record["reason"] == "build-script-executed" {
                    let out_dir = record["out_dir"].as_str().unwrap_or("");
                    let target_dir = observation
                        .env
                        .get("CARGO_TARGET_DIR")
                        .and_then(|value| value.as_ref());
                    let target_name = Path::new(&graph.context.target)
                        .file_stem()
                        .and_then(|name| name.to_str())
                        .unwrap_or(&graph.context.target);
                    let is_target = target_dir.is_some_and(|directory| {
                        Path::new(out_dir).starts_with(Path::new(directory).join(target_name))
                    });
                    record["ide_platform"] = if is_target {
                        json!(graph.context.target)
                    } else {
                        Value::Null
                    };
                }
            }
            outputs.records.insert(record_key.clone(), records);
        }
    }
    outputs.records.retain(|key, _| valid_records.contains(key));
    let project = assemble(root, &directory, &cache, &mut outputs)?;
    let bytes = serde_json::to_vec_pretty(&project).map_err(|error| error.to_string())?;
    publish(&directory.join("rust-project.json"), &bytes)?;
    publish(
        &graph_path,
        &serde_json::to_vec(&cache).map_err(|error| error.to_string())?,
    )?;
    publish(
        &output_path,
        &serde_json::to_vec(&outputs).map_err(|error| error.to_string())?,
    )?;
    Ok(())
}

fn node_key(
    index: usize,
    units: &[Value],
    nodes: &[Option<Value>],
    keys: &mut [Option<String>],
) -> Result<String, String> {
    if let Some(key) = &keys[index] {
        return Ok(key.clone());
    }
    let mut dependencies = BTreeMap::new();
    for dependency in units[index]["dependencies"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let to = dependency["index"]
            .as_u64()
            .ok_or("Invalid dependency index")? as usize;
        if nodes[to].is_some() {
            dependencies.insert(
                dependency["extern_crate_name"]
                    .as_str()
                    .ok_or("Missing dependency name")?,
                node_key(to, units, nodes, keys)?,
            );
        }
    }
    let key = digest((&nodes[index], dependencies))?;
    keys[index] = Some(key.clone());
    Ok(key)
}

fn assemble(
    root: &Path,
    directory: &Path,
    cache: &GraphCache,
    outputs: &mut OutputCache,
) -> Result<Value, String> {
    let mut nodes: BTreeMap<String, Value> = BTreeMap::new();
    let mut edges: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    let mut roots: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut macros: BTreeMap<String, ((u64, u128), String)> = BTreeMap::new();
    let mut sysroots: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for graph in &cache.graphs {
        let record_key = digest((&cache.output_identity, &graph.context, &graph.keys))?;
        let records = outputs
            .records
            .get(&record_key)
            .cloned()
            .unwrap_or_default();
        let mut scripts = BTreeMap::new();
        let mut local_nodes = vec![None; graph.units.len()];
        for message in &records {
            if message["reason"] == "build-script-executed" {
                let candidates: Vec<_> = graph
                    .units
                    .iter()
                    .enumerate()
                    .filter(|(_, unit)| {
                        unit["mode"] == "run-custom-build"
                            && unit["pkg_id"] == message["package_id"]
                            && unit["platform"] == message["ide_platform"]
                    })
                    .collect();
                if let [(index, _)] = candidates.as_slice() {
                    if message["out_dir"]
                        .as_str()
                        .is_some_and(|path| Path::new(path).is_dir())
                    {
                        scripts.insert(*index, message.clone());
                    }
                }
            }
            if message["reason"] == "compiler-artifact"
                && message["target"]["kind"]
                    .as_array()
                    .is_some_and(|kinds| kinds.iter().any(|kind| kind == "proc-macro"))
            {
                let candidates: Vec<_> = graph
                    .units
                    .iter()
                    .enumerate()
                    .filter(|(_, unit)| {
                        unit["mode"] == "build"
                            && unit["pkg_id"] == message["package_id"]
                            && unit["target"]["src_path"].as_str().is_some_and(|path| {
                                message["target"]["src_path"]
                                    .as_str()
                                    .is_some_and(|other| path_string(path) == path_string(other))
                            })
                            && unit["features"] == message["features"]
                            && ["opt_level", "debug_assertions", "overflow_checks"]
                                .iter()
                                .all(|key| unit["profile"][key] == message["profile"][key])
                    })
                    .collect();
                if let [(index, _)] = candidates.as_slice() {
                    for path in message["filenames"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .map(PathBuf::from)
                    {
                        if !path.extension().is_some_and(|extension| {
                            matches!(extension.to_str(), Some("dll" | "so" | "dylib"))
                        }) {
                            continue;
                        }
                        let Ok(metadata) = fs::metadata(&path) else {
                            continue;
                        };
                        let stamp = (
                            metadata.len(),
                            metadata
                                .modified()
                                .map_err(|error| error.to_string())?
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_nanos(),
                        );
                        let snapshot = match outputs
                            .snapshots
                            .get(&path)
                            .filter(|snapshot| snapshot.stamp == stamp && snapshot.path.is_file())
                        {
                            Some(snapshot) => snapshot.path.clone(),
                            None => {
                                let bytes = fs::read(&path).map_err(|error| error.to_string())?;
                                let snapshot = directory.join("proc-macros").join(format!(
                                    "{}.{}",
                                    digest(&bytes)?,
                                    path.extension().unwrap().to_string_lossy()
                                ));
                                fs::create_dir_all(snapshot.parent().unwrap())
                                    .map_err(|error| error.to_string())?;
                                publish(&snapshot, &bytes)?;
                                outputs.snapshots.insert(
                                    path.clone(),
                                    Snapshot {
                                        stamp,
                                        path: snapshot.clone(),
                                    },
                                );
                                snapshot
                            }
                        };
                        let key = graph.keys[*index].clone();
                        if macros.get(&key).is_none_or(|(old, _)| old.1 < stamp.1) {
                            macros.insert(key, (stamp, path_string(snapshot)));
                        }
                    }
                }
            }
        }
        for (index, unit) in graph.units.iter().enumerate() {
            if unit["mode"] != "build" {
                continue;
            }
            let source = unit["target"]["src_path"]
                .as_str()
                .ok_or("Crate has no source path")?;
            let package = graph
                .packages
                .get(unit["pkg_id"].as_str().ok_or("Crate has no package ID")?)
                .ok_or("Missing crate metadata")?;
            let manifest = Path::new(
                package["manifest_path"]
                    .as_str()
                    .ok_or("Package has no manifest")?,
            );
            let package_dir = manifest.parent().ok_or("Manifest has no parent")?;
            let mut source_root = path_string(package_dir);
            if package_dir.starts_with(root.join("drivers")) {
                source_root = path_string(root.join("drivers"));
            }
            if package_dir.starts_with(cache.sysroot.join("lib/rustlib/src/rust/library")) {
                source_root = path_string(cache.sysroot.join("lib/rustlib/src/rust/library"));
            }
            let mut includes = BTreeSet::from([source_root.clone()]);
            let mut cfg: BTreeSet<_> = graph.cfg[index].iter().cloned().collect();
            let mut variables = BTreeMap::from([
                ("CARGO_MANIFEST_DIR".to_owned(), path_string(package_dir)),
                ("CARGO_MANIFEST_PATH".to_owned(), path_string(manifest)),
                (
                    "CARGO_CRATE_NAME".to_owned(),
                    unit["target"]["name"]
                        .as_str()
                        .unwrap_or("")
                        .replace('-', "_"),
                ),
            ]);
            for (field, variable) in [
                ("name", "CARGO_PKG_NAME"),
                ("version", "CARGO_PKG_VERSION"),
                ("description", "CARGO_PKG_DESCRIPTION"),
                ("homepage", "CARGO_PKG_HOMEPAGE"),
                ("repository", "CARGO_PKG_REPOSITORY"),
                ("license", "CARGO_PKG_LICENSE"),
                ("license_file", "CARGO_PKG_LICENSE_FILE"),
                ("rust_version", "CARGO_PKG_RUST_VERSION"),
            ] {
                variables.insert(
                    variable.into(),
                    package[field].as_str().unwrap_or("").into(),
                );
            }
            variables.insert(
                "CARGO_PKG_AUTHORS".into(),
                package["authors"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(":"),
            );
            let version = package["version"].as_str().unwrap_or("0.0.0");
            let (numbers, pre) = version.split_once('-').unwrap_or((version, ""));
            let mut parts = numbers.split('.');
            for variable in [
                "CARGO_PKG_VERSION_MAJOR",
                "CARGO_PKG_VERSION_MINOR",
                "CARGO_PKG_VERSION_PATCH",
            ] {
                variables.insert(variable.into(), parts.next().unwrap_or("0").into());
            }
            variables.insert("CARGO_PKG_VERSION_PRE".into(), pre.into());
            for dependency in unit["dependencies"].as_array().into_iter().flatten() {
                let to = dependency["index"].as_u64().ok_or("Invalid dependency")? as usize;
                if let Some(script) = scripts.get(&to) {
                    cfg.extend(
                        script["cfgs"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .map(str::to_owned),
                    );
                    for pair in script["env"].as_array().into_iter().flatten() {
                        if let (Some(key), Some(value)) = (pair[0].as_str(), pair[1].as_str()) {
                            variables.insert(key.into(), value.into());
                        }
                    }
                    if let Some(out_dir) = script["out_dir"].as_str() {
                        variables.insert("OUT_DIR".into(), path_string(out_dir));
                        includes.insert(path_string(out_dir));
                    }
                }
            }
            let target = unit["platform"].as_str().unwrap_or(&cache.host);
            let name = unit["target"]["name"]
                .as_str()
                .unwrap_or("crate")
                .replace('-', "_");
            let proc_macro = unit["target"]["kind"]
                .as_array()
                .is_some_and(|kinds| kinds.iter().any(|kind| kind == "proc-macro"));
            let local =
                package_dir.starts_with(root) && !package_dir.starts_with(root.join("target"));
            let mut node = json!({
                "display_name": name, "root_module": source, "edition": unit["target"]["edition"],
                "version": version, "target": target, "cfg": cfg, "env": variables,
                "is_workspace_member": local, "is_proc_macro": proc_macro,
                "source": { "include_dirs": [], "exclude_dirs": [] }, "deps": [],
                "ide_source_root": source_root, "ide_unit": graph.keys[index],
                "ide_target": target, "ide_host": unit["platform"].is_null(),
                "ide_std": unit["is_std"] == true && unit["target"]["kind"][0] != "custom-build",
            });
            if target.ends_with(".json") {
                node.as_object_mut().unwrap().remove("target");
            }
            if proc_macro {
                node["proc_macro_cwd"] = json!(path_string(root));
            }
            roots.entry(source_root).or_default().extend(includes);
            local_nodes[index] = Some(node);
        }
        let mut local_keys = vec![None; graph.units.len()];
        for index in 0..graph.units.len() {
            if local_nodes[index].is_some() {
                node_key(index, &graph.units, &local_nodes, &mut local_keys)?;
            }
        }
        for (index, node) in local_nodes.into_iter().enumerate() {
            let Some(node) = node else {
                continue;
            };
            let unit = &graph.units[index];
            let key = local_keys[index]
                .as_ref()
                .ok_or("Missing resolved crate key")?
                .clone();
            if unit["is_std"] == true {
                sysroots
                    .entry(
                        node["ide_target"]
                            .as_str()
                            .ok_or("Missing standard library target")?
                            .to_owned(),
                    )
                    .or_default()
                    .insert(
                        node["display_name"]
                            .as_str()
                            .ok_or("Missing standard library name")?
                            .to_owned(),
                        key.clone(),
                    );
            }
            nodes.insert(key.clone(), node);
            let dependencies = edges.entry(key).or_default();
            for dependency in unit["dependencies"].as_array().into_iter().flatten() {
                let to = dependency["index"].as_u64().ok_or("Invalid dependency")? as usize;
                if graph.units[to]["mode"] != "build" {
                    continue;
                }
                dependencies.insert((
                    dependency["extern_crate_name"]
                        .as_str()
                        .ok_or("Dependency has no name")?
                        .to_owned(),
                    local_keys[to]
                        .as_ref()
                        .ok_or("Missing dependency key")?
                        .clone(),
                ));
            }
        }
    }
    let indices: BTreeMap<_, _> = nodes
        .keys()
        .enumerate()
        .map(|(index, key)| (key.clone(), index))
        .collect();
    for (key, node) in &mut nodes {
        let source_root = node["ide_source_root"]
            .as_str()
            .ok_or("Missing source root")?;
        node["source"] = json!({ "include_dirs": roots[source_root], "exclude_dirs": [format!("{source_root}/target"), format!("{source_root}/.git")] });
        let mut dependencies = BTreeMap::new();
        for (name, destination) in edges.get(key).into_iter().flatten() {
            if let Some(index) = indices.get(destination) {
                dependencies.insert(name.clone(), *index);
            }
        }
        let target = node["ide_target"].as_str().ok_or("Missing target")?;
        let standard = sysroots.get(target);
        if let Some(standard) = standard {
            for name in ["core", "alloc", "std", "proc_macro"] {
                if let Some(destination) =
                    standard.get(name).filter(|destination| *destination != key)
                {
                    if node["ide_std"] != true
                        && (name != "proc_macro" || node["is_proc_macro"] == true)
                    {
                        if let Some(index) = indices.get(destination) {
                            dependencies.entry(name.into()).or_insert(*index);
                        }
                    }
                }
            }
        }
        if let Some((_, library)) = node["ide_unit"].as_str().and_then(|key| macros.get(key)) {
            node["proc_macro_dylib_path"] = json!(library);
        }
        node["deps"] = json!(
            dependencies
                .into_iter()
                .map(|(name, index)| json!({ "crate": index, "name": name }))
                .collect::<Vec<_>>()
        );
        for field in [
            "ide_source_root",
            "ide_unit",
            "ide_target",
            "ide_host",
            "ide_std",
        ] {
            node.as_object_mut().unwrap().remove(field);
        }
    }
    Ok(
        json!({ "sysroot": path_string(&cache.sysroot), "crates": nodes.into_values().collect::<Vec<_>>() }),
    )
}
