use crate::cargo_data::{
    BuildOutputs, CargoMessage, CargoMetadata, CargoOutput, CargoProfile, CargoTarget,
    CompilerArtifact, PackageInfo,
};
use crate::config::{BootPackageSource, load_platform};
use crate::{build_std_args, cargo};
use dunce::canonicalize;
use serde::{Deserialize, Serialize};
use serde_json::{from_slice, to_vec, to_vec_pretty};
use std::collections::{BTreeMap, BTreeSet, hash_map::DefaultHasher};
use std::env;
use std::fs::{self, OpenOptions};
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::UNIX_EPOCH;
use toml::from_str;

const VERSION: u32 = 2;

#[derive(Deserialize)]
struct Manifest {
    package: ManifestPackage,
}

#[derive(Deserialize)]
struct ManifestPackage {
    name: String,
    version: String,
}

#[derive(Deserialize)]
struct CargoGraph {
    version: u32,
    units: Vec<CargoUnit>,
}

#[derive(Deserialize)]
struct CargoUnit {
    pkg_id: String,
    target: CargoTarget,
    profile: UnitProfile,
    platform: Option<String>,
    mode: UnitMode,
    features: Vec<String>,
    dependencies: Vec<CargoDependency>,
    #[serde(default)]
    is_std: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum UnitMode {
    Build,
    RunCustomBuild,
}

#[derive(Serialize, Deserialize)]
struct CargoDependency {
    index: usize,
    extern_crate_name: String,
}

#[derive(Serialize, Deserialize)]
struct UnitProfile {
    #[serde(flatten)]
    settings: CargoProfile,
    name: String,
    lto: String,
    codegen_backend: Option<String>,
    codegen_units: Option<u32>,
    debuginfo: DebugInfo,
    split_debuginfo: Option<String>,
    rpath: bool,
    incremental: bool,
    panic: String,
    strip: StripMode,
    trim_paths: TrimPaths,
    #[serde(default)]
    rustflags: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum DebugInfo {
    Level(u8),
    Named(String),
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum StripMode {
    Deferred(Strip),
    Resolved(Strip),
}

#[derive(Serialize, Deserialize)]
enum Strip {
    None,
    Named(String),
}

#[derive(Serialize, Deserialize)]
#[serde(untagged)]
enum TrimPaths {
    Mode(String),
    Scopes(Vec<String>),
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct UnitKey(String);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct NodeKey(String);

#[derive(Serialize, Deserialize)]
struct ResolvedUnit {
    key: UnitKey,
    pkg_id: String,
    target: CargoTarget,
    platform: Option<String>,
    mode: UnitMode,
    features: Vec<String>,
    profile: CargoProfile,
    cfg: BTreeSet<String>,
    dependencies: Vec<CargoDependency>,
    is_std: bool,
}

#[derive(Serialize, Deserialize)]
struct Resolved {
    context: Context,
    record_key: String,
    units: Vec<ResolvedUnit>,
    packages: BTreeMap<String, PackageInfo>,
}

#[derive(Serialize)]
struct IdeNode {
    unit: UnitKey,
    source_root: String,
    target: String,
    host: bool,
    is_std: bool,
    data: CrateData,
    dependencies: BTreeMap<String, NodeKey>,
}

#[derive(Serialize)]
struct CrateData {
    display_name: String,
    root_module: PathBuf,
    edition: String,
    version: String,
    cfg: BTreeSet<String>,
    env: BTreeMap<String, String>,
    is_workspace_member: bool,
    is_proc_macro: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    proc_macro_cwd: Option<String>,
}

#[derive(Serialize)]
struct RustProject {
    sysroot: String,
    crates: Vec<RustCrate>,
}

#[derive(Serialize)]
struct RustCrate {
    #[serde(flatten)]
    data: CrateData,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    proc_macro_dylib_path: Option<String>,
    source: CrateSource,
    deps: Vec<RustDependency>,
}

#[derive(Serialize)]
struct CrateSource {
    include_dirs: BTreeSet<String>,
    exclude_dirs: [String; 2],
}

#[derive(Serialize)]
struct RustDependency {
    #[serde(rename = "crate")]
    index: usize,
    name: String,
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

#[derive(Serialize, Deserialize)]
struct GraphCache {
    version: u32,
    fingerprint: String,
    tracked: BTreeSet<PathBuf>,
    host: String,
    sysroot: PathBuf,
    graphs: Vec<Resolved>,
}

#[derive(Default, Serialize, Deserialize)]
struct OutputCache {
    records: BTreeMap<String, BuildOutputs>,
    snapshots: BTreeMap<PathBuf, Snapshot>,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    stamp: (u64, u128),
    path: PathBuf,
}

fn digest(value: impl Serialize) -> Result<String, String> {
    let mut hasher = DefaultHasher::new();
    to_vec(&value)
        .map_err(|error| error.to_string())?
        .hash(&mut hasher);
    Ok(format!("{:016x}", hasher.finish()))
}

fn path_string(path: impl AsRef<Path>) -> String {
    let path = path.as_ref();
    canonicalize(path)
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
    identity: &impl Serialize,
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

fn resolve_unit(
    index: usize,
    units: &mut [Option<CargoUnit>],
    positions: &mut [Option<usize>],
    resolved: &mut Vec<ResolvedUnit>,
    host_cfg: &BTreeSet<String>,
    target_cfg: &BTreeSet<String>,
) -> Result<usize, String> {
    let slot = units
        .get_mut(index)
        .ok_or_else(|| format!("Invalid Cargo unit index {index}"))?;
    if let Some(position) = positions[index] {
        return Ok(position);
    }
    let mut unit = slot
        .take()
        .ok_or_else(|| format!("Cargo dependency cycle at unit {index}"))?;
    for dependency in &mut unit.dependencies {
        dependency.index = resolve_unit(
            dependency.index,
            units,
            positions,
            resolved,
            host_cfg,
            target_cfg,
        )?;
    }
    unit.dependencies
        .sort_by(|a, b| a.extern_crate_name.cmp(&b.extern_crate_name));
    let dependencies: Vec<_> = unit
        .dependencies
        .iter()
        .map(|dependency| {
            (
                &dependency.extern_crate_name,
                &resolved[dependency.index].key,
            )
        })
        .collect();
    let mut cfg = if unit.platform.is_none() {
        host_cfg
    } else {
        target_cfg
    }
    .clone();
    if unit.profile.settings.debug_assertions {
        cfg.insert("debug_assertions".into());
        cfg.insert("ub_checks".into());
    }
    if unit.profile.settings.overflow_checks {
        cfg.insert("overflow_checks".into());
    }
    cfg.insert(format!("panic={:?}", unit.profile.panic));
    if unit.target.is_proc_macro() {
        cfg.insert("proc_macro".into());
    }
    for feature in &unit.features {
        cfg.insert(format!("feature={feature:?}"));
    }
    let mut flags = unit.profile.rustflags.iter();
    while let Some(flag) = flags.next() {
        if let Some(value) = flag.strip_prefix("--cfg=") {
            cfg.insert(value.into());
        } else if flag == "--cfg" {
            cfg.insert(flags.next().ok_or("Missing --cfg value")?.clone());
        }
    }
    let key = UnitKey(digest((
        &unit.pkg_id,
        &unit.target,
        &unit.platform,
        unit.mode,
        &unit.profile,
        &unit.features,
        unit.is_std,
        &cfg,
        dependencies,
    ))?);
    let position = resolved.len();
    positions[index] = Some(position);
    resolved.push(ResolvedUnit {
        key,
        pkg_id: unit.pkg_id,
        target: unit.target,
        platform: unit.platform,
        mode: unit.mode,
        features: unit.features,
        profile: unit.profile.settings,
        cfg,
        dependencies: unit.dependencies,
        is_std: unit.is_std,
    });
    Ok(position)
}

fn resolve(
    root: &Path,
    context: Context,
    host: &str,
    offline: bool,
    tracked: &mut BTreeSet<PathBuf>,
    output_identity: &str,
) -> Result<Resolved, String> {
    let mut metadata = cargo(root);
    metadata
        .args(["metadata", "--format-version", "1", "--manifest-path"])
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
    let metadata: CargoMetadata = from_slice(&query(&mut metadata)?)
        .map_err(|error| format!("Cannot parse Cargo metadata: {error}"))?;
    let mut packages = BTreeMap::new();
    for package in metadata.packages {
        tracked.insert(package.info.manifest_path.clone());
        packages.insert(package.id, package.info);
    }
    tracked.insert(metadata.workspace_root.join("Cargo.lock"));
    let mut command = cargo(root);
    command
        .args([
            "build",
            "--unit-graph",
            "-Z",
            "unstable-options",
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
        command.args(build_std_args());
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
    let graph: CargoGraph = from_slice(&query(&mut command)?)
        .map_err(|error| format!("Cannot parse Cargo unit graph: {error}"))?;
    if graph.version != 1 {
        return Err(format!(
            "Unsupported Cargo unit-graph version {}",
            graph.version
        ));
    }
    let mut units = Vec::with_capacity(graph.units.len());
    for mut unit in graph.units {
        if let Some(platform) = unit
            .platform
            .as_mut()
            .filter(|value| value.ends_with(".json"))
        {
            *platform = path_string(&*platform);
        }
        unit.target.src_path = path_string(&unit.target.src_path).into();
        if !packages.contains_key(&unit.pkg_id) {
            let source = &unit.target.src_path;
            let manifest = source
                .ancestors()
                .skip(1)
                .map(|parent| parent.join("Cargo.toml"))
                .find(|path| path.is_file())
                .ok_or_else(|| format!("Cannot find the manifest for {}", source.display()))?;
            let data: Manifest =
                from_str(&fs::read_to_string(&manifest).map_err(|error| error.to_string())?)
                    .map_err(|error| format!("Cannot parse {}: {error}", manifest.display()))?;
            packages.insert(
                unit.pkg_id.clone(),
                PackageInfo {
                    name: data.package.name,
                    version: data.package.version,
                    manifest_path: manifest.clone(),
                    authors: Vec::new(),
                    description: None,
                    homepage: None,
                    repository: None,
                    license: None,
                    license_file: None,
                    rust_version: None,
                },
            );
            tracked.insert(manifest);
        }
        units.push(Some(unit));
    }

    let mut target_query = cargo(root);
    target_query
        .args([
            "rustc",
            "-Z",
            "unstable-options",
            "--print",
            "cfg",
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
    let base_cfg = |base: &str| {
        base.lines()
            .filter(|line| {
                !line.starts_with("feature=")
                    && !line.starts_with("panic=")
                    && !matches!(
                        *line,
                        "debug_assertions" | "overflow_checks" | "ub_checks" | "proc_macro"
                    )
            })
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    };
    let host_cfg = base_cfg(&host_cfg);
    let target_cfg = base_cfg(&target_cfg);
    let mut positions = vec![None; units.len()];
    let mut resolved = Vec::with_capacity(units.len());
    for index in 0..units.len() {
        resolve_unit(
            index,
            &mut units,
            &mut positions,
            &mut resolved,
            &host_cfg,
            &target_cfg,
        )?;
    }
    let keys: Vec<_> = resolved.iter().map(|unit| &unit.key).collect();
    let record_key = digest((output_identity, &context, keys))?;
    Ok(Resolved {
        context,
        record_key,
        units: resolved,
        packages,
    })
}

pub fn refresh(root: &Path, offline: bool, observations: &[CargoOutput]) -> Result<(), String> {
    let directory = root.join("target/ide");
    fs::create_dir_all(&directory).map_err(|error| error.to_string())?;
    let graph_path = directory.join("graph.json");
    let output_path = directory.join("outputs.json");
    let previous: Option<GraphCache> = fs::read(&graph_path)
        .ok()
        .and_then(|bytes| from_slice(&bytes).ok());
    let rustc = env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let compiler = String::from_utf8(query(Command::new(&rustc).current_dir(root).arg("-vV"))?)
        .map_err(|error| error.to_string())?;
    let cargo_version =
        String::from_utf8(query(cargo(root).arg("-vV"))?).map_err(|error| error.to_string())?;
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
                "LEEWARD_PGO_ARTIFACT_ROOT"
                    | "LEEWARD_BENCH_AUTORUN"
                    | "LEEWARD_DISK"
                    | "LEEWARD_DISK_FORMAT"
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
    let identity = (
        &compiler,
        &cargo_version,
        &sysroot,
        &environment,
        executable,
    );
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
            .map(|platform| load_platform(root, &path_string(platform)))
            .collect::<Result<Vec<_>, _>>()?;
        let mut driver_platforms: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for plan in &plans {
            for source in &plan.drivers.packages {
                if let BootPackageSource::LocalCargo { manifest } = source {
                    driver_platforms
                        .entry(path_string(manifest))
                        .or_default()
                        .insert(path_string(&plan.drivers.target));
                }
            }
        }
        let mut driver_metadata = cargo(root);
        driver_metadata
            .args([
                "metadata",
                "--format-version",
                "1",
                "--no-deps",
                "--manifest-path",
            ])
            .arg(root.join("drivers/Cargo.toml"));
        if offline {
            driver_metadata.arg("--offline");
        }
        let drivers: CargoMetadata = from_slice(&query(&mut driver_metadata)?)
            .map_err(|error| format!("Cannot parse driver metadata: {error}"))?;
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
            for package in drivers
                .packages
                .iter()
                .filter(|package| drivers.workspace_members.contains(&package.id))
            {
                let manifest = &package.info.manifest_path;
                if driver_platforms
                    .get(&path_string(manifest))
                    .is_some_and(|targets| !targets.contains(&path_string(&plan.drivers.target)))
                {
                    continue;
                }
                contexts.push(Context {
                    manifest: manifest.clone(),
                    packages: vec![package.id.clone()],
                    target: path_string(&plan.drivers.target),
                    binary: None,
                    no_default_features: false,
                    features: Vec::new(),
                    env: BTreeMap::new(),
                    host: false,
                });
            }
            for source in plan.drivers.packages {
                if let BootPackageSource::LocalCargo { manifest } = source {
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
                manifest: plan.bootloader.manifest,
                packages: vec![plan.bootloader.package],
                target: plan.bootloader.target.clone(),
                binary: Some(plan.bootloader.binary),
                no_default_features: false,
                features: Vec::new(),
                env: BTreeMap::new(),
                host: false,
            });
        }
        contexts.push(Context {
            manifest: root.join("Cargo.toml"),
            packages: vec!["leeward_boot_image".into(), "xtask".into()],
            target: host.clone(),
            binary: None,
            no_default_features: false,
            features: Vec::new(),
            env: BTreeMap::new(),
            host: true,
        });
        contexts.sort_by_key(|context| (path_string(&context.manifest), context.target.clone()));
        contexts.dedup_by(|a, b| a.manifest == b.manifest && a.target == b.target);
        let output_identity = digest((&compiler, &cargo_version, &environment))?;
        let mut graphs = Vec::new();
        for context in contexts {
            graphs.push(resolve(
                root,
                context,
                &host,
                offline,
                &mut tracked,
                &output_identity,
            )?);
        }
        let fingerprint = fingerprint(root, &tracked, &identity)?;
        GraphCache {
            version: VERSION,
            fingerprint,
            tracked,
            host,
            sysroot: sysroot.clone(),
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
        .and_then(|bytes| from_slice(&bytes).ok())
        .unwrap_or_default();
    let mut valid_records = BTreeSet::new();
    for graph in &cache.graphs {
        valid_records.insert(&graph.record_key);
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
            outputs
                .records
                .insert(graph.record_key.clone(), observation.outputs.clone());
        }
    }
    outputs.records.retain(|key, _| valid_records.contains(key));
    let project = assemble(root, &directory, &cache, &mut outputs, offline)?;
    let bytes = to_vec_pretty(&project).map_err(|error| error.to_string())?;
    publish(&directory.join("rust-project.json"), &bytes)?;
    publish(
        &graph_path,
        &to_vec(&cache).map_err(|error| error.to_string())?,
    )?;
    publish(
        &output_path,
        &to_vec(&outputs).map_err(|error| error.to_string())?,
    )?;
    Ok(())
}

fn collect_proc_macro(
    directory: &Path,
    graph: &Resolved,
    artifact: &CompilerArtifact,
    snapshots: &mut BTreeMap<PathBuf, Snapshot>,
    macros: &mut BTreeMap<UnitKey, (u128, String)>,
) -> Result<(), String> {
    let source = PathBuf::from(path_string(&artifact.target.src_path));
    let mut candidates = graph.units.iter().filter(|unit| {
        unit.mode == UnitMode::Build
            && unit.pkg_id == artifact.package_id
            && unit.target.src_path == source
            && unit.target.is_proc_macro()
            && unit.features == artifact.features
            && unit.profile == artifact.profile
    });
    let (Some(unit), None) = (candidates.next(), candidates.next()) else {
        return Ok(());
    };
    for path in &artifact.filenames {
        let Some(extension @ ("dll" | "so" | "dylib")) =
            path.extension().and_then(|extension| extension.to_str())
        else {
            continue;
        };
        let Ok(metadata) = fs::metadata(path) else {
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
        let snapshot = match snapshots
            .get(path)
            .filter(|snapshot| snapshot.stamp == stamp && snapshot.path.is_file())
        {
            Some(snapshot) => snapshot.path.clone(),
            None => {
                let bytes = fs::read(path).map_err(|error| error.to_string())?;
                let folder = directory.join("proc-macros");
                fs::create_dir_all(&folder).map_err(|error| error.to_string())?;
                let snapshot = folder.join(format!("{}.{extension}", digest(&bytes)?));
                publish(&snapshot, &bytes)?;
                snapshots.insert(
                    path.clone(),
                    Snapshot {
                        stamp,
                        path: snapshot.clone(),
                    },
                );
                snapshot
            }
        };
        if macros.get(&unit.key).is_none_or(|(old, _)| *old < stamp.1) {
            macros.insert(unit.key.clone(), (stamp.1, path_string(snapshot)));
        }
    }
    Ok(())
}

fn assemble(
    root: &Path,
    directory: &Path,
    cache: &GraphCache,
    outputs: &mut OutputCache,
    offline: bool,
) -> Result<RustProject, String> {
    let mut nodes = BTreeMap::new();
    let mut roots: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut macros: BTreeMap<UnitKey, (u128, String)> = BTreeMap::new();
    let mut sysroots: BTreeMap<String, BTreeMap<String, NodeKey>> = BTreeMap::new();
    let drivers = root.join("drivers");
    let library = cache.sysroot.join("lib/rustlib/src/rust/library");
    for graph in &cache.graphs {
        let mut scripts = BTreeMap::new();
        if let Some(records) = outputs.records.get(&graph.record_key) {
            let target_name = Path::new(&graph.context.target)
                .file_stem()
                .ok_or("Missing target name")?;
            let target_dir = records.target_dir.join(target_name);
            for script in &records.scripts {
                let platform = script
                    .out_dir
                    .starts_with(&target_dir)
                    .then_some(&graph.context.target);
                let mut candidates = graph.units.iter().enumerate().filter(|(_, unit)| {
                    unit.mode == UnitMode::RunCustomBuild
                        && unit.pkg_id == script.package_id
                        && unit.platform.as_ref() == platform
                });
                if let (Some((index, _)), None) = (candidates.next(), candidates.next()) {
                    if script.out_dir.is_dir() {
                        scripts.insert(index, script);
                    }
                }
            }
            for artifact in &records.proc_macros {
                collect_proc_macro(directory, graph, artifact, &mut outputs.snapshots, &mut macros)?;
            }
        }

        let mut local_keys: BTreeMap<usize, NodeKey> = BTreeMap::new();
        for (index, unit) in graph.units.iter().enumerate() {
            if unit.mode != UnitMode::Build {
                continue;
            }
            let package = graph
                .packages
                .get(&unit.pkg_id)
                .ok_or_else(|| format!("Missing crate metadata for {}", unit.pkg_id))?;
            let manifest = &package.manifest_path;
            let package_dir = manifest.parent().ok_or("Manifest has no parent")?;
            let source_root = if package_dir.starts_with(&drivers) {
                path_string(&drivers)
            } else if package_dir.starts_with(&library) {
                path_string(&library)
            } else {
                path_string(package_dir)
            };
            let includes = roots.entry(source_root.clone()).or_default();
            includes.insert(source_root.clone());
            let mut cfg = unit.cfg.clone();
            let name = unit.target.name.replace('-', "_");
            let mut variables = BTreeMap::from([
                ("CARGO_MANIFEST_DIR".to_owned(), path_string(package_dir)),
                ("CARGO_MANIFEST_PATH".to_owned(), path_string(manifest)),
                ("CARGO_CRATE_NAME".to_owned(), name.clone()),
                ("CARGO_PKG_NAME".to_owned(), package.name.clone()),
                ("CARGO_PKG_VERSION".to_owned(), package.version.clone()),
                ("CARGO_PKG_AUTHORS".to_owned(), package.authors.join(":")),
            ]);
            for (variable, value) in [
                ("CARGO_PKG_DESCRIPTION", &package.description),
                ("CARGO_PKG_HOMEPAGE", &package.homepage),
                ("CARGO_PKG_REPOSITORY", &package.repository),
                ("CARGO_PKG_LICENSE", &package.license),
                ("CARGO_PKG_LICENSE_FILE", &package.license_file),
                ("CARGO_PKG_RUST_VERSION", &package.rust_version),
            ] {
                variables.insert(variable.into(), value.clone().unwrap_or_default());
            }
            let version = package.version.as_str();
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
            let mut dependencies = BTreeMap::new();
            for dependency in &unit.dependencies {
                let to = dependency.index;
                let target = graph
                    .units
                    .get(..index)
                    .and_then(|units| units.get(to))
                    .ok_or_else(|| format!("Invalid Cargo dependency {index} -> {to}"))?;
                if target.mode == UnitMode::Build {
                    let key = local_keys.get(&to).ok_or("Missing dependency key")?;
                    dependencies.insert(dependency.extern_crate_name.clone(), key.clone());
                } else if let Some(script) = scripts.get(&to) {
                    cfg.extend(script.cfgs.iter().cloned());
                    variables.extend(script.env.iter().cloned());
                    let out_dir = path_string(&script.out_dir);
                    variables.insert("OUT_DIR".into(), out_dir.clone());
                    includes.insert(out_dir);
                }
            }
            let proc_macro = unit.target.is_proc_macro();
            let node = IdeNode {
                unit: unit.key.clone(),
                source_root,
                target: unit.platform.as_ref().unwrap_or(&cache.host).clone(),
                host: unit.platform.is_none(),
                is_std: unit.is_std && !unit.target.kind.iter().any(|kind| kind == "custom-build"),
                data: CrateData {
                    display_name: name,
                    root_module: unit.target.src_path.clone(),
                    edition: unit.target.edition.clone(),
                    version: package.version.clone(),
                    cfg,
                    env: variables,
                    is_workspace_member: package_dir.starts_with(root)
                        && !package_dir.starts_with(root.join("target")),
                    is_proc_macro: proc_macro,
                    proc_macro_cwd: proc_macro.then(|| path_string(root)),
                },
                dependencies,
            };
            let key = NodeKey(digest(&node)?);
            if node.is_std {
                sysroots
                    .entry(node.target.clone())
                    .or_default()
                    .insert(node.data.display_name.clone(), key.clone());
            }
            local_keys.insert(index, key.clone());
            nodes.insert(key, node);
        }
    }

    for graph in &cache.graphs {
        let missing: Vec<_> = graph.units.iter().filter(|unit| {
            unit.mode == UnitMode::Build
                && unit.target.is_proc_macro()
                && !macros.contains_key(&unit.key)
        }).collect();
        if missing.is_empty() {
            continue;
        }
        let mut command = cargo(root);
        command
            .args(["build", "--lib", "--message-format=json-render-diagnostics"])
            .arg("--manifest-path")
            .arg(&graph.context.manifest)
            .args(["--target", &graph.context.target])
            .arg("--target-dir")
            .arg(directory.join("cargo"))
            .args(["--config", "profile.dev.opt-level=0"])
            .envs(&graph.context.env);
        if offline {
            command.arg("--offline");
        }
        for unit in &missing {
            command.args(["-p", &unit.pkg_id]);
        }
        for line in query(&mut command)?.split(|byte| *byte == b'\n') {
            if line.is_empty() {
                continue;
            }
            if let CargoMessage::CompilerArtifact(artifact) = from_slice(line)
                .map_err(|error| format!("Invalid Cargo macro output: {error}"))?
                && artifact.target.is_proc_macro()
            {
                collect_proc_macro(directory, graph, &artifact, &mut outputs.snapshots, &mut macros)?;
            }
        }
        for unit in missing {
            if !macros.contains_key(&unit.key) {
                return Err(format!("Missing IDE proc-macro artifact for {}", unit.pkg_id));
            }
        }
    }

    let indices: BTreeMap<_, _> = nodes
        .keys()
        .enumerate()
        .map(|(index, key)| (key.clone(), index))
        .collect();
    let mut crates = Vec::with_capacity(nodes.len());
    for (key, mut node) in nodes {
        if !node.is_std {
            if let Some(standard) = sysroots.get(&node.target) {
                for name in ["core", "alloc", "std", "proc_macro"] {
                    if name == "proc_macro" && !node.data.is_proc_macro {
                        continue;
                    }
                    if let Some(destination) = standard.get(name).filter(|target| **target != key) {
                        node.dependencies
                            .entry(name.into())
                            .or_insert_with(|| destination.clone());
                    }
                }
            }
        }
        let mut deps = Vec::with_capacity(node.dependencies.len());
        for (name, destination) in node.dependencies {
            let index = *indices
                .get(&destination)
                .ok_or_else(|| format!("Missing rust-analyzer dependency {name}"))?;
            deps.push(RustDependency { name, index });
        }
        let source_root = node.source_root;
        let include_dirs = roots
            .get(&source_root)
            .ok_or_else(|| format!("Missing source root {source_root}"))?
            .clone();
        crates.push(RustCrate {
            data: node.data,
            target: (!node.target.ends_with(".json")).then_some(node.target),
            proc_macro_dylib_path: macros.get(&node.unit).map(|(_, path)| path.clone()),
            deps,
            source: CrateSource {
                include_dirs,
                exclude_dirs: [
                    format!("{source_root}/target"),
                    format!("{source_root}/.git"),
                ],
            },
        });
    }
    Ok(RustProject {
        sysroot: path_string(&cache.sysroot),
        crates,
    })
}
