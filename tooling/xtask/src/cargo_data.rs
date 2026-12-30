use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

#[derive(Deserialize)]
pub struct CargoMetadata {
    pub packages: Vec<CargoPackage>,
    pub workspace_members: BTreeSet<String>,
    pub workspace_root: PathBuf,
}

#[derive(Deserialize)]
pub struct CargoPackage {
    pub id: String,
    pub metadata: Option<PackageMetadata>,
    pub targets: Vec<CargoTarget>,
    #[serde(flatten)]
    pub info: PackageInfo,
}

#[derive(Deserialize)]
pub struct PackageMetadata {
    #[serde(rename = "leeward-driver")]
    pub driver: Option<DriverMetadata>,
}

#[derive(Deserialize)]
pub struct DriverMetadata {
    pub target: Option<String>,
    pub configuration: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
pub struct PackageInfo {
    pub manifest_path: PathBuf,
    pub name: String,
    pub version: String,
    pub authors: Vec<String>,
    pub description: Option<String>,
    pub homepage: Option<String>,
    pub repository: Option<String>,
    pub license: Option<String>,
    pub license_file: Option<String>,
    pub rust_version: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CargoTarget {
    pub name: String,
    pub crate_types: Vec<String>,
    pub kind: Vec<String>,
    pub src_path: PathBuf,
    pub edition: String,
    doc: bool,
    doctest: bool,
    test: bool,
    #[serde(rename = "required-features", skip_serializing_if = "Option::is_none")]
    required_features: Option<Vec<String>>,
}

impl CargoTarget {
    pub fn is_proc_macro(&self) -> bool {
        self.kind.iter().any(|kind| kind == "proc-macro")
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CargoProfile {
    pub opt_level: String,
    pub debug_assertions: bool,
    pub overflow_checks: bool,
}

#[derive(Deserialize)]
#[serde(tag = "reason", rename_all = "kebab-case")]
pub enum CargoMessage {
    CompilerArtifact(CompilerArtifact),
    BuildScriptExecuted(BuildScript),
    CompilerMessage {
        message: Diagnostic,
    },
    #[serde(other)]
    Other,
}

#[derive(Deserialize)]
pub struct Diagnostic {
    pub level: String,
    pub rendered: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CompilerArtifact {
    pub package_id: String,
    pub target: CargoTarget,
    pub profile: CargoProfile,
    pub features: Vec<String>,
    pub filenames: Vec<PathBuf>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct BuildScript {
    pub package_id: String,
    pub cfgs: Vec<String>,
    pub env: Vec<(String, String)>,
    pub out_dir: PathBuf,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct BuildOutputs {
    pub target_dir: PathBuf,
    pub scripts: Vec<BuildScript>,
    #[serde(skip)]
    pub proc_macros: Vec<CompilerArtifact>,
}

pub struct CargoOutput {
    pub args: Vec<String>,
    pub env: BTreeMap<String, Option<String>>,
    pub outputs: BuildOutputs,
}
