use crate::symbols::{SymbolModule, sha256};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::read_dir;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct KernelArtifact {
    pub pe: PathBuf,
    pub debug_info: Option<PathBuf>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct KernelSdkArtifact {
    pub definition_file: PathBuf,
    pub import_library: PathBuf,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DriverPackageArtifact {
    pub name: String,
    pub configuration: PathBuf,
    pub binary: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug_info: Option<PathBuf>,
    pub source: DriverProvenance,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum DriverProvenance {
    LocalCargo {
        manifest: PathBuf,
    },
    LocalFiles,
    GitCargo {
        repository: String,
        revision: String,
        manifest: PathBuf,
    },
}

#[derive(Debug)]
pub struct LoaderArtifact {
    pub executable: PathBuf,
}

#[derive(Debug)]
pub struct BootArtifact {
    pub image: PathBuf,
    pub manifest: PathBuf,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ArtifactManifest {
    pub schema: u32,
    pub platform: String,
    pub profile: String,
    pub kernel: PublishedKernel,
    pub sdk: KernelSdkArtifact,
    #[serde(alias = "stub")]
    pub loader: PathBuf,
    pub boot_image: PathBuf,
    pub boot_packages: Vec<DriverPackageArtifact>,
    pub debug_search_paths: Vec<PathBuf>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PublishedKernel {
    pub image: PathBuf,
    pub debug: Option<PathBuf>,
}

pub(crate) fn find_pdb(binary: &Path, reported: &[PathBuf], package: Option<&str>) -> Option<PathBuf> {
    let module = match SymbolModule::inspect(binary) {
        Ok(module) => module,
        Err(error) => {
            eprintln!("warning: cannot inspect {} for debug information: {error}", binary.display());
            return None;
        }
    };
    if module.debug_format == "nb10" {
        eprintln!("warning: {} has unsupported NB10 debug information", binary.display());
    }
    let filename = module.pdb_name.as_ref()?;
    let parent = binary.parent()?;
    let mut candidates = BTreeSet::from([parent.join(filename), parent.join("deps").join(filename)]);
    candidates.extend(
        reported
            .iter()
            .filter(|file| file.extension().is_some_and(|ext| ext.eq_ignore_ascii_case("pdb")))
            .cloned(),
    );
    if let Some(package) = package {
        let mut directories = reported.iter().filter(|path| path.is_dir()).cloned().collect::<Vec<_>>();
        if let Ok(entries) = read_dir(parent.join("build").join(package)) {
            directories.extend(entries.flatten().map(|entry| entry.path().join("out")));
        }
        for directory in directories {
            let path = directory.join(filename);
            if !path.is_file() {
                continue;
            }
            let sibling = directory.join(binary.file_name()?);
            if sha256(&sibling).is_ok_and(|hash| hash == module.image_sha256) {
                candidates.insert(path);
            }
        }
    }
    let mut matched: Option<PathBuf> = None;
    for candidate in candidates {
        if !candidate.is_file() || !module.matches_pdb(&candidate) {
            continue;
        }
        if let Some(ref existing) = matched {
            if !matches!((sha256(existing), sha256(&candidate)), (Ok(a), Ok(b)) if a == b) {
                eprintln!("warning: conflicting PDBs for {}", binary.display());
                return None;
            }
        } else {
            matched = Some(candidate);
        }
    }
    if matched.is_none() {
        eprintln!("warning: no {filename} with matching GUID and age for {}", binary.display());
    }
    matched
}
