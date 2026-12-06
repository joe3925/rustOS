use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::env::{join_paths, split_paths, var_os};
use std::env::consts::EXE_SUFFIX;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

pub struct CompilerInfo {
    pub version: String,
    pub host: String,
    pub sysroot: PathBuf,
}

impl CompilerInfo {
    pub fn read() -> Result<&'static Self, String> {
        static COMPILER: OnceLock<Result<CompilerInfo, String>> = OnceLock::new();
        COMPILER.get_or_init(|| {
            let rustc = var_os("RUSTC").unwrap_or_else(|| "rustc".into());
            let version = Command::new(&rustc).arg("-vV").output()
                .map_err(|error| format!("Cannot run rustc -vV: {error}"))?;
            if !version.status.success() {
                return Err("rustc -vV failed".into());
            }
            let version = String::from_utf8(version.stdout).map_err(|error| error.to_string())?;
            let host = version.lines().find_map(|line| line.strip_prefix("host: "))
                .ok_or("Compiler did not report its host")?.to_owned();
            let sysroot = Command::new(&rustc).args(["--print", "sysroot"]).output()
                .map_err(|error| format!("Cannot read compiler sysroot: {error}"))?;
            if !sysroot.status.success() {
                return Err("rustc --print sysroot failed".into());
            }
            let sysroot = String::from_utf8(sysroot.stdout).map_err(|error| error.to_string())?;
            Ok(Self { version, host, sysroot: PathBuf::from(sysroot.trim()) })
        }).as_ref().map_err(Clone::clone)
    }

    pub fn tool_directories(&self) -> [PathBuf; 2] {
        let bin = self.sysroot.join("lib/rustlib").join(&self.host).join("bin");
        [bin.join("gcc-ld"), bin]
    }

    pub fn tool(&self, name: &str) -> Option<PathBuf> {
        self.tool_directories().into_iter().flat_map(|directory| {
            [directory.join(name), directory.join(format!("{name}{}", EXE_SUFFIX))]
        }).find(|path| path.is_file())
    }
}

pub fn path_with_rust_linkers() -> Option<OsString> {
    let compiler = CompilerInfo::read().ok()?;
    join_paths(compiler.tool_directories().into_iter().filter(|path| path.is_dir())
        .chain(split_paths(&var_os("PATH").unwrap_or_default()))).ok()
}

pub fn find_tool_in_augmented_path(name: &str) -> Option<PathBuf> {
    split_paths(&var_os("PATH").unwrap_or_default()).flat_map(|directory| {
        [directory.join(name), directory.join(format!("{name}{}", EXE_SUFFIX))]
    }).find(|path| path.is_file()).or_else(|| CompilerInfo::read().ok()?.tool(name))
}

#[derive(Deserialize, Serialize)]
pub struct BootPackageManifest {
    pub schema: u32,
    pub packages: Vec<BootPackageEntry>,
}

#[derive(Deserialize, Serialize)]
pub struct BootPackageEntry {
    pub name: String,
    pub configuration: PathBuf,
    pub binary: PathBuf,
}

impl BootPackageManifest {
    pub fn validate(&self) -> Result<(), String> {
        if self.schema != 1 {
            return Err(format!("Unsupported boot package schema {}; expected 1", self.schema));
        }
        let mut names = BTreeSet::new();
        for package in &self.packages {
            if package.name.is_empty()
                || !package.name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                || !names.insert(package.name.to_ascii_lowercase()) {
                return Err(format!("Invalid or duplicate boot package name: {}", package.name));
            }
        }
        Ok(())
    }
}
