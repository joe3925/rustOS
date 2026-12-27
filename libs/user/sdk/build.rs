#[path = "abi/header.rs"]
mod abi_header;
#[path = "build/types.rs"]
mod types;

use std::env;
#[cfg(windows)]
use std::fmt::Write;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(windows)]
use uuid::Uuid;

fn run(command: &mut Command) {
    let status = command
        .status()
        .unwrap_or_else(|e| panic!("Cannot run {command:?}: {e}"));
    assert!(status.success(), "{command:?} failed with {status}");
}

fn copy_tree(source: &Path, target: &Path) {
    fs::create_dir_all(target).unwrap();
    for entry in fs::read_dir(source).unwrap_or_else(|e| panic!("{}: {e}", source.display())) {
        let entry = entry.unwrap();
        let path = entry.path();
        let dest = target.join(entry.file_name());
        if path.is_dir() {
            copy_tree(&path, &dest);
        } else if matches!(
            path.extension().and_then(|s| s.to_str()),
            Some("ini" | "pc" | "cmake" | "props")
        ) {
            let text = fs::read_to_string(&path)
                .unwrap()
                .replace("@MAJOR@", env!("CARGO_PKG_VERSION_MAJOR"))
                .replace("@VERSION@", env!("CARGO_PKG_VERSION"));
            fs::write(dest, text).unwrap();
        } else {
            fs::copy(&path, dest).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        }
    }
}

#[cfg(windows)]
fn wix_payload(xml: &mut String, root: &Path, folder: &Path, family: Uuid) {
    let mut entries = fs::read_dir(folder)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect::<Vec<_>>();
    entries.sort();
    if folder != root {
        let relative = folder.strip_prefix(root).unwrap().to_str().unwrap();
        let guid = Uuid::new_v5(&family, relative.as_bytes());
        let id = guid.simple();
        let name = folder
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .replace('&', "&amp;");
        writeln!(xml, r#"<Directory Id="D{id}" Name="{name}">"#).unwrap();
        writeln!(
            xml,
            r#"<Component Id="C{id}" Guid="{guid}" Feature="Core">"#
        )
        .unwrap();
        writeln!(xml, r#"<RegistryValue Root="HKCU" Key="$(var.Key)\Components" Name="D{id}" Value="1" Type="integer" KeyPath="yes"/>"#).unwrap();
        writeln!(xml, r#"<RemoveFolder Id="R{id}" On="uninstall"/>"#).unwrap();
        for path in entries.iter().filter(|path| path.is_file()) {
            let file = path
                .strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .replace('&', "&amp;");
            writeln!(xml, r#"<File Source="$(env.SDK_STAGE)\{file}"/>"#).unwrap();
        }
        xml.push_str("</Component>\n");
    }
    for path in entries.iter().filter(|path| path.is_dir()) {
        wix_payload(xml, root, path, family);
    }
    if folder != root {
        xml.push_str("</Directory>\n");
    }
}

fn main() {
    let host = env::var("HOST").unwrap();
    assert!(
        matches!(
            host.as_str(),
            "x86_64-pc-windows-msvc" | "aarch64-apple-darwin"
        ),
        "Build the installer on Windows x64 or macOS Apple Silicon"
    );
    let windows = host == "x86_64-pc-windows-msvc";
    let version = env!("CARGO_PKG_VERSION");
    let major = env!("CARGO_PKG_VERSION_MAJOR");
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let profile = output
        .ancestors()
        .find(|dir| dir.ends_with("build"))
        .unwrap()
        .parent()
        .unwrap();
    let root = profile.join("kernelname-sdk");
    let suffix = if windows {
        "windows-x64.msi"
    } else {
        "macos-arm64.pkg"
    };
    let installer = profile.join(format!("KernelNameSDK-{version}-{suffix}"));
    for src in [
        "build.rs",
        "build",
        "integration",
        "licenses",
        "user_main.in",
        "user_library.in",
        "startup.c",
        "Cargo.toml",
        "abi/Cargo.toml",
        "abi/src",
        "abi/header.rs",
        "../user_types/src",
        "../user_sys/src",
        "../user_api/src",
        "../user_types/Cargo.toml",
        "../user_sys/Cargo.toml",
        "../user_api/Cargo.toml",
        "../Cargo.toml",
        "../../../LICENSE",
        "../../../NOTICE",
        "windows",
        "visualstudio",
        "macos",
    ] {
        println!("cargo:rerun-if-changed={src}");
    }
    println!("cargo:rerun-if-env-changed=KERNELNAME_LLVM_BIN");
    let mut search: Vec<PathBuf> = env::var_os("KERNELNAME_LLVM_BIN")
        .map(PathBuf::from)
        .into_iter()
        .collect();
    if !windows {
        search.push("/opt/homebrew/opt/llvm/bin".into());
    }
    search.extend(env::split_paths(&env::var_os("PATH").unwrap()));
    let llvm = search.into_iter()
        .find(|dir| dir.join(if windows { "clang.exe" } else { "clang" }).is_file()
            && dir.join(if windows { "llvm-ar.exe" } else { "llvm-ar" }).is_file()
            && (!windows || (dir.join("lld-link.exe").is_file() && dir.join("llvm-lib.exe").is_file())))
        .expect("Install LLVM with clang, llvm-ar, lld-link and the Windows llvm-lib tool or set KERNELNAME_LLVM_BIN to its bin directory");
    let clang = llvm.join(if windows { "clang.exe" } else { "clang" });
    let resources = Command::new(&clang)
        .arg("-print-resource-dir")
        .output()
        .unwrap();
    assert!(
        resources.status.success(),
        "Cannot locate Clang resource headers"
    );
    let resources =
        PathBuf::from(String::from_utf8(resources.stdout).unwrap().trim()).join("include");
    let includes = root.join("Include").join(major);
    let tools = root.join("bin").join(major);
    let support = root.join("build").join(major);
    let libs = root.join("Lib").join(major).join("um");
    if root.exists() {
        let path = root.canonicalize().unwrap();
        assert_eq!(path, profile.canonicalize().unwrap().join("kernelname-sdk"));
        assert!(
            profile.join(".kernelname-staging").is_file(),
            "Unrecognized SDK staging directory"
        );
        fs::remove_dir_all(&path).unwrap();
    }
    fs::create_dir_all(&root).unwrap();
    fs::write(profile.join(".kernelname-staging"), version).unwrap();
    for dir in [
        includes.join("shared"),
        includes.join("um"),
        tools.clone(),
        support.clone(),
    ] {
        fs::create_dir_all(dir).unwrap();
    }
    types::generate(
        Path::new("../user_types/src"),
        &includes.join("shared/user_types.h"),
    );
    abi_header::generate(Path::new("abi"), &includes.join("um/user_api.h"));
    copy_tree(&resources, &includes.join("clang"));
    copy_tree(Path::new("integration"), &support);
    copy_tree(Path::new("licenses"), &support.join("licenses"));
    for name in ["LICENSE", "NOTICE"] {
        fs::copy(
            Path::new("../../..").join(name),
            support.join("licenses").join(name),
        )
        .unwrap();
    }
    if windows {
        let visualstudio = support.join("visualstudio");
        for name in ["Application Type", "rules"] {
            copy_tree(
                &Path::new("visualstudio").join(name),
                &visualstudio.join(name),
            );
        }
        fs::copy(
            "visualstudio/KernelName.Platform.props",
            visualstudio.join("KernelName.Platform.props"),
        )
        .unwrap();
        let platforms = visualstudio.join("Application Type/KernelName/1.0/Platforms");
        for arch in ["x64", "ARM64"] {
            copy_tree(Path::new("visualstudio/platform"), &platforms.join(arch));
        }
        let templates = visualstudio.join("templates");
        let project = include_str!("visualstudio/templates/Project.vcxproj");
        let template = include_str!("visualstudio/templates/Project.vstemplate");
        let library =
            include_str!("user_library.in").replace("@LIBRARY_NAME@", "$safeprojectname$");
        for (id, language, extension, kind) in [
            ("C", "C", "c", "Application"),
            ("Cpp", "C++", "cpp", "Application"),
            ("CDynamicLibrary", "C", "c", "DynamicLibrary"),
            ("CppDynamicLibrary", "C++", "cpp", "DynamicLibrary"),
            ("CStaticLibrary", "C", "c", "StaticLibrary"),
            ("CppStaticLibrary", "C++", "cpp", "StaticLibrary"),
            ("Utility", "", "", "Utility"),
        ] {
            let folder = templates.join(id);
            fs::create_dir_all(&folder).unwrap();
            let (title, tag, description) = match kind {
                "Application" => (
                    format!("{language} Application"),
                    "console",
                    "Build a freestanding executable for KernelName on x64 or ARM64.",
                ),
                "DynamicLibrary" => (
                    format!("{language} Dynamic Library"),
                    "library",
                    "Build a KernelName DLL and its import library for x64 or ARM64.",
                ),
                "StaticLibrary" => (
                    format!("{language} Static Library"),
                    "library",
                    "Build a static library for KernelName on x64 or ARM64.",
                ),
                _ => (
                    String::from("Utility"),
                    "utility",
                    "Run custom build commands and build referenced projects.",
                ),
            };
            let mut sources = String::new();
            let mut item = String::new();
            if kind != "Utility" {
                let name = if kind == "Application" {
                    "main"
                } else {
                    "library"
                };
                let file = format!("{name}.{extension}");
                let contents = if kind == "Application" {
                    include_str!("user_main.in")
                } else {
                    &library
                };
                fs::write(folder.join(&file), contents).unwrap();
                sources = format!(r#"<ItemGroup><ClCompile Include="{file}" /></ItemGroup>"#);
                item = format!(r#"<ProjectItem ReplaceParameters="true">{file}</ProjectItem>"#);
            }
            fs::write(
                folder.join("Project.vcxproj"),
                project
                    .replace("@TYPE@", kind)
                    .replace("@SOURCES@", &sources),
            )
            .unwrap();
            fs::write(
                folder.join("Project.vstemplate"),
                template
                    .replace("@TITLE@", &title)
                    .replace("@DESCRIPTION@", description)
                    .replace("@ID@", id)
                    .replace("@TYPE@", kind)
                    .replace("@TAG@", tag)
                    .replace("@PROJECT_ITEM@", &item),
            )
            .unwrap();
        }
        let dest = tools.join("llvm");
        fs::create_dir_all(&dest).unwrap();
        for name in ["clang.exe", "llvm-ar.exe", "llvm-lib.exe", "lld-link.exe"] {
            let path = llvm.join(name);
            println!("cargo:rerun-if-changed={}", path.display());
            fs::copy(&path, dest.join(name)).unwrap();
        }
    }
    let driver = tools.join(if windows {
        "kernelname-cc.exe"
    } else {
        "kernelname-cc"
    });
    let mut rustc = Command::new(env::var_os("RUSTC").unwrap());
    rustc.env("KERNELNAME_SDK_VERSION", version);
    rustc.args([
        "--edition=2024",
        "-O",
        "-C",
        "strip=symbols",
        "-C",
        "panic=abort",
    ]);
    if windows {
        rustc.args(["-C", "target-feature=+crt-static"]);
    }
    run(rustc.arg("build/driver.rs").arg("-o").arg(&driver));
    for name in ["kernelname-c++", "kernelname-ar"] {
        fs::copy(
            &driver,
            tools.join(name).with_extension(env::consts::EXE_EXTENSION),
        )
        .unwrap();
    }
    let cargo_out = output.join("target-api");
    for (arch, rust) in [
        ("x64", "x86_64-unknown-uefi"),
        ("arm64", "aarch64-unknown-uefi"),
    ] {
        let dest = libs.join(arch);
        fs::create_dir_all(&dest).unwrap();
        let mut cargo = Command::new(env::var_os("CARGO").unwrap());
        cargo
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env("RUSTFLAGS", "--cfg rustos")
            .args([
                "build",
                "--release",
                "--manifest-path",
                "abi/Cargo.toml",
                "--target",
                rust,
            ])
            .arg("--target-dir")
            .arg(&cargo_out);
        let libdir = Command::new(env::var_os("RUSTC").unwrap())
            .args(["--print", "target-libdir", "--target", rust])
            .output()
            .unwrap();
        if !Path::new(String::from_utf8(libdir.stdout).unwrap().trim()).is_dir() {
            cargo.arg("-Zbuild-std=core,compiler_builtins");
        }
        run(&mut cargo);
        fs::copy(
            cargo_out.join(rust).join("release/libkernelname_api.a"),
            dest.join("user_api.lib"),
        )
        .unwrap();
        run(Command::new(&driver)
            .env("KERNELNAME_LLVM_BIN", &llvm)
            .args([
                "--arch",
                arch,
                "-std=c11",
                "-O2",
                "-Werror",
                "-c",
                "startup.c",
                "-o",
            ])
            .arg(dest.join("user_start.obj")));
    }
    fs::write(support.join("sdk.json"),format!(
        r#"{{"name":"KernelName API SDK","version":"{version}","host":"{host}","targets":["x64","arm64"],"startupVersion":{}}}"#,
        user_types::startup::PROCESS_STARTUP_VERSION)).unwrap();
    #[cfg(windows)]
    {
        let inputs = output.join("msi");
        let templates = inputs.join("templates");
        fs::create_dir_all(&templates).unwrap();
        let product = Uuid::new_v5(
            &Uuid::NAMESPACE_DNS,
            format!("kernelname.sdk.windows.x64.{version}").as_bytes(),
        );
        let family = Uuid::new_v5(
            &Uuid::NAMESPACE_DNS,
            format!("kernelname.sdk.windows.x64.major.{major}").as_bytes(),
        );
        let mut xml = String::from("<Include xmlns=\"http://wixtoolset.org/schemas/v4/wxs\">\n");
        fs::write(
            support.join("KernelName.props"),
            include_str!("windows/KernelName.props.in").replace("@MAJOR@", major),
        )
        .unwrap();
        wix_payload(&mut xml, &root, &root, family);
        xml.push_str("</Include>\n");
        fs::write(inputs.join("payload.wxi"), xml).unwrap();
        let license = fs::read_to_string("../../../LICENSE")
            .unwrap()
            .replace('\\', "\\\\")
            .replace('{', "\\{")
            .replace('}', "\\}")
            .replace('\n', "\\par\n");
        fs::write(
            inputs.join("license.rtf"),
            format!(r"{{\rtf1\ansi {license}}}"),
        )
        .unwrap();
        run(Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-File",
                "windows/package.ps1",
            ])
            .env("SDK_STAGE", &root)
            .env("SDK_MAJOR", major)
            .env("SDK_TEMPLATES", &templates)
            .env("SDK_ARCHIVE", installer.with_extension("zip")));
        let mut ids = fs::read_dir(support.join("visualstudio/templates"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        ids.sort();
        for year in [2022, 2026] {
            let mut xml =
                String::from("<Include xmlns=\"http://wixtoolset.org/schemas/v4/wxs\">\n");
            for id in &ids {
                let guid = Uuid::new_v5(
                    &Uuid::NAMESPACE_DNS,
                    format!("kernelname.sdk.vs.{year}.template.{id}").as_bytes(),
                );
                writeln!(xml, r#"<Component Id="Template{year}{id}" Guid="{guid}" Feature="VS{year}">
  <RegistryValue Root="HKCU" Key="Software\KernelName\VisualStudio\{year}\Templates" Name="{id}" Value="1" Type="integer" KeyPath="yes" />
  <File Id="Zip{year}{id}" Source="$(env.SDK_TEMPLATES)\KernelName-{id}.zip" />
</Component>"#).unwrap();
            }
            xml.push_str("</Include>\n");
            fs::write(inputs.join(format!("templates-{year}.wxi")), xml).unwrap();
        }
        run(Command::new("dotnet")
            .args([
                "build",
                "windows/KernelName.wixproj",
                "-c",
                "Release",
                "--nologo",
                "-o",
            ])
            .arg(&inputs)
            .arg(format!(
                "-p:BaseIntermediateOutputPath={}\\",
                inputs.join("obj").display()
            ))
            .env("SDK_STAGE", &root)
            .env("SDK_INPUTS", &inputs)
            .env("SDK_TEMPLATES", &templates)
            .env("SDK_PRODUCT", product.to_string())
            .env("SDK_UPGRADE", family.to_string())
            .env(
                "SDK_CATALOG_GUID",
                Uuid::new_v5(&family, b"catalog").to_string(),
            )
            .env("SDK_MAJOR", major)
            .env("SDK_VERSION", version)
            .env("SDK_MSI_VERSION", version.split(['-', '+']).next().unwrap())
            .env("SDK_VARIABLE", format!("KERNELNAME_SDK_{major}")));
        fs::copy(inputs.join("KernelName.msi"), &installer).unwrap();
    }
    #[cfg(target_os = "macos")]
    {
        run(Command::new("/bin/bash")
            .arg("macos/package.sh")
            .arg(&root)
            .arg(version)
            .arg(&installer));
    }
    println!(
        "cargo:rustc-env=KERNELNAME_INSTALLER={}",
        installer.display()
    );
    println!("cargo:rustc-env=KERNELNAME_SDK_ROOT={}", root.display());
}
