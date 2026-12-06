use cc::Build;
use kernel_abi::layout::boot_virtual_layout;
use std::io;
use std::env::{var, var_os};
use rustos_build_support::find_tool_in_augmented_path;
use std::error::Error;
use std::fs::write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

#[path = "src/arch/tls_constants.rs"]
mod tls_constants;

struct MimallocTarget {
    clang_target: String,
    flags: &'static [&'static str],
}

fn mimalloc_target(arch: &str) -> Result<MimallocTarget, Box<dyn Error>> {
    let flags: &'static [&'static str] = match arch {
        "x86_64" => &["-mno-red-zone"],
        "aarch64" => &[],
        _ => return Err(format!("unsupported mimalloc target architecture: {arch}").into()),
    };
    Ok(MimallocTarget {
        clang_target: format!("{arch}-pc-windows-msvc"),
        flags,
    })
}

fn compile_mimalloc(
    manifest_dir: &Path,
    arch: &str,
    out_dir: &Path,
) -> Result<(), Box<dyn Error>> {
    let workspace_dir = manifest_dir
        .parent()
        .ok_or("kernel manifest directory has no parent")?;
    let mimalloc_dir = workspace_dir.join("third_party").join("mimalloc-v2");
    let shim_include_dir = manifest_dir.join("c").join("include");
    let include_dir = mimalloc_dir.join("include");
    let src_dir = mimalloc_dir.join("src");

    println!("cargo:rerun-if-changed=src/arch/tls_constants.rs");
    write(
        out_dir.join("rustos_tls.h"),
        format!(
            concat!(
                "#define RUSTOS_PERCPU_MIMALLOC_HEAP_OFFSET {}\n",
                "#define RUSTOS_PERCPU_TLS_ARRAY_POINTER_OFFSET {}\n",
                "#define RUSTOS_MIMALLOC_TLS_SLOT {}\n",
                "#define RUSTOS_KERNEL_TLS_SLOT_COUNT {}\n",
            ),
            tls_constants::PERCPU_MIMALLOC_HEAP_OFFSET,
            tls_constants::PERCPU_TLS_ARRAY_POINTER_OFFSET,
            tls_constants::MIMALLOC_TLS_SLOT,
            tls_constants::KERNEL_TLS_SLOT_COUNT,
        ),
    )?;

    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir.join("c").display()
    );
    println!("cargo:rerun-if-changed={}", include_dir.display());
    println!("cargo:rerun-if-changed={}", src_dir.display());

    let mimalloc_target = mimalloc_target(arch)?;

    let mut build = Build::new();
    let clang_target_flag = format!("--target={}", mimalloc_target.clang_target);

    build
        .compiler("clang")
        .include(&shim_include_dir)
        .include(out_dir)
        .include(&include_dir)
        .include(&src_dir)
        .file(manifest_dir.join("c").join("mimalloc_static.c"))
        .file(manifest_dir.join("c").join("mimalloc_rustos_platform.c"))
        .file(manifest_dir.join("c").join("rustos_libc.c"))
        .flag(&clang_target_flag)
        .flag("-flto=full")
        .flag("-U_WIN32")
        .flag("-U_WIN64")
        .flag("-U_MSC_VER")
        .flag("-U_MSC_FULL_VER")
        .flag("-U_MSC_BUILD")
        .flag("-std=c11")
        .flag("-ffreestanding")
        .flag("-fno-stack-protector")
        .flag("-Wno-unused-parameter")
        .flag("-Wno-unused-function")
        .flag("-Wno-unused-macros")
        .flag("-Wno-missing-braces")
        .define("MI_DEBUG", "0")
        .define("MI_SECURE", "0")
        .define("MI_STAT", "0")
        .define("MI_NO_GETENV", "1")
        .define("MI_RUSTOS_HIGH_HALF", "1")
        .define("NDEBUG", "1")
        .define("MI_USE_BUILTIN_THREAD_POINTER", "0");

    for flag in mimalloc_target.flags {
        build.flag(flag);
    }

    let objects = build.compile_intermediates();
    let lib_out = out_dir.join("rustos_mimalloc.lib");
    archive_msvc_static_library(&objects, &lib_out)?;

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=rustos_mimalloc");

    Ok(())
}

fn archive_msvc_static_library(
    objects: &[PathBuf],
    lib_out: &Path,
) -> Result<(), Box<dyn Error>> {
    let attempts = [MsvcLibTool::LlvmLib, MsvcLibTool::LldLink];
    let mut errors = Vec::new();

    for tool in attempts {
        match tool.archive(objects, lib_out) {
            Ok(status) if status.success() => return Ok(()),
            Ok(status) => errors.push(format!("{} exited with {status}", tool.name())),
            Err(err) => errors.push(format!("{} failed to start: {err}", tool.name())),
        }
    }

    Err(format!("failed to archive rustos_mimalloc: {}", errors.join("; ")).into())
}

#[derive(Clone, Copy)]
enum MsvcLibTool {
    LlvmLib,
    LldLink,
}

impl MsvcLibTool {
    fn name(self) -> &'static str {
        match self {
            Self::LlvmLib => "llvm-lib",
            Self::LldLink => "lld-link",
        }
    }

    fn archive(
        self,
        objects: &[PathBuf],
        lib_out: &Path,
    ) -> Result<ExitStatus, io::Error> {
        let mut command = tool_command(self.name());

        match self {
            Self::LlvmLib => {
                command.arg("/NOLOGO");
            }
            Self::LldLink => {
                command.arg("/lib").arg("/NOLOGO");
            }
        }

        command.arg(format!("/OUT:{}", lib_out.display()));
        command.args(objects);
        command.status()
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=RUSTOS_BENCH_SUITES");
    println!("cargo:rerun-if-env-changed=RUSTOS_BENCH_TAGS");
    println!("cargo:rerun-if-env-changed=RUSTOS_BENCH_AUTORUN");
    println!("cargo:rerun-if-env-changed=RUSTOS_CORRECTNESS_SUITES");
    println!("cargo:rerun-if-env-changed=RUSTOS_CORRECTNESS_TAGS");
    let manifest_dir = PathBuf::from(var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(var("OUT_DIR").unwrap());
    let target_arch = var("CARGO_CFG_TARGET_ARCH").unwrap();
    let target_os = var("CARGO_CFG_TARGET_OS").unwrap();

    emit_kernel_pe_link_args(&target_os, &target_arch);
    compile_mimalloc(&manifest_dir, &target_arch, &out_dir)
        .expect("Failed to compile mimalloc");

    println!("cargo:rerun-if-changed=build.rs");
}

fn tool_command(name: &str) -> Command {
    find_tool_in_augmented_path(name)
        .map(Command::new)
        .unwrap_or_else(|| Command::new(name))
}

fn emit_kernel_pe_link_args(target_os: &str, target_arch: &str) {
    if target_os != "windows" {
        return;
    }

    let layout = boot_virtual_layout(target_arch).unwrap_or_else(|| {
        panic!("no kernel image layout for target architecture `{target_arch}`")
    });
    let image_base = format!("/BASE:{:#X}", layout.kernel_image_base);
    for arg in [
        "/NOLOGO",
        "/NODEFAULTLIB",
        "/SUBSYSTEM:NATIVE",
        "/ENTRY:kernel_pe_entry",
        "/EXPORT:kernel_pe_entry",
    ] {
        println!("cargo:rustc-link-arg-bin=kernel={arg}");
    }
    if target_arch == "x86_64" {
        println!("cargo:rustc-link-arg-bin=kernel=/FIXED");
    }
    println!("cargo:rustc-link-arg-bin=kernel={image_base}");
}
