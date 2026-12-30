use cc::Build;
use embedded_graphics::image::GetPixel;
use embedded_graphics::mono_font::iso_8859_5::FONT_9X18;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::{OriginDimensions, Point};
use kernel_abi::layout::boot_virtual_layout;
use std::io;
use std::env::{var, var_os};
use leeward_build_support::find_tool_in_augmented_path;
use std::error::Error;
use std::fs::write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};

#[path = "src/arch/tls_constants.rs"]
mod tls_constants;

struct KernelTarget {
    arch: String,
    fixed_image: bool,
    flags: Vec<String>,
}

fn compile_mimalloc(
    manifest_dir: &Path,
    target: &KernelTarget,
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
        out_dir.join("leeward_tls.h"),
        format!(
            concat!(
                "#define LEEWARD_PERCPU_MIMALLOC_HEAP_OFFSET {}\n",
                "#define LEEWARD_PERCPU_TLS_ARRAY_POINTER_OFFSET {}\n",
                "#define LEEWARD_MIMALLOC_TLS_SLOT {}\n",
                "#define LEEWARD_KERNEL_TLS_SLOT_COUNT {}\n",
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

    let mut build = Build::new();
    let clang_target_flag = format!("--target={}-pc-windows-msvc", target.arch);

    build
        .compiler("clang")
        .include(&shim_include_dir)
        .include(manifest_dir.join("c/arch").join(&target.arch))
        .include(out_dir)
        .include(&include_dir)
        .include(&src_dir)
        .file(manifest_dir.join("c").join("mimalloc_static.c"))
        .file(manifest_dir.join("c").join("mimalloc_leeward_platform.c"))
        .file(manifest_dir.join("c").join("leeward_libc.c"))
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
        .define("MI_LEEWARD_HIGH_HALF", "1")
        .define("NDEBUG", "1")
        .define("MI_USE_BUILTIN_THREAD_POINTER", "0");

    for flag in &target.flags {
        build.flag(flag);
    }

    let objects = build.compile_intermediates();
    let lib_out = out_dir.join("leeward_mimalloc.lib");
    archive_msvc_static_library(&objects, &lib_out)?;

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=leeward_mimalloc");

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

    Err(format!("failed to archive leeward_mimalloc: {}", errors.join("; ")).into())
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
    println!("cargo:rerun-if-env-changed=LEEWARD_BENCH_SUITES");
    println!("cargo:rerun-if-env-changed=LEEWARD_BENCH_TAGS");
    println!("cargo:rerun-if-env-changed=LEEWARD_BENCH_AUTORUN");
    println!("cargo:rerun-if-env-changed=LEEWARD_CORRECTNESS_SUITES");
    println!("cargo:rerun-if-env-changed=LEEWARD_CORRECTNESS_TAGS");
    let manifest_dir = PathBuf::from(var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(var("OUT_DIR").unwrap());
    let font = FONT_9X18;
    let width = font.character_size.width;
    let height = font.character_size.height;
    let columns = font.image.size().width / width;
    let mut rows = [[0u16; FONT_9X18.character_size.height as usize]; 95];
    for (glyph, byte) in rows.iter_mut().zip(b' '..=b'~') {
        let index = font.glyph_mapping.index(char::from(byte)) as u32;
        let left = (index % columns) * width;
        let top = (index / columns) * height;
        for (y, row) in glyph.iter_mut().enumerate() {
            for x in 0..width {
                let point = Point::new((left + x) as i32, top as i32 + y as i32);
                if font.image.pixel(point) == Some(BinaryColor::On) {
                    *row |= 1 << x;
                }
            }
        }
    }
    write(out_dir.join("console_rows.rs"), format!("{rows:?}")).expect("Cannot write console glyphs");
    let target_arch = var("CARGO_CFG_TARGET_ARCH").unwrap();
    let target_os = var("CARGO_CFG_TARGET_OS").unwrap();

    let mut flags = Vec::new();
    let (entry, fixed_image) = match target_arch.as_str() {
        "x86_64" => {
            flags.push("-mno-red-zone".to_string());
            for feature in var("CARGO_CFG_TARGET_FEATURE").unwrap().split(',') {
                let option = match feature {
                    "bmi1" => "bmi",
                    "cmpxchg16b" => "cx16",
                    "lahfsahf" => "sahf",
                    "sse3" | "ssse3" | "sse4.1" | "sse4.2" | "popcnt" | "avx" | "avx2"
                    | "bmi2" | "f16c" | "fma" | "lzcnt" | "movbe" | "xsave"
                    | "avx512f" | "avx512bw" | "avx512cd" | "avx512dq" | "avx512vl" => feature,
                    _ => continue,
                };
                flags.push(format!("-m{option}"));
            }
            ("kernel_simd_main", true)
        }
        "aarch64" => ("kernel_pe_entry", false),
        _ => panic!("unsupported kernel target architecture: {target_arch}"),
    };
    let target = KernelTarget { arch: target_arch, fixed_image, flags };
    println!("cargo:rustc-env=LEEWARD_KERNEL_ENTRY={entry}");
    emit_kernel_pe_link_args(&target_os, &target);
    compile_mimalloc(&manifest_dir, &target, &out_dir)
        .expect("Failed to compile mimalloc");

    println!("cargo:rerun-if-changed=build.rs");
}

fn tool_command(name: &str) -> Command {
    find_tool_in_augmented_path(name)
        .map(Command::new)
        .unwrap_or_else(|| Command::new(name))
}

fn emit_kernel_pe_link_args(target_os: &str, target: &KernelTarget) {
    if target_os != "windows" {
        return;
    }

    let layout = boot_virtual_layout(&target.arch).unwrap_or_else(|| {
        panic!("no kernel image layout for target architecture `{}`", target.arch)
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
    if target.fixed_image {
        println!("cargo:rustc-link-arg-bin=kernel=/FIXED");
    }
    println!("cargo:rustc-link-arg-bin=kernel={image_base}");
}
