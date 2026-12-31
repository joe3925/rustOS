use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write;
use std::iter::repeat_n;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, id};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Target {
    arch: &'static str,
    triple: &'static str,
    emulation: &'static str,
    llvm: &'static str,
}

const X64: Target = Target {
    arch: "x64",
    triple: "x86_64-unknown-leeward",
    emulation: "i386pep",
    llvm: "x86_64-pc-windows-msvc",
};

const ARM64: Target = Target {
    arch: "arm64",
    triple: "aarch64-unknown-leeward",
    emulation: "arm64pe",
    llvm: "aarch64-pc-windows-msvc",
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Runtime {
    Api,
    Std,
}

fn target(value: &str) -> Result<Target, String> {
    match value {
        "x64" | "x86_64" | "x86_64-unknown-leeward" => Ok(X64),
        "arm64" | "aarch64" | "aarch64-unknown-leeward" => Ok(ARM64),
        _ => Err(format!(
            "Unsupported Leeward target {value:?}. Use --arch x64 or --arch arm64."
        )),
    }
}

#[derive(Default)]
struct Invocation {
    target: Option<Target>,
    runtime: Option<Runtime>,
    args: Vec<OsString>,
    compile_only: bool,
    shared: bool,
    omit_startup: bool,
    omit_api: bool,
    omit_std: bool,
    explicit_std: bool,
    print_target: bool,
    print_version: bool,
    linker_version: bool,
}

struct TemporaryFile(PathBuf);

impl Drop for TemporaryFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

impl Invocation {
    fn collect(
        &mut self,
        args: Vec<OsString>,
        windows: bool,
        depth: usize,
    ) -> Result<bool, String> {
        if depth > 16 {
            return Err("Response files nested too deeply".into());
        }
        let mut changed = false;
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            let flag = arg.to_string_lossy();
            if flag == "--" {
                self.args.push(arg);
                self.args.extend(args);
                break;
            }
            if let Some(file) = flag.strip_prefix('@') {
                let bytes = fs::read(file).map_err(|error| format!("{file}: {error}"))?;
                let raw = if let Some(bytes) = bytes.strip_prefix(&[0xff, 0xfe]) {
                    let pairs = bytes.as_chunks::<2>();
                    if !pairs.1.is_empty() {
                        return Err(format!("Truncated UTF-16 response file {file}"));
                    }
                    String::from_utf16(
                        &pairs
                            .0
                            .iter()
                            .copied()
                            .map(u16::from_le_bytes)
                            .collect::<Vec<_>>(),
                    )
                    .map_err(|error| format!("{file}: {error}"))?
                } else {
                    String::from_utf8(bytes).map_err(|error| format!("{file}: {error}"))?
                };
                let mut words = Vec::new();
                let mut chars = raw.trim_start_matches('\u{feff}').chars().peekable();
                while let Some(c) = chars.peek() {
                    if c.is_ascii_whitespace() {
                        chars.next();
                        continue;
                    }
                    let mut word = String::new();
                    let mut quote = None;
                    while let Some(c) = chars.next() {
                        if c == '\\' && windows {
                            let mut slashes = 1;
                            while chars.next_if_eq(&'\\').is_some() {
                                slashes += 1;
                            }
                            if chars.peek() == Some(&'"') {
                                word.extend(repeat_n('\\', slashes / 2));
                                if slashes % 2 == 1 {
                                    word.push(chars.next().unwrap());
                                }
                            } else {
                                word.extend(repeat_n('\\', slashes));
                            }
                        } else if c == '\\' {
                            word.push(chars.next().unwrap_or(c));
                        } else if quote == Some(c) {
                            if windows && chars.next_if_eq(&'"').is_some() {
                                word.push('"');
                            } else {
                                quote = None;
                            }
                        } else if quote.is_none() && (c == '"' || (!windows && c == '\'')) {
                            quote = Some(c);
                        } else if quote.is_none() && c.is_ascii_whitespace() {
                            break;
                        } else {
                            word.push(c);
                        }
                    }
                    words.push(OsString::from(word));
                }
                let start = self.args.len();
                if self.collect(words, windows, depth + 1)? {
                    changed = true;
                } else {
                    self.args.truncate(start);
                    self.args.push(arg);
                }
                continue;
            }
            let (key, value) = flag.split_once('=').unwrap_or((&flag, ""));
            if matches!(key, "--arch" | "--target" | "-target" | "--runtime") {
                let next;
                let value = if flag == key {
                    next = args
                        .next()
                        .ok_or_else(|| format!("Missing value for {key}"))?;
                    next.to_str()
                        .ok_or_else(|| format!("Invalid {key} value"))?
                } else {
                    value
                };
                let level = if key == "--runtime" {
                    Some(match value {
                        "api" => Runtime::Api,
                        "std" => Runtime::Std,
                        _ => return Err(format!("Unsupported runtime {value:?}. Use api or std.")),
                    })
                } else {
                    let base = value.strip_suffix("-std").unwrap_or(value);
                    let choice = target(base)?;
                    if (base != value && base != choice.triple)
                        || (key == "--arch" && base == choice.triple)
                    {
                        return Err(format!("Invalid {key} value {value:?}"));
                    }
                    if self.target.replace(choice).is_some_and(|old| old != choice) {
                        return Err("Conflicting Leeward architectures".into());
                    }
                    (base == choice.triple).then_some(if base == value {
                        Runtime::Api
                    } else {
                        Runtime::Std
                    })
                };
                if let Some(runtime) = level
                    && self
                        .runtime
                        .replace(runtime)
                        .is_some_and(|old| old != runtime)
                {
                    return Err("Conflicting Leeward runtimes".into());
                }
                changed = true;
                continue;
            }
            match flag.as_ref() {
                "-dumpmachine" | "-print-target-triple" | "--print-target-triple" => {
                    self.print_target = true
                }
                "-Wl,--version" => self.linker_version = true,
                "--version" => self.print_version = true,
                "-c" | "-S" | "-E" | "-M" | "-MM" | "-fsyntax-only" | "--help" | "-help"
                | "-emit-ast" | "--analyze" | "-fdriver-only" | "-dumpversion" => {
                    self.compile_only = true
                }
                "-shared" => self.shared = true,
                "-nostartfiles" => self.omit_startup = true,
                "-nodefaultlibs" | "-nostdlib" => {
                    self.omit_startup |= flag == "-nostdlib";
                    self.omit_std = true;
                    self.omit_api = true;
                }
                "-m32" | "-mx32" => return Err("Leeward requires a 64-bit target".into()),
                _ if flag.starts_with("-print-") || flag.starts_with("--print-") => {
                    self.compile_only = true
                }
                _ => match Path::new(&arg).file_name().and_then(|file| file.to_str()) {
                    Some("-luser_api" | "user_api.lib") => self.omit_api = true,
                    Some("-luser_std" | "user_std.lib") => {
                        self.omit_std = true;
                        self.explicit_std = true;
                    }
                    Some("-luser_rt" | "user_rt.lib") => self.explicit_std = true,
                    _ => {}
                },
            }
            self.args.push(arg);
        }
        Ok(changed)
    }
}

fn main() -> Result<ExitCode, String> {
    let exe = env::current_exe().expect("Cannot locate the SDK compiler");
    let name = exe.file_stem().unwrap().to_string_lossy();
    let bin = exe.parent().unwrap();
    let major = bin.file_name().unwrap();
    let root = bin.parent().unwrap().parent().unwrap();
    let args: Vec<_> = env::args_os().skip(1).collect();
    let archive = name.ends_with("-ar");
    let cargo = name.ends_with("-cargo");
    let rust_link = name.ends_with("-ld");
    let windward = name.starts_with("windward-");
    let mut invocation = Invocation::default();
    let windows = args
        .iter()
        .rev()
        .find_map(|arg| match arg.to_str() {
            Some("--rsp-quoting=windows") => Some(true),
            Some("--rsp-quoting=posix") => Some(false),
            _ => None,
        })
        .unwrap_or(cfg!(windows));
    if archive {
        invocation.args = args;
    } else {
        invocation.collect(args, windows, 0)?;
    }
    let selected = match invocation.target {
        Some(choice) => choice,
        None => match env::var(if windward {
            "WINDWARD_ARCH"
        } else {
            "LEEWARD_ARCH"
        }) {
            Ok(arch) => target(&arch)?,
            Err(_) if cfg!(target_arch = "aarch64") => ARM64,
            Err(_) => X64,
        },
    };
    let Target {
        arch,
        triple,
        emulation,
        llvm,
    } = selected;
    let runtime = invocation
        .runtime
        .unwrap_or(if windward { Runtime::Std } else { Runtime::Api });
    let standard = runtime == Runtime::Std;
    let sdk = if standard {
        format!("{triple}-std")
    } else {
        triple.to_owned()
    };
    if invocation.print_target {
        println!("{sdk}");
        return Ok(ExitCode::SUCCESS);
    }
    if !standard && invocation.explicit_std {
        return Err("user_std and user_rt require --runtime std".into());
    }
    let mut kit = root.to_path_buf();
    if standard
        && !archive
        && !kit
            .join("Include")
            .join(major)
            .join("std/user_std.h")
            .is_file()
    {
        let variable = format!("WINDWARD_SDK_{}", major.to_string_lossy());
        if let Some(path) = env::var_os(&variable) {
            kit = PathBuf::from(path);
        } else if cfg!(target_os = "macos") {
            kit = PathBuf::from("/Library/Developer/Windward/SDKs");
        }
    }
    let headers = kit.join("Include").join(major);
    let libraries = kit.join("Lib").join(major).join("um").join(arch);
    if standard
        && !archive
        && (!headers.join("std/user_std.h").is_file()
            || !libraries.join("user_std.lib").is_file()
            || !libraries.join("user_rt.lib").is_file())
    {
        return Err(format!(
            "{sdk} requires user_std. Install the Windward SDK or set WINDWARD_SDK_{} to its root.",
            major.to_string_lossy()
        ));
    }
    if cargo {
        let specs = root.join("build").join(major).join("targets");
        let linker = bin
            .join("leeward-ld")
            .with_extension(env::consts::EXE_EXTENSION);
        let key = sdk.to_ascii_uppercase().replace('-', "_");
        let status = Command::new("cargo")
            .arg("--config")
            .arg(specs.join("cargo.toml"))
            .arg("-Zprofile-rustflags")
            .env(format!("CARGO_TARGET_{key}_LINKER"), linker)
            .env("CARGO_BUILD_TARGET", specs.join(format!("{sdk}.json")))
            .args(invocation.args)
            .status()
            .map_err(|error| format!("Cannot run Cargo: {error}"))?;
        return Ok(ExitCode::from(status.code().unwrap_or(1) as u8));
    }
    if rust_link {
        let mut linker = Command::new("rust-lld");
        linker.args([
            "-flavor",
            "gnu",
            "-m",
            emulation,
            "--subsystem=native",
            "--dynamicbase",
        ]);
        if standard {
            linker.arg("-L").arg(&libraries);
        }
        if invocation.shared {
            linker.args(["--entry=", "--exclude-all-symbols"]);
        } else if !invocation.omit_startup {
            linker.arg("--entry=start");
            if standard {
                linker.arg("--heap=67108864");
            }
        }
        let mut definitions = None;
        let mut flags = invocation.args.into_iter();
        while let Some(flag) = flags.next() {
            match flag.to_str() {
                Some("-flavor") => {
                    flags.next();
                }
                Some("-z") => {
                    let option = flags.next().ok_or("Missing -z option")?;
                    if !matches!(
                        option.to_str(),
                        Some("noexecstack" | "relro" | "norelro" | "now")
                    ) {
                        return Err(format!("Unsupported Leeward linker option -z {option:?}"));
                    }
                }
                Some("--no-undefined-version") => {}
                Some(value) if let Some(script) = value.strip_prefix("--version-script=") => {
                    let list = fs::read_to_string(script).map_err(|e| format!("{script}: {e}"))?;
                    let exports = list
                        .split_once("global:")
                        .and_then(|(_, tail)| tail.split_once("local:"))
                        .ok_or("Invalid Rust export list")?
                        .0;
                    let path = Path::new(script).with_extension("def");
                    let mut file =
                        File::create_new(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                    definitions = Some(TemporaryFile(path.clone()));
                    writeln!(file, "EXPORTS").map_err(|e| e.to_string())?;
                    for name in exports
                        .split(';')
                        .map(str::trim)
                        .filter(|name| !name.is_empty())
                    {
                        writeln!(file, "{name}").map_err(|e| e.to_string())?;
                    }
                    linker.arg(path);
                }
                _ => {
                    linker.arg(flag);
                }
            }
        }
        let status = linker
            .status()
            .map_err(|error| format!("Cannot run rust-lld: {error}"))?;
        drop(definitions);
        return Ok(ExitCode::from(status.code().unwrap_or(1) as u8));
    }
    let bundle = bin.join("llvm");
    let compiler_dir = if cfg!(windows) {
        bundle
    } else {
        env::var_os(if windward {
            "WINDWARD_LLVM_BIN"
        } else {
            "LEEWARD_LLVM_BIN"
        })
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/homebrew/opt/llvm/bin"))
    };
    let flags = invocation.args;
    let linker_version = invocation.linker_version;
    let tool = if archive {
        "llvm-ar"
    } else if linker_version {
        "lld-link"
    } else {
        "clang"
    };
    let mut path = compiler_dir
        .join(tool)
        .with_extension(env::consts::EXE_EXTENSION);
    if cfg!(target_os = "macos") && !path.is_file() {
        if linker_version {
            path = PathBuf::from("/opt/homebrew/opt/lld/bin/lld-link");
        }
        if !path.is_file() {
            path = PathBuf::from(tool);
        }
    }
    let mut command = Command::new(&path);
    let response;
    if archive {
        command.args(&flags);
    } else if linker_version {
        command.arg("--version");
    } else if invocation.print_version {
        let info = command
            .args(["--no-default-config", "-dumpversion"])
            .output()
            .map_err(|error| format!("Cannot run {}: {error}", path.display()))?;
        if !info.status.success() {
            return Err(format!(
                "Cannot get the Clang version from {}",
                path.display()
            ));
        }
        let clang = String::from_utf8_lossy(&info.stdout);
        println!("{name} clang version {}", clang.trim());
        println!("Target: {sdk}");
        println!("SDK: {}", env!("LEEWARD_SDK_VERSION"));
        println!("LLVM backend: {llvm}");
        return Ok(ExitCode::SUCCESS);
    } else {
        if name.ends_with("-c++") {
            command.arg("--driver-mode=g++");
        }
        command.arg(format!("--target={llvm}")).args([
            "--no-default-config",
            "-fno-ms-compatibility",
            "-U_WIN32",
            "-U_WIN64",
            "-UWIN32",
            "-UWIN64",
            "-U_MSC_VER",
            "-U_MSC_FULL_VER",
            "-U_MSC_BUILD",
            "-U_MSC_EXTENSIONS",
            "-U_MSVC_LANG",
            "-U_MSVC_CONSTEXPR_ATTRIBUTE",
            "-U_MSVC_EXECUTION_CHARACTER_SET",
            "-ffreestanding",
            "-nostdinc",
            "-fno-stack-protector",
            "-fno-exceptions",
            "-fasynchronous-unwind-tables",
            "-fno-rtti",
            "-fno-threadsafe-statics",
            "-D__LEEWARD__=1",
        ]);
        if standard {
            command
                .args(["-D__LEEWARD_STD__=1", "-D__WINDWARD__=1"])
                .arg("-isystem")
                .arg(headers.join("std"));
        }
        for directory in ["shared", "um", "clang"] {
            command.arg("-isystem").arg(headers.join(directory));
        }
        for key in [
            "CL",
            "_CL_",
            "LINK",
            "_LINK_",
            "LIBPATH",
            "LIBRARY_PATH",
            "COMPILER_PATH",
            "GCC_EXEC_PREFIX",
            "CCC_OVERRIDE_OPTIONS",
            "INCLUDE",
            "CPATH",
            "C_INCLUDE_PATH",
            "CPLUS_INCLUDE_PATH",
            "SDKROOT",
            "MACOSX_DEPLOYMENT_TARGET",
        ] {
            command.env_remove(key);
        }
        command.env("LIB", &libraries);
        let link = !invocation.compile_only && flags.iter().any(|arg| arg != "-v" && arg != "-###");
        let limit = if cfg!(windows) { 24 * 1024 } else { 128 * 1024 };
        if flags.iter().map(|a| a.len() + 3).sum::<usize>() > limit {
            let mut text = String::new();
            for flag in &flags {
                text.push('"');
                let mut slashes = 0;
                for ch in flag.to_string_lossy().chars() {
                    if windows {
                        if ch == '"' {
                            text.extend(repeat_n('\\', slashes + 1));
                        }
                        slashes = if ch == '\\' { slashes + 1 } else { 0 };
                    } else if ch == '"' || ch == '\\' {
                        text.push('\\');
                    }
                    text.push(ch);
                }
                text.extend(repeat_n('\\', slashes));
                text.push_str("\"\n");
            }
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let file = env::temp_dir().join(format!("leeward-{}-{stamp}.rsp", id()));
            let mut output =
                File::create_new(&file).map_err(|error| format!("{}: {error}", file.display()))?;
            response = TemporaryFile(file);
            output
                .write_all(text.as_bytes())
                .map_err(|error| format!("{}: {error}", response.0.display()))?;
            command.arg(if windows {
                "--rsp-quoting=windows"
            } else {
                "--rsp-quoting=posix"
            });
            let mut path = OsString::from("@");
            path.push(&response.0);
            command.arg(path);
        } else {
            command.args(&flags);
        }
        if link {
            if cfg!(target_os = "macos") {
                command.arg("-B/opt/homebrew/opt/lld/bin");
            }
            command.arg("-L").arg(&libraries);
            command.args([
                "-nostdlib",
                "-fuse-ld=lld",
                "-Wl,/nodefaultlib,/dynamicbase,/fixed:no",
            ]);
            if invocation.shared {
                command.arg("-Wl,/noentry,/subsystem:native");
            } else if !invocation.omit_startup {
                command.arg("-Wl,/entry:start,/subsystem:native");
                if standard {
                    command
                        .arg("-Wl,/heap:67108864")
                        .arg("-Xlinker")
                        .arg(libraries.join("user_rt.lib"));
                }
            }
            if standard && !invocation.omit_std {
                command.arg("-Xlinker").arg(libraries.join("user_std.lib"));
            }
            if !invocation.omit_api {
                command.arg("-Xlinker").arg(libraries.join("user_api.lib"));
            }
        }
    }
    Ok(match command.status() {
        Ok(status) => ExitCode::from(status.code().unwrap_or(1) as u8),
        Err(error) => {
            eprintln!("Could not run {}: {error}", path.display());
            if cfg!(target_os = "macos") {
                eprintln!("Install LLVM and LLD with brew install llvm lld.");
            }
            ExitCode::FAILURE
        }
    })
}
