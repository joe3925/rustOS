use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::Write;
use std::iter::repeat_n;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, id};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, PartialEq, Eq)]
struct Target {
    arch: &'static str,
    sdk: &'static str,
    llvm: &'static str,
}

const X64: Target = Target {
    arch: "x64",
    sdk: "x86_64-unknown-kernelname",
    llvm: "x86_64-pc-windows-msvc",
};

const ARM64: Target = Target {
    arch: "arm64",
    sdk: "aarch64-unknown-kernelname",
    llvm: "aarch64-pc-windows-msvc",
};

fn target(value: &str) -> Result<Target, String> {
    match value {
        "x64" | "x86_64" | "x86_64-unknown-kernelname" => Ok(X64),
        "arm64" | "aarch64" | "aarch64-unknown-kernelname" => Ok(ARM64),
        _ => Err(format!(
            "Unsupported KernelName target {value:?}. Use --arch x64 or --arch arm64."
        )),
    }
}

#[derive(Default)]
struct Invocation {
    target: Option<Target>,
    args: Vec<OsString>,
    compile_only: bool,
    shared: bool,
    omit_startup: bool,
    omit_api: bool,
    print_target: bool,
    print_version: bool,
    linker_version: bool,
}

struct ResponseFile(PathBuf);

impl Drop for ResponseFile {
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
            let selection = match flag.as_ref() {
                "--arch" | "--target" | "-target" => {
                    let value = args
                        .next()
                        .ok_or_else(|| format!("Missing value for {flag}"))?;
                    Some(target(&value.to_string_lossy())?)
                }
                _ => flag
                    .strip_prefix("--arch=")
                    .or_else(|| flag.strip_prefix("--target="))
                    .or_else(|| flag.strip_prefix("-target="))
                    .map(target)
                    .transpose()?,
            };
            if let Some(choice) = selection {
                if let Some(previous) = self.target.replace(choice)
                    && previous != choice
                {
                    return Err(format!(
                        "Conflicting KernelName targets {} and {}",
                        previous.sdk, choice.sdk
                    ));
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
                "-nodefaultlibs" | "-luser_api" => self.omit_api = true,
                "-nostdlib" => {
                    self.omit_startup = true;
                    self.omit_api = true;
                }
                "-m32" | "-mx32" => return Err("KernelName requires a 64-bit target".into()),
                _ if flag.starts_with("-print-") || flag.starts_with("--print-") => {
                    self.compile_only = true
                }
                _ if Path::new(&arg).file_name() == Some(OsStr::new("user_api.lib")) => {
                    self.omit_api = true
                }
                _ => {}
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
    let archive = name == "kernelname-ar";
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
        None => match env::var("KERNELNAME_ARCH") {
            Ok(arch) => target(&arch)?,
            Err(_) if cfg!(target_arch = "aarch64") => ARM64,
            Err(_) => X64,
        },
    };
    let Target { arch, sdk, llvm } = selected;
    if invocation.print_target {
        println!("{sdk}");
        return Ok(ExitCode::SUCCESS);
    }
    let headers = root.join("Include").join(major);
    let libraries = root.join("Lib").join(major).join("um").join(arch);
    let bundle = bin.join("llvm");
    let compiler_dir = if cfg!(windows) {
        bundle
    } else {
        env::var_os("KERNELNAME_LLVM_BIN")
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
        println!("KernelName {} (clang version {})", name, clang.trim());
        println!("Target: {sdk}");
        println!("SDK: {}", env!("KERNELNAME_SDK_VERSION"));
        println!("LLVM backend: {llvm}");
        return Ok(ExitCode::SUCCESS);
    } else {
        if name == "kernelname-c++" {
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
            "-fno-rtti",
            "-fno-threadsafe-statics",
            "-D__KERNELNAME__=1",
        ]);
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
            let file = env::temp_dir().join(format!("kernelname-{}-{stamp}.rsp", id()));
            let mut output =
                File::create_new(&file).map_err(|error| format!("{}: {error}", file.display()))?;
            response = ResponseFile(file);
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
                command
                    .arg("-Wl,/entry:user_start,/subsystem:native")
                    .arg("-Xlinker")
                    .arg(libraries.join("user_start.obj"));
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
