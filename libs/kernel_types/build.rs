use std::env::var;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(rustos_kernel_runtime)");
    let target = var("TARGET").unwrap();
    if target.ends_with("-rustos-kernel") || target.ends_with("-rustos-driver") {
        println!("cargo::rustc-cfg=rustos_kernel_runtime");
    }
}
