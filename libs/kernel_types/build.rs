use std::env::var;

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rustc-check-cfg=cfg(leeward_kernel_runtime)");
    let target = var("TARGET").unwrap();
    if target.ends_with("-leeward-kernel") || target.ends_with("-leeward-driver") {
        println!("cargo::rustc-cfg=leeward_kernel_runtime");
    }
}
