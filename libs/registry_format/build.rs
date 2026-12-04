use prost_build::Config;
use protoc_bin_vendored::protoc_bin_path;
use std::env::set_var;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let protoc = protoc_bin_path()?;
    unsafe {
        set_var("PROTOC", protoc);
    }

    let mut config = Config::new();
    config.btree_map(["."]);
    config.compile_protos(&["proto/registry.proto"], &["proto"])?;

    println!("cargo:rerun-if-changed=proto/registry.proto");
    Ok(())
}
