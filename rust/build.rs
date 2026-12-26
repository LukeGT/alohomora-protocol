use std::{env, error::Error, fs, path::PathBuf};

fn main() -> Result<(), Box<dyn Error>> {
    let schema = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?).join("../schema");
    println!("cargo:rerun-if-changed={}", schema.display());

    let mut compiler = protox::Compiler::new([&schema])?;
    compiler.include_imports(true).open_file("alohomora.proto")?;

    // The loader reads its rules from the descriptors. This encoding keeps the options in rules.proto, which the
    // typed descriptors that prost-build takes do not.
    let out = PathBuf::from(env::var("OUT_DIR")?);
    fs::write(out.join("descriptors.binpb"), compiler.encode_file_descriptor_set())?;

    prost_build::Config::new()
        .enable_type_names()
        .compile_fds(compiler.file_descriptor_set())?;
    Ok(())
}
