use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Only compile protobuf definitions when the `grpc` feature is enabled.
    if std::env::var_os("CARGO_FEATURE_GRPC").is_none() {
        return Ok(());
    }

    let protoc = protoc_bin_vendored::protoc_bin_path()?;
    std::env::set_var("PROTOC", protoc);

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let proto_root = manifest_dir.join("../../contracts/proto");
    let guard_proto = proto_root.join("intermind/v1/guard.proto");
    let common_proto = proto_root.join("intermind/v1/common.proto");

    println!("cargo:rerun-if-changed={}", guard_proto.display());
    println!("cargo:rerun-if-changed={}", common_proto.display());

    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&[guard_proto, common_proto], &[proto_root])?;

    Ok(())
}
