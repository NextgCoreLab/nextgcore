//! Generate the NGAP APER codec from the vendored TS 38.413 ASN.1 module.

use std::env;
use std::path::PathBuf;

use asn1_compiler::generator::{Codec, Derive, Visibility};
use asn1_compiler::Asn1Compiler;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let asn = manifest_dir.join("asn");
    // The Release 17 module, and the Release 18 procedures it lacks (#3119, #3254, #2691).
    let schemas = [
        "ngap-17.9.asn",
        "ngap-18-broadcast-transport.asn",
        "ngap-18-ng-removal.asn",
    ]
    .map(|f| asn.join(f));
    let output = out_dir.join("ngap.rs");

    println!("cargo:rerun-if-changed=build.rs");
    for schema in &schemas {
        println!("cargo:rerun-if-changed={}", schema.display());
    }

    // The same generator settings as nextgsim-ngap/build.rs, so the two repos
    // generate identical types from the Release 17 module.
    let mut compiler = Asn1Compiler::new(
        output.to_str().expect("OUT_DIR is valid UTF-8"),
        &Visibility::Public,
        vec![Codec::Aper],
        vec![Derive::Debug, Derive::Clone, Derive::PartialEq],
    );
    if let Err(e) = compiler.compile_files(&schemas) {
        panic!("failed to compile the NGAP ASN.1 schemas {schemas:?}: {e}");
    }
}
