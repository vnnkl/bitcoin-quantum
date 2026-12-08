// Links the libsecp256k1 that scripts/build_p521.sh builds (Bitcoin Core v32.1's subtree, Core's flags).
fn main() {
    let prefix = std::env::var("SECP_PREFIX").expect("set SECP_PREFIX to a libsecp256k1 install prefix");
    println!("cargo:rerun-if-env-changed=SECP_PREFIX");
    println!("cargo:rustc-link-search=native={prefix}/lib");
    println!("cargo:rustc-link-lib=static=secp256k1");
}
