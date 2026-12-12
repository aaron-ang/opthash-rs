//! Build script: emits the `opthash_*` control-group `cfg`s (and their
//! `check-cfg` declarations) chosen from the target architecture, and with
//! the `python` feature the interpreter `cfg`s such as `Py_GIL_DISABLED`.

fn main() {
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");

    for cfg in [
        "opthash_neon_group",
        "opthash_x86_16_group",
        "opthash_scalar_group",
    ] {
        println!("cargo:rustc-check-cfg=cfg({cfg})");
    }

    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let group = match arch.as_str() {
        "aarch64" => "opthash_neon_group",
        "x86_64" => "opthash_x86_16_group",
        // Portable SWAR-8 fallback for targets without a NEON/SSE control scan.
        _ => "opthash_scalar_group",
    };
    println!("cargo:rustc-cfg={group}");

    #[cfg(feature = "python")]
    pyo3_build_config::use_pyo3_cfgs();
}
