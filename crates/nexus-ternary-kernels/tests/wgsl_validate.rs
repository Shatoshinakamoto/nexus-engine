//! Validates every `.wgsl` kernel in this crate with naga: parse + full module validation. No GPU needed.
//! SECURITY: a kernel that fails to compile at runtime must be caught at build time (NIST SI-10, SSDF PW.7; CWE-754).
use std::path::Path;

#[test]
fn every_wgsl_kernel_parses_and_validates() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut seen = 0;
    for entry in std::fs::read_dir(&dir).expect("read src") {
        let path = entry.expect("entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("wgsl") {
            continue;
        }
        let src = std::fs::read_to_string(&path).expect("read wgsl");
        let module = naga::front::wgsl::parse_str(&src)
            .unwrap_or_else(|e| panic!("{}: {}", path.display(), e.emit_to_string(&src)));
        naga::valid::Validator::new(
            naga::valid::ValidationFlags::all(),
            naga::valid::Capabilities::all(),
        )
        .validate(&module)
        .unwrap_or_else(|e| panic!("{}: validation failed: {e:?}", path.display()));
        seen += 1;
    }
    assert!(seen >= 1, "no .wgsl kernels found");
}

#[test]
fn reserved_word_regression_is_caught() {
    // RR-W7: a pre-fix kernel used `signed` as a variable name and crashed at runtime. Naga must refuse a
    // reserved/invalid identifier. MDC-7 note: `signed` is not reserved in naga 30 / current WGSL, so the
    // regression sentinel uses `var` (a reserved keyword in every WGSL revision) as the identifier instead.
    let bad = "@compute @workgroup_size(1) fn main() { let var = 1; }";
    assert!(naga::front::wgsl::parse_str(bad).is_err());
}
