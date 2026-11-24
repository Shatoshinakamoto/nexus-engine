// =============================================================================
// File: crates/nexus-proxy/tests/windows_version_resource.rs
// Purpose: Tests of the shared build-script code scripts/build/windows_version_resource.rs, which gives the service
//          programs a Windows version resource for SignPath's file metadata restrictions. The pure parts (version
//          check, string escaping, the generated resource script) run on every platform; compiling the resource
//          needs Windows and is checked there by claude-rust/scripts/external-signing.mjs after signing.
// Security: negative tests for the input checks that keep untrusted text out of the resource script (CWE-20, CWE-94).
// =============================================================================

include!("../../../scripts/build/windows_version_resource.rs");

use nexus_version_resource::{parse_version, rc_string, resource_script, PRODUCT_NAME};

#[test]
fn only_plain_versions_that_fit_a_versioninfo_field_are_accepted() {
    assert_eq!(parse_version("0.1.0"), Some([0, 1, 0]));
    assert_eq!(parse_version("65535.0.12"), Some([65535, 0, 12]));
    for bad in [
        "",
        "1",
        "1.2",
        "1.2.3.4",
        "1.2.x",
        "1.2.3-beta",
        " 1.2.3",
        "1..3",
        "65536.0.0",
        "+1.2.3",
        "1.2.3\n",
        "001234.0.0",
    ] {
        assert_eq!(parse_version(bad), None, "{bad:?}");
    }
}

#[test]
fn strings_cannot_end_their_literal_or_add_lines() {
    assert_eq!(rc_string(r#"a"b"#), r#"a""b"#);
    assert_eq!(
        rc_string("x\r\nEND\n1 ICON \"evil.ico\""),
        "xEND1 ICON \"\"evil.ico\"\""
    );
    assert!(!rc_string("tab\there").contains('\t'));
}

#[test]
fn the_resource_names_the_product_version_and_file() {
    let rc = resource_script("nexus-proxy", "NEXUS proxy service", "0.1.0", [0, 1, 0]);
    assert!(rc.contains("FILEVERSION 0,1,0,0\n"));
    assert!(rc.contains("PRODUCTVERSION 0,1,0,0\n"));
    assert!(rc.contains(&format!("VALUE \"ProductName\", \"{PRODUCT_NAME}\"")));
    assert!(rc.contains("VALUE \"ProductVersion\", \"0.1.0\""));
    assert!(rc.contains("VALUE \"FileVersion\", \"0.1.0\""));
    assert!(rc.contains("VALUE \"OriginalFilename\", \"nexus-proxy.exe\""));
    assert!(rc.contains("VALUE \"Translation\", 0x409, 1200"));
    assert_eq!(
        PRODUCT_NAME, "NEXUS Desktop",
        "must match the Tauri productName and external-signing.mjs"
    );
    // Every BEGIN has its END, so the compiler reads one VERSIONINFO block.
    assert_eq!(
        rc.matches("BEGIN").count(),
        rc.matches("END\n").count() + rc.matches("END\r\n").count()
    );
}
