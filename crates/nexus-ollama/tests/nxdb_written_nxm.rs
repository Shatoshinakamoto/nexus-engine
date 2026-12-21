//! NXDB-44 engine check: a `.nxm` v2.1 composite written by the `nxdb nxm pack` command (nexus-database repo) must
//! be accepted by the engine's own reader (`open_composite`, `verify_composite`).
//!
//! Inputs: the file named by `NXDB_NXM_FIXTURE` (made with `nxdb nxm pack <uuid> out.nxm id=<folder>`). Without the
//! variable the test does nothing, so the engine's suite never depends on the other repository (it is not a hidden
//! network or disk access: only an operator-named file is read, read-only).
//! Security: read-only; the file is untrusted input to the engine's strict reader, which is what is under test.
//!
//! Security references in this file: CWE-434 (cited in the comments below).

use nexus_ollama::composite_v21::{
    open_composite, verify_composite, ComponentStore, VerifyOptions,
};
use std::path::PathBuf;

#[test]
fn an_nxdb_written_nxm_opens_and_verifies_in_the_engine() {
    let Some(p) = std::env::var_os("NXDB_NXM_FIXTURE").map(PathBuf::from) else {
        eprintln!("NXDB_NXM_FIXTURE not set: skipped");
        return;
    };
    let opened = open_composite(&p).expect("engine opens the NXDB-written composite");
    assert!(!opened.directory.identity_root_sha256.is_empty());
    let store_dir = std::env::temp_dir().join(format!("nxdb-nxm-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&store_dir);
    std::fs::create_dir_all(&store_dir).unwrap();
    let store = ComponentStore::open(&store_dir).unwrap();
    let opts = VerifyOptions {
        verify_all_blobs: true,
        ..VerifyOptions::default()
    };
    let rep =
        verify_composite(&p, &store, &opts).expect("engine verifies the NXDB-written composite");
    eprintln!("engine verified: {rep:?}");
    let _ = std::fs::remove_dir_all(&store_dir);
    // The detector must call it a declared composite, never a polyglot (plan section 2.10, CWE-434).
    let mut f = std::fs::File::open(&p).unwrap();
    let len = f.metadata().unwrap().len();
    let r = nexus_detect::sniff::sniff_reader(
        &mut f,
        len,
        std::path::Path::new("model.nxm"),
        nexus_detect::registry::FormatRegistry::builtin(),
        &nexus_detect::acquire::Limits::default(),
    )
    .unwrap();
    eprintln!(
        "sniff: format={:?} polyglot={} findings={:?}",
        r.format, r.polyglot, r.findings
    );
    assert!(
        !r.polyglot,
        "an NXDB-written .nxm is declared, not a polyglot"
    );
}
