//! File: claude-rust/core/tests/nti128_real_import.rs
//! Purpose: the real-file half of the NTI-128 gate (import local model files, plan
//! docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): a real GGUF chosen by the caller is imported into a
//! throwaway NEXUS library by copy, hard link and move, with the SHA-256 of the copy compared to the source;
//! a link, a renamed pickle file and a second import of the same name are refused. The runtime half (listed and
//! loaded by nexus-runtime) is driven by scripts/research/nti128_import_gate.py.
//! Inputs: env NTI128_SRC (absolute path of a real .gguf), NTI128_LIB (empty folder used as the models root).
//! Outputs: files under NTI128_LIB/imported/; a JSON summary line on stdout for the gate script.
//! Security: only test folders are written; the source file is copied first and the copy is linked and moved, so
//! the caller's file is never moved (CWE-73).
//! Run: NTI128_SRC=/abs/x.gguf NTI128_LIB=/abs/lib cargo test -p claude-rust-core --test nti128_real_import -- --ignored

use claude_rust_core::model_import::{execute, plan, Mode};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
#[ignore = "needs NTI128_SRC (a real GGUF) and NTI128_LIB"]
fn nti128_real_gguf_copy_link_move() {
    let src = PathBuf::from(std::env::var("NTI128_SRC").expect("NTI128_SRC"));
    let lib = PathBuf::from(std::env::var("NTI128_LIB").expect("NTI128_LIB"));
    let want = hex(&Sha256::digest(std::fs::read(&src).unwrap()));

    // Copy: the hash of the imported file must match the source.
    let p = plan(&src, &lib, None, None).expect("plan copy");
    let got = execute(&p, Mode::Copy).expect("copy").expect("copy hash");
    assert_eq!(got, want, "copy hash");
    assert_eq!(hex(&Sha256::digest(std::fs::read(&p.dest).unwrap())), want);
    // The same name again is refused, never overwritten.
    assert!(plan(&src, &lib, None, None).is_err(), "second import refused");

    // Hard link and move work on a scratch copy next to the library (same drive).
    let scratch = lib.parent().unwrap().join("nti128-scratch");
    std::fs::create_dir_all(&scratch).unwrap();
    let a = scratch.join("linked-copy.gguf");
    std::fs::copy(&src, &a).unwrap();
    let pl = plan(&a, &lib, Some("gate"), Some("linked")).expect("plan link");
    assert!(execute(&pl, Mode::Link).unwrap().is_none());
    assert!(a.exists() && pl.dest.exists(), "link keeps both names");
    let b = scratch.join("moved-copy.gguf");
    std::fs::copy(&src, &b).unwrap();
    let pm = plan(&b, &lib, Some("gate"), Some("moved")).expect("plan move");
    assert!(execute(&pm, Mode::Move).unwrap().is_none());
    assert!(!b.exists() && pm.dest.exists(), "move leaves only the new name");

    // Refusals: a link to the real file, and a pickle file renamed to .gguf.
    #[cfg(unix)]
    {
        let l = scratch.join("alias.gguf");
        let _ = std::fs::remove_file(&l);
        std::os::unix::fs::symlink(&src, &l).unwrap();
        assert!(plan(&l, &lib, None, None).is_err(), "link refused");
    }
    let fake = scratch.join("pickle.gguf");
    std::fs::write(&fake, b"\x80\x02}q\x00.").unwrap();
    assert!(plan(&fake, &lib, None, None).is_err(), "pickle refused");
    let bin = scratch.join("model.bin");
    std::fs::write(&bin, b"\x80\x02}q\x00.").unwrap();
    assert!(plan(&bin, &lib, None, None).is_err(), ".bin refused");

    println!(
        "NTI128_SUMMARY {}",
        serde_json::json!({
            "sha256": want, "copy": p.dest, "link": pl.dest, "move": pm.dest,
            "refused": ["second import", "symlink", "pickle renamed .gguf", ".bin"],
        })
    );
}
