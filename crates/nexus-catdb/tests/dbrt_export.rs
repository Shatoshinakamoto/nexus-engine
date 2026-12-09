//! File: crates/nexus-catdb/tests/dbrt_export.rs
//!
//! Purpose: contracts of the SL-9 `.dbrt` exporter (`CatDb::export_dbrt`): the file is arena
//! format 2 (magic, header length, JSON header, 4096-aligned tensors whose SHA-256 match), the
//! ragged catdb tree becomes an equal-depth tree (`.self` leaves for a node's own passages, `.`
//! padding), a sub-tree export re-roots at the category, and refusals hold.
//! Exact numeric parity with arena's Python builder is checked by
//! scripts/sitelearn_dbrt_parity.py (needs numpy and the arena repo; see HistoryTest).
//!
//! Security tests: no overwrite of an existing file or a symlink (CWE-59/CWE-367), owner-only
//! mode (CWE-732), bad / unknown categories (CWE-20), empty database (fail closed), per-tensor
//! digests (CWE-354), extents inside the file (CWE-125 for readers).
//!
//! Dependencies: nexus-catdb, serde_json, sha2, hex (workspace pins), std temp dirs.

use nexus_catdb::dbrt_export::{token_hash, DbrtExportOptions, ALIGN, DBRT_MAGIC};
use nexus_catdb::{CatDb, CatDbError};
use sha2::{Digest, Sha256};

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("catdb-dbrt-{}-{}", std::process::id(), name));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn sample(dir: &std::path::Path) -> CatDb {
    let mut db = CatDb::open(dir.join("t.catdb")).unwrap();
    for (c, t) in [
        (
            "web/rust/async",
            "tokio runtime async await futures executor spawn tasks",
        ),
        (
            "web/rust/memory",
            "ownership borrowing lifetimes borrow checker references",
        ),
        (
            "web/rust",
            "cargo crates registry publishing semver manifest workspace",
        ),
        (
            "web/python",
            "python interpreter pip packages virtualenv modules django",
        ),
        (
            "science/space",
            "planets orbit telescope galaxy nebula rocket launch",
        ),
        (
            "science",
            "experiments hypothesis laboratory measurements café",
        ),
    ] {
        db.teach(c, t, "test").unwrap();
    }
    db
}

/// Parses the file like a reader would and checks every extent and digest.
fn parse(path: &std::path::Path) -> serde_json::Value {
    let b = std::fs::read(path).unwrap();
    assert_eq!(&b[..8], DBRT_MAGIC);
    let h = u64::from_le_bytes(b[8..16].try_into().unwrap()) as usize;
    let hdr: serde_json::Value = serde_json::from_slice(&b[16..16 + h]).unwrap();
    assert_eq!(hdr["format"], 2);
    for (name, e) in hdr["tensors"].as_object().unwrap() {
        let off = e["offset"].as_u64().unwrap() as usize;
        let nb = e["nbytes"].as_u64().unwrap() as usize;
        assert_eq!(off % ALIGN, 0, "{name} aligned");
        assert!(
            off >= 16 + h && off + nb <= b.len(),
            "{name} inside the file"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&b[off..off + nb])),
            e["sha256"].as_str().unwrap(),
            "{name} digest"
        );
    }
    hdr
}

#[test]
fn whole_tree_export_is_equal_depth_with_self_and_pad_leaves() {
    let d = tmp("whole");
    let db = sample(&d);
    let out = d.join("all.dbrt");
    let r = db.export_dbrt(&out, &DbrtExportOptions::default()).unwrap();
    assert_eq!(r.kind, "dbrt-from-catdb-v1");
    assert_eq!(r.depth, 3);
    assert_eq!(r.skipped_non_ascii, 1); // "café" cannot be an arena vocabulary key
    let hdr = parse(&out);
    let meta = &hdr["meta"];
    let leaves: Vec<&str> = meta["leaf_paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(
        leaves,
        [
            "science/.self/.",
            "science/space/.",
            "web/python/.",
            "web/rust/.self",
            "web/rust/async",
            "web/rust/memory"
        ]
    );
    let t = &hdr["tensors"];
    let v = r.vocab as u64;
    assert_eq!(
        t["fused"]["shape"],
        serde_json::json!([v, (r.n_cols + r.leaves) as u64])
    );
    assert_eq!(t["fused"]["dtype"], "<f8");
    assert_eq!(t["vocab/hash"]["shape"], serde_json::json!([v]));
    assert_eq!(t["vocab/off"]["shape"], serde_json::json!([v + 1]));
    assert_eq!(t["temps"]["shape"], serde_json::json!([3]));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // Same database -> same bytes (deterministic build).
    let out2 = d.join("again.dbrt");
    let r2 = db
        .export_dbrt(&out2, &DbrtExportOptions::default())
        .unwrap();
    assert_eq!(r.sha256, r2.sha256);
}

#[test]
fn sub_tree_export_reroots_and_f32_halves_the_weights() {
    let d = tmp("sub");
    let db = sample(&d);
    let out = d.join("web.dbrt");
    let opts = DbrtExportOptions {
        category: Some("Web".into()),
        f32: true,
    };
    let r = db.export_dbrt(&out, &opts).unwrap();
    assert_eq!(r.category.as_deref(), Some("web"));
    let hdr = parse(&out);
    assert_eq!(hdr["tensors"]["fused"]["dtype"], "<f4");
    let leaves = hdr["meta"]["leaf_paths"].as_array().unwrap();
    assert!(leaves
        .iter()
        .all(|l| !l.as_str().unwrap().starts_with("science")));
    assert_eq!(r.skipped_non_ascii, 0);
}

#[test]
fn refusals_hold() {
    let d = tmp("refuse");
    let db = sample(&d);
    let out = d.join("x.dbrt");
    std::fs::write(&out, b"keep me").unwrap();
    assert_eq!(
        db.export_dbrt(&out, &DbrtExportOptions::default())
            .unwrap_err(),
        CatDbError("exists")
    );
    assert_eq!(std::fs::read(&out).unwrap(), b"keep me");
    #[cfg(unix)]
    {
        let link = d.join("link.dbrt");
        std::os::unix::fs::symlink(d.join("target-file"), &link).unwrap();
        assert_eq!(
            db.export_dbrt(&link, &DbrtExportOptions::default())
                .unwrap_err(),
            CatDbError("exists")
        );
        assert!(!d.join("target-file").exists());
    }
    for (cat, code) in [
        ("../etc", "bad_category"),
        ("nope/none", "unknown_category"),
    ] {
        let o = DbrtExportOptions {
            category: Some(cat.into()),
            f32: false,
        };
        assert_eq!(
            db.export_dbrt(&d.join("c.dbrt"), &o).unwrap_err(),
            CatDbError(code)
        );
    }
    let empty = CatDb::open(d.join("empty.catdb")).unwrap();
    assert_eq!(
        empty
            .export_dbrt(&d.join("e.dbrt"), &DbrtExportOptions::default())
            .unwrap_err(),
        CatDbError("nothing_learned")
    );
    assert!(!d.join("e.dbrt").exists() && !d.join(".e.dbrt.tmp").exists());
}

#[test]
fn token_hash_is_arena_blake2b_64_little_endian() {
    // Reference values from Python:
    // int.from_bytes(hashlib.blake2b(b"rust", digest_size=8).digest(), "little")
    assert_eq!(token_hash("rust"), 12_670_075_210_618_624_892);
    assert_eq!(token_hash("tokio"), 7_429_195_312_760_844_235);
}
