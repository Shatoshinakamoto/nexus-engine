//! File: crates/nexus-catdb/tests/nti106_hybrid_signatures.rs
//!
//! Purpose: NTI-106 gate for the two catdb signed formats, lesson bundles (LRN-9) and sealed partition
//! archives (DBA-4): new files are hybrid (Ed25519 + ML-DSA-65, envelope v2) and need BOTH signatures; old
//! Ed25519-only (v1) files still verify; `require_pq` refuses v1; the ML-DSA-65 key file is owner-only and stable.
//!
//! Inputs: temporary folders only. Outputs: none (assertions).
//!
//! Security tests (CWE-347, CWE-345, NIST SI-7, FIPS 204): a broken ML-DSA-65 signature alone refuses the file;
//! stripping the pq fields from a v2 file does not give a valid v1 file (downgrade); a partial pq field set is
//! malformed; another key's ML-DSA signature cannot be swapped in (key binding); the private key is 0600.

use std::fs;
use std::io::Write;

use nexus_catdb::archive::{
    seal_archive, verify_and_attach_archive_with, ArchiveEnvelope, ArchiveInputExtent, DBAR_MAGIC,
};
#[cfg(unix)]
use nexus_catdb::lesson_bundle::PQ_KEY_FILE;
use nexus_catdb::lesson_bundle::{
    load_or_create_key, load_or_create_pq_key, verify_with, SignedLessonBundle,
};
use nexus_catdb::lessons::LessonLimits;
use nexus_catdb::CatDb;
use nexus_pq_sign::Policy;
use ring::signature::KeyPair;

const T0: i64 = 1_765_238_400;
const ON: Policy = Policy { require_pq: true };
const OFF: Policy = Policy { require_pq: false };

fn dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("catdb-nti106-{}-{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

/// Flips one hex digit at `i` (keeps the value valid lowercase hex).
fn flip(s: &str, i: usize) -> String {
    let mut b = s.as_bytes().to_vec();
    b[i] = if b[i] == b'0' { b'1' } else { b'0' };
    String::from_utf8(b).unwrap()
}

#[test]
fn lesson_bundles_are_hybrid_and_old_bundles_still_verify() {
    let lim = LessonLimits::default();
    let (da, db_) = (dir("lb-a"), dir("lb-b"));
    let mut a = CatDb::open(da.join("a.catdb")).unwrap();
    let mut b = CatDb::open(db_.join("b.catdb")).unwrap();
    let f = a
        .lesson_record_failure(
            "pip:install",
            "no matching distribution found for torch",
            "",
            T0,
            &lim,
        )
        .unwrap();
    a.lesson_record_fix(&f.signature, "use python 3.12", "person", T0 + 1)
        .unwrap();
    a.lesson_verify(&f.signature, T0 + 2).unwrap();
    let v2 = a.lessons_export_bundle(&da, None, 100, T0 + 5).unwrap();
    let key = v2.public_key.clone();
    let trusted = std::slice::from_ref(&key);

    // New bundles are v2: all three pq fields, ML-DSA-65 sizes from FIPS 204.
    assert_eq!(v2.pq_alg.as_deref(), Some("ml-dsa-65"));
    assert_eq!(v2.pq_public_key.as_ref().unwrap().len(), 1952 * 2);
    assert_eq!(v2.pq_signature.as_ref().unwrap().len(), 3309 * 2);
    assert!(
        verify_with(&v2, trusted, None, ON).is_ok(),
        "v2 passes even when pq is required"
    );
    // The JSON file round-trips with the new fields (and a v1 reader's field names are unchanged).
    let text = serde_json::to_string(&v2).unwrap();
    let back: SignedLessonBundle = serde_json::from_str(&text).unwrap();
    assert_eq!(back, v2);

    // Both signatures are required.
    let bad_pq = SignedLessonBundle {
        pq_signature: Some(flip(v2.pq_signature.as_ref().unwrap(), 77)),
        ..v2.clone()
    };
    assert_eq!(
        verify_with(&bad_pq, trusted, None, OFF).unwrap_err().0,
        "bad_bundle"
    );
    let bad_ed = SignedLessonBundle {
        signature: flip(&v2.signature, 5),
        ..v2.clone()
    };
    assert_eq!(
        verify_with(&bad_ed, trusted, None, OFF).unwrap_err().0,
        "bad_bundle"
    );
    // Downgrade by stripping: the Ed25519 signature covered the hybrid message, so this is not a valid v1 file.
    let stripped = SignedLessonBundle {
        pq_alg: None,
        pq_public_key: None,
        pq_signature: None,
        ..v2.clone()
    };
    assert_eq!(
        verify_with(&stripped, trusted, None, OFF).unwrap_err().0,
        "bad_bundle"
    );
    let partial = SignedLessonBundle {
        pq_signature: None,
        ..v2.clone()
    };
    assert_eq!(
        verify_with(&partial, trusted, None, OFF).unwrap_err().0,
        "bad_bundle"
    );
    // Key substitution: another node's ML-DSA key and a valid signature by it over the same message.
    let mallory = nexus_pq_sign::PqSigningKey::generate().unwrap();
    let msg = nexus_pq_sign::hybrid::message(
        nexus_catdb::lesson_bundle::SIG_DOMAIN,
        &v2.public_key,
        &mallory.public_key_hex(),
        v2.body.as_bytes(),
    );
    let swapped = SignedLessonBundle {
        pq_public_key: Some(mallory.public_key_hex()),
        pq_signature: Some(mallory.sign_hex(&msg).unwrap()),
        ..v2.clone()
    };
    assert_eq!(
        verify_with(&swapped, trusted, None, OFF).unwrap_err().0,
        "bad_bundle"
    );

    // An old (v1) bundle, as nodes wrote before NTI-106: Ed25519 over the bare body.
    let ed = load_or_create_key(&da).unwrap();
    let v1 = SignedLessonBundle {
        signature: hex::encode(ed.sign(v2.body.as_bytes()).as_ref()),
        pq_alg: None,
        pq_public_key: None,
        pq_signature: None,
        ..v2.clone()
    };
    assert!(
        serde_json::to_string(&v1).unwrap().find("pq_").is_none(),
        "v1 is written without pq fields"
    );
    assert!(
        verify_with(&v1, trusted, None, OFF).is_ok(),
        "old bundles still verify"
    );
    assert_eq!(
        verify_with(&v1, trusted, None, ON).unwrap_err().0,
        "pq_required"
    );

    // Import of the v2 bundle works end to end (default policy from the environment: unset in tests).
    let r = b
        .lessons_import_bundle(&v2, trusted, Some(&db_), T0 + 6, &lim)
        .unwrap();
    assert_eq!(r.new_lessons, 1);
    let r = b
        .lessons_import_bundle(&v1, trusted, Some(&db_), T0 + 6, &lim)
        .unwrap();
    assert_eq!(
        r.unchanged, 1,
        "the same lesson from an old bundle changes nothing"
    );

    // The ML-DSA-65 key file: owner-only, stable across loads, and a damaged file is refused, not replaced.
    #[cfg(unix)]
    let p = da.join(PQ_KEY_FILE);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(
        &load_or_create_pq_key(&da).unwrap().public_key_hex(),
        v2.pq_public_key.as_ref().unwrap()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            load_or_create_pq_key(&da).unwrap_err().0,
            "bad_key",
            "a key others can read is refused"
        );
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let _ = (fs::remove_dir_all(&da), fs::remove_dir_all(&db_));
}

/// Rewrites a sealed archive's JSON envelope, starting from the file as sealed (`bytes`): the extents keep their
/// absolute offsets, so the new header must fit in the old header's space.
fn rewrite_envelope(path: &std::path::Path, bytes: &[u8], env: &ArchiveEnvelope) {
    let old_len = u64::from_le_bytes(bytes[8..16].try_into().unwrap()) as usize;
    let new = serde_json::to_vec(env).unwrap();
    assert!(
        new.len() <= old_len,
        "test rewrites only to an equal or shorter header"
    );
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&DBAR_MAGIC);
    out.extend_from_slice(&(new.len() as u64).to_le_bytes());
    out.extend_from_slice(&new);
    out.resize(16 + old_len, b' ');
    out.extend_from_slice(&bytes[16 + old_len..]);
    let mut f = fs::File::create(path).unwrap();
    f.write_all(&out).unwrap();
}

fn read_envelope(path: &std::path::Path) -> ArchiveEnvelope {
    let bytes = fs::read(path).unwrap();
    let n = u64::from_le_bytes(bytes[8..16].try_into().unwrap()) as usize;
    serde_json::from_slice(&bytes[16..16 + n]).unwrap()
}

#[test]
fn sealed_archives_are_hybrid_and_old_archives_still_verify() {
    let d = dir("arch");
    let a = d.join("a.dbar");
    let data = b"partition bytes".repeat(100);
    let r = seal_archive(
        &a,
        "arch",
        "main",
        T0,
        false,
        true,
        None,
        &[ArchiveInputExtent {
            name: "main",
            data: &data,
        }],
        Some(&d),
    )
    .unwrap();
    assert!(r.signed);
    assert_eq!(
        r.pq_key_id.as_deref(),
        Some(load_or_create_pq_key(&d).unwrap().key_id().as_str())
    );
    let pk = r.public_key.clone().unwrap();
    let trusted = std::slice::from_ref(&pk);
    let v = verify_and_attach_archive_with(&a, None, trusted, ON).unwrap();
    assert_eq!(v.pq_key_id, r.pq_key_id);
    let env = read_envelope(&a);
    let sealed = fs::read(&a).unwrap();
    assert_eq!(env.pq_alg.as_deref(), Some("ml-dsa-65"));

    // A broken ML-DSA-65 signature alone refuses the archive.
    let bad = ArchiveEnvelope {
        pq_signature: Some(flip(env.pq_signature.as_ref().unwrap(), 90)),
        ..env.clone()
    };
    rewrite_envelope(&a, &sealed, &bad);
    assert_eq!(
        verify_and_attach_archive_with(&a, None, trusted, OFF)
            .unwrap_err()
            .0,
        "bad_archive"
    );
    // Stripping the pq fields leaves an Ed25519 signature over the hybrid message: refused.
    let stripped = ArchiveEnvelope {
        pq_alg: None,
        pq_public_key: None,
        pq_signature: None,
        ..env.clone()
    };
    rewrite_envelope(&a, &sealed, &stripped);
    assert_eq!(
        verify_and_attach_archive_with(&a, None, trusted, OFF)
            .unwrap_err()
            .0,
        "bad_archive"
    );
    // pq fields without any classical signature are malformed, never "unsigned".
    let pq_only = ArchiveEnvelope {
        public_key: None,
        signature: None,
        ..env.clone()
    };
    rewrite_envelope(&a, &sealed, &pq_only);
    assert_eq!(
        verify_and_attach_archive_with(&a, None, &[], OFF)
            .unwrap_err()
            .0,
        "bad_archive"
    );

    // An old (v1) signed archive: Ed25519 over the bare body, as before NTI-106.
    let ed = load_or_create_key(&d).unwrap();
    let v1 = ArchiveEnvelope {
        signature: Some(hex::encode(ed.sign(env.body.as_bytes()).as_ref())),
        public_key: Some(hex::encode(ed.public_key().as_ref())),
        ..stripped
    };
    rewrite_envelope(&a, &sealed, &v1);
    let ok = verify_and_attach_archive_with(&a, None, trusted, OFF).unwrap();
    assert_eq!(ok.pq_key_id, None);
    assert_eq!(
        verify_and_attach_archive_with(&a, None, trusted, ON)
            .unwrap_err()
            .0,
        "pq_required"
    );
    let _ = fs::remove_dir_all(&d);
}
