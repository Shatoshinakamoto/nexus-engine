// =============================================================================
// File: crates/nexus-share/tests/kubo_vectors.rs
// Purpose: prove the share package content ids and CAR bytes equal Kubo's (plan row CSH-2): a folder packed by
//          `nexus_share::unixfs::add_dir` must have the CID `ipfs add -r --cid-version=1` gives, and the CAR from
//          `MemStore::write_car` must be byte-identical to `ipfs dag export` (Kubo 0.39.0, made 2026-12-21; the
//          exact commands are in docs/files/share-package-format.md).
// Security: NIST SI-7 / CWE-345: if the ids drift from IPFS, content fetched from IPFS providers would fail
//          verification (fail closed) instead of being trusted; this test keeps both worlds addressing the same bytes.
// Dependencies: nexus-share, sha2 (test only).
// =============================================================================

use nexus_share::car::{read_car, MemStore, ReadLimits};
use nexus_share::unixfs::{add_dir, unpack, UnpackLimits};
use sha2::{Digest, Sha256};

fn pat(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 7 + 3) % 251) as u8).collect()
}

#[test]
fn package_folder_and_car_match_kubo() {
    let d = std::env::temp_dir().join(format!("nxshare-kubo-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let pkg = d.join("pkg");
    std::fs::create_dir_all(pkg.join("sub")).unwrap();
    std::fs::write(pkg.join("README.md"), b"# Demo\n\nA test package.\n").unwrap();
    std::fs::write(pkg.join("manifest.json"), br#"{"format":"nexus-share-v1"}"#).unwrap();
    std::fs::write(pkg.join("sub/a.bin"), pat(300_000)).unwrap();

    let mut ms = MemStore::default();
    let root = add_dir(&pkg, &mut ms).unwrap();
    assert_eq!(
        root.cid.to_string(),
        "bafybeid464hd22qfmka7mekb5doaod5grmewrmkl3kpwzoly4hurbv756i"
    );

    let car = ms.write_car(&root.cid, Vec::new()).unwrap();
    assert_eq!(car.len(), 300_701);
    assert_eq!(
        hex::encode(Sha256::digest(&car)),
        "c0df765cdb3e984fb4bd50db10c76af25219ae18e89405852d7b39220adb95e3"
    );

    // Read it back with verification and unpack it: same bytes come out.
    let (r, store) = read_car(
        &car[..],
        ReadLimits {
            max_total_bytes: 1 << 20,
            max_blocks: 64,
        },
    )
    .unwrap();
    assert_eq!(r, root.cid);
    let out = d.join("out");
    unpack(
        &store,
        &r,
        &out,
        UnpackLimits {
            max_total_bytes: 1 << 20,
            max_files: 10,
        },
    )
    .unwrap();
    assert_eq!(std::fs::read(out.join("sub/a.bin")).unwrap(), pat(300_000));
    // A second unpack into an existing folder is refused.
    assert!(unpack(
        &store,
        &r,
        &out,
        UnpackLimits {
            max_total_bytes: 1 << 20,
            max_files: 10
        }
    )
    .is_err());
    std::fs::remove_dir_all(&d).ok();
}
