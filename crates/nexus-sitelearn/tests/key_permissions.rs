//! File: crates/nexus-sitelearn/tests/key_permissions.rs
//!
//! Purpose: the bundle signing key is private to the account that made it (CWE-732, NIST AC-6 / SC-12):
//! a missing key folder is created, the key is 0600 on Unix, and on Windows both the key and a folder the loader
//! created carry only owner entries (no inherited ACE, no Users / Authenticated Users / Everyone). Found by the
//! embodied-databases PC run on 2026-12-09, where keys inherited the folder's ACL. A key that other accounts can read
//! is refused, because it may have been copied.

use nexus_sitelearn::bundle::{load_or_create_key, public_key_hex};
use ring::signature::KeyPair;

#[test]
fn signing_key_is_owner_only_and_folder_is_created() {
    let root = std::env::temp_dir().join(format!("sitelearn-keyperm-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let dir = root.join("new").join("keys");
    let k = load_or_create_key(&dir).unwrap();
    assert_eq!(
        hex::encode(k.public_key().as_ref()),
        public_key_hex(&dir).unwrap(),
        "the same key is loaded again"
    );
    let key_file = std::fs::read_dir(&dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&key_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    #[cfg(windows)]
    for (what, path) in [("key", &key_file), ("key folder", &dir)] {
        let out = std::process::Command::new("icacls")
            .arg(path)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(out.status.success(), "{text}");
        assert!(!text.contains("(I)"), "inherited ACE on {what}: {text}");
        for group in ["Authenticated Users", "BUILTIN\\Users", "Everyone"] {
            assert!(!text.contains(group), "{group} on {what}: {text}");
        }
    }
    // Opened to every account (S-1-1-0 is Everyone): refused by name, and still refused at the second try.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    #[cfg(windows)]
    {
        let out = std::process::Command::new("icacls")
            .arg(&key_file)
            .args(["/grant", "*S-1-1-0:(R)"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }
    for _ in 0..2 {
        assert_eq!(load_or_create_key(&dir).unwrap_err().0, "key_not_private");
    }
    let _ = std::fs::remove_dir_all(&root);
}
