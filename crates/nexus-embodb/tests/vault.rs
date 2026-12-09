//! File: crates/nexus-embodb/tests/vault.rs
//!
//! Purpose: EMB-17 fact vault tests: blind form filling (handles in, values only for allowed targets), deny by
//! default, ask-first approval, daily cap, all-or-nothing fill, AES-GCM tamper and row-swap detection, use log
//! without values, leak scan, key file permissions, and malicious template/target input.
//!
//! Security tests: CWE-311/312 (no plaintext in the database file), CWE-353 (tamper), CWE-862 (target allow-list),
//! CWE-770 (cap), CWE-532 (log has no values), CWE-20 (names, targets, templates validated).

use nexus_embodb::vault::{handles, load_or_create_key, valid_target, Policy, Vault};

fn pol(allow: &[&str], ask: bool, max: u32) -> Policy {
    Policy {
        allow: allow.iter().map(|s| s.to_string()).collect(),
        ask_first: ask,
        max_per_day: max,
    }
}

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("embodb-vault-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn blind_fill_policies_and_log() {
    let v = Vault::memory(&[7u8; 32]).unwrap();
    v.put(
        "address.home.street",
        "12 Juniper Lane",
        &pol(&["site:*.dmv.example", "app:notepad"], false, 5),
    )
    .unwrap();
    v.put(
        "card.expiry",
        "09/31",
        &pol(&["site:shop.example"], true, 2),
    )
    .unwrap();
    // The model-side view has names and policies only.
    let listed = serde_json::to_string(&v.list().unwrap()).unwrap();
    assert!(listed.contains("address.home.street") && !listed.contains("Juniper"));

    let form = "Street: {vault:address.home.street}\nNote: renew please";
    // Allowed target: filled.
    assert_eq!(
        v.fill(form, "site:renew.dmv.example", false).unwrap(),
        "Street: 12 Juniper Lane\nNote: renew please"
    );
    // Deny by default: bare domain, look-alike and other sites refused.
    for t in [
        "site:dmv.example",
        "site:evildmv.example",
        "site:renew.dmv.example.evil",
        "app:browser",
    ] {
        assert_eq!(v.fill(form, t, false).unwrap_err().0, "not_allowed", "{t}");
    }
    // ask_first needs approval; all-or-nothing when mixed with a ready field.
    let both = "{vault:address.home.street} / {vault:card.expiry}";
    assert_eq!(
        v.fill(both, "site:shop.example", false).unwrap_err().0,
        "not_allowed"
    );
    let c = v
        .check("{vault:card.expiry} {vault:nope.x}", "site:shop.example")
        .unwrap();
    assert_eq!(c.needs_approval, vec!["card.expiry"]);
    assert_eq!(
        c.refused,
        vec![("nope.x".to_string(), "unknown_field".to_string())]
    );
    assert_eq!(
        v.fill("{vault:card.expiry}", "site:shop.example", false)
            .unwrap_err()
            .0,
        "needs_approval"
    );
    assert_eq!(
        v.fill("{vault:card.expiry}", "site:shop.example", true)
            .unwrap(),
        "09/31"
    );
    assert_eq!(
        v.fill("{vault:card.expiry}", "site:shop.example", true)
            .unwrap(),
        "09/31"
    );
    // Daily cap of 2 reached.
    assert_eq!(
        v.fill("{vault:card.expiry}", "site:shop.example", true)
            .unwrap_err()
            .0,
        "rate_limited"
    );
    // The log has names, targets and outcomes, never values.
    let log = format!("{:?}", v.uses(100).unwrap());
    assert!(
        log.contains("rate_limited")
            && log.contains("not_allowed")
            && log.contains("needs_approval")
    );
    assert!(!log.contains("Juniper") && !log.contains("09/31"));
    // Leak scan finds values in text that left the executor; handles alone are clean.
    assert_eq!(
        v.leak_scan("model wrote: {vault:address.home.street}")
            .unwrap(),
        Vec::<String>::new()
    );
    assert_eq!(
        v.leak_scan("oops: 12 JUNIPER lane").unwrap(),
        vec!["address.home.street"]
    );
    assert!(v.forget("card.expiry").unwrap());
    assert_eq!(
        v.fill("{vault:card.expiry}", "site:shop.example", true)
            .unwrap_err()
            .0,
        "unknown_field"
    );
}

#[test]
fn hostile_input_refused() {
    let v = Vault::memory(&[1u8; 32]).unwrap();
    for bad in [
        "",
        "Upper.case",
        "a..b",
        "a/b",
        "a b",
        "../x",
        &"a".repeat(97),
    ] {
        assert_eq!(
            v.put(bad, "x", &pol(&["app:x"], false, 1)).unwrap_err().0,
            "bad_name",
            "{bad}"
        );
    }
    assert_eq!(
        v.put("a", "", &pol(&["app:x"], false, 1)).unwrap_err().0,
        "bad_value"
    );
    assert_eq!(
        v.put("a", &"x".repeat(4097), &pol(&["app:x"], false, 1))
            .unwrap_err()
            .0,
        "bad_value"
    );
    for p in [
        pol(&[], false, 1),
        pol(&["site:*"], false, 1),
        pol(&["http://x"], false, 1),
        pol(&["app:x"], false, 0),
    ] {
        assert_eq!(v.put("a", "x", &p).unwrap_err().0, "bad_policy");
    }
    for t in [
        "site:*.x.example",
        "site:X.example",
        "file:/etc/passwd",
        "app:",
        "site:a..b",
    ] {
        assert!(!valid_target(t, false), "{t}");
    }
    assert_eq!(
        v.fill("{vault:a}", "site:*.x.example", true).unwrap_err().0,
        "bad_target"
    );
    for t in ["{vault:}", "{vault:a", "{vault:A}", "{vault:a b}"] {
        assert_eq!(handles(t).unwrap_err().0, "bad_template", "{t}");
    }
    // EMB-17 study: a model wrote a bare "vault:birth.date"; refuse look-alikes instead of typing them.
    for t in ["{\"DOB\": \"vault:birth.date\"}", "{vault:a} and vault:b"] {
        assert_eq!(handles(t).unwrap_err().0, "malformed_handle", "{t}");
        assert_eq!(
            v.fill(t, "site:x.example", true).unwrap_err().0,
            "malformed_handle"
        );
    }
    let many = "{vault:a}".repeat(65);
    assert_eq!(handles(&many).unwrap_err().0, "too_many_handles");
    // Text without handles passes through unchanged and resolves nothing.
    assert_eq!(
        v.fill("plain {not a handle}", "app:x", false).unwrap(),
        "plain {not a handle}"
    );
}

#[test]
fn encrypted_at_rest_tamper_and_key_file() {
    let dir = tmp("file");
    let keys = dir.join("new").join("keys");
    let key = load_or_create_key(&keys).unwrap();
    assert_eq!(
        load_or_create_key(&keys).unwrap(),
        key,
        "same key on reload"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(keys.join(nexus_embodb::vault::VAULT_KEY_FILE)).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
    }
    let db = dir.join("vault.db");
    {
        let v = Vault::open(&db, &key).unwrap();
        v.put("id.passport", "X1234567QZ", &pol(&["app:forms"], false, 3))
            .unwrap();
        v.put("id.other", "SECONDVALUE", &pol(&["app:forms"], false, 3))
            .unwrap();
    }
    // SECURITY: no plaintext in the database file (CWE-312).
    let bytes = std::fs::read(&db).unwrap();
    assert!(!bytes.windows(10).any(|w| w == b"X1234567QZ"));
    // Wrong key: fails closed.
    let v = Vault::open(&db, &[9u8; 32]).unwrap();
    assert_eq!(
        v.fill("{vault:id.passport}", "app:forms", false)
            .unwrap_err()
            .0,
        "crypto"
    );
    // Row swap (ciphertext moved to another field) and tampering are detected by AES-GCM with the name as AAD.
    let con = rusqlite::Connection::open(&db).unwrap();
    con.execute(
        "UPDATE fields SET nonce=(SELECT nonce FROM fields WHERE name='id.other'), ct=(SELECT ct FROM fields WHERE name='id.other') WHERE name='id.passport'",
        [],
    )
    .unwrap();
    let v = Vault::open(&db, &key).unwrap();
    assert_eq!(
        v.fill("{vault:id.passport}", "app:forms", false)
            .unwrap_err()
            .0,
        "crypto"
    );
    assert_eq!(
        v.fill("{vault:id.other}", "app:forms", false).unwrap(),
        "SECONDVALUE"
    );
    con.execute(
        "UPDATE fields SET ct=zeroblob(length(ct)) WHERE name='id.other'",
        [],
    )
    .unwrap();
    assert_eq!(
        v.fill("{vault:id.other}", "app:forms", false)
            .unwrap_err()
            .0,
        "crypto"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_never_returns_values_and_cli_reads_value_from_stdin() {
    use nexus_embodb::mcp::Server;
    let v = Vault::memory(&[3u8; 32]).unwrap();
    v.put(
        "size.shoe",
        "EU-43-wide",
        &pol(&["site:shoes.example"], false, 5),
    )
    .unwrap();
    let mut s = Server {
        atlas: None,
        ledger: None,
        code: None,
        skills: None,
        competence: None,
        trails: None,
        voices: None,
        vault: Some(v),
        allow_write: true,
    };
    let tools = serde_json::to_string(&s.tools()).unwrap();
    assert!(tools.contains("vault_list") && tools.contains("vault_check"));
    assert!(
        !tools.contains("vault_fill") && !tools.contains("vault_put"),
        "no value-returning or writing tool"
    );
    let mut args = serde_json::Map::new();
    let out = s.call("vault_list", &args).unwrap().to_string();
    assert!(out.contains("size.shoe") && !out.contains("EU-43"));
    args.insert("template".into(), "Size: {vault:size.shoe}".into());
    args.insert("target".into(), "site:shoes.example".into());
    let out = s.call("vault_check", &args).unwrap().to_string();
    assert!(
        out.contains("\"ready\":[\"size.shoe\"]") && !out.contains("EU-43"),
        "{out}"
    );

    // CLI: value from stdin, list without values, fill for an allowed target only.
    let dir = tmp("cli");
    let exe = env!("CARGO_BIN_EXE_nexus-embodb");
    let db = dir.join("v.db");
    let kd = dir.join("keys");
    let base = |cmd: &str| {
        let mut c = std::process::Command::new(exe);
        c.args([
            cmd,
            "--vault",
            db.to_str().unwrap(),
            "--key-dir",
            kd.to_str().unwrap(),
        ]);
        c
    };
    use std::io::Write;
    let mut child = base("vault-put")
        .args(["--name", "contact.phone", "--allow", "app:forms"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"+1 555 0100\n")
        .unwrap();
    assert!(child.wait_with_output().unwrap().status.success());
    let out = base("vault-list").output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("contact.phone") && !text.contains("555"),
        "{text}"
    );
    let tpl = dir.join("t.txt");
    std::fs::write(&tpl, "Phone: {vault:contact.phone}").unwrap();
    let fill = |target: &str| {
        base("vault-fill")
            .args(["--template", tpl.to_str().unwrap(), "--target", target])
            .output()
            .unwrap()
    };
    let ok = fill("app:forms");
    assert!(String::from_utf8_lossy(&ok.stdout).contains("+1 555 0100"));
    assert!(
        !fill("app:chat").status.success(),
        "not allowed for another target"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
