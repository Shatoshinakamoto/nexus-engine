//! Tests for writing a join file from a gateway's setup folder (Gateway view, src/issue.rs).
//!
//! Trust boundary exercised: the setup folder's files are read as untrusted text (CWE-20); the token never shows in
//! errors or debug output (CWE-532); the output is created new, owner-only, never over an existing file (CWE-59,
//! CWE-522). The certificate below is a throwaway self-signed test certificate (its key was deleted); the token is a
//! fixed dummy, not a secret. The pin was computed with `openssl x509 -outform DER | openssl dgst -sha256`.

use nexus_p2p_core::issue::{
    format_utc, issue, issue_with, leaf_pin, write_new, IssueError, MAX_HOURS,
};
use nexus_p2p_core::join::parse_utc;
use nexus_p2p_core::JoinFile;
use std::fs;
use std::path::{Path, PathBuf};

const CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBgzCCASmgAwIBAgIUHNkfldKUL0UcAFDTJ7RHL1q1zOEwCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMdGVzdC1nYXRld2F5MB4XDTI2MTExNjAyNDMyNFoXDTM2MTEx
MzAyNDMyNFowFzEVMBMGA1UEAwwMdGVzdC1nYXRld2F5MFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAE/8PcVQPY3t4Q97fl0+Z6BBOq7+Q7DaHZWi0Z3VgMtGvheoTC
oEWGD88mlVcjd9Is34grqF5MQnfx4yOdNQrEh6NTMFEwHQYDVR0OBBYEFEwQBqDG
VokPTAlR1fbvCRomG92RMB8GA1UdIwQYMBaAFEwQBqDGVokPTAlR1fbvCRomG92R
MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAKzWwJNHxkL/54Th
O+oJWDzcoM6pm2OYUGjpUHhBWr3GAiBqVJoHzOcZ0dV5VSGNSUyzM2Tzt7r5VDsl
df5P+ON2/g==
-----END CERTIFICATE-----
";
const PIN: &str = "0b816ece0e79da7f331a3c9d8ff8e9554a0e5d663d09dcae745070f0f3e343c0";
const TOKEN: &str = "dummy-enroll-token-not-a-secret-0123456789";
const NOW: i64 = 1_794_758_400; // 2026-11-15T16:00:00Z

/// A fresh gateway setup folder, as setup.sh --role gateway leaves it, in the test's own temp folder.
fn gateway_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("p2p-issue-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    for sub in ["gateway", "tls/server", "secrets"] {
        fs::create_dir_all(d.join(sub)).unwrap();
    }
    fs::write(d.join(".env"), "P2P_NODE_NAME=volunteer-node\nP2P_GATEWAY_ID=volunteer-gw\nP2P_PUBLIC_HOST=gw.example.org\n").unwrap();
    fs::write(
        d.join("gateway/gateway_public_key_hex"),
        format!("{}\n", "a".repeat(64)),
    )
    .unwrap();
    fs::write(d.join("gateway/ca.pem"), CERT).unwrap();
    fs::write(d.join("tls/server/tls.crt"), CERT).unwrap();
    fs::write(d.join("secrets/enroll_token"), format!("{TOKEN}\n")).unwrap();
    d
}

#[test]
fn utc_round_trip() {
    for t in [0, NOW, 951_782_400 /* 2000-02-29 */, 4_102_444_799] {
        assert_eq!(parse_utc(&format_utc(t)), Some(t), "{t}");
    }
    assert_eq!(format_utc(NOW), "2026-11-15T16:00:00Z");
}

#[test]
fn pin_matches_openssl() {
    assert_eq!(leaf_pin(CERT).as_deref(), Some(PIN));
    assert_eq!(leaf_pin("no certificate"), None);
    assert_eq!(
        leaf_pin("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"),
        None
    );
}

#[test]
fn issues_a_file_the_importer_accepts() {
    let d = gateway_dir("ok");
    let got = issue(&d, NOW, 24).unwrap();
    assert_eq!(got.gateway_url, "https://gw.example.org:8090");
    assert_eq!(got.expires, "2026-11-16T16:00:00Z");
    // SECURITY: debug output never holds the token (CWE-532).
    assert!(!format!("{got:?}").contains(TOKEN));
    let back = JoinFile::parse(got.text(), NOW).unwrap();
    assert_eq!(back.gateway_id, "volunteer-gw");
    assert_eq!(back.tls_pins, vec![PIN.to_string()]);
    assert!(back.ca_pem.is_some());
    // The written file is new and owner-only; a second write to the same name is refused.
    let out = d.join("for-alice.p2pjoin");
    write_new(&out, &got).unwrap();
    assert_eq!(fs::read_to_string(&out).unwrap(), got.text());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&out).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(matches!(write_new(&out, &got), Err(IssueError::Write(_))));
    assert!(matches!(
        write_new(Path::new("relative.p2pjoin"), &got),
        Err(IssueError::Write(_))
    ));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn refuses_what_a_volunteer_could_not_use() {
    let check = |name: &str, f: &dyn Fn(&Path), want: fn(&IssueError) -> bool| {
        let d = gateway_dir(name);
        f(&d);
        let e = issue(&d, NOW, 24).unwrap_err();
        assert!(want(&e), "{name}: {e:?}");
        // SECURITY: no error carries the token (CWE-532).
        assert!(!e.to_string().contains(TOKEN), "{name}");
        let _ = fs::remove_dir_all(&d);
    };
    check(
        "no-pubkey",
        &|d| fs::remove_file(d.join("gateway/gateway_public_key_hex")).unwrap(),
        |e| matches!(e, IssueError::Missing(_)),
    );
    check(
        "no-host",
        &|d| {
            fs::write(
                d.join(".env"),
                "P2P_GATEWAY_ID=volunteer-gw\nP2P_PUBLIC_HOST=\n",
            )
            .unwrap()
        },
        |e| matches!(e, IssueError::Missing(_)),
    );
    check(
        "bad-host",
        &|d| {
            fs::write(
                d.join(".env"),
                "P2P_GATEWAY_ID=gw\nP2P_PUBLIC_HOST=evil.org/x\n",
            )
            .unwrap()
        },
        |e| matches!(e, IssueError::Invalid(_)),
    );
    check(
        "bad-key",
        &|d| fs::write(d.join("gateway/gateway_public_key_hex"), "zz").unwrap(),
        |e| matches!(e, IssueError::SelfCheck(_)),
    );
    check(
        "key-as-ca",
        &|d| {
            fs::write(
                d.join("gateway/ca.pem"),
                // Split so docs test T2-F20-03 (private-key scan) does not flag this fake block.
                concat!("-----BEGIN ", "PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
            )
            .unwrap()
        },
        |e| matches!(e, IssueError::SelfCheck(_)),
    );
    check(
        "short-token",
        &|d| fs::write(d.join("secrets/enroll_token"), "short").unwrap(),
        |e| matches!(e, IssueError::SelfCheck(_)),
    );
    check(
        "no-cert",
        &|d| fs::write(d.join("tls/server/tls.crt"), "nothing").unwrap(),
        |e| matches!(e, IssueError::Invalid(_)),
    );
    let d = gateway_dir("hours");
    assert_eq!(issue(&d, NOW, 0).unwrap_err(), IssueError::Hours);
    assert_eq!(
        issue(&d, NOW, MAX_HOURS + 1).unwrap_err(),
        IssueError::Hours
    );
    assert!(issue(&d, NOW, MAX_HOURS).is_ok());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_gateway_behind_nat_gets_its_relay_name_and_relay() {
    let d = gateway_dir("reach");
    let name = "0123456789abcdef0123456789abcdef01234567.reach.p2p-ai.invalid";
    fs::write(
        d.join(".env"),
        format!("P2P_GATEWAY_ID=volunteer-gw\nP2P_PUBLIC_HOST=\nP2P_REACH_RELAY=https://relay.example.org:8443\nP2P_REACH_NAME={name}\n"),
    )
    .unwrap();
    let got = issue(&d, NOW, 24).unwrap();
    assert_eq!(got.gateway_url, format!("https://{name}:8090"));
    let back = JoinFile::parse(got.text(), NOW).unwrap();
    assert_eq!(
        back.reach_relays,
        vec!["https://relay.example.org:8443".to_string()]
    );
    assert!(back.reach_rendezvous.is_empty());
    assert!(!got.text().contains("reach_rendezvous"));
    // Phase 3b: rendezvous services from P2P_REACH_RENDEZVOUS come with the relays.
    fs::write(
        d.join(".env"),
        format!("P2P_GATEWAY_ID=volunteer-gw\nP2P_PUBLIC_HOST=\nP2P_REACH_RELAY=https://relay.example.org:8443\nP2P_REACH_NAME={name}\nP2P_REACH_RENDEZVOUS=https://hub.example.org:8443,https://dir.example.org\n"),
    )
    .unwrap();
    let got = issue(&d, NOW, 24).unwrap();
    let back = JoinFile::parse(got.text(), NOW).unwrap();
    assert_eq!(
        back.reach_rendezvous,
        vec![
            "https://hub.example.org:8443".to_string(),
            "https://dir.example.org".to_string()
        ]
    );
    // Rendezvous-only (setup.sh --rendezvous without --relay, 2026-12-07): no relays, the rendezvous list only.
    fs::write(
        d.join(".env"),
        format!("P2P_GATEWAY_ID=volunteer-gw\nP2P_PUBLIC_HOST=\nP2P_REACH_RELAY=\nP2P_REACH_NAME={name}\nP2P_REACH_RENDEZVOUS=https://hub.example.org\n"),
    )
    .unwrap();
    let got = issue(&d, NOW, 24).unwrap();
    assert!(!got.text().contains("reach_relays"));
    let back = JoinFile::parse(got.text(), NOW).unwrap();
    assert!(back.reach_relays.is_empty());
    assert_eq!(
        back.reach_rendezvous,
        vec!["https://hub.example.org".to_string()]
    );
    // A relay name with neither a relay nor a rendezvous service is refused.
    fs::write(
        d.join(".env"),
        format!("P2P_GATEWAY_ID=volunteer-gw\nP2P_PUBLIC_HOST=\nP2P_REACH_RELAY=\nP2P_REACH_NAME={name}\nP2P_REACH_RENDEZVOUS=\n"),
    )
    .unwrap();
    assert!(matches!(issue(&d, NOW, 24), Err(IssueError::Missing(_))));
    // A public host name wins: the direct path, no relays in the file (older apps refuse unknown fields).
    fs::write(
        d.join(".env"),
        format!("P2P_GATEWAY_ID=volunteer-gw\nP2P_PUBLIC_HOST=gw.example.org\nP2P_REACH_RELAY=https://relay.example.org\nP2P_REACH_NAME={name}\n"),
    )
    .unwrap();
    let got = issue(&d, NOW, 24).unwrap();
    assert_eq!(got.gateway_url, "https://gw.example.org:8090");
    assert!(!got.text().contains("reach_relays"));
    // A relay name that is not one is refused.
    fs::write(
        d.join(".env"),
        "P2P_GATEWAY_ID=volunteer-gw\nP2P_REACH_RELAY=https://relay.example.org\nP2P_REACH_NAME=gw.example.org\n",
    )
    .unwrap();
    assert!(matches!(issue(&d, NOW, 24), Err(IssueError::Missing(_))));
    let _ = fs::remove_dir_all(&d);
}

/// ADR-039 M4: a Dev-Orchestrator issues owner files (with the token) and slot invitations (without it).
#[test]
fn a_dev_orchestrator_issues_owner_files_and_slot_invitations() {
    // A plain gateway: no role in the file, and no slot invitation.
    let d = gateway_dir("plain-slot");
    assert!(!issue(&d, NOW, 24).unwrap().text().contains("\"role\""));
    assert!(matches!(
        issue_with(&d, NOW, 24, true),
        Err(IssueError::Missing(_))
    ));
    // A Dev-Orchestrator.
    let d = gateway_dir("orch");
    let env = fs::read_to_string(d.join(".env")).unwrap();
    fs::write(
        d.join(".env"),
        format!("{env}P2P_GATEWAY_ROLE=dev-orchestrator\n"),
    )
    .unwrap();
    let owner = issue(&d, NOW, 24).unwrap();
    assert!(owner.text().contains(TOKEN));
    assert_eq!(
        JoinFile::parse(owner.text(), NOW).unwrap().role,
        "dev-orchestrator"
    );
    // SECURITY: the slot invitation never reads or carries the token (CWE-200).
    fs::remove_file(d.join("secrets/enroll_token")).unwrap();
    let slot = issue_with(&d, NOW, 24, true).unwrap();
    assert!(!slot.text().contains("enroll_token"));
    assert_eq!(
        JoinFile::parse(slot.text(), NOW).unwrap().role,
        "dev-orchestrator"
    );
    // An unknown role in .env is refused.
    let d = gateway_dir("badrole");
    let env = fs::read_to_string(d.join(".env")).unwrap();
    fs::write(d.join(".env"), format!("{env}P2P_GATEWAY_ROLE=hub\n")).unwrap();
    assert!(matches!(
        issue(&d, NOW, 24),
        Err(IssueError::Invalid("gateway role"))
    ));
}
