//! File: crates/nexus-redact/tests/forms.rs
//!
//! Purpose: the ways people and programs write a secret down, the ordinary notes that look similar, and the time the
//! rules take on hostile text.
//! Inputs: fixed texts; made-up tokens put together at run time. Outputs: none.
//! Trust boundary: the text given to `nexus_redact` comes from agents, tools and files.
//! Security: CWE-532 and CWE-312 (missed secrets), CWE-1333 (slow patterns).
//! Dependencies: nexus-redact only.

use nexus_redact::{find_secret, redact_counted, redact_keys, replace_tokens, scan};
use std::time::{Duration, Instant};

/// A token is found in the places where pasted logs, tool output and links put it.
#[test]
fn tokens_are_found_without_a_word_boundary_in_front() {
    let body = "aB3dE5gH7jK9".repeat(6);
    for token in [
        format!("ghp_{}", &body[..36]),
        format!("sk-ant-api03-{body}"),
        format!("AKIA{}", "ABCDEFGHIJ234567"),
        format!("glpat-{}", &body[..20]),
        format!("sk_test_{}", &body[..24]),
        format!("whsec_{}", &body[..32]),
        format!(
            "https://hooks.slack.com/services/T0AB12CD3/B0EF45GH6/{}",
            &body[..24]
        ),
    ] {
        for around in [
            r"log said \n%\n end",
            r#"{"a":"x\\n%"}"#,
            r"\t%",
            "https://h/?q=access%3D%",
            r"\u003d%",
            "MY_%",
            "plain % text",
        ] {
            // The last `%` is the place of the token.
            let (front, back) = around.rsplit_once('%').unwrap();
            let text = format!("{front}{token}{back}");
            assert_eq!(find_secret(&text), Some("token"), "{text}");
            let clean = [
                redact_keys(&text),
                redact_counted(&text).0,
                replace_tokens(&text, "[X]").0,
            ];
            assert!(clean.iter().all(|c| !c.contains(&token)), "{clean:?}");
            assert!(clean[0].starts_with(front), "{}", clean[0]);
            assert!(!scan(&text).is_empty());
        }
    }
}

#[test]
fn named_passwords_are_found_as_people_write_them() {
    for text in [
        "**Password:** %",
        "**password**: %",
        "Password: **%**",
        "| password | % |",
        "| **Password** | `%` |",
        "pwd=%",
        "PASS=%",
        "SMTP_PASS: %",
        r#"auth: { user: "app", pass: "%" }"#,
        "password -> %",
        "password => %",
        "passwort ist %",
        "Password is %.",
        r#"{"name":"DB_PASSWORD","value":"%"}"#,
        r#"{\"name\": \"DB_PASSWORD\", \"value\": \"%\"}"#,
        "- name: DB_PASSWORD\n  value: %",
        "curl -u admin:% https://example.org",
        "curl --user 'admin:%' https://example.org",
    ] {
        let text = text.replace('%', "Hunter2x99");
        assert_eq!(find_secret(&text), Some("secret_value"), "{text}");
        for clean in [redact_keys(&text), redact_counted(&text).0] {
            assert!(!clean.contains("Hunter2x99"), "{clean}");
        }
        assert!(!scan(&text).is_empty(), "{text}");
    }
    // Passwords that look like something else.
    for value in ["abc,123def", "ABC_123_XYZ", "q1.w2(e3r4", "a1;b2;c3"] {
        let text = format!("password: {value}");
        assert_eq!(find_secret(&text), Some("secret_value"), "{text}");
        assert_eq!(redact_keys(&text), "password: [REDACTED]");
    }
    let text = "Authorization: token aB3dE5gH7jK9aB3dE5gH7jK9";
    assert_eq!(find_secret(text), Some("auth_header"));
    assert_eq!(redact_keys(text), "Authorization: token [REDACTED]");
    // A value longer than the part that is looked at goes completely, and the text behind it stays.
    let long = "aB3dE5gH7jK9".repeat(500);
    assert_eq!(
        redact_keys(&format!("password={long} end")),
        "password=[REDACTED] end"
    );
}

/// Words, versions, ids and counts behind `token`, `secret` and `password` are no secrets.
#[test]
fn ordinary_notes_are_left_alone() {
    let begin = concat!("-----BEGIN ", "PRIVATE KEY-----");
    let end = concat!("-----END ", "PRIVATE KEY-----");
    assert_eq!(
        find_secret(&format!("The file looks like this:\n{begin}\n...\n{end}\n")),
        None
    );
    for text in [
        concat!("Token: th_", "0123456789abcdef"),
        "commit token: 73006b6da",
        "The access token is 1024-bit long.",
        "The token is base64url-encoded in v2.",
        "token: cl100k_base",
        "eos_token: im_end_151645",
        "secret: my-app-secret-v2",
        "credentials: db-credentials-v1",
        "secret: vault:kv/data/app1",
        "The password is 12-character minimum",
        "password is 2-factor protected",
        "The secret is KMS-wrapped2",
        "token: SessionToken2, secret: SecretBox32",
        "PASS: test_login_2 in 14 ms",
        "| 54 tests pass | `2026-12-06_221000Z_runtime-latency_7cf0781` |",
        "signing_key: Option<(&[u8; 32], &str)>",
        "| token | string32 | the session |",
        "key = derive2(salt, x)",
        "docker run --user app:app2 web",
        "pwd=/srv/app1",
    ] {
        assert_eq!(find_secret(text), None, "{text}");
    }
    // Packs and share packages keep the words too, as before 2026-12-26.
    for text in [
        "The access token is 1024-bit long.",
        "password is 2-factor protected",
    ] {
        assert_eq!(redact_counted(text), (text.to_string(), 0));
    }
}

/// CWE-1333: long runs of names, with and without a real value, take time in proportion to their length. The limit is
/// generous because this runs unoptimised on a busy machine; before the fix 64 KiB took 18 s optimised, and four times
/// the text sixteen times as long.
#[test]
fn many_names_in_a_row_do_not_make_the_rules_slow() {
    const SIZE: usize = 256 * 1024;
    for unit in [
        "token=",
        "password=a",
        "token:",
        "token ",
        "password ",
        "bearer ",
        "password=a,",
        "pwd=(",
        "authorization:",
        concat!("tok", "en=aB3dE5gH7jK9 "),
        "ghp_",
        "sk-",
        "-u a:",
        "a://b:",
        "a@",
        "eyJaaaaaaaa.",
        concat!("-----BEGIN ", "PRIVATE KEY-----\n"),
    ] {
        let text = unit.repeat(SIZE / unit.len());
        let start = Instant::now();
        let _ = find_secret(&text);
        let _ = redact_counted(&text);
        let _ = redact_keys(&text);
        let _ = scan(&text);
        let took = start.elapsed();
        assert!(took < Duration::from_secs(30), "{unit:?} took {took:?}");
    }
}
