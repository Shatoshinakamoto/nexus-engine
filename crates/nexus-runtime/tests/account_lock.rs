//! File: crates/nexus-runtime/tests/account_lock.rs
//!
//! Purpose: with `NEXUS_ONLY_MY_ACCOUNT` the program `nexus-runtime` answers its own account and nobody else on the same
//! computer; without it nothing changes (easy-use plan row `UIX-21`). The work is in the shared file
//! crates/nexus-p2p-profile/tests/support/second_account.rs.
//!
//! Security: CWE-306, CWE-668; NIST AC-3, IA-3. Trust boundaries: none crossed; the program listens on 127.0.0.1 with a
//! temporary folder. Dependencies: none.
#![cfg(target_os = "linux")]

#[path = "../../nexus-p2p-profile/tests/support/second_account.rs"]
mod second_account;

#[test]
fn another_account_gets_nothing_when_the_lock_is_on() {
    let dir = std::env::temp_dir().join(format!("nexus-runtime-account-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    second_account::check(
        |port| {
            let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_nexus-runtime"));
            c.args(["serve", "--host", "127.0.0.1", "--port", &port.to_string()])
                .arg("--models-dir")
                .arg(&dir)
                .env("HOME", &dir)
                .current_dir(&dir);
            c
        },
        &[
            ("GET", "/health"),
            ("GET", "/v1/models"),
            ("POST", "/v1/chat/completions"),
            ("DELETE", "/no/such/route"),
        ],
    );
    let _ = std::fs::remove_dir_all(&dir);
}
