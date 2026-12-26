//! File: claude-rust/core/tests/shp21_ui_mods.rs
//! Purpose: SHP-21 with the real `nexus-develop` program: several programs that switch mods at once, and an agent that
//!          cannot switch one on.
//! Security: CWE-362 (shared file), NIST AC-6 (the person's choice). Private temp folder, no network.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use claude_rust_core::ui_mods::EXAMPLE;

struct Data(PathBuf);
impl Drop for Data {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn command(d: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_nexus-develop"));
    c.arg(format!("--nexus-data-dir={}", d.display()))
        .arg("mods")
        .args(args)
        .env_remove("NEXUS_AGENT_RUN")
        .env_remove("NEXUS_BUDGET_ID")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn on(d: &Path) -> Vec<bool> {
    let o = command(d, &["list", "--json"]).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    v["mods"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["on"] == true)
        .collect()
}

#[test]
fn eight_programs_switch_mods_at_once_and_none_is_lost() {
    let d = Data(std::env::temp_dir().join(format!(
        "nexus-um-{}",
        claude_rust_core::rng::random_hex(6).unwrap()
    )));
    std::fs::create_dir_all(d.0.join("mods")).unwrap();
    let names: Vec<String> = (0..8).map(|i| format!("m{i}")).collect();
    for n in &names {
        std::fs::write(d.0.join("mods").join(format!("{n}.json")), EXAMPLE).unwrap();
    }
    for var in ["NEXUS_AGENT_RUN", "NEXUS_BUDGET_ID"] {
        let o = command(&d.0, &["on", "m0"]).env(var, "1").output().unwrap();
        assert_eq!(o.status.code(), Some(1), "an agent switches nothing on");
    }
    assert_eq!(on(&d.0), vec![false; 8]);

    let all: Vec<_> = names
        .iter()
        .map(|n| command(&d.0, &["on", n]).spawn().unwrap())
        .collect();
    for c in all {
        let o = c.wait_with_output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    assert_eq!(on(&d.0), vec![true; 8]);
}
