// =============================================================================
// File: crates/nexus-bench/tests/cli_options.rs
// Purpose: runs the real `nexus-bench` program with command lines it must refuse (plan row NBS-56) and checks that
//          nothing was read, written or created, and that the docs page shows the help text of the program.
//          The table itself is tested in src/cli.rs. Also: `key` makes a signing key once.
// Inputs / trust boundaries: fixed command lines; a new temporary folder per test; docs/commands/nexus-bench.md.
// Security: CWE-636 / CWE-20 (a mistyped security option stops the tool), CWE-150 (escaped error text). No network,
//          no real key: a refused command must not even create its key folder.
// Dependencies: std, serde_json; the program under test (built by Cargo).
// =============================================================================

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use nexus_bench::cli::{COMMANDS, USAGE};

/// A new empty folder of this test, removed at the end of its scope.
struct Folder(PathBuf);

impl Folder {
    fn new(name: &str) -> Folder {
        let p = std::env::temp_dir().join(format!("nexus-bench-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir(&p).expect("temporary folder");
        Folder(p)
    }
    fn entries(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(dir: &Path, words: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nexus-bench"))
        .args(words)
        .current_dir(dir)
        .env_remove("NEXUS_REQUIRE_PQ")
        .output()
        .expect("nexus-bench runs")
}

/// Runs a command line that must be refused as a usage error, and returns the first line of standard error.
fn refused(dir: &Path, words: &[&str]) -> String {
    let o = run(dir, words);
    let err = String::from_utf8(o.stderr).unwrap();
    assert_eq!(o.status.code(), Some(2), "{words:?}: {err}");
    assert!(o.stdout.is_empty(), "{words:?}");
    err.lines().next().unwrap_or_default().to_string()
}

/// Every command refuses a mistyped option before it reads anything: the paths named here do not exist, and an
/// attempt to read one would give another message and exit code 1.
#[test]
fn every_command_stops_at_a_mistyped_option() {
    let d = Folder::new("all");
    for c in COMMANDS {
        for sub in c.words.split(' ').next_back().unwrap().split('|') {
            let mut w: Vec<&str> = c.words.split(' ').collect();
            *w.last_mut().unwrap() = sub;
            w.extend(std::iter::repeat_n("no-such-file", c.arguments.0));
            let two = [&w[..], &["--requir-pq"]].concat();
            assert_eq!(refused(&d.0, &two), "error: unknown option \"--requir-pq\"");
            let one = [&w[..], &["-require-pq"]].concat();
            assert_eq!(refused(&d.0, &one), "error: unknown option \"-require-pq\"");
        }
    }
    assert!(d.entries().is_empty());
}

/// The faults this row closes, each with a file that would have been read, signed or written.
#[test]
fn nothing_is_signed_or_written() {
    let d = Folder::new("write");
    std::fs::write(d.0.join("r.json"), "{}").unwrap();
    let sign = ["sign-result", "r.json", "--key-dir", "keys"];
    // The value of --out left out: this wrote a file named `--pq`, without the post-quantum signature.
    let e = refused(&d.0, &[&sign[..], &["--out", "--pq"]].concat());
    assert_eq!(e, "error: option \"--out\" needs a value");
    // --require-pq where --pq was meant: this signed without the post-quantum key.
    let e = refused(
        &d.0,
        &[&sign[..], &["--out", "s.json", "--require-pq"]].concat(),
    );
    assert_eq!(e, "error: unknown option \"--require-pq\"");
    // Two values: the first was dropped.
    let e = refused(
        &d.0,
        &[&sign[..], &["--out", "a.json", "--out", "b.json"]].concat(),
    );
    assert_eq!(e, "error: option \"--out\" given more than once");
    // A second file was skipped.
    let e = refused(&d.0, &["cite", "r.json", "r.json"]);
    assert_eq!(e, "error: unexpected argument \"r.json\"");
    // Options that exclude each other, or that do nothing without another one.
    let reveal = [
        "judge",
        "reveal",
        "--commit",
        "r.json",
        "--secret",
        "r.json",
        "--calibration",
    ];
    let e = refused(
        &d.0,
        &[
            &reveal[..],
            &["--candidate", "c", "--key-dir", "keys", "--out", "o.json"],
        ]
        .concat(),
    );
    assert_eq!(e, "usage:");
    let fit = [
        "irt", "fit", "r.json", "--out", "o.json", "--anchor", "math=a,b", "--anchor", "math=c,d",
    ];
    assert_eq!(refused(&d.0, &fit), "usage:");
    let key = "ab".repeat(32);
    let check = [
        "host",
        "check",
        "r.json",
        "--model",
        "c",
        "--benchmark",
        "gsm8k",
        "--min",
        "0.5",
    ];
    for more in [["--admitted", key.as_str()], ["--tolerance", "900"]] {
        let o = run(&d.0, &[&check[..], &more].concat());
        assert_eq!(
            String::from_utf8(o.stderr).unwrap(),
            "error: missing_confirmed\n"
        );
        assert_eq!(o.status.code(), Some(1));
    }
    // Neither a key folder nor an output file was made.
    assert_eq!(d.entries(), ["r.json"]);
}

/// `key` makes the keys once, owner-only, and then shows the same public key; `sign-*` uses them. A damaged key file
/// is an error, never a reason to make a new key: the provider's name on the network would change unnoticed.
#[test]
fn key_is_made_once() {
    let d = Folder::new("key");
    let shown = |words: &[&str]| -> String {
        let o = run(&d.0, words);
        assert_eq!(
            o.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
        let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
        v["key"].as_str().unwrap().to_string()
    };
    let first = shown(&["key", "--key-dir", "keys"]);
    assert!(first.len() == 64 && first.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(first, shown(&["key", "--key-dir", "keys", "--pq"]));
    let keys = d.0.join("keys");
    for f in ["bench-ed25519.pk8", "mldsa65.pk8"] {
        assert!(keys.join(f).is_file(), "{f}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!((mode(&keys), mode(&keys.join(f))), (0o700, 0o600));
        }
    }
    std::fs::write(keys.join("bench-ed25519.pk8"), "damaged").unwrap();
    let o = run(&d.0, &["key", "--key-dir", "keys"]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(
        std::fs::read(keys.join("bench-ed25519.pk8")).unwrap(),
        b"damaged"
    );
}

/// Two commands print numbers or a plan that nobody measured on real data or on a real router. Their output must say
/// so, because it is what people quote.
#[test]
fn plans_and_invented_graphs_say_what_they_are() {
    let d = Folder::new("honest");
    let answer = |words: &[&str]| -> serde_json::Value {
        let o = run(&d.0, words);
        assert_eq!(o.status.code(), Some(0), "{words:?}");
        serde_json::from_slice(&o.stdout).unwrap()
    };
    let plan = answer(&["router-compare", "--repetitions", "6"]);
    assert_eq!(plan["measured"], false);
    assert_eq!(plan["planned_rounds"], 6);
    assert!(plan.get("total_trials").is_none());
    let ring = answer(&["connectome", "--neurons", "8", "--ticks", "4"]);
    assert_eq!(ring["graph"], "synthetic_ring");
    assert_eq!(ring["neuron_count"], 8);
    assert!(!ring.to_string().contains("MaleCNS"));
}

/// The synopsis on the docs page is the program's own help text, so the page can't name an option that the tool
/// refuses or leave one out.
#[test]
fn docs_page_shows_the_help_text() {
    let d = Folder::new("docs");
    let o = run(&d.0, &[]);
    assert_eq!(o.status.code(), Some(2));
    assert_eq!(String::from_utf8(o.stderr).unwrap(), format!("{USAGE}\n"));
    let page = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/commands/nexus-bench.md");
    let page = std::fs::read_to_string(page).unwrap().replace("\r\n", "\n");
    assert!(
        page.contains(&format!("```\n{USAGE}\n```\n")),
        "copy the output of `nexus-bench` without arguments into the synopsis of docs/commands/nexus-bench.md"
    );
}

/// `nexus-bench ... | head`: a reader that stops early must not make the tool panic.
#[test]
fn a_reader_that_stops_early_ends_the_tool_quietly() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nexus-bench"))
        .args(["judge", "rubrics"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Closed before anything is read.
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{:?}: {err}", out.status);
    assert!(err.is_empty(), "{err}");
}
