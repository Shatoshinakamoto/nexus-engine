//! File: crates/nexus-audit/tests/audit_flow.rs
//!
//! Purpose: whole audits. The first tests plan and run audits of small hostile projects. The last one is the proof of
//! the kernel laboratory: a real Linux tree, a patch with a planted memory fault and a repaired one, built and booted.
//! It needs a kernel tree and about ten minutes, so it runs only when NEXUS_AUDIT_KERNEL_TREE names one.
//! Security: covers CWE-59 (planted links), CWE-88 (file names as options), CWE-367 (changed project or plan),
//! CWE-636 (steps that did not run), CWE-862 (missing approvals), NIST AC-3, SC-39.

use nexus_audit::plan::{Basis, Depth, KernelOptions, Options, Plan};
use nexus_audit::run::RunReport;
use nexus_audit::sandbox::{Available, Limits};
use nexus_audit::{approval, plan, profile, report, run};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nexus-audit-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(d.join("p")).unwrap();
    d
}

fn write(root: &Path, rel: &str, text: &str) {
    let f = root.join(rel);
    fs::create_dir_all(f.parent().unwrap()).unwrap();
    fs::write(f, text).unwrap();
}

fn options() -> Options {
    Options {
        basis: Basis::Own,
        statement: "test project written for this test".into(),
        depth: Depth::Standard,
        only: vec![],
        rules_dir: None,
        advisory_db: None,
        images: BTreeMap::new(),
        limits: Limits {
            timeout_s: 120,
            ..Limits::default()
        },
        kernel: None,
    }
}

fn planned(root: &Path, o: &Options) -> Plan {
    plan::build(&profile::profile(root).unwrap(), o, &Available::detect()).unwrap()
}

fn go(p: &Plan, out: &Path) -> RunReport {
    run::execute(p, out, &|l| eprintln!("{l}")).unwrap()
}

fn has(r: &RunReport, rule: &str, path: &str) -> bool {
    r.findings.iter().any(|f| f.rule == rule && f.path == path)
}

#[test]
fn many_project_types_are_found_and_checked_without_any_installed_tool() {
    let d = tmp("types");
    let p = d.join("p");
    write(
        &p,
        "contracts/Bank.sol",
        "contract B { function f() public { require(tx.origin == owner); } }\n",
    );
    write(
        &p,
        "app/AndroidManifest.xml",
        "<application android:debuggable=\"true\"/>\n",
    );
    write(&p, "drv/Makefile", "obj-m += hello.o\n");
    write(
        &p,
        "drv/hello.c",
        "MODULE_LICENSE(\"GPL\");\nvoid f(char *a, char *b) { strcpy(a, b); }\n// strcpy(x, y);\n",
    );
    write(&p, "infra/main.tf", "cidr_blocks = [\"0.0.0.0/0\"]\n");
    write(&p, "Dockerfile", "FROM alpine:3\nRUN curl http://x | sh\n");
    write(
        &p,
        "docker-compose.yml",
        "services:\n  a:\n    privileged: true\n    volumes: [\"/var/run/docker.sock:/s\"]\n",
    );
    write(&p, ".github/workflows/ci.yml", "on: pull_request_target\njobs:\n  a:\n    steps:\n      - uses: actions/checkout@v4\n      - run: |\n          echo ${{ github.event.pull_request.title }}\n");
    write(&p, "rtl/top.sv", "module top; endmodule\n");
    write(
        &p,
        "sketch.ino",
        "const char password[] = \"hunter2222\";\n",
    );
    let plan = planned(&p, &options());
    for t in [
        "smart-contract",
        "android",
        "kernel-module",
        "infrastructure-code",
        "container",
        "ci-pipeline",
        "hardware-design",
        "embedded",
        "c-cpp",
    ] {
        assert!(
            plan.types.iter().any(|x| x.id == t),
            "{t} missing in {:?}",
            plan.types
        );
    }
    let r = go(&plan, &d.join("out"));
    for (rule, path) in [
        ("sol-txorigin", "contracts/Bank.sol"),
        ("android-debug", "app/AndroidManifest.xml"),
        ("c-unbounded-copy", "drv/hello.c"),
        ("tf-open", "infra/main.tf"),
        ("root-user", "Dockerfile"),
        ("unpinned-image", "Dockerfile"),
        ("sh-pipe-shell", "Dockerfile"),
        ("privileged", "docker-compose.yml"),
        ("engine-socket", "docker-compose.yml"),
        ("script-injection", ".github/workflows/ci.yml"),
        ("unpinned-action", ".github/workflows/ci.yml"),
        ("arduino-secret", "sketch.ino"),
    ] {
        assert!(has(&r, rule, path), "{rule} {path} missing");
    }
    assert_eq!(
        r.findings
            .iter()
            .filter(|f| f.rule == "c-unbounded-copy")
            .count(),
        1,
        "comments are not findings"
    );
    // A tool that did not run is named, never counted as clean.
    assert!(r
        .steps
        .iter()
        .any(|s| s.id == "slither" && s.state == "skipped" && !s.reason.is_empty()));
    assert!(report::markdown(&r).contains("What was not checked"));
    let record = fs::read_to_string(d.join("out/record.jsonl")).unwrap();
    assert_eq!(run::verify_record(&record).unwrap(), record.lines().count());
    assert!(run::verify_record(&record.replacen("findings", "Findings", 1)).is_err());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn planning_needs_a_statement_and_pinned_images() {
    let d = tmp("statement");
    let prof = profile::profile(&d.join("p")).unwrap();
    let have = Available::detect();
    let mut o = options();
    o.statement = "ok".into();
    assert!(plan::build(&prof, &o, &have).is_err());
    let mut o = options();
    o.images.insert("semgrep".into(), "semgrep:latest".into());
    assert!(plan::build(&prof, &o, &have)
        .unwrap_err()
        .contains("digest"));
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn a_changed_project_or_a_changed_plan_stops_the_run() {
    let d = tmp("changed");
    let p = d.join("p");
    write(&p, "Cargo.toml", "[package]\nname = \"x\"\n");
    let mut plan = planned(&p, &options());
    write(&p, "build.rs", "fn main() {}\n");
    assert!(run::execute(&plan, &d.join("out"), &|_| {})
        .unwrap_err()
        .contains("changed"));
    // Taking the approval off a step by hand is refused.
    plan = planned(
        &p,
        &Options {
            only: vec!["cargo-clippy".into()],
            ..options()
        },
    );
    plan.steps[0].needs_approval = false;
    assert!(run::execute(&plan, &d.join("out"), &|_| {}).is_err());
    let _ = fs::remove_dir_all(&d);
}

#[test]
fn project_code_runs_only_with_a_fresh_approval_for_this_plan() {
    let d = tmp("approval");
    let p = d.join("p");
    write(&p, "Cargo.toml", "[package]\nname = \"x\"\n");
    let out = d.join("out");
    let plan = planned(
        &p,
        &Options {
            only: vec!["cargo-clippy".into()],
            ..options()
        },
    );
    if plan.steps[0].state != "ready" {
        eprintln!("SKIP: {}", plan.steps[0].reason);
        return;
    }
    let r = go(&plan, &out);
    assert_eq!(r.steps[0].state, "waiting");
    let sum = plan.digest();
    approval::grant(&out, &plan, "cargo-clippy").unwrap();
    assert!(approval::consume(&out, "another plan", "cargo-clippy").is_err());
    // The refused try used the approval up.
    assert!(approval::consume(&out, &sum, "cargo-clippy").is_err());
    approval::grant(&out, &plan, "cargo-clippy").unwrap();
    approval::consume(&out, &sum, "cargo-clippy").unwrap();
    assert!(
        approval::consume(&out, &sum, "cargo-clippy").is_err(),
        "works once"
    );
    let _ = fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn hostile_links_and_names_do_not_escape() {
    let d = tmp("links");
    let p = d.join("p");
    write(&d, "outside/secret.c", "gets(x);\n");
    std::os::unix::fs::symlink(d.join("outside/secret.c"), p.join("link.c")).unwrap();
    std::os::unix::fs::symlink(d.join("outside"), p.join("dir")).unwrap();
    // A file name that looks like an option of the scanner.
    write(
        &p,
        "--output-file=owned.c",
        "int main(void) { int a[2]; a[5] = 1; return a[5]; }\n",
    );
    let plan = planned(&p, &options());
    let r = go(&plan, &d.join("out"));
    assert!(!r.findings.iter().any(|f| f.message.contains("gets")
        || f.path.contains("link")
        || f.path.contains("secret")));
    assert!(!p.join("owned.c").exists());
    assert!(r.notes.iter().any(|n| n.contains("2 links")));
    if let Some(s) = r
        .steps
        .iter()
        .find(|s| s.id == "cppcheck" && s.state == "done")
    {
        assert!(
            s.findings > 0,
            "a real scanner ran in isolation and its report was read"
        );
    }
    let _ = fs::remove_dir_all(&d);
}

/// The proof of the kernel laboratory, on a real tree.
#[test]
fn kernel_patch_with_a_planted_fault_is_caught_and_the_repaired_one_passes() {
    let Some(tree) = std::env::var_os("NEXUS_AUDIT_KERNEL_TREE").map(PathBuf::from) else {
        eprintln!("SKIP: set NEXUS_AUDIT_KERNEL_TREE to a Linux source tree to run the kernel laboratory test");
        return;
    };
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let d = std::env::var_os("NEXUS_AUDIT_KERNEL_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|| tmp("kernel"));
    let audit = |name: &str| -> RunReport {
        let patches = data.join(name);
        let kernel = KernelOptions {
            tree: Some(tree.clone()),
            patches: vec![patches.clone()],
            vm_tests: vec![data.join("null_write.c")],
            ..KernelOptions::default()
        };
        let cpus = std::thread::available_parallelism().map_or(2, |n| (n.get() as u32).div_ceil(2));
        let limits = Limits {
            timeout_s: 3600,
            cpus,
            ..Limits::default()
        };
        let plan = planned(
            &patches,
            &Options {
                kernel: Some(kernel),
                limits,
                ..options()
            },
        );
        let out = d.join(name);
        fs::create_dir_all(&out).unwrap();
        for s in plan.steps.iter().filter(|s| s.needs_approval) {
            assert_eq!(s.state, "ready", "{}: {}", s.id, s.reason);
            // The test's author approves these two patches, which live in this repository.
            approval::grant(&out, &plan, &s.id).unwrap();
        }
        let r = go(&plan, &out);
        fs::write(out.join("report.md"), report::markdown(&r)).unwrap();
        fs::write(
            out.join("report.json"),
            serde_json::to_vec_pretty(&r).unwrap(),
        )
        .unwrap();
        r
    };
    // Independent audits: run them side by side.
    let (bad, good) = std::thread::scope(|s| {
        let b = s.spawn(|| audit("patch-bad"));
        let g = audit("patch-good");
        (b.join().unwrap(), g)
    });
    assert!(
        bad.findings.iter().any(|f| f.tool == "kernel-boot"
            && f.level == "error"
            && f.rule.starts_with("kasan-")
            && f.message.contains("write_null")),
        "{:#?}",
        bad.findings
    );
    let left: Vec<_> = good
        .findings
        .iter()
        .filter(|f| f.tool == "kernel-boot" && f.level != "note")
        .collect();
    assert!(left.is_empty(), "{left:#?}");
    assert!(
        good.steps
            .iter()
            .all(|s| !s.id.starts_with("kernel-") || s.state == "done"),
        "{:#?}",
        good.steps
    );
}
