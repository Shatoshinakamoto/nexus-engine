//! File: crates/nexus-audit/src/main.rs
//!
//! Purpose: the `nexus-audit` command (docs/commands/nexus-audit.md).
//! Inputs: arguments; a terminal for approvals. Outputs: text or JSON on standard output, files below `--out`.
//! Exit codes: 0 fine, 1 findings at or above `--fail-on`, 2 wrong use or a failure.
//! Security: an unknown option is an error; approvals need a real terminal and a typed code that shows the plan's
//! digest, so a script or an agent that pipes text cannot approve (NIST AC-3). Nothing here opens a network socket.
//! Dependencies: std, serde_json.

use nexus_audit::plan::{Basis, Depth, KernelOptions, Options, Plan};
use nexus_audit::run::RunReport;
use nexus_audit::sandbox::{Available, Limits};
use nexus_audit::{approval, catalog, plan, profile, report, run};
use std::collections::BTreeMap;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const HELP: &str = "nexus-audit: security audits of your own projects

  nexus-audit types [--json]                      kinds of project it knows
  nexus-audit profile <folder> [--json]           what a folder contains
  nexus-audit plan <folder> --out DIR --own|--authorized \"why\" [options]
  nexus-audit approve --out DIR [STEP...]         allow steps that run the project's code (needs a terminal)
  nexus-audit run --out DIR [--sarif FILE] [--fail-on error|warning|note]
  nexus-audit check <folder> --own|--authorized \"why\" --out DIR [options]     plan and run in one go
  nexus-audit diff OLD_DIR NEW_DIR [--json]       new, fixed and unknown findings
  nexus-audit verify --out DIR ID --by NAME --verdict verified|false-positive --shows TEXT --control TEXT
  nexus-audit brief --out DIR ID                  instructions for repairing one finding
  nexus-audit record --out DIR                    check the record of a run

Options of plan and check:
  --depth quick|standard|deep   default standard
  --only STEP                   only this step (repeat)
  --rules DIR                   rules for Semgrep and YARA
  --advisory-db DIR             downloaded advisory database
  --image TOOL=NAME@sha256:HEX  run a tool from this container image (repeat)
  --timeout SECONDS  --memory-mb N  --cpus N
Linux kernel:
  --kernel                      use the kernel laboratory; the folder is the tree or the patches
  --kernel-tree DIR             the tree, when the folder holds patches
  --patch PATH                  patch file or folder of patches (repeat)
  --kconfig tiny|default|FILE   base configuration (default tiny)
  --kconfig-line CONFIG_X=y     extra option (repeat)
  --no-sanitizers               build without KASAN and the other detectors
  --vm-test FILE.c              your test program, run inside the virtual machine (repeat)
  --vm-memory-mb N  --boot-timeout SECONDS
";

struct Args {
    words: Vec<String>,
    values: BTreeMap<String, Vec<String>>,
}

const FLAGS: &[&str] = &["json", "kernel", "no-sanitizers"];
const VALUES: &[&str] = &[
    "out",
    "own",
    "authorized",
    "depth",
    "only",
    "rules",
    "advisory-db",
    "image",
    "timeout",
    "memory-mb",
    "cpus",
    "kernel-tree",
    "patch",
    "kconfig",
    "kconfig-line",
    "vm-test",
    "vm-memory-mb",
    "boot-timeout",
    "sarif",
    "fail-on",
    "by",
    "verdict",
    "shows",
    "control",
];

impl Args {
    fn parse(raw: impl Iterator<Item = String>) -> Result<Args, String> {
        let mut a = Args {
            words: vec![],
            values: BTreeMap::new(),
        };
        let mut raw = raw;
        while let Some(x) = raw.next() {
            let Some(name) = x.strip_prefix("--") else {
                a.words.push(x);
                continue;
            };
            let (name, inline) = match name.split_once('=') {
                Some((n, v)) => (n.to_string(), Some(v.to_string())),
                None => (name.to_string(), None),
            };
            let value = if FLAGS.contains(&name.as_str()) && inline.is_none() {
                String::new()
            } else if VALUES.contains(&name.as_str()) {
                inline
                    .or_else(|| raw.next())
                    .ok_or(format!("--{name} needs a value"))?
            } else {
                return Err(format!("unknown option --{name}"));
            };
            a.values.entry(name).or_default().push(value);
        }
        Ok(a)
    }
    fn has(&self, n: &str) -> bool {
        self.values.contains_key(n)
    }
    fn one(&self, n: &str) -> Option<&str> {
        self.values
            .get(n)
            .and_then(|v| v.last())
            .map(String::as_str)
    }
    fn all(&self, n: &str) -> Vec<String> {
        self.values.get(n).cloned().unwrap_or_default()
    }
    fn number<T: std::str::FromStr>(&self, n: &str, default: T) -> Result<T, String> {
        self.one(n).map_or(Ok(default), |v| {
            v.parse().map_err(|_| format!("--{n} needs a whole number"))
        })
    }
    fn out(&self) -> Result<PathBuf, String> {
        self.one("out")
            .map(PathBuf::from)
            .ok_or_else(|| "--out DIR is needed".into())
    }
    fn folder(&self) -> Result<PathBuf, String> {
        self.words
            .get(1)
            .map(PathBuf::from)
            .ok_or_else(|| "name the project folder".into())
    }
}

fn load<T: serde::de::DeserializeOwned>(dir: &Path, name: &str) -> Result<T, String> {
    let text =
        std::fs::read(dir.join(name)).map_err(|_| format!("there is no {name} in this folder"))?;
    serde_json::from_slice(&text).map_err(|e| format!("{name} is not valid: {e}"))
}

fn save(path: &Path, value: &impl serde::Serialize) -> Result<(), String> {
    let text = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
    std::fs::write(path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

fn make_plan(a: &Args) -> Result<(Plan, PathBuf), String> {
    let (folder, out) = (a.folder()?, a.out()?);
    let (basis, statement) = match (a.one("own"), a.one("authorized")) {
        (Some(s), None) => (Basis::Own, s),
        (None, Some(s)) => (Basis::Authorized, s),
        _ => {
            return Err(
                "say why you may audit this project: --own \"...\" or --authorized \"...\"".into(),
            )
        }
    };
    let p = profile::profile(&folder).map_err(|e| format!("cannot read the project: {e}"))?;
    std::fs::create_dir_all(&out).map_err(|e| format!("cannot create the output folder: {e}"))?;
    let real_out = std::fs::canonicalize(&out).map_err(|e| e.to_string())?;
    // The output would change the project it describes.
    if real_out.starts_with(&p.root) && !real_out.starts_with(p.root.join(".nexus-audit")) {
        return Err("put --out outside the project, or in its .nexus-audit folder".into());
    }
    let kernel = if a.has("kernel") {
        let mut patches: Vec<PathBuf> = a.all("patch").into_iter().map(PathBuf::from).collect();
        let tree = a.one("kernel-tree").map(PathBuf::from);
        if patches.is_empty() && tree.is_some() {
            patches.push(p.root.clone());
        }
        let d = KernelOptions::default();
        Some(KernelOptions {
            tree,
            patches,
            config: a.one("kconfig").unwrap_or("tiny").into(),
            config_lines: a.all("kconfig-line"),
            sanitizers: !a.has("no-sanitizers"),
            vm_tests: a.all("vm-test").into_iter().map(PathBuf::from).collect(),
            vm_memory_mb: a.number("vm-memory-mb", d.vm_memory_mb)?,
            boot_timeout_s: a.number("boot-timeout", d.boot_timeout_s)?,
        })
    } else {
        None
    };
    let mut images = BTreeMap::new();
    for i in a.all("image") {
        let (tool, image) = i.split_once('=').ok_or("--image is TOOL=NAME@sha256:HEX")?;
        images.insert(tool.to_string(), image.to_string());
    }
    let d = Limits::default();
    let cpus = std::thread::available_parallelism().map_or(d.cpus, |n| n.get() as u32);
    let opts = Options {
        basis,
        statement: statement.into(),
        depth: Depth::parse(a.one("depth").unwrap_or("standard"))
            .ok_or("--depth is quick, standard or deep")?,
        only: a.all("only"),
        rules_dir: a.one("rules").map(PathBuf::from),
        advisory_db: a.one("advisory-db").map(PathBuf::from),
        images,
        limits: Limits {
            timeout_s: a.number("timeout", if kernel.is_some() { 7200 } else { d.timeout_s })?,
            memory_mb: a.number("memory-mb", d.memory_mb)?,
            cpus: a.number("cpus", cpus)?,
            file_mb: d.file_mb,
        },
        kernel,
    };
    let plan = plan::build(&p, &opts, &Available::detect())?;
    save(&out.join("plan.json"), &plan)?;
    Ok((plan, out))
}

fn show_plan(p: &Plan) {
    println!(
        "Project: {}",
        p.types
            .iter()
            .map(|t| t.name.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    );
    for s in &p.steps {
        let state = match (s.state.as_str(), s.needs_approval) {
            ("ready", true) => "needs your approval".to_string(),
            ("ready", false) => format!("ready, {}", s.isolation),
            _ => format!("skipped: {}", s.reason),
        };
        println!("  {:<18} {:<44} {state}", s.id, s.name);
    }
    for n in &p.notes {
        println!("Note: {n}");
    }
    println!("Plan {}", p.digest());
}

fn run_plan(a: &Args, p: &Plan, out: &Path) -> Result<ExitCode, String> {
    let r = run::execute(p, out, &|l| eprintln!("{l}"))?;
    save(&out.join("report.json"), &r)?;
    std::fs::write(out.join("report.md"), report::markdown(&r)).map_err(|e| e.to_string())?;
    let sarif = report::sarif(&r);
    save(&out.join("report.sarif"), &sarif)?;
    if let Some(f) = a.one("sarif") {
        save(Path::new(f), &sarif)?;
    }
    let count = |l: &str| r.findings.iter().filter(|f| f.level == l).count();
    let waiting: Vec<&str> = r
        .steps
        .iter()
        .filter(|s| s.state == "waiting")
        .map(|s| s.id.as_str())
        .collect();
    let failed = r.steps.iter().filter(|s| s.state == "failed").count();
    println!(
        "{} errors, {} warnings, {} notes; {failed} steps failed. Report: {}",
        count("error"),
        count("warning"),
        count("note"),
        out.join("report.md").display()
    );
    if !waiting.is_empty() {
        println!(
            "Waiting for your approval: {}. Run: nexus-audit approve --out {}",
            waiting.join(", "),
            out.display()
        );
    }
    let bad = match a.one("fail-on") {
        None => 0,
        Some("error") => count("error"),
        Some("warning") => count("error") + count("warning"),
        Some("note") => r.findings.len(),
        Some(_) => return Err("--fail-on is error, warning or note".into()),
    };
    Ok(ExitCode::from(u8::from(bad > 0)))
}

fn approve(a: &Args) -> Result<(), String> {
    let out = a.out()?;
    let p: Plan = load(&out, "plan.json")?;
    plan::check(&p)?;
    let open: Vec<&str> = p
        .steps
        .iter()
        .filter(|s| s.needs_approval && s.state == "ready")
        .map(|s| s.id.as_str())
        .collect();
    let steps: Vec<&str> = if a.words.len() > 1 {
        a.words[1..].iter().map(String::as_str).collect()
    } else {
        open.clone()
    };
    if steps.is_empty() || steps.iter().any(|s| !open.contains(s)) {
        return Err(format!(
            "steps that can be approved: {}",
            if open.is_empty() {
                "none".into()
            } else {
                open.join(", ")
            }
        ));
    }
    // SECURITY: only a person at a terminal can answer (CWE-862).
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err("approving needs a terminal".into());
    }
    let digest = p.digest();
    let code = &digest[..6];
    eprintln!(
        "These steps run code of {} on this computer, isolated and without a network:",
        p.target.display()
    );
    for s in &steps {
        eprintln!("  {s}: {}", p.step(s).map_or("", |x| x.finds.as_str()));
    }
    eprint!("Type {code} to allow them once, within one hour: ");
    std::io::stderr().flush().map_err(|e| e.to_string())?;
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| e.to_string())?;
    if line.trim() != code {
        return Err("not approved".into());
    }
    for s in &steps {
        approval::grant(&out, &p, s)?;
    }
    println!("Approved: {}", steps.join(", "));
    Ok(())
}

fn go() -> Result<ExitCode, String> {
    let a = Args::parse(std::env::args().skip(1))?;
    let json = a.has("json");
    let print = |v: &dyn erased::Json| println!("{}", v.pretty());
    match a.words.first().map(String::as_str) {
        None | Some("help") => print!("{HELP}"),
        Some("types") if json => print(&catalog::catalog().types),
        Some("types") => {
            for t in &catalog::catalog().types {
                println!("{:<22} {:<16} {}", t.id, t.group, t.name);
            }
        }
        Some("profile") => {
            let p = profile::profile(&a.folder()?)
                .map_err(|e| format!("cannot read the project: {e}"))?;
            if json {
                print(&p.types);
            } else {
                for t in &p.types {
                    println!(
                        "{:<22} {:>6} files  {}",
                        t.id,
                        t.count,
                        t.evidence.join(", ")
                    );
                }
            }
        }
        Some("plan") => {
            let (p, _) = make_plan(&a)?;
            if json {
                print(&p);
            } else {
                show_plan(&p);
            }
        }
        Some("check") => {
            let (p, out) = make_plan(&a)?;
            return run_plan(&a, &p, &out);
        }
        Some("approve") => approve(&a)?,
        Some("run") => {
            let out = a.out()?;
            return run_plan(&a, &load(&out, "plan.json")?, &out);
        }
        Some("diff") => {
            let dirs = a
                .words
                .get(1)
                .zip(a.words.get(2))
                .ok_or("name two output folders")?;
            let (old, new): (RunReport, RunReport) = (
                load(Path::new(dirs.0), "report.json")?,
                load(Path::new(dirs.1), "report.json")?,
            );
            let d = report::diff(&old, &new);
            if json {
                print(&d);
            } else {
                println!(
                    "{} new, {} fixed, {} unknown, {} unchanged",
                    d.new.len(),
                    d.fixed.len(),
                    d.unknown.len(),
                    d.unchanged
                );
                for (word, list) in [
                    ("new", &d.new),
                    ("fixed", &d.fixed),
                    ("unknown", &d.unknown),
                ] {
                    for f in list {
                        println!(
                            "  {word:<8} {} {}:{} {}",
                            f.fingerprint, f.path, f.line, f.rule
                        );
                    }
                }
            }
        }
        Some("verify") => {
            let out = a.out()?;
            let mut r: RunReport = load(&out, "report.json")?;
            let id = a.words.get(1).ok_or("name the finding")?;
            let g = |n: &str| a.one(n).unwrap_or("").to_string();
            report::verify(
                &mut r,
                id,
                &g("by"),
                &g("verdict"),
                &g("shows"),
                &g("control"),
            )?;
            save(&out.join("report.json"), &r)?;
            save(&out.join("report.sarif"), &report::sarif(&r))?;
            std::fs::write(out.join("report.md"), report::markdown(&r))
                .map_err(|e| e.to_string())?;
            println!("Recorded.");
        }
        Some("brief") => {
            let r: RunReport = load(&a.out()?, "report.json")?;
            print!(
                "{}",
                report::brief(&r, a.words.get(1).ok_or("name the finding")?)?
            );
        }
        Some("record") => {
            let text = std::fs::read_to_string(a.out()?.join("record.jsonl"))
                .map_err(|_| "there is no record in this folder")?;
            println!("The record is whole: {} lines.", run::verify_record(&text)?);
        }
        Some(other) => return Err(format!("unknown command {other}; see nexus-audit help")),
    }
    Ok(ExitCode::SUCCESS)
}

/// Pretty JSON of any value behind one object-safe name.
mod erased {
    pub trait Json {
        fn pretty(&self) -> String;
    }
    impl<T: serde::Serialize> Json for T {
        fn pretty(&self) -> String {
            serde_json::to_string_pretty(self).unwrap_or_default()
        }
    }
}

fn main() -> ExitCode {
    match go() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("nexus-audit: {e}");
            ExitCode::from(2)
        }
    }
}
