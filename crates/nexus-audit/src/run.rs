//! File: crates/nexus-audit/src/run.rs
//!
//! Purpose: carries out an audit plan: built-in checks, scanners in isolation, then the kernel laboratory; keeps a
//! hash-chained record of what happened and returns one report.
//! Inputs: a checked [`Plan`], an output folder. Outputs: [`RunReport`], logs, `record.jsonl`.
//! Security: refuses when the project changed after planning (CWE-367); a step that runs project code starts only
//! after its one-use approval was consumed (NIST AC-3); reports a scanner writes are read as plain files, never
//! through a link it may have planted (CWE-59); a step that did not run is reported as such, never as "clean"
//! (CWE-636, fail closed); every record line carries the hash of the line before it (NIST AU-10).
//! Dependencies: std, serde_json.

use crate::catalog::{catalog, Tool};
use crate::parse::{self, Finding};
use crate::plan::{Plan, Step};
use crate::profile::{profile, read_text, Profile};
use crate::sandbox::{self, Available, Backend, Job, DB, OUT, RULES, SRC};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

pub const REPORT_SCHEMA: &str = "nexus-audit-report/v1";
/// Files passed to a tool that takes a file list.
const MAX_FILE_ARGS: usize = 2000;
const MAX_REPORT_BYTES: u64 = 64 * 1024 * 1024;

/// How one step ended.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct StepResult {
    pub id: String,
    pub name: String,
    /// `done`, `failed`, `skipped` or `waiting` (for an approval).
    pub state: String,
    pub reason: String,
    pub isolation: String,
    pub ms: u64,
    pub findings: usize,
    pub notes: Vec<String>,
}

/// The whole result.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct RunReport {
    pub schema: String,
    pub plan_sha256: String,
    pub target: PathBuf,
    pub statement: String,
    pub started_unix: u64,
    pub finished_unix: u64,
    pub types: Vec<crate::profile::DetectedType>,
    pub steps: Vec<StepResult>,
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
    /// Hash of the last line of `record.jsonl`.
    pub record_sha256: String,
}

/// Append-only record: each line holds the hash of the line before it.
struct Record {
    file: fs::File,
    last: String,
}

impl Record {
    fn open(path: &Path) -> Result<Record, String> {
        // One record per output folder; a second run continues the chain.
        let last = fs::read_to_string(path)
            .ok()
            .and_then(|t| t.lines().last().map(|l| crate::sha256_hex(l.as_bytes())));
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|e| e.to_string())?;
        Ok(Record {
            file,
            last: last.unwrap_or_else(|| "0".repeat(64)),
        })
    }
    fn add(&mut self, event: &str, step: &str, detail: &str) -> Result<(), String> {
        let line = serde_json::json!({"at": crate::unix_now(), "event": event, "step": step,
            "detail": crate::clean(detail, 400), "previous": self.last})
        .to_string();
        writeln!(self.file, "{line}").map_err(|e| e.to_string())?;
        self.last = crate::sha256_hex(line.as_bytes());
        Ok(())
    }
}

/// Checks the chain of a record file; `Ok(lines)` when every link fits.
pub fn verify_record(text: &str) -> Result<usize, String> {
    let mut last = "0".repeat(64);
    for (i, l) in text.lines().enumerate() {
        let v: serde_json::Value =
            serde_json::from_str(l).map_err(|_| format!("line {} is damaged", i + 1))?;
        if v.get("previous").and_then(|p| p.as_str()) != Some(last.as_str()) {
            return Err(format!("the chain breaks at line {}", i + 1));
        }
        last = crate::sha256_hex(l.as_bytes());
    }
    Ok(text.lines().count())
}

/// Replaces the placeholders of a catalogue command. `Ok(None)`: the tool has no file to look at.
fn expand(tool: &Tool, p: &Profile) -> Result<Option<Vec<String>>, String> {
    let mut out = Vec::new();
    for a in &tool.argv {
        if let Some(list) = a.strip_prefix("{files:").and_then(|r| r.strip_suffix('}')) {
            let exts: Vec<String> = list.split(',').map(str::to_string).collect();
            let files = p.matching(&exts, MAX_FILE_ARGS);
            if files.is_empty() {
                return Ok(None);
            }
            // SECURITY: the absolute prefix means a file called `-x` is never read as an option (CWE-88).
            out.extend(files.iter().map(|f| format!("{SRC}/{f}")));
        } else {
            out.push(
                a.replace("{src}", SRC)
                    .replace("{out}", OUT)
                    .replace("{db}", DB)
                    .replace("{rules}", RULES),
            );
        }
    }
    Ok(Some(out))
}

/// Reads a report a scanner wrote, refusing links and oversized files.
fn read_report(dir: &Path, name: &str) -> Result<String, String> {
    let md = fs::symlink_metadata(dir.join(name)).map_err(|_| "the tool wrote no report")?;
    if !md.is_file() || md.len() > MAX_REPORT_BYTES {
        return Err("the report is not a plain file or is too large".into());
    }
    read_text(dir, name, MAX_REPORT_BYTES).ok_or_else(|| "the report cannot be read".into())
}

type Ran = Result<(Vec<Finding>, Vec<String>), String>;

fn run_tool(plan: &Plan, p: &Profile, step: &Step, have: &Available, out: &Path) -> Ran {
    let tool = catalog().tool(&step.id).ok_or("unknown tool")?;
    let backend = step.backend.ok_or("no isolation was chosen")?;
    let dir = out.join("steps").join(&tool.id);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let Some(args) = expand(tool, p)? else {
        return Ok((vec![], vec!["no file of this kind".into()]));
    };
    let mut read_only = vec![(plan.target.clone(), SRC.to_string())];
    for (host, inside) in [(&plan.rules_dir, RULES), (&plan.advisory_db, DB)] {
        if let Some(h) = host {
            read_only.push((
                fs::canonicalize(h).map_err(|_| "a supplied folder cannot be read")?,
                inside.to_string(),
            ));
        }
    }
    let mut argv = vec![tool.bin.clone()];
    if backend == Backend::Bubblewrap {
        let program = sandbox::find_program(&tool.bin)
            .ok_or_else(|| format!("{} is not installed", tool.bin))?;
        read_only.extend(sandbox::program_mounts(&program));
        // The real path: a link from outside /usr would point nowhere inside the sandbox.
        let real = fs::canonicalize(&program).map_err(|e| e.to_string())?;
        argv[0] = if program.starts_with("/usr") {
            program
        } else {
            real
        }
        .to_string_lossy()
        .into_owned();
    }
    argv.extend(args);
    let job = Job {
        argv,
        env: tool
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.replace("{db}", DB)))
            .collect(),
        read_only,
        out: dir.clone(),
        cwd: SRC.into(),
        image: plan.images.get(&tool.id).cloned(),
        limits: plan.limits,
        kvm: false,
        local_network: false,
    };
    let r = sandbox::run(have, backend, &job)?;
    let _ = fs::write(dir.join("stdout.txt"), &r.stdout);
    let _ = fs::write(dir.join("stderr.txt"), &r.stderr);
    if r.timed_out {
        return Err(format!(
            "stopped at the time limit of {} s",
            plan.limits.timeout_s
        ));
    }
    if !r.exit.is_some_and(|e| tool.ok_exit.contains(&e)) {
        let why = crate::clean(
            &nexus_redact::redact(&String::from_utf8_lossy(&r.stderr)),
            300,
        );
        return Err(format!(
            "ended with {}: {why}",
            r.exit.map_or("a signal".into(), |e| format!("code {e}"))
        ));
    }
    let text = String::from_utf8_lossy(&r.stdout).into_owned();
    let both = || format!("{text}\n{}", String::from_utf8_lossy(&r.stderr));
    let found = match tool.parser.as_str() {
        "sarif-file" => parse::sarif(&tool.id, &read_report(&dir, "report.sarif")?)?,
        "sarif-stdout" => parse::sarif(&tool.id, &text)?,
        "cppcheck-xml" => parse::cppcheck(&read_report(&dir, "report.xml")?)?,
        "bandit-json" => parse::bandit(&read_report(&dir, "report.json")?)?,
        "cargo-audit-json" => parse::cargo_audit(&text)?,
        "shellcheck-json" => parse::shellcheck(&text)?,
        "yara-text" => parse::yara(&text),
        "gcc-text" => parse::gcc(&tool.id, &both()),
        other => return Err(format!("no reader for {other}")),
    };
    let mut notes = Vec::new();
    if r.truncated {
        notes.push("its output was cut at 32 MB".into());
    }
    if found.len() >= parse::MAX_FINDINGS {
        notes.push(format!(
            "only the first {} findings are kept",
            parse::MAX_FINDINGS
        ));
    }
    Ok((found, notes))
}

/// Runs `plan` and writes everything below `out`. `progress` gets one line per finished step.
pub fn execute(
    plan: &Plan,
    out: &Path,
    progress: &(dyn Fn(&str) + Sync),
) -> Result<RunReport, String> {
    crate::plan::check(plan)?;
    fs::create_dir_all(out).map_err(|e| e.to_string())?;
    let out = fs::canonicalize(out).map_err(|e| e.to_string())?;
    let p = profile(&plan.target).map_err(|e| format!("the project cannot be read: {e}"))?;
    // SECURITY: what was planned and approved is what runs (CWE-367).
    if p.inventory_sha256 != plan.inventory_sha256 {
        return Err("the project changed after the plan was made; plan again".into());
    }
    let have = Available::detect();
    let digest = plan.digest();
    let record = Mutex::new(Record::open(&out.join("record.jsonl"))?);
    let log = |event: &str, step: &str, detail: &str| {
        record
            .lock()
            .map_err(|_| "record".to_string())?
            .add(event, step, detail)
    };
    log(
        "start",
        "",
        &format!("plan {digest}; {:?}; {}", plan.basis, plan.statement),
    )?;
    let started = crate::unix_now();

    let results: Mutex<BTreeMap<usize, (StepResult, Vec<Finding>)>> = Mutex::new(BTreeMap::new());
    let finish =
        |i: usize, step: &Step, ms: u64, r: Result<Ran, (String, String)>| -> Result<(), String> {
            let (state, reason, findings, notes) = match r {
                Err((state, why)) => (state, why, vec![], vec![]),
                Ok(Err(why)) => ("failed".into(), why, vec![], vec![]),
                Ok(Ok((f, n))) => ("done".into(), String::new(), f, n),
            };
            let res = StepResult {
                id: step.id.clone(),
                name: step.name.clone(),
                state,
                reason,
                isolation: step.isolation.clone(),
                ms,
                findings: findings.len(),
                notes,
            };
            log(
                &res.state,
                &res.id,
                &format!("{} findings; {}", res.findings, res.reason),
            )?;
            progress(&format!(
                "{:<18} {:<8} {} findings{}",
                res.id,
                res.state,
                res.findings,
                if res.reason.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", res.reason)
                }
            ));
            results
                .lock()
                .map_err(|_| "results")?
                .insert(i, (res, findings));
            Ok(())
        };
    // Why a step may not start, or Ok after its approval was used up.
    let gate = |step: &Step| -> Result<(), (String, String)> {
        if step.state != "ready" {
            return Err(("skipped".into(), step.reason.clone()));
        }
        if step.needs_approval {
            crate::approval::consume(&out, &digest, &step.id)
                .map_err(|w| ("waiting".to_string(), w))?;
        }
        Ok(())
    };

    // Scanners are independent: run two at a time. The laboratory's steps build on each other and follow alone.
    let (lab_steps, tool_steps): (Vec<_>, Vec<_>) = plan
        .steps
        .iter()
        .enumerate()
        .partition(|(_, s)| crate::kernel::STEPS.contains(&s.id.as_str()));
    let next = AtomicUsize::new(0);
    let worker = || -> Result<(), String> {
        while let Some((i, step)) = tool_steps.get(next.fetch_add(1, Ordering::Relaxed)) {
            let t = std::time::Instant::now();
            let r = gate(step).map(|()| match crate::builtin::run(&step.id, &p) {
                Some(mut c) => {
                    c.notes.push(format!("{} files read", c.files));
                    Ok((c.findings, c.notes))
                }
                None => run_tool(plan, &p, step, &have, &out),
            });
            finish(*i, step, t.elapsed().as_millis() as u64, r)?;
        }
        Ok(())
    };
    std::thread::scope(|s| {
        let a = s.spawn(worker);
        let b = worker();
        a.join()
            .map_err(|_| "a step stopped unexpectedly".to_string())??;
        b
    })?;

    if let Some(k) = &plan.kernel {
        let ready = lab_steps.iter().any(|(_, s)| s.state == "ready");
        let mut lab = if ready {
            crate::kernel::Lab::new(&have, k, &plan.target, &out, plan.limits)
        } else {
            Err("not ready".into())
        };
        let mut broken: Option<String> = None;
        for (i, step) in &lab_steps {
            let t = std::time::Instant::now();
            let r = match (&broken, &mut lab) {
                (Some(why), _) if step.state == "ready" => {
                    Err(("skipped".to_string(), why.clone()))
                }
                (_, Err(e)) if step.state == "ready" => Err(("failed".to_string(), e.clone())),
                (_, lab) => gate(step).map(|()| match lab {
                    Ok(l) => l.step(&step.id).map(|r| {
                        // A patch that does not apply, or a kernel that does not build, ends the chain.
                        if !r.ok && matches!(step.id.as_str(), "kernel-apply" | "kernel-build") {
                            broken = Some(format!("{} did not succeed", step.id));
                        }
                        (r.findings, r.notes)
                    }),
                    Err(e) => Err(e.clone()),
                }),
            };
            finish(*i, step, t.elapsed().as_millis() as u64, r)?;
        }
    } else {
        for (i, step) in &lab_steps {
            finish(
                *i,
                step,
                0,
                gate(step).map(|()| Err("no kernel options".into())),
            )?;
        }
    }

    let results = results.into_inner().map_err(|_| "results")?;
    let (mut steps, mut findings) = (Vec::new(), Vec::new());
    for (_, (s, f)) in results {
        steps.push(s);
        findings.extend(f);
    }
    let mut cache: (String, Vec<String>) = Default::default();
    parse::fingerprint(&mut findings, &mut |path, line| {
        if cache.0 != path {
            let text = read_text(&p.root, path, 8 * 1024 * 1024).unwrap_or_default();
            cache = (path.to_string(), text.lines().map(str::to_string).collect());
        }
        cache.1.get(line as usize - 1).cloned()
    });
    let rank = |l: &str| match l {
        "error" => 0,
        "warning" => 1,
        _ => 2,
    };
    findings.sort_by(|a, b| {
        (rank(&a.level), &a.path, a.line, &a.rule).cmp(&(rank(&b.level), &b.path, b.line, &b.rule))
    });
    log("end", "", &format!("{} findings", findings.len()))?;
    let record_sha256 = record.into_inner().map_err(|_| "record")?.last;
    Ok(RunReport {
        schema: REPORT_SCHEMA.into(),
        plan_sha256: digest,
        target: plan.target.clone(),
        statement: plan.statement.clone(),
        started_unix: started,
        finished_unix: crate::unix_now(),
        types: plan.types.clone(),
        steps,
        findings,
        notes: plan.notes.clone(),
        record_sha256,
    })
}

/// A private temporary folder, removed when it goes out of scope.
struct Scratch(std::path::PathBuf);

impl Scratch {
    fn new() -> Result<Scratch, String> {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = format!(
            "nexus-audit-{}-{now:x}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(name);
        #[cfg_attr(not(unix), allow(unused_mut))] // only Unix sets a mode below
        let mut b = fs::DirBuilder::new();
        // SECURITY: `create` fails when the name exists, so a folder prepared by someone else is never used (CWE-377);
        // other accounts cannot read the scanner's output (CWE-732).
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(&dir).map_err(|_| "no temporary folder")?;
        Ok(Scratch(dir))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Runs one passive catalogue step over `target` for a caller that keeps its own record of authorization.
///
/// Errors when the step cannot run (not installed, no rules, needs an approval): it is then *not performed*.
/// Security: the same plan checks, isolation and limits as a full audit; steps that run project code are refused.
pub fn single(step_id: &str, target: &Path, statement: &str) -> Result<RunReport, String> {
    let scratch = Scratch::new()?;
    let folder = |name: &str| {
        std::env::var_os(name)
            .map(std::path::PathBuf::from)
            .filter(|p| p.is_dir())
    };
    let opts = crate::plan::Options {
        only: vec![step_id.to_string()],
        rules_dir: folder("NEXUS_AUDIT_RULES"),
        advisory_db: folder("NEXUS_AUDIT_ADVISORY_DB"),
        ..crate::plan::Options::new(
            crate::plan::Basis::Authorized,
            &format!("Authorized by: {statement}"),
        )
    };
    let p = profile(target).map_err(|e| format!("the project cannot be read: {e}"))?;
    let plan = crate::plan::build(&p, &opts, &Available::detect())?;
    let report = execute(&plan, &scratch.0, &|_| {})?;
    match report.steps.first() {
        Some(s) if s.state == "done" => Ok(report),
        Some(s) => Err(s.reason.clone()),
        None => Err("no such step".into()),
    }
}

/// Runs a network scanner against this computer only, after the caller obtained a person's approval.
///
/// `args` is the caller's fixed command. Files stay isolated (no project, no home folder); only the network is shared,
/// because a program on this computer cannot be reached otherwise.
/// Security: every argument that names a host must name this computer (CWE-441); time and output are limited (CWE-400).
pub fn probe_local(program: &str, args: &[String]) -> Result<(i32, String), String> {
    if !args
        .iter()
        .any(|a| matches!(a.as_str(), "127.0.0.1" | "http://127.0.0.1"))
    {
        return Err("a probe must name 127.0.0.1".into());
    }
    let found =
        sandbox::find_program(program).ok_or_else(|| format!("{program} is not installed"))?;
    let scratch = Scratch::new()?;
    let real = fs::canonicalize(&found).map_err(|e| e.to_string())?;
    let mut argv = vec![if found.starts_with("/usr") {
        &found
    } else {
        &real
    }
    .to_string_lossy()
    .into_owned()];
    argv.extend(args.iter().cloned());
    let job = Job {
        argv,
        env: BTreeMap::new(),
        read_only: sandbox::program_mounts(&found),
        out: fs::canonicalize(&scratch.0).map_err(|e| e.to_string())?,
        cwd: OUT.into(),
        image: None,
        limits: sandbox::Limits {
            timeout_s: 600,
            ..Default::default()
        },
        kvm: false,
        local_network: true,
    };
    let r = sandbox::run(&Available::detect(), sandbox::Backend::Bubblewrap, &job)?;
    if r.timed_out {
        return Err("stopped at the time limit of 600 s".into());
    }
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&r.stdout),
        String::from_utf8_lossy(&r.stderr)
    );
    Ok((
        r.exit.unwrap_or(-1),
        nexus_redact::redact(&text).to_string(),
    ))
}
