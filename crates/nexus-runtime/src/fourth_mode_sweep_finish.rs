// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_sweep_finish.rs
// @security NIST SP 800-53 SA-11 / SA-15 / SI-10 / SC-5 / SC-7 / SI-7, NIST SSDF PW.7 / PW.8,
//           OWASP ASVS L2 V1 / V5 / V12, CWE-20 / CWE-22 / CWE-78 / CWE-89 / CWE-190 / CWE-345 / CWE-400 /
//           CWE-918
// Purpose: Remaining Fourth Mode Domain II core rows, built 2026-12-08 (opt-in; nothing in the default
//          runtime path calls this module):
//   - CAP-049 [`AdversarialQuorum`]: four slice roles per finding: red team proposes, blue team rebuts with
//             evidence, a deterministic verifier re-checks both against the source, a judge rules by a fixed
//             constitution. Roles are trait objects so model-backed slices can replace the deterministic
//             ones without changing the coordinator.
//   - CAP-056 [`hierarchical_sweep`]: pass 1 repository architecture (module graph, entry points), pass 2
//             module contracts (public API, untrusted-input handlers), pass 3 line-level CWE rules, run
//             in order of pass 1/2 risk.
//   - CAP-061 [`mutation_sensitivity`]: injects synthetic bugs (operators that turn a safe line into a
//             known CWE) and measures which ones a sweep detects.
//   - CAP-064 [`RooflinePacer`]: measures this machine's memory bandwidth and paces background slice
//             cycling to a chosen fraction of it.
//   - CAP-067 [`contrastive_pairs`]: pairs each vulnerable line with the most similar safe line of the same
//             sink kind and explains the difference.
//   - CAP-073 [`ffi_choreography`]: finds FFI boundaries across Rust / C / Python ctypes / Node N-API,
//             pairs both sides of each symbol into one audit unit and flags signature mismatches.
//   - CAP-079 [`RangePager`]: pages 4 KB micro-cells from a remote object over HTTP Range (plain HTTPS,
//             S3 presigned URLs, IPFS gateways), verifies each against signed Merkle roots (CAP-005) and
//             widens its batch with measured throughput.
// Inputs: repository text (untrusted), remote bytes (untrusted, verified before use), URLs (validated).
// Security: CWE-400 caps on files, findings, mutants, batch sizes; CWE-918 SSRF guard on remote URLs (https
//          only; plain http only to loopback and only when the caller opts in for local testing,
//          labelled INSECURE - DEV ONLY); CWE-345 every remote cell is Merkle-verified before return.
// Dependencies: reqwest + tokio (already pinned), fourth_mode_swe_audit and fourth_mode_hw (this crate).
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_swe_audit::{self as swe, SourceMap};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

fn ext(path: &str) -> &str {
    path.rsplit_once('.').map(|(_, e)| e).unwrap_or("")
}

fn check_caps(files: &SourceMap) -> Result<()> {
    if files.len() > 50_000 || files.values().any(|t| t.len() > 8 * 1024 * 1024) {
        return Err(bad("sweep: too many or too large files"));
    }
    Ok(())
}

// =============================================================================
// Line-level sink rules shared by CAP-049/056/061/067
// =============================================================================

/// One line-level rule: a sink pattern, the sanitizer patterns that make it safe, and its CWE.
struct SinkRule {
    kind: &'static str,
    cwe: &'static str,
    sink: fn(&str) -> bool,
    safe: fn(&str) -> bool,
}

const SINK_RULES: [SinkRule; 5] = [
    SinkRule {
        kind: "sql",
        cwe: "CWE-89",
        sink: |l| {
            (l.contains("execute(") || l.contains("query(") || l.contains("prepare("))
                && (l.contains("format!(")
                    || l.contains("+ &")
                    || l.contains("f\"")
                    || l.contains("% ("))
        },
        safe: |l| {
            l.contains("params![")
                || l.contains("?1")
                || l.contains("bind(")
                || l.contains(", (") && l.contains("?")
        },
    },
    SinkRule {
        kind: "shell",
        cwe: "CWE-78",
        sink: |l| {
            (l.contains("Command::new(\"sh\")")
                || l.contains("Command::new(\"bash\")")
                || l.contains("shell=True")
                || l.contains("os.system("))
                || l.contains("\"-c\"")
        },
        safe: |l| l.contains("shell=False") || l.contains("shlex.quote"),
    },
    SinkRule {
        kind: "path",
        cwe: "CWE-22",
        sink: |l| {
            (l.contains(".join(") || l.contains("open("))
                && (l.contains("req.")
                    || l.contains("user_")
                    || l.contains("param")
                    || l.contains("query."))
        },
        safe: |l| {
            l.contains("canonicalize")
                || l.contains("starts_with(")
                || l.contains("safe_join")
                || l.contains("validate_name")
        },
    },
    SinkRule {
        kind: "alloc",
        cwe: "CWE-190",
        sink: |l| {
            (l.contains("with_capacity(") || l.contains("vec!["))
                && (l.contains(" * ") || l.contains(" + "))
        },
        safe: |l| l.contains("checked_") || l.contains("saturating_") || l.contains(".min("),
    },
    SinkRule {
        kind: "hash",
        cwe: "CWE-327",
        sink: |l| {
            l.contains("Md5::")
                || l.contains("hashlib.md5")
                || l.contains("Sha1::")
                || l.contains("hashlib.sha1")
        },
        safe: |_| false,
    },
];

/// A line-level finding with its sink kind.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SinkHit {
    pub kind: String,
    pub cwe: String,
    pub file: String,
    pub line: usize,
    pub text: String,
}

/// Runs the sink rules over every file; a line with a sink and no sanitizer is a hit.
pub fn line_sinks(files: &SourceMap) -> Result<Vec<SinkHit>> {
    check_caps(files)?;
    let mut out = Vec::new();
    for (path, text) in files {
        for (i, l) in text.lines().enumerate() {
            let t = l.trim();
            if t.starts_with("//") || t.starts_with('#') && !t.starts_with("#[") {
                continue;
            }
            for r in &SINK_RULES {
                if (r.sink)(l) && !(r.safe)(l) {
                    out.push(SinkHit {
                        kind: r.kind.into(),
                        cwe: r.cwe.into(),
                        file: path.clone(),
                        line: i + 1,
                        text: t.to_string(),
                    });
                }
            }
        }
    }
    out.sort();
    out.truncate(100_000);
    Ok(out)
}

/// Lines where a sink appears together with its sanitizer (the "safe" side of a contrastive pair).
pub fn safe_sinks(files: &SourceMap) -> Result<Vec<SinkHit>> {
    check_caps(files)?;
    let mut out = Vec::new();
    for (path, text) in files {
        for (i, l) in text.lines().enumerate() {
            for r in &SINK_RULES {
                let sinkish = (r.sink)(l)
                    || (r.kind == "sql"
                        && (l.contains("execute(") || l.contains("query("))
                        && (r.safe)(l));
                if sinkish && (r.safe)(l) {
                    out.push(SinkHit {
                        kind: r.kind.into(),
                        cwe: r.cwe.into(),
                        file: path.clone(),
                        line: i + 1,
                        text: l.trim().to_string(),
                    });
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

// =============================================================================
// CAP-049: 4-slice red / blue / verifier / judge quorum
// =============================================================================

/// A red-team proposal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub hit: SinkHit,
    pub claim: String,
}

/// A blue-team rebuttal: a line the blue slice says neutralizes the finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rebuttal {
    pub evidence_line: usize,
    pub evidence: String,
}

/// Verifier result: whether the claim and the rebuttal hold against the actual source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    pub claim_holds: bool,
    pub rebuttal_holds: bool,
}

/// Judge verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Confirmed,
    Rejected,
}

/// The four roles. Deterministic implementations are below; a model-backed slice implements the same trait.
pub trait RedTeam {
    fn propose(&self, files: &SourceMap) -> Result<Vec<Proposal>>;
}
pub trait BlueTeam {
    fn rebut(&self, files: &SourceMap, p: &Proposal) -> Option<Rebuttal>;
}
pub trait Verifier {
    fn verify(&self, files: &SourceMap, p: &Proposal, r: Option<&Rebuttal>) -> Verification;
}
pub trait Judge {
    fn rule(&self, v: Verification) -> Verdict;
}

/// Red team: every unsanitized sink is a proposal.
pub struct RuleRedTeam;
impl RedTeam for RuleRedTeam {
    fn propose(&self, files: &SourceMap) -> Result<Vec<Proposal>> {
        Ok(line_sinks(files)?
            .into_iter()
            .map(|h| Proposal {
                claim: format!("{} sink without sanitizer ({})", h.kind, h.cwe),
                hit: h,
            })
            .collect())
    }
}

/// Blue team: looks up to 6 lines above the sink for a guard that neutralizes that sink kind
/// (validation that returns early, an allow-list check, a cap).
pub struct GuardBlueTeam;
impl BlueTeam for GuardBlueTeam {
    fn rebut(&self, files: &SourceMap, p: &Proposal) -> Option<Rebuttal> {
        let lines: Vec<&str> = files.get(&p.hit.file)?.lines().collect();
        let from = p.hit.line.saturating_sub(7);
        for (i, l) in lines
            .iter()
            .enumerate()
            .take(p.hit.line.saturating_sub(1))
            .skip(from)
        {
            let guard = match p.hit.kind.as_str() {
                "sql" => {
                    l.contains("validate_identifier")
                        || l.contains("is_ascii_alphanumeric") && l.contains("return")
                }
                "path" => {
                    l.contains("canonicalize") || l.contains("starts_with(") && l.contains("return")
                }
                "alloc" => {
                    l.contains("> MAX_") && l.contains("return") || l.contains("checked_mul")
                }
                "shell" => l.contains("ALLOWED_COMMANDS") && l.contains("contains("),
                _ => false,
            };
            if guard {
                return Some(Rebuttal {
                    evidence_line: i + 1,
                    evidence: l.trim().to_string(),
                });
            }
        }
        None
    }
}

/// Verifier: the claim holds when the cited line really is an unsanitized sink of that kind; the rebuttal
/// holds when its evidence line is verbatim in the file, precedes the sink in the same function (no `fn`
/// between) and is an early-exit guard (contains `return` or `?` or `checked_`).
pub struct SourceVerifier;
impl Verifier for SourceVerifier {
    fn verify(&self, files: &SourceMap, p: &Proposal, r: Option<&Rebuttal>) -> Verification {
        let Some(text) = files.get(&p.hit.file) else {
            return Verification {
                claim_holds: false,
                rebuttal_holds: false,
            };
        };
        let lines: Vec<&str> = text.lines().collect();
        let claim_holds = lines.get(p.hit.line.wrapping_sub(1)).is_some_and(|l| {
            SINK_RULES
                .iter()
                .any(|rule| rule.kind == p.hit.kind && (rule.sink)(l) && !(rule.safe)(l))
        });
        let rebuttal_holds = r.is_some_and(|r| {
            r.evidence_line < p.hit.line
                && lines
                    .get(r.evidence_line.wrapping_sub(1))
                    .is_some_and(|l| l.trim() == r.evidence)
                && !lines[r.evidence_line..p.hit.line - 1]
                    .iter()
                    .any(|l| l.contains("fn "))
                && (r.evidence.contains("return")
                    || r.evidence.contains('?')
                    || r.evidence.contains("checked_"))
        });
        Verification {
            claim_holds,
            rebuttal_holds,
        }
    }
}

/// Constitution: confirm only verified claims that no verified rebuttal neutralizes.
pub struct ConstitutionJudge;
impl Judge for ConstitutionJudge {
    fn rule(&self, v: Verification) -> Verdict {
        if v.claim_holds && !v.rebuttal_holds {
            Verdict::Confirmed
        } else {
            Verdict::Rejected
        }
    }
}

/// One transcript entry of the quorum (kept for audit, NIST AU-3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuorumRecord {
    pub proposal: Proposal,
    pub rebuttal: Option<Rebuttal>,
    pub verification: Verification,
    pub verdict: Verdict,
}

/// The coordinator: runs each proposal through blue, verifier and judge.
pub struct AdversarialQuorum<'a> {
    pub red: &'a dyn RedTeam,
    pub blue: &'a dyn BlueTeam,
    pub verifier: &'a dyn Verifier,
    pub judge: &'a dyn Judge,
}

impl AdversarialQuorum<'_> {
    pub fn run(&self, files: &SourceMap) -> Result<Vec<QuorumRecord>> {
        let mut out = Vec::new();
        let props: Vec<Proposal> = self.red.propose(files)?.into_iter().take(10_000).collect();
        let n = props.len();
        for p in props {
            let r = self.blue.rebut(files, &p);
            let v = self.verifier.verify(files, &p, r.as_ref());
            out.push(QuorumRecord {
                verdict: self.judge.rule(v),
                proposal: p,
                rebuttal: r,
                verification: v,
            });
            // CAP-905: adjudication progress on the shared telemetry stream (counts only, CWE-200).
            crate::telemetry_bus::publish(
                "sweep.quorum",
                "run",
                crate::telemetry_bus::TelemetryKind::Epistemic,
                out.len() as f64,
                Some(n as f64),
                out.len() == n,
            );
        }
        if n == 0 {
            crate::telemetry_bus::publish(
                "sweep.quorum",
                "run",
                crate::telemetry_bus::TelemetryKind::Epistemic,
                0.0,
                Some(0.0),
                true,
            );
        }
        Ok(out)
    }
}

// =============================================================================
// CAP-056: three-pass hierarchical sweep
// =============================================================================

/// Pass outputs of a hierarchical sweep.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HierarchicalReport {
    /// Pass 1: module -> modules it depends on.
    pub architecture: BTreeMap<String, BTreeSet<String>>,
    /// Pass 1: entry points (main / route handlers).
    pub entry_points: BTreeSet<String>,
    /// Pass 2: public API items per module.
    pub contracts: BTreeMap<String, Vec<String>>,
    /// Pass 2: modules reachable from an entry point (they see untrusted input first).
    pub exposed: BTreeSet<String>,
    /// Pass 3: line-level findings, exposed modules first.
    pub findings: Vec<SinkHit>,
    /// Order the pass-3 sweep visited modules in.
    pub visit_order: Vec<String>,
}

fn module_of(path: &str) -> String {
    path.rsplit('/')
        .next()
        .unwrap_or(path)
        .trim_end_matches(".rs")
        .trim_end_matches(".py")
        .trim_end_matches(".ts")
        .to_string()
}

/// Runs passes 1 -> 2 -> 3 over `files`.
pub fn hierarchical_sweep(files: &SourceMap) -> Result<HierarchicalReport> {
    check_caps(files)?;
    let modules: BTreeSet<String> = files.keys().map(|p| module_of(p)).collect();
    let mut architecture: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut entry_points = BTreeSet::new();
    for (path, text) in files {
        let m = module_of(path);
        let deps = architecture.entry(m.clone()).or_default();
        for l in text.lines() {
            let t = l.trim();
            for prefix in ["use crate::", "mod ", "use super::", "from .", "import "] {
                if let Some(rest) = t.strip_prefix(prefix) {
                    let name: String = rest
                        .trim_start_matches('.')
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    if modules.contains(&name) && name != m {
                        deps.insert(name);
                    }
                }
            }
            if t.starts_with("fn main(")
                || t.contains(".route(")
                || t.contains("@app.")
                || t.contains("async fn handle_")
            {
                entry_points.insert(m.clone());
            }
        }
    }
    // Pass 2: contracts from the shared public-API extractor, exposure by reachability from entry points.
    let api = swe::extract_public_api(files)?;
    let mut contracts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    // Keys are `path::kind name`; the module is the path's file stem.
    for (k, item) in &api {
        let path = k.rsplit_once("::").map(|x| x.0).unwrap_or(k);
        contracts
            .entry(module_of(path))
            .or_default()
            .push(format!("{} {}", item.kind, item.name));
    }
    let mut exposed = BTreeSet::new();
    let mut stack: Vec<String> = entry_points.iter().cloned().collect();
    while let Some(m) = stack.pop() {
        if exposed.insert(m.clone()) {
            stack.extend(architecture.get(&m).into_iter().flatten().cloned());
        }
    }
    // Pass 3: exposed modules first, then the rest; findings keep that order.
    let mut visit_order: Vec<String> = exposed.iter().cloned().collect();
    visit_order.extend(modules.iter().filter(|m| !exposed.contains(*m)).cloned());
    let mut findings = Vec::new();
    for m in &visit_order {
        let subset: SourceMap = files
            .iter()
            .filter(|(p, _)| &module_of(p) == m)
            .map(|(p, t)| (p.clone(), t.clone()))
            .collect();
        findings.extend(line_sinks(&subset)?);
    }
    Ok(HierarchicalReport {
        architecture,
        entry_points,
        contracts,
        exposed,
        findings,
        visit_order,
    })
}

// =============================================================================
// CAP-061: counterfactual mutation sweeping
// =============================================================================

/// A synthetic bug: which line was mutated, how, and which sink kind it should produce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mutant {
    pub file: String,
    pub line: usize,
    pub operator: String,
    pub expected_kind: String,
    pub detected: bool,
}

/// Mutation operators: (name, applies-to, rewrite, expected sink kind).
type Operator = (
    &'static str,
    fn(&str) -> bool,
    fn(&str) -> String,
    &'static str,
);

const OPERATORS: [Operator; 4] = [
    (
        "drop_sql_params",
        |l| l.contains("execute(") && l.contains("params!["),
        |l| {
            let indent: String = l.chars().take_while(|c| c.is_whitespace()).collect();
            format!("{indent}conn.execute(&format!(\"SELECT * FROM t WHERE id = {{}}\", user_id), [])?;")
        },
        "sql",
    ),
    (
        "shell_out",
        |l| l.contains("Command::new(") && !l.contains("\"sh\""),
        |l| {
            let indent: String = l.chars().take_while(|c| c.is_whitespace()).collect();
            format!("{indent}let out = std::process::Command::new(\"sh\").arg(\"-c\").arg(&cmd).output()?;")
        },
        "shell",
    ),
    (
        "drop_checked_mul",
        |l| l.contains("with_capacity(") && l.contains("checked_mul"),
        |l| {
            let indent: String = l.chars().take_while(|c| c.is_whitespace()).collect();
            format!("{indent}let mut v: Vec<u8> = Vec::with_capacity(w * h);")
        },
        "alloc",
    ),
    (
        "weaken_hash",
        |l| l.contains("Sha256::"),
        |l| l.replace("Sha256::", "Md5::"),
        "hash",
    ),
];

/// Applies every operator to every matching line (one mutant per application), re-sweeps the mutated
/// file and records whether the expected sink kind appeared at that line. Returns mutants and the score
/// (detected / total). Capped at 5,000 mutants (CWE-400).
pub fn mutation_sensitivity(
    files: &SourceMap,
    sweep: impl Fn(&SourceMap) -> Result<Vec<SinkHit>>,
) -> Result<(Vec<Mutant>, f64)> {
    check_caps(files)?;
    let mut mutants = Vec::new();
    'outer: for (path, text) in files {
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            for (name, applies, rewrite, kind) in OPERATORS {
                if !applies(l) {
                    continue;
                }
                let mut m = lines.iter().map(|s| s.to_string()).collect::<Vec<_>>();
                m[i] = rewrite(l);
                let mut mf = files.clone();
                mf.insert(path.clone(), m.join("\n"));
                let hits = sweep(&mf)?;
                let detected = hits
                    .iter()
                    .any(|h| h.file == *path && h.line == i + 1 && h.kind == kind);
                mutants.push(Mutant {
                    file: path.clone(),
                    line: i + 1,
                    operator: name.into(),
                    expected_kind: kind.into(),
                    detected,
                });
                if mutants.len() >= 5_000 {
                    break 'outer;
                }
            }
        }
    }
    let score = if mutants.is_empty() {
        0.0
    } else {
        mutants.iter().filter(|m| m.detected).count() as f64 / mutants.len() as f64
    };
    Ok((mutants, score))
}

// =============================================================================
// CAP-064: memory-bandwidth roofline pacer
// =============================================================================

/// Measures sustained copy bandwidth (bytes/s) with a `bytes`-sized buffer (best of 3).
pub fn measure_copy_bandwidth(bytes: usize) -> Result<f64> {
    if !(1 << 20..=1 << 30).contains(&bytes) {
        return Err(bad("bandwidth probe size must be 1 MiB..=1 GiB"));
    }
    let src = vec![1u8; bytes];
    let mut dst = vec![0u8; bytes];
    let mut best = 0f64;
    for _ in 0..3 {
        let t = std::time::Instant::now();
        dst.copy_from_slice(&src);
        std::hint::black_box(&dst);
        let s = t.elapsed().as_secs_f64().max(1e-9);
        // Copy moves 2x bytes (read + write).
        best = best.max(2.0 * bytes as f64 / s);
    }
    Ok(best)
}

/// Paces background slice work so it uses at most `fraction` of the measured bandwidth, leaving the
/// rest for the foreground (desktop, other apps): after each slice it sleeps long enough that
/// bytes_moved / elapsed <= fraction * peak.
#[derive(Debug, Clone)]
pub struct RooflinePacer {
    pub peak_bytes_per_s: f64,
    pub fraction: f64,
    started: std::time::Instant,
    moved: f64,
    pub slept: std::time::Duration,
}

impl RooflinePacer {
    pub fn new(peak_bytes_per_s: f64, fraction: f64) -> Result<Self> {
        if !(peak_bytes_per_s.is_finite() && peak_bytes_per_s > 0.0)
            || !(fraction > 0.0 && fraction <= 1.0)
        {
            return Err(bad("peak > 0 and fraction in (0, 1]"));
        }
        Ok(Self {
            peak_bytes_per_s,
            fraction,
            started: std::time::Instant::now(),
            moved: 0.0,
            slept: std::time::Duration::ZERO,
        })
    }
    /// Records `bytes` moved by the slice just finished and sleeps as needed.
    pub fn after_slice(&mut self, bytes: usize) {
        self.moved += bytes as f64;
        let budget = self.fraction * self.peak_bytes_per_s;
        let need = self.moved / budget;
        let el = self.started.elapsed().as_secs_f64();
        if need > el {
            let d = std::time::Duration::from_secs_f64((need - el).min(1.0));
            std::thread::sleep(d);
            self.slept += d;
        }
    }
    /// Achieved bandwidth so far.
    pub fn achieved(&self) -> f64 {
        self.moved / self.started.elapsed().as_secs_f64().max(1e-9)
    }
}

// =============================================================================
// CAP-067: contrastive positive / negative pairs
// =============================================================================

/// A vulnerable line paired with the most similar safe line of the same sink kind.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContrastivePair {
    pub vulnerable: SinkHit,
    pub safe: SinkHit,
    pub similarity: f64,
    pub explanation: String,
}

fn tokens(s: &str) -> BTreeSet<String> {
    s.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect()
}

/// Token Jaccard similarity.
pub fn jaccard(a: &str, b: &str) -> f64 {
    let (x, y) = (tokens(a), tokens(b));
    let u = x.union(&y).count();
    if u == 0 {
        0.0
    } else {
        x.intersection(&y).count() as f64 / u as f64
    }
}

/// Builds one pair per vulnerable line that has a safe counterpart of the same kind.
pub fn contrastive_pairs(files: &SourceMap) -> Result<Vec<ContrastivePair>> {
    let vul = line_sinks(files)?;
    let safe = safe_sinks(files)?;
    let mut out = Vec::new();
    for v in vul {
        let best = safe
            .iter()
            .filter(|s| s.kind == v.kind)
            .map(|s| (jaccard(&v.text, &s.text), s))
            .max_by(|a, b| a.0.total_cmp(&b.0));
        if let Some((sim, s)) = best {
            let added: Vec<String> = tokens(&s.text)
                .difference(&tokens(&v.text))
                .cloned()
                .collect();
            out.push(ContrastivePair {
                explanation: format!("{} ({}): the safe form at {}:{} adds [{}], which the vulnerable form at {}:{} lacks", v.kind, v.cwe, s.file, s.line, added.join(", "), v.file, v.line),
                similarity: sim,
                safe: s.clone(),
                vulnerable: v,
            });
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-073: cross-language FFI choreography
// =============================================================================

/// One side of an FFI boundary.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FfiSide {
    pub lang: String,
    pub file: String,
    pub line: usize,
    pub params: Vec<String>,
}

/// A symbol crossing languages, audited as one unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FfiUnit {
    pub symbol: String,
    pub sides: Vec<FfiSide>,
    pub issues: Vec<String>,
}

fn params_of(sig: &str) -> Vec<String> {
    let inner = sig
        .split_once('(')
        .map(|x| x.1)
        .and_then(|r| r.rsplit_once(')'))
        .map(|x| x.0)
        .unwrap_or("");
    inner
        .split(',')
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty() && p != "void")
        .collect()
}

/// Finds exported / imported FFI symbols and groups them by name. Flags (a) pointer parameters with no
/// length parameter at all (CWE-120/CWE-787 risk), (b) parameter-count
/// mismatches between sides, (c) Python ctypes calls without declared `argtypes`.
pub fn ffi_choreography(files: &SourceMap) -> Result<Vec<FfiUnit>> {
    check_caps(files)?;
    let mut by: BTreeMap<String, Vec<FfiSide>> = BTreeMap::new();
    let mut ctypes_declared: BTreeSet<String> = BTreeSet::new();
    for (path, text) in files {
        let lines: Vec<&str> = text.lines().collect();
        for (i, l) in lines.iter().enumerate() {
            let t = l.trim();
            match ext(path) {
                "rs" if t.contains("extern \"C\" fn ") => {
                    let name: String = t
                        .split("fn ")
                        .nth(1)
                        .unwrap_or("")
                        .chars()
                        .take_while(|c| c.is_alphanumeric() || *c == '_')
                        .collect();
                    by.entry(name).or_default().push(FfiSide {
                        lang: "rust".into(),
                        file: path.clone(),
                        line: i + 1,
                        params: params_of(t),
                    });
                }
                "rs" if t.starts_with("#[napi]") => {
                    if let Some(n) = lines.get(i + 1) {
                        let name: String = n
                            .split("fn ")
                            .nth(1)
                            .unwrap_or("")
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect();
                        by.entry(name).or_default().push(FfiSide {
                            lang: "rust-napi".into(),
                            file: path.clone(),
                            line: i + 2,
                            params: params_of(n),
                        });
                    }
                }
                "h" | "c"
                    if t.ends_with(");")
                        && t.contains('(')
                        && !t.starts_with("//")
                        && !t.starts_with('#') =>
                {
                    let head = t.split('(').next().unwrap_or("");
                    let name = head
                        .rsplit(|c: char| c.is_whitespace() || c == '*')
                        .next()
                        .unwrap_or("")
                        .to_string();
                    by.entry(name).or_default().push(FfiSide {
                        lang: "c".into(),
                        file: path.clone(),
                        line: i + 1,
                        params: params_of(t),
                    });
                }
                "py" => {
                    if let Some(p) = t.find(".argtypes") {
                        let name: String = t[..p].rsplit('.').next().unwrap_or("").to_string();
                        ctypes_declared.insert(name);
                    }
                    if t.contains("CDLL(") || t.contains("cdll.") {
                        continue;
                    }
                    if let Some(p) = t.find("lib.") {
                        let name: String = t[p + 4..]
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect();
                        if t[p + 4 + name.len()..].starts_with('(') {
                            by.entry(name).or_default().push(FfiSide {
                                lang: "python-ctypes".into(),
                                file: path.clone(),
                                line: i + 1,
                                params: params_of(&t[p..]),
                            });
                        }
                    }
                }
                "js" | "ts" => {
                    if let Some(p) = t.find("native.") {
                        let name: String = t[p + 7..]
                            .chars()
                            .take_while(|c| c.is_alphanumeric() || *c == '_')
                            .collect();
                        if t[p + 7 + name.len()..].starts_with('(') {
                            by.entry(name).or_default().push(FfiSide {
                                lang: "node".into(),
                                file: path.clone(),
                                line: i + 1,
                                params: params_of(&t[p..]),
                            });
                        }
                    }
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    for (symbol, mut sides) in by {
        if sides.len() < 2 || symbol.is_empty() {
            continue; // not a boundary: only one language mentions it
        }
        sides.sort();
        sides.dedup();
        let mut issues = Vec::new();
        for s in &sides {
            if s.lang == "rust" || s.lang == "c" {
                let ptrs = s.params.iter().filter(|p| p.contains('*')).count();
                let lens = s
                    .params
                    .iter()
                    .filter(|p| p.contains("usize") || p.contains("size_t") || p.contains("len"))
                    .count();
                // One length may cover several same-sized buffers (memcpy shape); none at all is the risk.
                if ptrs > 0 && lens == 0 {
                    issues.push(format!(
                        "{} side passes {ptrs} pointer(s) with no length parameter (CWE-787 risk)",
                        s.lang
                    ));
                }
            }
            if s.lang == "python-ctypes" && !ctypes_declared.contains(&symbol) {
                issues.push(
                    "python ctypes call without argtypes (types unchecked across the boundary)"
                        .into(),
                );
            }
        }
        let native: Vec<&FfiSide> = sides
            .iter()
            .filter(|s| s.lang == "rust" || s.lang == "c")
            .collect();
        if native
            .windows(2)
            .any(|w| w[0].params.len() != w[1].params.len())
        {
            issues.push("parameter count differs between native declarations".into());
        }
        out.push(FfiUnit {
            symbol,
            sides,
            issues,
        });
    }
    Ok(out)
}

// =============================================================================
// CAP-079: HTTP Range / S3 / IPFS micro-cell paging
// =============================================================================

/// Remote object locations understood by [`RangePager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemoteObject {
    /// Any HTTPS URL that honours `Range` (including S3 presigned GET URLs).
    Https(String),
    /// `ipfs://<cid>` served through an IPFS HTTP gateway (`<gateway>/ipfs/<cid>`).
    Ipfs { gateway: String, cid: String },
}

/// Validates a URL against the SSRF policy: https only; plain http only to 127.0.0.1 / ::1 / localhost and
/// only when `allow_loopback_http` (INSECURE - DEV ONLY, for local tests and local gateways).
pub fn validate_remote_url(url: &str, allow_loopback_http: bool) -> Result<reqwest::Url> {
    let u = reqwest::Url::parse(url).map_err(|_| bad("bad URL"))?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err(bad("credentials in URLs are refused"));
    }
    let host = u
        .host_str()
        .ok_or_else(|| bad("URL has no host"))?
        .trim_matches(['[', ']'])
        .to_string();
    let loopback = host == "127.0.0.1" || host == "::1" || host == "localhost";
    match u.scheme() {
        "https" => {
            // SECURITY: refuse literal private / link-local / metadata addresses (CWE-918).
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                let private = match ip {
                    std::net::IpAddr::V4(v) => {
                        v.is_private() || v.is_link_local() || v.is_loopback() || v.is_unspecified()
                    }
                    std::net::IpAddr::V6(v) => {
                        v.is_loopback()
                            || v.is_unspecified()
                            || (v.segments()[0] & 0xfe00) == 0xfc00
                            || (v.segments()[0] & 0xffc0) == 0xfe80
                    }
                };
                if private && !(loopback && allow_loopback_http) {
                    return Err(bad("private or link-local address refused"));
                }
            }
            Ok(u)
        }
        // SECURITY-WARNING: plain HTTP only to loopback, only by explicit opt-in (INSECURE - DEV ONLY).
        "http" if loopback && allow_loopback_http => Ok(u),
        _ => Err(bad("only https URLs are allowed")),
    }
}

impl RemoteObject {
    /// Parses `https://...`, `s3+presigned:https://...` or `ipfs://<cid>`.
    pub fn parse(s: &str, ipfs_gateway: &str) -> Result<Self> {
        if let Some(cid) = s.strip_prefix("ipfs://") {
            if cid.is_empty() || cid.len() > 128 || !cid.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                return Err(bad("bad IPFS CID"));
            }
            return Ok(Self::Ipfs {
                gateway: ipfs_gateway.trim_end_matches('/').to_string(),
                cid: cid.into(),
            });
        }
        Ok(Self::Https(
            s.strip_prefix("s3+presigned:").unwrap_or(s).to_string(),
        ))
    }
    pub fn url(&self) -> String {
        match self {
            Self::Https(u) => u.clone(),
            Self::Ipfs { gateway, cid } => format!("{gateway}/ipfs/{cid}"),
        }
    }
}

/// Pages 4 KB cells of a remote weight object, verified against signed Merkle roots.
pub struct RangePager {
    client: reqwest::Client,
    url: reqwest::Url,
    tree: crate::fourth_mode_hw::MerkleTree4k,
    roots: ([u8; 32], [u8; 32]),
    pub object_len: u64,
    /// Cells per request; grows while throughput improves, shrinks on errors (1..=64).
    pub batch: usize,
    pub requests: u64,
    pub bytes_fetched: u64,
    last_rate: f64,
}

impl RangePager {
    /// `roots` must already be signature-verified; `tree` must match them.
    pub fn new(
        obj: &RemoteObject,
        tree: crate::fourth_mode_hw::MerkleTree4k,
        roots: ([u8; 32], [u8; 32]),
        allow_loopback_http: bool,
    ) -> Result<Self> {
        if tree.sha_root() != roots.0 || tree.blake3_root() != roots.1 {
            return Err(bad("tree does not match signed roots"));
        }
        let url = validate_remote_url(&obj.url(), allow_loopback_http)?;
        // SECURITY: no redirects (a redirect could point at an internal host, CWE-918); bounded timeouts.
        let client = nexus_tls::http_client_builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| bad(format!("http client: {e}")))?;
        let object_len = (tree.pages * nexus_fm_sys::PAGE) as u64;
        Ok(Self {
            client,
            url,
            tree,
            roots,
            object_len,
            batch: 1,
            requests: 0,
            bytes_fetched: 0,
            last_rate: 0.0,
        })
    }

    /// Fetches cells `[first, first + n)` (n <= 64) with one Range request and verifies each.
    pub async fn fetch(&mut self, first: usize, n: usize) -> Result<Vec<Vec<u8>>> {
        const P: usize = nexus_fm_sys::PAGE;
        if n == 0 || n > 64 || first.checked_add(n).is_none_or(|e| e > self.tree.pages) {
            return Err(bad("cell range out of bounds"));
        }
        let start = (first * P) as u64;
        let end = ((first + n) * P) as u64 - 1;
        let t = std::time::Instant::now();
        let resp = self
            .client
            .get(self.url.clone())
            .header(reqwest::header::RANGE, format!("bytes={start}-{end}"))
            .send()
            .await
            .map_err(|e| bad(format!("range request: {e}")))?;
        if resp.status() != reqwest::StatusCode::PARTIAL_CONTENT {
            return Err(bad(format!(
                "server did not honour Range (status {})",
                resp.status()
            )));
        }
        // SECURITY: read at most the requested bytes (+1 to detect overrun), CWE-400.
        let want = (end - start + 1) as usize;
        let mut body = Vec::with_capacity(want);
        let mut stream = resp;
        while let Some(chunk) = stream
            .chunk()
            .await
            .map_err(|e| bad(format!("range body: {e}")))?
        {
            body.extend_from_slice(&chunk);
            if body.len() > want {
                return Err(bad("range body longer than requested"));
            }
        }
        self.requests += 1;
        self.bytes_fetched += body.len() as u64;
        let mut cells = Vec::with_capacity(n);
        for k in 0..n {
            let mut page = body
                .get(k * P..((k + 1) * P).min(body.len()))
                .ok_or_else(|| bad("short range body"))?
                .to_vec();
            page.resize(P, 0);
            if !crate::fourth_mode_hw::verify_page(
                first + k,
                &page,
                &self.tree.proof(first + k)?,
                &self.roots.0,
                &self.roots.1,
            ) {
                self.batch = (self.batch / 2).max(1);
                return Err(bad(format!(
                    "remote cell {} failed integrity check",
                    first + k
                )));
            }
            cells.push(page);
        }
        // Bandwidth-aware batch sizing: grow while throughput rises, back off when it falls.
        let rate = body.len() as f64 / t.elapsed().as_secs_f64().max(1e-6);
        if rate >= self.last_rate {
            self.batch = (self.batch * 2).min(64);
        } else {
            self.batch = (self.batch / 2).max(1);
        }
        self.last_rate = rate;
        Ok(cells)
    }

    /// Fetches a whole set of cells, grouping contiguous ids into batches of the current size.
    pub async fn fetch_cells(&mut self, ids: &[usize]) -> Result<HashMap<usize, Vec<u8>>> {
        let mut sorted: Vec<usize> = ids.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        let mut out = HashMap::new();
        let mut i = 0;
        while i < sorted.len() {
            let mut n = 1;
            while i + n < sorted.len() && sorted[i + n] == sorted[i] + n && n < self.batch {
                n += 1;
            }
            for (k, c) in self.fetch(sorted[i], n).await?.into_iter().enumerate() {
                out.insert(sorted[i] + k, c);
            }
            i += n;
        }
        Ok(out)
    }
}

// =============================================================================
// CAP-904: Cauchy-Schwarz fast-skip gate on the telemetry stream
// =============================================================================

/// Runs the Cauchy-Schwarz cell router ([`nexus_ollama::safetensors_nx::route_cell_major_cells`]) and
/// publishes how many cells it skipped as provably orthogonal (`sweep.fast_skip`, value = skipped,
/// total = cells) on the shared telemetry stream. The runtime calls this wrapper so the desktop and CLI
/// see the gate live; the router itself lives in `nexus-ollama`, which has no telemetry bus.
///
/// Security: only counts leave the process; query activations and cell contents are never published
/// (CWE-200). `stream_id` is sanitised by [`crate::telemetry_bus::id_of`].
pub fn route_cells_with_telemetry(
    stream_id: &str,
    query: &[f32],
    cells: &[nexus_ollama::safetensors_nx::CellMajorMicroCell],
    top_k: usize,
    epsilon: f32,
) -> nexus_ollama::safetensors_nx::CellRoutingPlan {
    let plan = nexus_ollama::safetensors_nx::route_cell_major_cells(query, cells, top_k, epsilon);
    crate::telemetry_bus::publish(
        "sweep.fast_skip",
        &crate::telemetry_bus::id_of(stream_id),
        crate::telemetry_bus::TelemetryKind::Progress,
        plan.orthogonal_fast_skipped.len() as f64,
        Some(cells.len() as f64),
        true,
    );
    plan
}

/// Per-rule `(sink, sanitised)` flags for one source line, in rule order sql, shell, path, alloc, hash.
/// Used by the deep-grid repo auditor and quorum engines (`fourth_mode_deep_i_ii.rs`), which stream
/// source text line by line. Pure string matching on caller text; nothing is executed (CWE-94).
pub fn line_rule_flags(line: &str) -> [(bool, bool); 5] {
    let mut out = [(false, false); 5];
    let t = line.trim();
    if t.starts_with("//") || t.starts_with('#') && !t.starts_with("#[") {
        return out;
    }
    for (o, r) in out.iter_mut().zip(SINK_RULES.iter()) {
        *o = ((r.sink)(line), (r.safe)(line));
    }
    out
}
