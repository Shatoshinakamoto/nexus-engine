// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_swe_harness.rs
// @security NIST SP 800-53 SA-11 / SI-7 / CM-3 / CM-14 / AU-10 / SR-3 / SR-4, NIST SSDF PW.7 / PW.8 /
//           RV.2 / PS.2, OWASP ASVS L2 V1.14 / V14.2, CWE-22 / CWE-78 / CWE-362 / CWE-400 /
//           CWE-401 / CWE-404 / CWE-494 / CWE-1104 / CWE-1357
// Purpose: Fourth Model Mode Domain XIII executable harnesses (thread "Build fourth-mode world
//          state and software agents", 2026-12-07). OPT-IN: nothing in the default runtime
//          path calls this module. Unit-scale builds of:
//            CAP-481 property-based harness synthesis from a Rust signature + in-process runner
//                    (seeded generators, 10,000 cases, delta-debug shrinking of counterexamples)
//            CAP-482 differential reference-oracle testing (bit-exact or epsilon parity)
//            CAP-489 git bisect in ephemeral worktrees with a caller predicate
//            CAP-490 multi-file atomic refactoring transaction checked by a real build command
//            CAP-491 Cargo.lock / package-lock.json graph audit: depth, advisories, licences
//            CAP-497 mock-to-live parity: both adapters wrapped by the same verifier pipeline
//            CAP-498 fault-injection sweep over every fallible step with a rollback invariant
//            CAP-499 fd / RSS / child-process leak audit across repeated runs (Linux /proc)
//            CAP-500 readiness seal: all gates green -> ECDSA P-256 signed certificate + trailer
//            CAP-517 leaf-to-root porting plan with golden-vector verification per unit
// Inputs:  closures under test, repository paths, lockfile text, git repositories.
// Outputs: reports, certificates, plans; files only inside caller-given temp or repo dirs.
// Security controls:
//   - CWE-78: git and build commands are spawned with argument vectors (no shell); commit
//     ids are validated as 40/64 hex before use.
//   - CWE-22: refactor edits must be repository-relative without `..`; publication is
//     temp + fsync + rename with backups, rolled back on any failure (CWE-362).
//   - CWE-400: case counts, graph sizes, lockfile sizes and process counts are capped.
//   - AU-10 / SC-13: seals are ECDSA P-256 SHA-256 signatures via `ring` (FIPS-approved
//     algorithm; ring itself is not a FIPS-validated module).
// Dependencies: ring (ECDSA), sha2/hex, serde/serde_json, base64 (all already in Cargo.lock).
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::Command;

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// Deterministic xorshift64* generator for reproducible test inputs (NOT for secrets).
#[derive(Debug, Clone)]
pub struct Rng64(u64);

impl Rng64 {
    pub fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// Uniform in [lo, hi] (inclusive), biased toward edges 1/8 of the time.
    pub fn range_i64(&mut self, lo: i64, hi: i64) -> i64 {
        let r = self.next_u64();
        if r.is_multiple_of(8) {
            return [
                lo,
                hi,
                0i64.clamp(lo, hi),
                lo.saturating_add(1).min(hi),
                hi.saturating_sub(1).max(lo),
            ][(r >> 8) as usize % 5];
        }
        let span = (hi as i128 - lo as i128 + 1) as u128;
        (lo as i128 + (r as u128 % span) as i128) as i64
    }
}

// =============================================================================
// CAP-481 Property-based harness synthesis + runner
// =============================================================================

/// A generator strategy for one parameter type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Strategy {
    Int { lo: i64, hi: i64 },
    VecInt { max_len: usize, lo: i64, hi: i64 },
    Bytes { max_len: usize },
    Text { max_len: usize },
    Bool,
}

/// An algebraic property the synthesizer chose for a function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Property {
    /// f(f(x)) == f(x)
    Idempotent,
    /// decode(encode(x)) == x (paired function name)
    RoundTrip { inverse: String },
    /// f(a, b) == f(b, a)
    Commutative,
    /// len(f(x)) == len(x)
    LengthPreserving,
    /// f(x) never panics
    NoPanic,
}

/// The synthesized harness: strategies, properties and source in three frameworks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SynthesizedHarness {
    pub function: String,
    pub params: Vec<(String, Strategy)>,
    pub properties: Vec<Property>,
    pub proptest_rs: String,
    pub fast_check_ts: String,
    pub hypothesis_py: String,
}

fn strategy_for(ty: &str) -> Result<Strategy> {
    let t = ty.replace(' ', "");
    Ok(match t.as_str() {
        "u8" => Strategy::Int { lo: 0, hi: 255 },
        "u16" => Strategy::Int { lo: 0, hi: 65_535 },
        "u32" => Strategy::Int {
            lo: 0,
            hi: u32::MAX as i64,
        },
        "i32" => Strategy::Int {
            lo: i32::MIN as i64,
            hi: i32::MAX as i64,
        },
        "i64" | "isize" => Strategy::Int {
            lo: i64::MIN,
            hi: i64::MAX,
        },
        "u64" | "usize" => Strategy::Int {
            lo: 0,
            hi: i64::MAX,
        },
        "bool" => Strategy::Bool,
        "Vec<i64>" | "&[i64]" | "Vec<i32>" | "&[i32]" => Strategy::VecInt {
            max_len: 64,
            lo: i32::MIN as i64,
            hi: i32::MAX as i64,
        },
        "Vec<u8>" | "&[u8]" => Strategy::Bytes { max_len: 256 },
        "String" | "&str" => Strategy::Text { max_len: 64 },
        _ => return Err(bad(format!("harness: no strategy for type `{ty}`"))),
    })
}

/// Synthesizes a property-based harness for a Rust function signature such as
/// `pub fn sort(v: Vec<i64>) -> Vec<i64>`. `siblings` are the other public function names
/// in the module (used to find round-trip inverses: encode/decode, compress/decompress,
/// to_x/from_x, serialize/deserialize).
pub fn synthesize_harness(signature: &str, siblings: &[&str]) -> Result<SynthesizedHarness> {
    if signature.len() > 1024 {
        return Err(bad("harness: signature too long"));
    }
    let s = signature
        .trim()
        .trim_start_matches("pub ")
        .trim_start_matches("fn ");
    let name: String = s
        .chars()
        .take_while(|c| c.is_alphanumeric() || *c == '_')
        .collect();
    let args = s
        .split_once('(')
        .and_then(|(_, r)| r.rsplit_once(')'))
        .map(|(a, _)| a)
        .ok_or_else(|| bad("harness: no argument list"))?;
    let ret = s
        .rsplit_once("->")
        .map(|(_, r)| r.trim().to_string())
        .unwrap_or_default();
    let mut params = Vec::new();
    let mut depth = 0;
    let mut cur = String::new();
    for ch in args.chars().chain([',']) {
        match ch {
            '<' | '[' | '(' => depth += 1,
            '>' | ']' | ')' => depth -= 1,
            _ => {}
        }
        if ch == ',' && depth == 0 {
            if let Some((n, t)) = cur.split_once(':') {
                params.push((n.trim().to_string(), strategy_for(t.trim())?));
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if params.is_empty() {
        return Err(bad("harness: no parameters to generate"));
    }
    let mut properties = vec![Property::NoPanic];
    let pairs = [
        ("encode", "decode"),
        ("compress", "decompress"),
        ("serialize", "deserialize"),
        ("to_", "from_"),
        ("pack", "unpack"),
        ("encrypt", "decrypt"),
    ];
    for (a, b) in pairs {
        if let Some(stem) = name.strip_prefix(a) {
            let inv = format!("{b}{stem}");
            if siblings.contains(&inv.as_str()) {
                properties.push(Property::RoundTrip { inverse: inv });
            }
        }
    }
    let p0 = &params[0].1;
    let ret_matches_input = params.len() == 1 && strategy_for(&ret).ok().as_ref() == Some(p0);
    let n = name.as_str();
    if ret_matches_input
        && [
            "sort",
            "normalize",
            "dedup",
            "canonical",
            "trim",
            "sanitize",
            "clamp",
            "abs",
        ]
        .iter()
        .any(|k| n.contains(k))
    {
        properties.push(Property::Idempotent);
    }
    if ret_matches_input
        && matches!(p0, Strategy::VecInt { .. } | Strategy::Bytes { .. })
        && ["sort", "reverse", "shuffle", "rotate", "permute", "map"]
            .iter()
            .any(|k| n.contains(k))
    {
        properties.push(Property::LengthPreserving);
    }
    if params.len() == 2
        && params[0].1 == params[1].1
        && [
            "add",
            "max",
            "min",
            "gcd",
            "merge",
            "union",
            "intersect",
            "mul",
            "eq",
        ]
        .iter()
        .any(|k| n.contains(k))
    {
        properties.push(Property::Commutative);
    }
    let rs_strat = |s: &Strategy| match s {
        Strategy::Int { lo, hi } => format!("{lo}i64..={hi}i64"),
        Strategy::VecInt { max_len, lo, hi } => {
            format!("proptest::collection::vec({lo}i64..={hi}i64, 0..={max_len})")
        }
        Strategy::Bytes { max_len } => {
            format!("proptest::collection::vec(any::<u8>(), 0..={max_len})")
        }
        Strategy::Text { max_len } => format!("\".{{0,{max_len}}}\""),
        Strategy::Bool => "any::<bool>()".into(),
    };
    let ts_strat = |s: &Strategy| match s {
        Strategy::Int { .. } => "fc.bigInt()".to_string(),
        Strategy::VecInt { max_len, .. } => {
            format!("fc.array(fc.integer(), {{ maxLength: {max_len} }})")
        }
        Strategy::Bytes { max_len } => format!("fc.uint8Array({{ maxLength: {max_len} }})"),
        Strategy::Text { max_len } => format!("fc.string({{ maxLength: {max_len} }})"),
        Strategy::Bool => "fc.boolean()".into(),
    };
    let py_strat = |s: &Strategy| match s {
        Strategy::Int { lo, hi } => format!("st.integers({lo}, {hi})"),
        Strategy::VecInt { max_len, .. } => format!("st.lists(st.integers(), max_size={max_len})"),
        Strategy::Bytes { max_len } => format!("st.binary(max_size={max_len})"),
        Strategy::Text { max_len } => format!("st.text(max_size={max_len})"),
        Strategy::Bool => "st.booleans()".into(),
    };
    let names: Vec<&str> = params.iter().map(|(n, _)| n.as_str()).collect();
    let call = format!(
        "{name}({})",
        names
            .iter()
            .map(|n| format!("{n}.clone()"))
            .collect::<Vec<_>>()
            .join(", ")
    );
    let mut rs = format!("proptest! {{\n    #![proptest_config(ProptestConfig::with_cases(10_000))]\n    #[test]\n    fn prop_{name}({}) {{\n        let out = {call};\n", params.iter().map(|(n, s)| format!("{n} in {}", rs_strat(s))).collect::<Vec<_>>().join(", "));
    let mut ts = format!(
        "fc.assert(fc.property({}, ({}) => {{\n  const out = {name}({});\n",
        params
            .iter()
            .map(|(_, s)| ts_strat(s))
            .collect::<Vec<_>>()
            .join(", "),
        names.join(", "),
        names.join(", ")
    );
    let mut py = format!(
        "@settings(max_examples=10_000)\n@given({})\ndef test_{name}({}):\n    out = {name}({})\n",
        params
            .iter()
            .map(|(n, s)| format!("{n}={}", py_strat(s)))
            .collect::<Vec<_>>()
            .join(", "),
        names.join(", "),
        names.join(", ")
    );
    for p in &properties {
        match p {
            Property::Idempotent => {
                rs.push_str(&format!(
                    "        prop_assert_eq!({name}(out.clone()), out);\n"
                ));
                ts.push_str(&format!("  expect({name}(out)).toEqual(out);\n"));
                py.push_str(&format!("    assert {name}(out) == out\n"));
            }
            Property::RoundTrip { inverse } => {
                rs.push_str(&format!(
                    "        prop_assert_eq!({inverse}(out.clone()), {});\n",
                    names[0]
                ));
                ts.push_str(&format!(
                    "  expect({inverse}(out)).toEqual({});\n",
                    names[0]
                ));
                py.push_str(&format!("    assert {inverse}(out) == {}\n", names[0]));
            }
            Property::LengthPreserving => {
                rs.push_str(&format!(
                    "        prop_assert_eq!(out.len(), {}.len());\n",
                    names[0]
                ));
                ts.push_str(&format!(
                    "  expect(out.length).toBe({}.length);\n",
                    names[0]
                ));
                py.push_str(&format!("    assert len(out) == len({})\n", names[0]));
            }
            Property::Commutative => {
                rs.push_str(&format!(
                    "        prop_assert_eq!({name}({b}.clone(), {a}.clone()), out);\n",
                    a = names[0],
                    b = names[1]
                ));
                ts.push_str(&format!(
                    "  expect({name}({b}, {a})).toEqual(out);\n",
                    a = names[0],
                    b = names[1]
                ));
                py.push_str(&format!(
                    "    assert {name}({b}, {a}) == out\n",
                    a = names[0],
                    b = names[1]
                ));
            }
            Property::NoPanic => {}
        }
    }
    rs.push_str("    }\n}\n");
    ts.push_str("}), { numRuns: 10000 });\n");
    Ok(SynthesizedHarness {
        function: name,
        params,
        properties,
        proptest_rs: rs,
        fast_check_ts: ts,
        hypothesis_py: py,
    })
}

/// Result of an in-process property run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PropertyRun {
    pub cases: usize,
    /// Shrunk counterexample (debug text) when the property failed.
    pub counterexample: Option<String>,
    pub shrink_steps: usize,
}

/// Runs a property over `cases` generated `Vec<i64>` inputs (lengths 0..=max_len, values in
/// [lo, hi], edge-biased). On failure, shrinks the input: delta-debugging removal of
/// elements, then halving of each value toward zero, while the property still fails.
pub fn check_vec_property(
    seed: u64,
    cases: usize,
    max_len: usize,
    lo: i64,
    hi: i64,
    prop: impl Fn(&[i64]) -> bool,
) -> Result<PropertyRun> {
    if cases > 1_000_000 || max_len > 100_000 {
        return Err(bad("property: case or length cap exceeded"));
    }
    let mut rng = Rng64::new(seed);
    let safe = |v: &[i64]| {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prop(v))).unwrap_or(false)
    };
    for case in 0..cases {
        let len = (rng.next_u64() % (max_len as u64 + 1)) as usize;
        let v: Vec<i64> = (0..len).map(|_| rng.range_i64(lo, hi)).collect();
        if !safe(&v) {
            let mut cur = v;
            let mut steps = 0;
            // Phase 1: remove chunks (ddmin over elements).
            let mut n = 2usize;
            while cur.len() >= 2 && steps < 100_000 {
                let chunk = cur.len().div_ceil(n);
                let mut reduced = false;
                // `n` changes only right before `break`, so the running range is never affected.
                #[allow(clippy::mut_range_bound)]
                for i in 0..n {
                    let (s, e) = ((i * chunk).min(cur.len()), ((i + 1) * chunk).min(cur.len()));
                    if s >= e {
                        continue;
                    }
                    let cand: Vec<i64> = cur[..s].iter().chain(&cur[e..]).copied().collect();
                    steps += 1;
                    if !safe(&cand) {
                        cur = cand;
                        n = (n - 1).max(2);
                        reduced = true;
                        break;
                    }
                }
                if !reduced {
                    if n >= cur.len() {
                        break;
                    }
                    n = (n * 2).min(cur.len());
                }
            }
            if cur.len() == 1 && !safe(&[]) {
                cur.clear();
            }
            // Phase 2: shrink values toward zero.
            for i in 0..cur.len() {
                loop {
                    let x = cur[i];
                    if x == 0 {
                        break;
                    }
                    let mut moved = false;
                    for cand_v in [0, x / 2, x - x.signum()] {
                        if cand_v == x {
                            continue;
                        }
                        let mut c = cur.clone();
                        c[i] = cand_v;
                        steps += 1;
                        if !safe(&c) {
                            cur = c;
                            moved = true;
                            break;
                        }
                    }
                    if !moved || steps > 200_000 {
                        break;
                    }
                }
            }
            return Ok(PropertyRun {
                cases: case + 1,
                counterexample: Some(format!("{cur:?}")),
                shrink_steps: steps,
            });
        }
    }
    Ok(PropertyRun {
        cases,
        counterexample: None,
        shrink_steps: 0,
    })
}

// =============================================================================
// CAP-482 Differential reference-oracle testing
// =============================================================================

/// Outcome of comparing an optimized implementation with its reference.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DifferentialReport {
    pub cases: usize,
    pub max_abs_err: f64,
    /// (case index, input length, reference value, candidate value) of the first mismatch.
    pub first_mismatch: Option<(usize, usize, f64, f64)>,
}

/// Runs `reference` and `candidate` on the same generated f32 vectors (lengths from
/// `lengths`, values in [-1, 1] plus edge values) and requires |ref - cand| <= eps *
/// max(1, |ref|). `eps = 0` demands bit-exact equality.
pub fn differential_f32(
    seed: u64,
    lengths: &[usize],
    cases_per_len: usize,
    eps: f64,
    reference: impl Fn(&[f32]) -> f64,
    candidate: impl Fn(&[f32]) -> f64,
) -> Result<DifferentialReport> {
    if lengths.iter().any(|l| *l > 1 << 20) || cases_per_len > 100_000 {
        return Err(bad("differential: caps exceeded"));
    }
    let mut rng = Rng64::new(seed);
    let mut rep = DifferentialReport {
        cases: 0,
        max_abs_err: 0.0,
        first_mismatch: None,
    };
    for &len in lengths {
        for _ in 0..cases_per_len {
            let v: Vec<f32> = (0..len)
                .map(|_| {
                    let r = rng.next_u64();
                    match r % 16 {
                        0 => 0.0,
                        1 => -0.0,
                        2 => 1.0,
                        3 => -1.0,
                        _ => ((r >> 11) as f64 / (1u64 << 53) as f64 * 2.0 - 1.0) as f32,
                    }
                })
                .collect();
            let (a, b) = (reference(&v), candidate(&v));
            let err = (a - b).abs();
            rep.max_abs_err = rep.max_abs_err.max(err);
            let ok = if eps == 0.0 {
                a.to_bits() == b.to_bits()
            } else {
                err <= eps * a.abs().max(1.0)
            };
            if !ok && rep.first_mismatch.is_none() {
                rep.first_mismatch = Some((rep.cases, len, a, b));
            }
            rep.cases += 1;
        }
    }
    Ok(rep)
}

// =============================================================================
// Process helper (no shell, CWE-78)
// =============================================================================

fn run(cmd: &str, args: &[&str], dir: &Path) -> Result<String> {
    let out = Command::new(cmd)
        .args(args)
        .current_dir(dir)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()?;
    if !out.status.success() {
        return Err(bad(format!(
            "{cmd} {} failed: {}",
            args.first().unwrap_or(&""),
            String::from_utf8_lossy(&out.stderr)
                .chars()
                .take(400)
                .collect::<String>()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn is_commit_id(s: &str) -> bool {
    (s.len() == 40 || s.len() == 64)
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

// =============================================================================
// CAP-489 Git bisect in ephemeral worktrees
// =============================================================================

/// The located offending commit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BisectResult {
    pub first_bad: String,
    pub subject: String,
    pub diff: String,
    pub predicate_calls: usize,
    pub candidates: usize,
}

/// Finds the first commit on the first-parent chain `good..bad` for which `is_bad(worktree)`
/// returns true. Each probe checks the commit out in its own detached worktree under
/// `scratch` (the user's checkout is never touched) and removes it afterwards.
///
/// # Errors
/// Invalid commit ids, `good` not an ancestor of `bad`, `bad` not bad, git failures.
pub fn bisect_first_bad(
    repo: &Path,
    good: &str,
    bad_rev: &str,
    scratch: &Path,
    mut is_bad: impl FnMut(&Path) -> bool,
) -> Result<BisectResult> {
    if !is_commit_id(good) || !is_commit_id(bad_rev) {
        return Err(bad(
            "bisect: good and bad must be full lowercase commit ids",
        ));
    }
    run("git", &["merge-base", "--is-ancestor", good, bad_rev], repo)
        .map_err(|_| bad("bisect: good is not an ancestor of bad"))?;
    let list = run(
        "git",
        &[
            "rev-list",
            "--first-parent",
            "--reverse",
            &format!("{good}..{bad_rev}"),
        ],
        repo,
    )?;
    let commits: Vec<String> = list
        .lines()
        .map(str::to_string)
        .filter(|c| is_commit_id(c))
        .collect();
    if commits.is_empty() || commits.len() > 1_000_000 {
        return Err(bad("bisect: empty or huge range"));
    }
    std::fs::create_dir_all(scratch)?;
    let mut calls = 0;
    let mut probe = |c: &str| -> Result<bool> {
        let wt = scratch.join(format!("wt-{}", &c[..12]));
        let wt_s = wt.to_string_lossy().to_string();
        run(
            "git",
            &["worktree", "add", "--detach", "--force", &wt_s, c],
            repo,
        )?;
        calls += 1;
        let r = is_bad(&wt);
        let _ = run("git", &["worktree", "remove", "--force", &wt_s], repo);
        Ok(r)
    };
    // Invariant: commits[hi] is bad; everything before lo is good.
    let (mut lo, mut hi) = (0usize, commits.len() - 1);
    if !probe(&commits[hi])? {
        return Err(bad("bisect: the bad commit does not fail the predicate"));
    }
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if probe(&commits[mid])? {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    let _ = run("git", &["worktree", "prune"], repo);
    let first = commits[lo].clone();
    Ok(BisectResult {
        subject: run("git", &["log", "-1", "--format=%s", &first], repo)?
            .trim()
            .to_string(),
        diff: run("git", &["show", "--format=", "--unified=0", &first], repo)?,
        first_bad: first,
        predicate_calls: calls,
        candidates: commits.len(),
    })
}

// =============================================================================
// CAP-490 Atomic multi-file refactoring transaction
// =============================================================================

/// What a transaction did.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TxnOutcome {
    pub committed: bool,
    pub files: Vec<String>,
    pub check_output: String,
}

fn safe_rel(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && !p.contains('\\')
        && !p.split('/').any(|s| s.is_empty() || s == "." || s == "..")
        && p.len() <= 512
}

fn copy_tree(src: &Path, dst: &Path, skip: &BTreeSet<&str>, count: &mut usize) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for e in std::fs::read_dir(src)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().to_string();
        if skip.contains(name.as_str()) {
            continue;
        }
        let ft = e.file_type()?;
        // SECURITY: symlinks are not followed (no escape from the tree, CWE-59).
        if ft.is_symlink() {
            continue;
        }
        *count += 1;
        if *count > 200_000 {
            return Err(bad("refactor: tree too large"));
        }
        if ft.is_dir() {
            copy_tree(&e.path(), &dst.join(&name), skip, count)?;
        } else if ft.is_file() {
            std::fs::copy(e.path(), dst.join(&name))?;
        }
    }
    Ok(())
}

/// Applies all `edits` (repo-relative path -> new content) as ONE transaction:
/// 1. copy the repo (minus `target`, `.git`, `node_modules`) to `staging`,
/// 2. apply every edit there and run `check` (program + args, no shell) in staging,
/// 3. only if it succeeds, publish each file atomically (temp + fsync + rename) with a
///    backup, restoring every backup if any publish fails.
///
/// If the check fails, the repository is not modified at all.
pub fn atomic_refactor(
    repo: &Path,
    staging: &Path,
    edits: &BTreeMap<String, String>,
    check: (&str, &[&str]),
    extra_env: &[(&str, &str)],
) -> Result<TxnOutcome> {
    if edits.is_empty() || edits.len() > 10_000 {
        return Err(bad("refactor: 1..10,000 edits"));
    }
    for p in edits.keys() {
        if !safe_rel(p) {
            return Err(bad(
                "refactor: edit path must be repository-relative without ..",
            ));
        }
    }
    if staging.exists() {
        std::fs::remove_dir_all(staging)?;
    }
    let skip: BTreeSet<&str> = ["target", ".git", "node_modules"].into_iter().collect();
    copy_tree(repo, staging, &skip, &mut 0)?;
    for (p, c) in edits {
        let f = staging.join(p);
        if let Some(d) = f.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(f, c)?;
    }
    let mut cmd = Command::new(check.0);
    cmd.args(check.1).current_dir(staging);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output()?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let check_output: String = text
        .chars()
        .rev()
        .take(4000)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    if !out.status.success() {
        return Ok(TxnOutcome {
            committed: false,
            files: Vec::new(),
            check_output,
        });
    }
    // Publish with backups.
    let mut done: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    for (p, c) in edits {
        let target = repo.join(p);
        let backup = std::fs::read(&target).ok();
        let res = (|| -> Result<()> {
            use std::io::Write;
            if let Some(d) = target.parent() {
                std::fs::create_dir_all(d)?;
            }
            let tmp = target.with_extension("nexus-txn.tmp");
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(c.as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &target)?;
            Ok(())
        })();
        done.push((target, backup));
        if let Err(e) = res {
            for (t, b) in done.iter().rev() {
                match b {
                    Some(b) => {
                        let _ = std::fs::write(t, b);
                    }
                    None => {
                        let _ = std::fs::remove_file(t);
                    }
                }
            }
            return Err(e);
        }
    }
    Ok(TxnOutcome {
        committed: true,
        files: edits.keys().cloned().collect(),
        check_output,
    })
}

// =============================================================================
// CAP-491 Supply-chain graph audit
// =============================================================================

/// One locked package.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct LockedPkg {
    pub name: String,
    pub version: String,
    pub deps: Vec<String>,
    pub license: Option<String>,
}

/// Parses `Cargo.lock` (v3/v4) `[[package]]` tables.
pub fn parse_cargo_lock(text: &str) -> Result<Vec<LockedPkg>> {
    if text.len() > 32 * 1024 * 1024 {
        return Err(bad("lock: too large"));
    }
    let mut out = Vec::new();
    let mut cur: Option<LockedPkg> = None;
    let mut in_deps = false;
    for l in text.lines() {
        let t = l.trim();
        if t == "[[package]]" {
            if let Some(p) = cur.take() {
                out.push(p);
            }
            cur = Some(LockedPkg {
                name: String::new(),
                version: String::new(),
                deps: Vec::new(),
                license: None,
            });
            in_deps = false;
            continue;
        }
        let Some(p) = cur.as_mut() else { continue };
        if let Some(v) = t.strip_prefix("name = ") {
            p.name = v.trim_matches('"').to_string();
        } else if let Some(v) = t.strip_prefix("version = ") {
            p.version = v.trim_matches('"').to_string();
        } else if t.starts_with("dependencies = [") {
            in_deps = !t.ends_with(']');
            for d in t
                .trim_start_matches("dependencies = [")
                .trim_end_matches(']')
                .split(',')
            {
                let d = d.trim().trim_matches('"');
                if !d.is_empty() {
                    p.deps
                        .push(d.split_whitespace().next().unwrap_or(d).to_string());
                }
            }
        } else if in_deps {
            if t == "]" {
                in_deps = false;
            } else {
                let d = t.trim_end_matches(',').trim_matches('"');
                p.deps
                    .push(d.split_whitespace().next().unwrap_or(d).to_string());
            }
        }
        if out.len() > 100_000 {
            return Err(bad("lock: too many packages"));
        }
    }
    if let Some(p) = cur.take() {
        out.push(p);
    }
    Ok(out)
}

/// Parses `package-lock.json` lockfileVersion 2/3 `packages` (root = "").
pub fn parse_package_lock(text: &str) -> Result<Vec<LockedPkg>> {
    if text.len() > 64 * 1024 * 1024 {
        return Err(bad("lock: too large"));
    }
    let v: serde_json::Value = serde_json::from_str(text).map_err(|_| bad("lock: not JSON"))?;
    let pk = v
        .get("packages")
        .and_then(|p| p.as_object())
        .ok_or_else(|| bad("lock: lockfileVersion 2/3 `packages` required"))?;
    let mut out = Vec::new();
    for (path, meta) in pk {
        let name = if path.is_empty() {
            meta.get("name")
                .and_then(|n| n.as_str())
                .unwrap_or("(root)")
                .to_string()
        } else {
            path.rsplit("node_modules/")
                .next()
                .unwrap_or(path)
                .to_string()
        };
        let mut deps: Vec<String> = Vec::new();
        for k in ["dependencies", "optionalDependencies"] {
            if let Some(d) = meta.get(k).and_then(|d| d.as_object()) {
                deps.extend(d.keys().cloned());
            }
        }
        out.push(LockedPkg {
            name,
            version: meta
                .get("version")
                .and_then(|x| x.as_str())
                .unwrap_or("0.0.0")
                .to_string(),
            deps,
            license: meta
                .get("license")
                .and_then(|x| x.as_str())
                .map(str::to_string),
        });
    }
    Ok(out)
}

/// A known advisory: package name and the vulnerable version ranges (`<1.2.3`, `>=1.0.0,<1.4.2`, `=0.9.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advisory {
    pub id: String,
    pub package: String,
    pub vulnerable: String,
}

fn semver_tuple(v: &str) -> (u64, u64, u64) {
    let core = v.split(['-', '+']).next().unwrap_or(v);
    let mut it = core.split('.').map(|x| x.parse::<u64>().unwrap_or(0));
    (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
    )
}

/// True if `version` falls in every comparator of `range` (comma = AND).
pub fn version_in_range(version: &str, range: &str) -> bool {
    let v = semver_tuple(version);
    range
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .all(|c| {
            let (op, rhs) = if let Some(r) = c.strip_prefix(">=") {
                (">=", r)
            } else if let Some(r) = c.strip_prefix("<=") {
                ("<=", r)
            } else if let Some(r) = c.strip_prefix('>') {
                (">", r)
            } else if let Some(r) = c.strip_prefix('<') {
                ("<", r)
            } else {
                ("=", c.trim_start_matches('='))
            };
            let r = semver_tuple(rhs.trim());
            match op {
                ">=" => v >= r,
                "<=" => v <= r,
                ">" => v > r,
                "<" => v < r,
                _ => v == r,
            }
        })
}

/// The audit verdict for a lockfile change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SupplyChainVerdict {
    pub permitted: bool,
    pub added: Vec<String>,
    pub max_depth: usize,
    pub vulnerable: Vec<(String, String)>,
    pub licence_violations: Vec<(String, String)>,
    pub too_deep: Vec<String>,
}

/// Audits `after` against `before`: every package added or upgraded must have no matching
/// advisory and an allow-listed licence (when known; `licences` supplies Cargo licences),
/// and the transitive depth from `root` must stay <= `max_depth`.
pub fn audit_lock_change(
    before: &[LockedPkg],
    after: &[LockedPkg],
    root: &str,
    advisories: &[Advisory],
    licences: &BTreeMap<String, String>,
    allowed: &BTreeSet<String>,
    max_depth: usize,
) -> SupplyChainVerdict {
    let old: BTreeSet<(String, String)> = before
        .iter()
        .map(|p| (p.name.clone(), p.version.clone()))
        .collect();
    let by_name: BTreeMap<&str, &LockedPkg> = after.iter().map(|p| (p.name.as_str(), p)).collect();
    // BFS depth from root.
    let mut depth: BTreeMap<String, usize> = BTreeMap::new();
    let mut q = VecDeque::from([(root.to_string(), 0usize)]);
    while let Some((n, d)) = q.pop_front() {
        if depth.contains_key(&n) {
            continue;
        }
        depth.insert(n.clone(), d);
        if let Some(p) = by_name.get(n.as_str()) {
            for c in &p.deps {
                q.push_back((c.clone(), d + 1));
            }
        }
    }
    let mut v = SupplyChainVerdict {
        permitted: true,
        added: Vec::new(),
        max_depth: depth.values().max().copied().unwrap_or(0),
        vulnerable: Vec::new(),
        licence_violations: Vec::new(),
        too_deep: Vec::new(),
    };
    for p in after {
        if p.name == root || old.contains(&(p.name.clone(), p.version.clone())) {
            continue;
        }
        v.added.push(format!("{}@{}", p.name, p.version));
        for a in advisories.iter().filter(|a| a.package == p.name) {
            if version_in_range(&p.version, &a.vulnerable) {
                v.vulnerable
                    .push((format!("{}@{}", p.name, p.version), a.id.clone()));
            }
        }
        let lic = p.license.clone().or_else(|| licences.get(&p.name).cloned());
        match lic {
            Some(l)
                if l.split(" OR ")
                    .any(|x| allowed.contains(x.trim_matches(['(', ')']))) => {}
            Some(l) => v.licence_violations.push((p.name.clone(), l)),
            None => v
                .licence_violations
                .push((p.name.clone(), "unknown".into())),
        }
        if depth.get(&p.name).copied().unwrap_or(0) > max_depth {
            v.too_deep.push(p.name.clone());
        }
    }
    v.permitted =
        v.vulnerable.is_empty() && v.licence_violations.is_empty() && v.too_deep.is_empty();
    v
}

// =============================================================================
// CAP-497 Mock-to-live parity
// =============================================================================

/// An execution adapter (mock or live) that runs a request after verification.
pub trait ExecAdapter {
    fn name(&self) -> &str;
    fn execute(&self, req: &serde_json::Value) -> Result<serde_json::Value>;
}

/// The shared pre-execution verifier: request schema + response schema checks.
pub struct SharedVerifier {
    pub check_request: Box<dyn Fn(&serde_json::Value) -> Result<()> + Send + Sync>,
    pub check_response: Box<dyn Fn(&serde_json::Value) -> Result<()> + Send + Sync>,
}

/// An adapter that can only be reached through the shared verifier.
pub struct Guarded<'a, A: ExecAdapter> {
    pub inner: A,
    pub verifier: &'a SharedVerifier,
}

impl<A: ExecAdapter> Guarded<'_, A> {
    pub fn call(&self, req: &serde_json::Value) -> Result<serde_json::Value> {
        (self.verifier.check_request)(req)?;
        let out = self.inner.execute(req)?;
        (self.verifier.check_response)(&out)?;
        Ok(out)
    }
}

/// Parity report: per case, whether mock and live agreed on accept / refuse.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParityReport {
    pub cases: usize,
    pub divergent: Vec<(usize, String, String)>,
}

/// Runs every case through both call paths and reports where one accepts and the other
/// refuses (or the response shape differs: top-level key sets).
pub fn verify_mock_live_parity(
    mock: &dyn Fn(&serde_json::Value) -> Result<serde_json::Value>,
    live: &dyn Fn(&serde_json::Value) -> Result<serde_json::Value>,
    cases: &[serde_json::Value],
) -> ParityReport {
    let shape = |r: &Result<serde_json::Value>| match r {
        Err(_) => "refused".to_string(),
        Ok(v) => format!(
            "ok{:?}",
            v.as_object()
                .map(|o| o.keys().cloned().collect::<Vec<_>>())
                .unwrap_or_default()
        ),
    };
    let mut rep = ParityReport {
        cases: cases.len(),
        divergent: Vec::new(),
    };
    for (i, c) in cases.iter().enumerate() {
        let (m, l) = (shape(&mock(c)), shape(&live(c)));
        if m != l {
            rep.divergent.push((i, m, l));
        }
    }
    rep
}

// =============================================================================
// CAP-498 Fault injection
// =============================================================================

/// Counts fallible steps and fails the N-th one.
#[derive(Debug, Default)]
pub struct FaultInjector {
    pub fail_at: Option<usize>,
    pub steps: usize,
}

impl FaultInjector {
    /// Call before every fallible step; returns `Err` on the chosen step.
    pub fn step(&mut self, label: &str) -> Result<()> {
        self.steps += 1;
        if self.fail_at == Some(self.steps) {
            return Err(bad(format!(
                "injected fault at step {} ({label})",
                self.steps
            )));
        }
        Ok(())
    }
}

/// Sweep result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FaultSweep {
    pub fallible_steps: usize,
    /// Step numbers where the operation failed AND the invariant was broken afterwards.
    pub unsafe_steps: Vec<usize>,
}

/// Runs `op` once to count its fallible steps, then once per step with that step failing;
/// after every failing run, `invariant` must hold on the state (rollback safety).
pub fn fault_injection_sweep<S: Clone>(
    initial: &S,
    op: impl Fn(&mut S, &mut FaultInjector) -> Result<()>,
    invariant: impl Fn(&S) -> bool,
) -> Result<FaultSweep> {
    let mut probe = initial.clone();
    let mut inj = FaultInjector::default();
    op(&mut probe, &mut inj)?;
    let n = inj.steps;
    if n > 100_000 {
        return Err(bad("fault sweep: too many steps"));
    }
    let mut unsafe_steps = Vec::new();
    for k in 1..=n {
        let mut s = initial.clone();
        let mut inj = FaultInjector {
            fail_at: Some(k),
            steps: 0,
        };
        if op(&mut s, &mut inj).is_err() && !invariant(&s) {
            unsafe_steps.push(k);
        }
    }
    Ok(FaultSweep {
        fallible_steps: n,
        unsafe_steps,
    })
}

/// Generator half: lists functions returning `Result` whose `?` / `Err(` sites no test in
/// `tests` mentions (candidates for fault-injection tests), with their error-site count.
pub fn untested_error_paths(src: &str, tests: &str) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    let mut cur: Option<(String, usize)> = None;
    for l in src.lines() {
        let t = l.trim();
        if t.contains("fn ") && t.contains("-> Result") {
            if let Some(c) = cur.take() {
                out.push(c);
            }
            let name: String = t[t.find("fn ").unwrap_or(0) + 3..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            cur = Some((name, 0));
        } else if t.starts_with("fn ") || t.starts_with("pub fn ") {
            if let Some(c) = cur.take() {
                out.push(c);
            }
        }
        if let Some((_, n)) = cur.as_mut() {
            *n += t.matches('?').count() + t.matches("Err(").count();
        }
    }
    if let Some(c) = cur.take() {
        out.push(c);
    }
    out.into_iter()
        .filter(|(n, c)| *c > 0 && !tests.contains(n.as_str()))
        .collect()
}

// =============================================================================
// CAP-499 Resource leak audit (Linux /proc)
// =============================================================================

/// A snapshot of this process's resources.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceSnapshot {
    pub open_fds: usize,
    pub rss_kib: u64,
    pub children: usize,
    pub zombies: usize,
}

impl ResourceSnapshot {
    /// Reads `/proc/self/fd`, `/proc/self/status` and the children of every thread.
    #[cfg(target_os = "linux")]
    pub fn take() -> Result<Self> {
        let open_fds = std::fs::read_dir("/proc/self/fd")?
            .count()
            .saturating_sub(1);
        let status = std::fs::read_to_string("/proc/self/status")?;
        let rss_kib = status
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut children = 0;
        let mut zombies = 0;
        for t in std::fs::read_dir("/proc/self/task")? {
            let p = t?.path().join("children");
            for pid in std::fs::read_to_string(p)
                .unwrap_or_default()
                .split_whitespace()
            {
                children += 1;
                if !pid.bytes().all(|b| b.is_ascii_digit()) {
                    continue;
                }
                let st = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
                if st
                    .rsplit_once(')')
                    .map(|(_, r)| r.trim_start().starts_with('Z'))
                    .unwrap_or(false)
                {
                    zombies += 1;
                }
            }
        }
        Ok(Self {
            open_fds,
            rss_kib,
            children,
            zombies,
        })
    }
    #[cfg(not(target_os = "linux"))]
    pub fn take() -> Result<Self> {
        Err(bad("resource audit: Linux /proc only"))
    }
}

/// Leak verdict over repeated runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LeakReport {
    pub runs: usize,
    pub fd_growth: i64,
    /// Least-squares RSS slope in KiB per run.
    pub rss_slope_kib: f64,
    pub zombies: usize,
    pub leaking: bool,
}

/// Runs `f` `runs` times (after one warm-up), snapshotting after each, and flags fd growth
/// > `fd_tolerance`, RSS slope > `rss_slope_limit_kib` per run, or any zombie child.
pub fn audit_resource_leaks(
    runs: usize,
    fd_tolerance: i64,
    rss_slope_limit_kib: f64,
    mut f: impl FnMut(),
) -> Result<LeakReport> {
    if !(3..=10_000).contains(&runs) {
        return Err(bad("leak audit: 3..10,000 runs"));
    }
    f();
    let base = ResourceSnapshot::take()?;
    let mut rss = Vec::with_capacity(runs);
    let mut last = base;
    for _ in 0..runs {
        f();
        last = ResourceSnapshot::take()?;
        rss.push(last.rss_kib as f64);
    }
    let n = rss.len() as f64;
    let mx = (n - 1.0) / 2.0;
    let my = rss.iter().sum::<f64>() / n;
    let (mut sxy, mut sxx) = (0.0, 0.0);
    for (i, y) in rss.iter().enumerate() {
        sxy += (i as f64 - mx) * (y - my);
        sxx += (i as f64 - mx).powi(2);
    }
    let slope = if sxx > 0.0 { sxy / sxx } else { 0.0 };
    let fd_growth = last.open_fds as i64 - base.open_fds as i64;
    Ok(LeakReport {
        runs,
        fd_growth,
        rss_slope_kib: slope,
        zombies: last.zombies,
        leaking: fd_growth > fd_tolerance || slope > rss_slope_limit_kib || last.zombies > 0,
    })
}

// =============================================================================
// CAP-500 Readiness seal
// =============================================================================

/// One gate's recorded result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateResult {
    pub name: String,
    pub passed: bool,
    pub output_sha256: String,
}

/// The signed all-gates-green certificate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadinessCertificate {
    pub commit: String,
    pub tree_sha256: String,
    pub gates: Vec<GateResult>,
    pub public_key_hex: String,
    pub signature_hex: String,
}

fn cert_digest(commit: &str, tree: &str, gates: &[GateResult]) -> Result<Vec<u8>> {
    let body = serde_json::to_vec(
        &serde_json::json!({"v": "NEXUS-READINESS-V1", "commit": commit, "tree": tree, "gates": gates}),
    )?;
    Ok(body)
}

/// Runs every gate (name, closure returning pass + output). If any gate fails, no seal is
/// produced (fail closed). Otherwise signs commit + tree digest + gate results with the
/// ECDSA P-256 key (`pkcs8`).
pub fn readiness_seal(
    commit: &str,
    tree_sha256: &str,
    gates: Vec<(&str, Box<dyn FnOnce() -> (bool, String)>)>,
    pkcs8: &[u8],
) -> Result<ReadinessCertificate> {
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
    if !is_commit_id(commit) || tree_sha256.len() != 64 {
        return Err(bad("seal: commit id and tree digest required"));
    }
    let mut results = Vec::new();
    for (name, g) in gates {
        let (passed, output) = g();
        results.push(GateResult {
            name: name.into(),
            passed,
            output_sha256: hex::encode(Sha256::digest(output.as_bytes())),
        });
    }
    if let Some(r) = results.iter().find(|r| !r.passed) {
        return Err(bad(format!(
            "seal: gate `{}` is red; no certificate",
            r.name
        )));
    }
    let rng = ring::rand::SystemRandom::new();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng)
        .map_err(|_| RuntimeError::Security("seal: bad P-256 key".into()))?;
    let msg = cert_digest(commit, tree_sha256, &results)?;
    let sig = kp
        .sign(&rng, &msg)
        .map_err(|_| RuntimeError::Security("seal: signing failed".into()))?;
    Ok(ReadinessCertificate {
        commit: commit.into(),
        tree_sha256: tree_sha256.into(),
        gates: results,
        public_key_hex: hex::encode(kp.public_key().as_ref()),
        signature_hex: hex::encode(sig.as_ref()),
    })
}

impl ReadinessCertificate {
    /// Verifies the signature against a trusted public key (hex, uncompressed P-256).
    pub fn verify(&self, trusted_key_hex: &str) -> Result<()> {
        use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
        if self.public_key_hex != trusted_key_hex || self.gates.iter().any(|g| !g.passed) {
            return Err(RuntimeError::Security(
                "seal: untrusted signer or red gate".into(),
            ));
        }
        let msg = cert_digest(&self.commit, &self.tree_sha256, &self.gates)?;
        let pk = hex::decode(&self.public_key_hex).map_err(|_| bad("hex"))?;
        let sig = hex::decode(&self.signature_hex).map_err(|_| bad("hex"))?;
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, pk)
            .verify(&msg, &sig)
            .map_err(|_| RuntimeError::Security("seal: bad signature".into()))
    }
    /// Git commit-message trailer carrying the certificate (base64 JSON).
    pub fn trailer(&self) -> Result<String> {
        use base64::Engine;
        Ok(format!(
            "Readiness-Seal: {}",
            base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(self)?)
        ))
    }
    /// Parses a trailer produced by [`Self::trailer`] (8 KiB cap).
    pub fn from_trailer(line: &str) -> Result<Self> {
        use base64::Engine;
        let b = line
            .strip_prefix("Readiness-Seal: ")
            .filter(|b| b.len() <= 8192)
            .ok_or_else(|| bad("seal: not a trailer"))?;
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b)
            .map_err(|_| bad("seal: bad base64"))?;
        Ok(serde_json::from_slice(&bytes)?)
    }
}

// =============================================================================
// CAP-517 Porting planner with golden vectors
// =============================================================================

/// A porting unit: functions that must move together (one strongly connected component).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortUnit {
    pub functions: Vec<String>,
    pub depends_on: BTreeSet<usize>,
}

/// Orders legacy functions leaf-to-root: Tarjan SCCs (mutual recursion ports together),
/// emitted in reverse topological order so every unit's callees are ported first.
pub fn porting_plan(calls: &BTreeMap<String, Vec<String>>) -> Result<Vec<PortUnit>> {
    if calls.len() > 100_000 {
        return Err(bad("port plan: too many functions"));
    }
    let names: Vec<&String> = calls.keys().collect();
    let idx: BTreeMap<&str, usize> = names
        .iter()
        .enumerate()
        .map(|(i, n)| (n.as_str(), i))
        .collect();
    let adj: Vec<Vec<usize>> = names
        .iter()
        .map(|n| {
            calls[*n]
                .iter()
                .filter_map(|c| idx.get(c.as_str()).copied())
                .collect()
        })
        .collect();
    // Iterative Tarjan.
    let n = names.len();
    let (mut index, mut low, mut on, mut comp) = (
        vec![usize::MAX; n],
        vec![0; n],
        vec![false; n],
        vec![usize::MAX; n],
    );
    let mut stack = Vec::new();
    let mut next = 0;
    let mut sccs: Vec<Vec<usize>> = Vec::new();
    for s in 0..n {
        if index[s] != usize::MAX {
            continue;
        }
        let mut work: Vec<(usize, usize)> = vec![(s, 0)];
        while let Some((v, i)) = work.pop() {
            if i == 0 {
                index[v] = next;
                low[v] = next;
                next += 1;
                stack.push(v);
                on[v] = true;
            }
            if let Some(&w) = adj[v].get(i) {
                work.push((v, i + 1));
                if index[w] == usize::MAX {
                    work.push((w, 0));
                } else if on[w] {
                    low[v] = low[v].min(index[w]);
                }
                continue;
            }
            if let Some(&(p, _)) = work.last() {
                low[p] = low[p].min(low[v]);
            }
            if low[v] == index[v] {
                let mut c = Vec::new();
                while let Some(w) = stack.pop() {
                    on[w] = false;
                    comp[w] = sccs.len();
                    c.push(w);
                    if w == v {
                        break;
                    }
                }
                sccs.push(c);
            }
        }
    }
    // Tarjan emits SCCs in reverse topological order of the condensation: callees first.
    Ok(sccs
        .iter()
        .enumerate()
        .map(|(ci, c)| PortUnit {
            functions: {
                let mut f: Vec<String> = c.iter().map(|v| names[*v].clone()).collect();
                f.sort();
                f
            },
            depends_on: c
                .iter()
                .flat_map(|v| adj[*v].iter().map(|w| comp[*w]))
                .filter(|d| *d != ci)
                .collect(),
        })
        .collect())
}

/// Records golden vectors from the legacy implementation and verifies a port against them.
/// Returns the indices of inputs where the port disagrees.
pub fn verify_port_against_golden<I, O: PartialEq>(
    inputs: &[I],
    legacy: impl Fn(&I) -> O,
    port: impl Fn(&I) -> O,
) -> Vec<usize> {
    let golden: Vec<O> = inputs.iter().map(&legacy).collect();
    inputs
        .iter()
        .zip(golden)
        .enumerate()
        .filter(|(_, (i, g))| port(i) != *g)
        .map(|(k, _)| k)
        .collect()
}
