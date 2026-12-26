// =============================================================================
// File: crates/nexus-distil/src/select.rs
// Purpose: decides which of two models is proven better on a skill (plan section 3, row DST-1). Both models must have
//          signed results on the SAME items (benchmark, version, data digest, item count, run setup), and the
//          item-by-item wins must pass a Wilson 95 % lower bound above one half. Nothing is random and nothing is
//          guessed: without enough shared items the answer is "needs evidence" plus the list of missing runs.
// Inputs / trust boundaries: benchmark result records from peers, verified here before use (UNTRUSTED text).
// Outputs: one finding per axis, the same on every peer that holds the same records.
// Security controls: CWE-347 (signatures checked on load), CWE-345 (with `min_producers` 2 no single peer can appoint a
//          teacher: a second producer key must agree item by item), CWE-20 (only plain accuracy items in 0..=1),
//          CWE-400 (record cap), CWE-190 (sums in i128), NIST SI-10.
// Dependencies: nexus-bench (records, registry, agreement rule), nexus-share (CID, Wilson bound).
// =============================================================================

//! Paired evidence per axis and the direction it proves.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::Serialize;

use nexus_bench::decentral::agree;
use nexus_bench::record::{verify_result, ResultRecord, RunConfig, VerifiedResult};
use nexus_bench::registry::{Benchmark, MetricKind, Registry, Tier};
use nexus_bench::score::MIN_ITEMS;
use nexus_pq_sign::hybrid::Policy;
use nexus_share::cid::{Cid, CODEC_RAW};

use crate::answers::clearly_more;

/// Most result records one call accepts (CWE-400).
pub const MAX_RESULTS: usize = 10_000;
/// Smallest mean score gain worth training for: 2 % of the items.
pub const MIN_GAIN_MICRO: i64 = 20_000;
/// Share of items two producers must agree on to count as the same measurement (gateway default, NBS-18).
pub const AGREE_PERMILLE: u32 = 900;
/// One item answered fully right.
const ITEM_MAX: i64 = 1_000_000;

/// A verified benchmark result with its content id.
#[derive(Debug, Clone)]
pub struct Evidence {
    /// CID of the signed canonical bytes; distillation records point at it.
    pub cid: String,
    pub result: VerifiedResult,
}

impl Evidence {
    /// Verifies `bytes` as a signed benchmark result.
    ///
    /// # Errors
    /// The refusal codes of `nexus_bench::record::verify_result`.
    pub fn load(bytes: &[u8], policy: Policy) -> Result<Self, String> {
        // SECURITY: nothing below ever sees an unsigned or malformed record (CWE-347).
        let result = verify_result(bytes, policy)?;
        Ok(Self {
            cid: Cid::of(CODEC_RAW, bytes).to_string(),
            result,
        })
    }

    fn rec(&self) -> &ResultRecord {
        &self.result.record
    }
}

/// Reads a regular file of at most `max` bytes.
///
/// # Errors
/// `unreadable`, `not_a_file`, `too_big`.
pub fn read_capped(path: &Path, max: u64) -> Result<Vec<u8>, String> {
    let m = std::fs::symlink_metadata(path).map_err(|_| "unreadable")?;
    if !m.is_file() {
        return Err("not_a_file".into());
    }
    let mut out = Vec::new();
    // SECURITY: the cap also holds when the file grows while it is read (CWE-367, CWE-400).
    File::open(path)
        .and_then(|f| f.take(max + 1).read_to_end(&mut out))
        .map_err(|_| "unreadable")?;
    if out.len() as u64 > max {
        return Err("too_big".into());
    }
    Ok(out)
}

/// Loads benchmark results from files and folders (one level). A bad file never stops the rest: it is returned with its
/// reason and not used.
///
/// # Errors
/// `unreadable` folder, `too_many_results`.
#[allow(clippy::type_complexity)] // two plain lists; a named type would hide that
pub fn load_results(
    paths: &[PathBuf],
    policy: Policy,
) -> Result<(Vec<Evidence>, Vec<(PathBuf, String)>), String> {
    let mut files: Vec<PathBuf> = Vec::new();
    for p in paths {
        if p.is_dir() {
            let list = std::fs::read_dir(p).map_err(|_| "unreadable")?;
            files.extend(
                list.filter_map(|e| Some(e.ok()?.path()))
                    .filter(|f| f.extension().is_some_and(|x| x == "json"))
                    // SECURITY: a folder with millions of files stops here, not in memory (CWE-400).
                    .take(MAX_RESULTS + 1),
            );
        } else {
            files.push(p.clone());
        }
    }
    if files.len() > MAX_RESULTS {
        return Err("too_many_results".into());
    }
    files.sort();
    let (mut ok, mut refused) = (Vec::new(), Vec::new());
    for f in files {
        match read_capped(&f, nexus_bench::record::MAX_RECORD as u64)
            .and_then(|b| Evidence::load(&b, policy))
        {
            Ok(e) => ok.push(e),
            Err(code) => refused.push((f, code)),
        }
    }
    Ok((ok, refused))
}

/// What counts as proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    /// Fewest shared items on the axis.
    pub min_items: u64,
    /// Smallest mean gain, millionths.
    pub min_gain_micro: i64,
    /// Producer keys that must agree on each side: 1 for a local decision, 2 for a network decision.
    pub min_producers: usize,
}

impl Rule {
    /// A decision for this machine only. Fewer items are enough here: a wrong pair costs this machine's own time, the
    /// interval test still has to pass, and the held-out gate after training decides whether anything is kept.
    pub const LOCAL: Rule = Rule {
        min_items: 100,
        min_gain_micro: MIN_GAIN_MICRO,
        min_producers: 1,
    };
    /// A decision other peers rely on: as many items as a non-provisional benchmark score needs, and every score
    /// confirmed by a second producer.
    pub const NETWORK: Rule = Rule {
        min_items: MIN_ITEMS,
        min_producers: 2,
        ..Rule::LOCAL
    };
}

/// Fewest items on which the two sides differ. The Wilson bound is too generous for a handful: 4 to 0 already passes it,
/// although two equal models give that by chance once in 16 tries. 6 to 0 happens once in 64.
const MIN_DECIDED: u64 = 6;

/// Whether the counts prove that the side with `wins` is better: enough items, enough of them decided differently, a gain
/// and more wins than chance explains.
///
/// Security: whole numbers only, so everyone who reads a record with these counts gets the same answer (CWE-345).
pub fn proves(wins: u64, losses: u64, items: u64, gain_micro: i64, rule: &Rule) -> bool {
    items >= rule.min_items
        && wins
            .checked_add(losses)
            .is_some_and(|n| (MIN_DECIDED..=items).contains(&n))
        && gain_micro >= rule.min_gain_micro
        && clearly_more(wins, losses)
}

/// One benchmark that counted, with both records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Shared {
    pub benchmark: String,
    pub items: u64,
    /// CID of the first model's result record.
    pub a_result: String,
    /// CID of the second model's result record.
    pub b_result: String,
}

/// The exact test a missing run has to repeat, so its items line up with the run that exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Setup {
    pub benchmark_version: String,
    pub data_sha256: String,
    pub n_items: u32,
    pub config: RunConfig,
}

/// A benchmark run that would help decide. It has everything a normal benchmark job needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Missing {
    pub model: String,
    pub benchmark: String,
    /// `no_run` (never measured), `other_setup` (measured, but on other items or settings) or
    /// `needs_second_producer`.
    pub reason: &'static str,
    /// Set when the other model already has a run; `None` leaves the setup to the benchmark's own default.
    pub setup: Option<Setup>,
}

/// What the evidence says about one axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// One side is proven better and may teach the other.
    Teaches,
    /// Enough items, no proven direction.
    TooClose,
    /// Too few shared or confirmed items.
    NeedsEvidence,
}

/// The finding for one pair of models on one axis. Models are ordered by CID (`a < b`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub axis: String,
    pub a: String,
    pub b: String,
    pub verdict: Verdict,
    /// Set when `verdict` is `teaches`.
    pub teacher: Option<String>,
    pub student: Option<String>,
    pub items: u64,
    pub a_wins: u64,
    pub b_wins: u64,
    /// Mean score of `a` minus mean score of `b` over the shared items, millionths.
    pub a_gain_micro: i64,
    /// Mean score of each model over the shared items, millionths.
    pub a_score_micro: i64,
    pub b_score_micro: i64,
    pub shared: Vec<Shared>,
    pub missing: Vec<Missing>,
}

impl From<&ResultRecord> for Setup {
    fn from(r: &ResultRecord) -> Self {
        Setup {
            benchmark_version: r.benchmark_version.clone(),
            data_sha256: r.data_sha256.clone(),
            n_items: r.n_items,
            config: r.config.clone(),
        }
    }
}

/// Everything that must be equal before item `i` of two runs is the same question under the same conditions.
fn test_key(r: &ResultRecord) -> String {
    let c = &r.config;
    // Free-text fields cannot contain control characters (checked by the record), so '\n' separates them safely.
    format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
        r.benchmark_version,
        r.data_sha256,
        r.n_items,
        c.shots,
        c.chain_of_thought,
        c.tools,
        c.thinking,
        c.temperature_milli,
        c.seed,
        c.harness,
        c.harness_version
    )
}

fn usable(r: &ResultRecord) -> bool {
    !r.item_scores_micro.is_empty()
        && r.item_scores_micro
            .iter()
            .all(|v| (0..=ITEM_MAX).contains(v))
}

/// Whether enough different producer keys stand behind `picked`: they must agree item by item, and more keys must
/// agree than disagree. A key that did both counts as disagreeing (the rule of `nexus_bench::host::check_host`).
fn confirmed(runs: &[&Evidence], picked: &Evidence, min_producers: usize) -> bool {
    let (mut yes, mut no) = (BTreeSet::new(), BTreeSet::new());
    for e in runs {
        let same = agree(
            &e.rec().item_scores_micro,
            &picked.rec().item_scores_micro,
            AGREE_PERMILLE,
        );
        let set = if same { &mut yes } else { &mut no };
        set.insert(e.result.producer_key.as_str());
    }
    let n = yes.difference(&no).count();
    // For a decision on this machine the person's own newest run is enough; there is nobody to outvote.
    min_producers <= 1 || (n >= min_producers && n > no.len())
}

/// The two runs to compare: same producer first, then same hardware, then the newest, then the lowest CIDs. A fixed
/// order, so every peer picks the same two.
fn pick<'e>(a: &[&'e Evidence], b: &[&'e Evidence]) -> Option<(&'e Evidence, &'e Evidence)> {
    let mut best: Option<(&Evidence, &Evidence)> = None;
    let rank = |x: &Evidence, y: &Evidence| {
        (
            x.result.producer_key == y.result.producer_key,
            x.rec().hardware == y.rec().hardware,
            x.rec().created_at.clone().min(y.rec().created_at.clone()),
        )
    };
    for &x in a {
        for &y in b {
            let better = match best {
                None => true,
                Some((p, q)) => {
                    let (n, o) = (rank(x, y), rank(p, q));
                    n > o || (n == o && (&x.cid, &y.cid) < (&p.cid, &q.cid))
                }
            };
            if better {
                best = Some((x, y));
            }
        }
    }
    best
}

type ByTest<'e> = BTreeMap<String, Vec<&'e Evidence>>;

/// Findings for one pair on every axis of `signature` that has at least one benchmark either model was measured on.
fn compare(
    reg: &Registry,
    signature: &str,
    (a, a_runs): (&str, &BTreeMap<&str, ByTest<'_>>),
    (b, b_runs): (&str, &BTreeMap<&str, ByTest<'_>>),
    rule: &Rule,
) -> Vec<Finding> {
    let mut axes: BTreeMap<&str, Vec<&Benchmark>> = BTreeMap::new();
    for bench in reg.iter() {
        // Version 1 compares plain accuracy only; error, rating and Elo metrics need their own paired rule.
        if bench.metric == MetricKind::Accuracy && bench.signatures.iter().any(|s| s == signature) {
            axes.entry(bench.axis.as_str()).or_default().push(bench);
        }
    }
    let empty = ByTest::new();
    let mut out = Vec::new();
    for (axis, benches) in axes {
        let mut f = Finding {
            axis: axis.to_string(),
            a: a.to_string(),
            b: b.to_string(),
            verdict: Verdict::NeedsEvidence,
            teacher: None,
            student: None,
            items: 0,
            a_wins: 0,
            b_wins: 0,
            a_gain_micro: 0,
            a_score_micro: 0,
            b_score_micro: 0,
            shared: Vec::new(),
            missing: Vec::new(),
        };
        let mut sums = (0i128, 0i128);
        let mut measured = false;
        let mut core = Vec::new();
        for bench in benches {
            let id = bench.id.as_str();
            let (ra, rb) = (
                a_runs.get(id).unwrap_or(&empty),
                b_runs.get(id).unwrap_or(&empty),
            );
            if ra.is_empty() && rb.is_empty() {
                if bench.tier == Tier::Core {
                    core.push(id);
                }
                continue;
            }
            measured = true;
            // The newest existing run is the one to repeat.
            let like = |runs: &ByTest<'_>| {
                let e = runs
                    .values()
                    .flatten()
                    .max_by_key(|e| (e.rec().created_at.as_str(), e.cid.as_str()))?;
                Some(e.rec().into())
            };
            let miss = |model: &str, reason, setup| Missing {
                model: model.to_string(),
                benchmark: id.to_string(),
                reason,
                setup,
            };
            // One test per benchmark, the one with most items: two seeds of one benchmark can share questions.
            let common = ra
                .iter()
                .filter_map(|(k, x)| rb.get(k).map(|y| (k, x, y)))
                .max_by(|p, q| {
                    let n = |t: &(&String, &Vec<&Evidence>, &Vec<&Evidence>)| t.1[0].rec().n_items;
                    n(p).cmp(&n(q)).then_with(|| q.0.cmp(p.0))
                });
            let Some((_, xs, ys)) = common else {
                match (ra.is_empty(), rb.is_empty()) {
                    (true, _) => f.missing.push(miss(a, "no_run", like(rb))),
                    (_, true) => f.missing.push(miss(b, "no_run", like(ra))),
                    _ => f.missing.push(miss(b, "other_setup", like(ra))),
                }
                continue;
            };
            let Some((x, y)) = pick(xs, ys) else { continue };
            // SECURITY: a score only its own producer vouches for cannot appoint a teacher for others (CWE-345).
            let (ok_a, ok_b) = (
                confirmed(xs, x, rule.min_producers),
                confirmed(ys, y, rule.min_producers),
            );
            if !ok_a {
                f.missing
                    .push(miss(a, "needs_second_producer", Some(x.rec().into())));
            }
            if !ok_b {
                f.missing
                    .push(miss(b, "needs_second_producer", Some(y.rec().into())));
            }
            if !ok_a || !ok_b {
                continue;
            }
            let (ix, iy) = (&x.rec().item_scores_micro, &y.rec().item_scores_micro);
            // Equal test keys mean equal `n_items`; the record check ties the list length to it.
            for (p, q) in ix.iter().zip(iy) {
                f.a_wins += u64::from(p > q);
                f.b_wins += u64::from(q > p);
                sums = (sums.0 + i128::from(*p), sums.1 + i128::from(*q));
            }
            f.items += ix.len() as u64;
            f.shared.push(Shared {
                benchmark: id.to_string(),
                items: ix.len() as u64,
                a_result: x.cid.clone(),
                b_result: y.cid.clone(),
            });
        }
        if !measured {
            continue;
        }
        if f.items > 0 {
            // Items are 0..=1_000_000, so every mean fits in an i64.
            let mean = |s: i128| i64::try_from(s / i128::from(f.items)).unwrap_or(0);
            f.a_gain_micro = mean(sums.0 - sums.1);
            (f.a_score_micro, f.b_score_micro) = (mean(sums.0), mean(sums.1));
        }
        if f.items >= rule.min_items {
            f.verdict = Verdict::TooClose;
            f.missing.clear();
            let (w, l, g) = (f.a_wins, f.b_wins, f.a_gain_micro);
            if proves(w, l, f.items, g, rule) {
                (f.teacher, f.student) = (Some(a.into()), Some(b.into()));
            } else if proves(l, w, f.items, -g, rule) {
                (f.teacher, f.student) = (Some(b.into()), Some(a.into()));
            }
            if f.teacher.is_some() {
                f.verdict = Verdict::Teaches;
            }
        } else if f.missing.is_empty() {
            // Both were measured on the same few items: name the core benchmarks of this axis neither has yet.
            for id in core {
                for m in [a, b] {
                    f.missing.push(Missing {
                        model: m.to_string(),
                        benchmark: id.to_string(),
                        reason: "no_run",
                        setup: None,
                    });
                }
            }
        }
        out.push(f);
    }
    out
}

/// Findings for every pair of measured models, for one type signature (for example `t2t`).
///
/// # Errors
/// `too_many_results`.
///
/// # Security
/// Pure function of verified records: no clock, no randomness, no preference for a name or a publisher.
pub fn findings(
    reg: &Registry,
    signature: &str,
    evidence: &[Evidence],
    rule: &Rule,
) -> Result<Vec<Finding>, String> {
    // SECURITY: the pair loop is quadratic, so the input is bounded first (CWE-400).
    if evidence.len() > MAX_RESULTS {
        return Err("too_many_results".into());
    }
    let mut seen = BTreeSet::new();
    let mut models: BTreeMap<&str, BTreeMap<&str, ByTest<'_>>> = BTreeMap::new();
    for e in evidence {
        // The same record twice must not look like two producers or two runs.
        if !usable(e.rec()) || !seen.insert(e.cid.as_str()) {
            continue;
        }
        models
            .entry(e.rec().model_cid.as_str())
            .or_default()
            .entry(e.rec().benchmark.as_str())
            .or_default()
            .entry(test_key(e.rec()))
            .or_default()
            .push(e);
    }
    let list: Vec<_> = models.iter().collect();
    let mut out = Vec::new();
    for (i, (a, ra)) in list.iter().enumerate() {
        for (b, rb) in &list[i + 1..] {
            out.extend(compare(reg, signature, (a, ra), (b, rb), rule));
        }
    }
    Ok(out)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use nexus_bench::record::{RunConfig, RESULT_FORMAT};
    use ring::signature::Ed25519KeyPair;

    pub(crate) fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    pub(crate) fn cid(tag: &str) -> String {
        Cid::of(CODEC_RAW, tag.as_bytes()).to_string()
    }

    /// A signed result whose item `i` is right when `right(i)`.
    pub(crate) fn run(
        model: &str,
        bench: &str,
        n: usize,
        producer: u8,
        right: impl Fn(usize) -> bool,
    ) -> Evidence {
        run_with(model, bench, n, producer, right, |_| {})
    }

    fn run_with(
        model: &str,
        bench: &str,
        n: usize,
        producer: u8,
        right: impl Fn(usize) -> bool,
        edit: impl Fn(&mut ResultRecord),
    ) -> Evidence {
        let items: Vec<i64> = (0..n).map(|i| i64::from(right(i)) * ITEM_MAX).collect();
        let mut r = ResultRecord {
            format: RESULT_FORMAT.into(),
            model_cid: cid(model),
            model_name: model.into(),
            benchmark: bench.into(),
            benchmark_version: "1".into(),
            data_sha256: "ab".repeat(32),
            config: RunConfig {
                shots: 0,
                chain_of_thought: true,
                tools: false,
                thinking: "off".into(),
                temperature_milli: 0,
                seed: 1,
                harness: "test".into(),
                harness_version: "1".into(),
            },
            value_micro: items.iter().sum::<i64>() / n as i64,
            ci_low_micro: None,
            ci_high_micro: None,
            n_items: n as u32,
            item_scores_micro: items,
            hardware: "cpu".into(),
            created_at: "2026-12-22T08:00:00Z".into(),
            usage: None,
            sig: None,
        };
        edit(&mut r);
        let bytes = r.sign(&key(producer), None).unwrap();
        Evidence::load(&bytes, Policy::default()).unwrap()
    }

    fn one(e: &[Evidence], rule: &Rule) -> Finding {
        let mut f = findings(&Registry::builtin(), "t2t", e, rule).unwrap();
        f.retain(|f| f.axis == "math");
        assert_eq!(f.len(), 1, "{f:?}");
        f.remove(0)
    }

    #[test]
    fn the_better_model_teaches_whatever_order_records_arrive_in() {
        let good = run("good", "gsm8k", 400, 1, |i| i % 10 < 7);
        let weak = run("weak", "gsm8k", 400, 1, |i| i % 10 < 4);
        for e in [[good.clone(), weak.clone()], [weak, good]] {
            let f = one(&e, &Rule::LOCAL);
            assert_eq!(f.verdict, Verdict::Teaches);
            assert_eq!(f.teacher, Some(cid("good")));
            assert_eq!(f.student, Some(cid("weak")));
            assert_eq!((f.items, f.a_wins + f.b_wins), (400, 120));
            assert_eq!(f.a_gain_micro.abs(), 300_000);
        }
    }

    #[test]
    fn a_small_lead_or_an_even_split_is_too_close() {
        // 1 % better on every discordant item: proven direction, but not worth training.
        let f = one(
            &[
                run("a", "gsm8k", 1000, 1, |i| i < 510),
                run("b", "gsm8k", 1000, 1, |i| i < 500),
            ],
            &Rule::LOCAL,
        );
        assert_eq!(f.verdict, Verdict::TooClose);
        // Same accuracy on different items.
        let f = one(
            &[
                run("a", "gsm8k", 400, 1, |i| i % 2 == 0),
                run("b", "gsm8k", 400, 1, |i| i % 2 == 1),
            ],
            &Rule::LOCAL,
        );
        assert_eq!((f.verdict, f.a_gain_micro), (Verdict::TooClose, 0));
        assert!(f.teacher.is_none());
    }

    #[test]
    fn few_items_never_choose_a_teacher() {
        // 99 items, one side perfect and the other always wrong: still not enough.
        let e = [
            run("a", "gsm8k", 99, 1, |_| true),
            run("b", "gsm8k", 99, 1, |_| false),
        ];
        let f = one(&e, &Rule::LOCAL);
        assert_eq!(f.verdict, Verdict::NeedsEvidence);
        assert!(f.teacher.is_none() && !f.missing.is_empty());
        // A second benchmark of the same axis fills the gap.
        let mut e = e.to_vec();
        e.push(run("a", "math-500", 60, 1, |_| true));
        e.push(run("b", "math-500", 60, 1, |_| false));
        let f = one(&e, &Rule::LOCAL);
        assert_eq!((f.verdict, f.items), (Verdict::Teaches, 159));
        assert_eq!(f.shared.len(), 2);
    }

    #[test]
    fn different_setups_or_data_are_not_compared() {
        let a = run("a", "gsm8k", 400, 1, |_| true);
        let edits: [fn(&mut ResultRecord); 5] = [
            |r| r.config.shots = 5,
            |r| r.config.tools = true,
            |r| r.config.seed = 2,
            |r| r.data_sha256 = "cd".repeat(32),
            |r| r.config.harness_version = "2".into(),
        ];
        for edit in edits {
            let b = run_with("b", "gsm8k", 400, 1, |_| false, edit);
            let f = one(&[a.clone(), b.clone()], &Rule::LOCAL);
            assert_eq!((f.verdict, f.items), (Verdict::NeedsEvidence, 0));
            // The missing run says which test to repeat.
            assert_eq!(f.missing[0].reason, "other_setup");
            let other = [&a, &b]
                .into_iter()
                .find(|e| e.result.record.model_cid != f.missing[0].model)
                .unwrap();
            assert_eq!(f.missing[0].setup, Some((&other.result.record).into()));
        }
    }

    #[test]
    fn network_decisions_need_a_second_agreeing_producer() {
        let a = run("a", "gsm8k", 400, 1, |i| i % 10 < 8);
        let b = run("b", "gsm8k", 400, 1, |i| i % 10 < 3);
        let mut e = vec![a, b];
        let f = one(&e, &Rule::NETWORK);
        assert_eq!(f.verdict, Verdict::NeedsEvidence);
        assert!(f
            .missing
            .iter()
            .all(|m| m.reason == "needs_second_producer"));
        // The same key signing again (another time stamp) is not a second producer.
        let again = |r: &mut ResultRecord| r.created_at = "2026-12-22T09:00:00Z".into();
        e.push(run_with("a", "gsm8k", 400, 1, |i| i % 10 < 8, again));
        e.push(run_with("b", "gsm8k", 400, 1, |i| i % 10 < 3, again));
        assert_eq!(one(&e, &Rule::NETWORK).verdict, Verdict::NeedsEvidence);
        // A second key that measured something else does not confirm.
        e.push(run("a", "gsm8k", 400, 2, |i| i % 10 < 3));
        e.push(run("b", "gsm8k", 400, 2, |i| i % 10 < 3));
        assert_eq!(one(&e, &Rule::NETWORK).verdict, Verdict::NeedsEvidence);
        // A third key that agrees does.
        e.push(run("a", "gsm8k", 400, 3, |i| i % 10 < 8));
        let f = one(&e, &Rule::NETWORK);
        assert_eq!((f.verdict, f.teacher), (Verdict::Teaches, Some(cid("a"))));
        // As many keys against as for: nobody is appointed.
        e.push(run("a", "gsm8k", 400, 4, |i| i % 10 < 2));
        assert_eq!(one(&e, &Rule::NETWORK).verdict, Verdict::NeedsEvidence);
    }

    #[test]
    fn each_axis_has_its_own_teacher() {
        let e = [
            run("a", "gsm8k", 400, 1, |i| i % 10 < 8),
            run("b", "gsm8k", 400, 1, |i| i % 10 < 3),
            run("a", "livecodebench", 400, 1, |i| i % 10 < 2),
            run("b", "livecodebench", 400, 1, |i| i % 10 < 6),
        ];
        let f = findings(&Registry::builtin(), "t2t", &e, &Rule::LOCAL).unwrap();
        let t = |x: &str| f.iter().find(|f| f.axis == x).unwrap().teacher.clone();
        assert_eq!(t("math"), Some(cid("a")));
        assert_eq!(t("coding"), Some(cid("b")));
    }

    #[test]
    fn proof_rule_edges() {
        let r = Rule::LOCAL;
        assert!(proves(60, 30, 100, 20_000, &r));
        assert!(!proves(60, 30, 99, 20_000, &r), "items");
        assert!(proves(100, 50, 300, 20_000, &Rule::NETWORK));
        assert!(
            !proves(100, 50, 299, 20_000, &Rule::NETWORK),
            "peers need more items than a local run"
        );
        assert!(!proves(100, 50, 300, 19_999, &r), "gain");
        assert!(!proves(50, 50, 300, 20_000, &r), "direction");
        assert!(!proves(0, 0, 300, 20_000, &r), "no discordant items");
        assert!(proves(6, 0, 100, 60_000, &r));
        assert!(!proves(5, 0, 100, 50_000, &r), "too few to tell");
        assert!(!proves(200, 101, 300, 20_000, &r), "more wins than items");
        assert!(!proves(u64::MAX, 1, 300, 20_000, &r), "overflow");
    }

    #[test]
    fn tampered_records_never_load() {
        let mut r = run("a", "gsm8k", 10, 1, |_| false).result.record;
        r.value_micro = ITEM_MAX;
        let bytes = nexus_share::canonical::canonical(&serde_json::to_value(&r).unwrap()).unwrap();
        assert!(Evidence::load(&bytes, Policy::default()).is_err());
    }
}
