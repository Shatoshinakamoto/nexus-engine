// =============================================================================
// File: crates/nexus-bench/src/bin/nexus-bench.rs
// Purpose: `nexus-bench`, the command-line front of network benchmark scoring (plan rows NBS-1, NBS-3, NBS-20):
//          list the benchmark registry and weight profiles, sign result and import records, verify them, score
//          a folder of records into axis / type / Universal Scores, print an import's citation, and turn downloaded
//          Epoch AI / LMArena / Hugging Face eval-results data into signed import records (NBS-21; downloading is scripts/research/
//          nbs_fetch_sources.py, so this binary stays offline), and render a model's escaped "Benchmark results"
//          Markdown block, optionally filled between markers in a README copy (NBS-25, CWE-79), and build / verify
//          benchmark packs behind the dataset licence gate, with an optional sealed held-out share (NBS-2).
//          Docs: docs/commands/nexus-bench.md.
// Inputs / trust boundaries: command-line arguments (the local user); record files from anywhere (UNTRUSTED until
//          `verify_result` / `verify_import` pass).
// Outputs: JSON on stdout; fixed error codes on stderr; exit 0 ok, 1 refused/failed, 2 usage.
// Security controls:
//   - CWE-732 / NIST SC-12: the signing key is a PKCS#8 file created owner-only through nexus-pq-sign's key_file
//     helpers, checked private on every load; links refused (CWE-59).
//   - CWE-400: every file is size-capped before reading; folders are read one level deep with a file cap.
//   - CWE-209 / CWE-532: errors are fixed codes; no key bytes are printed.
//   - CWE-345: unverifiable records are listed as refused and never scored.
//   - CWE-636 / CWE-20: an option a command does not take, a value left out or given twice, and a wrong number of
//     arguments stop the tool before any file is read (the table in src/cli.rs).
//   - No network access (CWE-918): importers that fetch sources are separate rows (NBS-21).
// Dependencies: nexus-bench, ring (Ed25519 PKCS#8), nexus-pq-sign (key files, ML-DSA-65), nexus-share (clock).
// =============================================================================

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

use nexus_bench::cli::{self, USAGE};
use nexus_bench::connectome_jepa::{
    benchmark_sparse_connectome_graph, ConnectomeSubgraph, SynapseEdge, MAX_CONNECTOME_NEURONS,
    MAX_SIMULATION_TICKS,
};
use nexus_bench::decentral;
use nexus_bench::host::HostResult;
use nexus_bench::importers::{import_epoch, import_huggingface, import_lmarena, SourceMap};
use nexus_bench::irt::{self, Anchors, FitOptions, IrtFile, ItemSet, Selection};
use nexus_bench::markdown;
use nexus_bench::pack::{
    self, check_items, split_items, unixfs_cid, verify_manifest, DatasetUse, Items, ItemsMode,
    Licences, PackManifest, PackSpec, Sealed, ITEMS_FILE, MANIFEST_FILE, PACK_FORMAT, SEALED_FILE,
};
use nexus_bench::parts::{self, Combined};
use nexus_bench::profile::Profiles;
use nexus_bench::quality::{self, ModelDates, PackItems, ReviewOptions};
use nexus_bench::record::{
    time_ok, verify_import, ImportRecord, ResultRecord, VerifiedImport, VerifiedResult,
    IMPORT_FORMAT, MAX_RECORD, RESULT_FORMAT,
};
use nexus_bench::registry::Registry;
use nexus_bench::review::{Reviews, Verdict, MAX_REVIEWS_FILE};
use nexus_bench::review_trust::{TrustSet, TrustedReviews, MAX_LISTS, MAX_TRUST_FILE};
use nexus_bench::router_comparison::{balanced_randomized_schedule, RouterCandidate};
use nexus_bench::score::{collect_queue, score_model, Note, Report, View, DEFAULT_ROUNDS};
use nexus_bench::tally::{self, TallyRules};
use nexus_pq_sign::hybrid::Policy;
use nexus_pq_sign::key_file;
use nexus_pq_sign::mldsa::{key_path_beside, PqSigningKey};

/// Most record files one `score` call reads (CWE-400).
const MAX_FILES: usize = 20_000;
/// Key file name inside `--key-dir`.
const KEY_FILE: &str = "bench-ed25519.pk8";

fn usage() -> ! {
    eprintln!("{USAGE}");
    std::process::exit(2)
}

fn fail(code: &str) -> ! {
    // SECURITY: fixed codes only, never file contents or key bytes (CWE-209, CWE-532).
    eprintln!("error: {code}");
    std::process::exit(1)
}

struct Args {
    pos: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

/// Where review decisions come from: one pinned key (NBS-23) or the client's own reviewer set (NBS-37).
enum ReviewSource {
    Single(Reviews),
    Trust(TrustedReviews),
}

impl ReviewSource {
    fn verdict(&self, record: &[u8]) -> Verdict {
        match self {
            ReviewSource::Single(r) => r.verdict(record),
            ReviewSource::Trust(t) => t.verdict(record),
        }
    }
}

/// NBS-23/37: the verified review decisions and whether unreviewed imports are refused, set once in `main`.
static REVIEWS: OnceLock<(ReviewSource, bool)> = OnceLock::new();

impl Args {
    /// Splits the words after the command name. `cli::check` judges the result in `main`.
    fn parse(raw: Vec<String>) -> Args {
        let (pos, flags) = cli::split(raw);
        Args { pos, flags }
    }
    fn one(&self, k: &str) -> Option<String> {
        self.flags
            .iter()
            .rev()
            .find(|(f, _)| f == k)
            .and_then(|(_, v)| v.clone())
    }
    /// Every value of a repeatable flag, in command-line order.
    fn all(&self, k: &str) -> Vec<String> {
        self.flags
            .iter()
            .filter(|(f, _)| f == k)
            .filter_map(|(_, v)| v.clone())
            .collect()
    }
    fn req(&self, k: &str) -> String {
        self.one(k).unwrap_or_else(|| usage())
    }
    fn has(&self, k: &str) -> bool {
        self.flags.iter().any(|(f, _)| f == k)
    }
}

/// Writes to stdout. A reader that has gone (`nexus-bench ... | head`) ends the tool quietly with exit code 0, as other
/// command-line tools do; `println!` would panic. Any other write error (a full disk behind `>`) is told and is exit
/// code 1, so a cut-off report is never taken for a whole one (CWE-252).
fn write_out(text: std::fmt::Arguments) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if let Err(e) = out.write_fmt(text).and_then(|()| out.flush()) {
        if e.kind() == std::io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        eprintln!("cannot write the output: {e}");
        std::process::exit(1);
    }
}

/// `print!` through [`write_out`].
macro_rules! out {
    ($($t:tt)*) => { write_out(format_args!($($t)*)) };
}

/// `println!` through [`write_out`].
macro_rules! outln {
    ($($t:tt)*) => { write_out(format_args!("{}\n", format_args!($($t)*))) };
}

fn print_json<T: serde::Serialize>(v: &T) {
    outln!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

fn policy(a: &Args) -> Policy {
    let mut p = Policy::from_env();
    if a.has("--require-pq") {
        p.require_pq = true;
    }
    p
}

/// Reads a regular file of at most `MAX_RECORD` bytes; links refused.
fn read_capped(path: &Path) -> Result<Vec<u8>, &'static str> {
    // SECURITY: lstat so a link to a device or a huge file is refused before any read (CWE-59, CWE-400).
    let m = std::fs::symlink_metadata(path).map_err(|_| "unreadable")?;
    if !m.is_file() {
        return Err("not_a_file");
    }
    if m.len() > MAX_RECORD as u64 {
        return Err("too_big");
    }
    std::fs::read(path).map_err(|_| "unreadable")
}

/// Loads the signer's Ed25519 key from `<dir>/bench-ed25519.pk8`, creating it owner-only on first use.
fn load_key(dir: &Path) -> Ed25519KeyPair {
    let existed = dir.exists();
    std::fs::create_dir_all(dir).unwrap_or_else(|_| fail("key-folder"));
    key_file::lock_new_dir(dir, existed).unwrap_or_else(|e| fail(&e));
    let path = dir.join(KEY_FILE);
    match std::fs::symlink_metadata(&path) {
        Ok(m) => {
            // SECURITY: a small regular file that only this account can read (CWE-59, CWE-732).
            if !m.is_file() || m.len() > 4096 {
                fail("key-unreadable");
            }
            key_file::check_private(&path).unwrap_or_else(|e| fail(&e));
            let b = std::fs::read(&path).unwrap_or_else(|_| fail("key-unreadable"));
            Ed25519KeyPair::from_pkcs8(&b).unwrap_or_else(|_| fail("key-malformed"))
        }
        Err(_) => {
            let pk = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
                .unwrap_or_else(|_| fail("key-generation"));
            let mut f = key_file::create_private(&path).unwrap_or_else(|e| fail(&e));
            f.write_all(pk.as_ref())
                .unwrap_or_else(|_| fail("key-write-failed"));
            f.sync_all().unwrap_or_else(|_| fail("key-write-failed"));
            Ed25519KeyPair::from_pkcs8(pk.as_ref()).unwrap_or_else(|_| fail("key-malformed"))
        }
    }
}

fn signing_keys(a: &Args) -> (Ed25519KeyPair, Option<PqSigningKey>) {
    let dir = PathBuf::from(a.req("--key-dir"));
    let key = load_key(&dir);
    let pq = a.has("--pq").then(|| {
        PqSigningKey::load_or_create_at(&key_path_beside(&dir.join(KEY_FILE)))
            .unwrap_or_else(|e| fail(&e))
    });
    (key, pq)
}

/// Writes `bytes` to a new file (never over an existing one, so a signed record is not silently replaced).
fn write_new(path: &Path, bytes: &[u8]) {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap_or_else(|_| fail("out_exists_or_unwritable"));
    f.write_all(bytes).unwrap_or_else(|_| fail("write_failed"));
}

enum Loaded {
    Result(HostResult),
    Import(VerifiedImport),
}

/// Verifies one record file of either kind (the `format` field decides).
fn load_record(path: &Path, p: Policy) -> Result<Loaded, String> {
    let bytes = read_capped(path)?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| "bad_json")?;
    match v.get("format").and_then(|f| f.as_str()) {
        Some(RESULT_FORMAT) => HostResult::verify(&bytes, p).map(Loaded::Result),
        Some(IMPORT_FORMAT) => {
            let v = verify_import(&bytes, p)?;
            // SECURITY: NBS-23/37 human review: a rejected import never counts; with --reviewed-only an unreviewed one
            // does not either (CWE-345). The digest is over the verified canonical bytes, as on the master.
            if let Some((r, only)) = REVIEWS.get() {
                match r.verdict(&bytes) {
                    Verdict::Rejected(why) => return Err(format!("rejected_in_review:{why}")),
                    Verdict::NotReviewed if *only => return Err("not_reviewed".into()),
                    _ => {}
                }
            }
            Ok(Loaded::Import(v))
        }
        _ => Err("unknown_format".into()),
    }
}

/// Expands files and folders (one level, `*.json`, sorted) into a bounded list of files.
fn expand(paths: &[String]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in paths {
        let path = PathBuf::from(p);
        let m = std::fs::symlink_metadata(&path).unwrap_or_else(|_| fail("unreadable"));
        if m.is_dir() {
            let mut v: Vec<PathBuf> = std::fs::read_dir(&path)
                .unwrap_or_else(|_| fail("unreadable"))
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|x| x.extension().is_some_and(|e| e == "json"))
                .collect();
            v.sort();
            out.extend(v);
        } else {
            out.push(path);
        }
        // SECURITY: bound the work (CWE-400).
        if out.len() > MAX_FILES {
            fail("too_many_files");
        }
    }
    out
}

/// The records a scoring command reads: results, imports, and the queue records that say which results are the
/// shards of one job or re-runs of each other (NBS-36).
struct Evidence {
    results: Vec<HostResult>,
    imports: Vec<VerifiedImport>,
    /// Sharded jobs put together from their shards.
    jobs: Combined,
    /// This peer's verdicts, only with `--admitted`.
    tally: Option<tally::Tally>,
    refused: Vec<serde_json::Value>,
}

impl Evidence {
    /// The network results that stand on their own: no shards of a job, and none that the tally rejected.
    fn whole_results(&self) -> Vec<VerifiedResult> {
        let rejected = self.tally.as_ref().map(tally::Tally::rejected);
        self.results
            .iter()
            .filter(|r| !self.jobs.members.contains(&r.cid))
            .filter(|r| {
                rejected
                    .as_ref()
                    .is_none_or(|x| !x.contains(r.cid.as_str()))
            })
            .map(|r| r.result.clone())
            .collect()
    }
}

/// Reads and verifies every record under `paths`.
///
/// Security: re-runs decide against a result only when the caller names the keys it trusts (`--admitted`): fresh
/// keys are free, so without that list anyone could get a result rejected (CWE-345).
fn load_evidence(a: &Args, paths: &[String]) -> Evidence {
    let p = policy(a);
    let (mut results, mut imports, mut refused) = (Vec::new(), Vec::new(), Vec::new());
    let (mut jobs, mut claims, mut filed) = (Vec::new(), Vec::new(), Vec::new());
    for f in expand(paths) {
        let error = match load_record(&f, p) {
            Ok(Loaded::Result(v)) => {
                results.push(v);
                continue;
            }
            Ok(Loaded::Import(v)) => {
                imports.push(v);
                continue;
            }
            Err(e) => e,
        };
        match load_queue_rec(&f, p) {
            Ok(QueueRec::Job(v)) => jobs.push(v),
            Ok(QueueRec::Claim(v)) => claims.push(v),
            Ok(QueueRec::Part(v)) => filed.push(v),
            Ok(QueueRec::Witness(_)) => {} // says when a job was seen, nothing about a score
            Err(q) => {
                // The error of the kind that the file claims to be.
                let known = error != "unknown_format" || q == "bad_format";
                refused.push(serde_json::json!({
                    "file": f.display().to_string(), "error": if known { error } else { q }
                }));
            }
        }
    }
    let tolerance = tolerance(a);
    let trusted = key_list(a, "--admitted");
    let tally = trusted.as_deref().map(|keys| {
        let rules = TallyRules {
            admitted: Some(keys),
            tol_permille: tolerance,
        };
        tally::tally(&jobs, &claims, &filed, &results, &rules).unwrap_or_else(|e| fail(e))
    });
    let index = parts::Index::build(&jobs, &filed, &results).unwrap_or_else(|e| fail(e));
    let jobs = parts::combine(&index, tally.as_ref(), trusted.as_deref(), tolerance);
    Evidence {
        results,
        imports,
        jobs,
        tally,
        refused,
    }
}

/// `--tolerance`: the share of equal items at which two runs agree, in permille.
fn tolerance(a: &Args) -> u32 {
    int_flag(
        a,
        "--tolerance",
        i64::from(tally::DEFAULT_TOLERANCE),
        0,
        1000,
    ) as u32
}

/// Verifies every record under the positional paths and scores every model, or only `--model`
/// when `only_wanted` is true (`score`). `block` passes false: it needs every model for comparisons.
fn score_all_full(a: &Args, only_wanted: bool) -> (Vec<Report>, Vec<Note>, Evidence) {
    let view = match a.one("--view").as_deref() {
        None | Some("all") => View::AllEvidence,
        Some("network") => View::NetworkOnly,
        _ => usage(),
    };
    let rounds = a
        .one("--rounds")
        .map(|v| v.parse::<u32>().unwrap_or_else(|_| usage()))
        .unwrap_or(DEFAULT_ROUNDS);
    let e = load_evidence(a, &a.pos);
    let reg = Registry::builtin();
    let prof = Profiles::builtin();
    let (by_model, notes) = collect_queue(&reg, &e.results, &e.imports, &e.jobs, e.tally.as_ref());
    let want = a.one("--model");
    let mut reports = Vec::new();
    for (m, obs) in &by_model {
        if only_wanted && want.as_ref().is_some_and(|w| w != m) {
            continue;
        }
        reports.push(score_model(&reg, &prof, m, obs, view, rounds).unwrap_or_else(|e| fail(&e)));
    }
    (reports, notes, e)
}

/// Reads a review list or trust file: a regular file of at most `max` bytes, links refused.
/// Exits with `unreadable`, or with `code` when it is not a plain file or is too big.
fn read_review_file(file: &str, max: usize, code: &str) -> Vec<u8> {
    let path = Path::new(file);
    // SECURITY: regular file, size-capped, links refused (CWE-59, CWE-400).
    let m = std::fs::symlink_metadata(path).unwrap_or_else(|_| fail("unreadable"));
    if !m.is_file() || m.len() > max as u64 {
        fail(code);
    }
    std::fs::read(path).unwrap_or_else(|_| fail("unreadable"))
}

/// Reads the review flags once: `--reviews FILE --reviews-key HEX [--reviewed-only]` (NBS-23), or
/// `--reviews FILE... --reviews-trust TRUST [--reviewed-only]` (NBS-37); `positional` = the `reviews FILE...` command.
/// Security: fails closed: a list that does not verify stops the run instead of counting every import (CWE-636).
fn load_reviews(a: &Args, positional: bool) {
    if a.has("--reviews-trust") {
        return load_trusted_reviews(a, positional);
    }
    let file = if positional {
        a.pos.first().cloned()
    } else {
        a.one("--reviews")
    };
    let Some(file) = file else {
        if a.has("--reviewed-only") || a.one("--reviews-key").is_some() {
            usage();
        }
        return;
    };
    let key = a.req("--reviews-key");
    let bytes = read_review_file(&file, MAX_REVIEWS_FILE, "reviews_not_a_file_or_too_big");
    let r = Reviews::verify(&bytes, &key).unwrap_or_else(|e| fail(&format!("reviews_{e}")));
    let _ = REVIEWS.set((ReviewSource::Single(r), a.has("--reviewed-only")));
}

/// NBS-37: several signed lists judged by the client's own trust file (rules in `review_trust.rs`).
fn load_trusted_reviews(a: &Args, positional: bool) {
    let trust = a.all("--reviews-trust");
    // SECURITY: one trust file, and never together with the single-key flag: which keys count must not be a guess
    // about flag order (CWE-20).
    if trust.len() != 1 || a.has("--reviews-key") || (positional && a.has("--reviews")) {
        usage();
    }
    let files = if positional {
        a.pos.clone()
    } else {
        a.all("--reviews")
    };
    if files.is_empty() {
        usage();
    }
    // SECURITY: bound the number of files before any is read (CWE-400).
    if files.len() > MAX_LISTS {
        fail("reviews_too_many_lists");
    }
    let bytes = read_review_file(&trust[0], MAX_TRUST_FILE, "trust_not_a_file_or_too_big");
    let set = TrustSet::parse(&bytes).unwrap_or_else(|e| fail(&format!("trust_{e}")));
    let mut reviews = TrustedReviews::new(set);
    for (i, f) in files.iter().enumerate() {
        let b = read_review_file(f, MAX_REVIEWS_FILE, "reviews_not_a_file_or_too_big");
        // The position (from 1) tells the user which file to remove; no path or content is echoed (CWE-209).
        if let Err(e) = reviews.add(&b) {
            fail(&format!("reviews_{e}:{}", i + 1));
        }
    }
    reviews
        .check_quorums()
        .unwrap_or_else(|e| fail(&format!("reviews_{e}")));
    let missing = reviews.missing();
    if missing > 0 {
        // SECURITY: a withheld list cannot be proven, but it must not go unnoticed (NIST SI-4).
        eprintln!("warning: {missing} trusted reviewer(s) have no list here; their decisions are not counted");
    }
    let _ = REVIEWS.set((ReviewSource::Trust(reviews), a.has("--reviewed-only")));
}

fn main() {
    let mut raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() {
        usage();
    }
    let cmd = raw.remove(0);
    let a = Args::parse(raw);
    // SECURITY: the command line is judged before any file is read or created. A mistyped option stops the tool; it
    // is never skipped (CWE-636, plan row NBS-56).
    if let Err(text) = cli::check(&cmd, &a.pos, &a.flags) {
        eprintln!("{text}");
        std::process::exit(2);
    }
    load_reviews(&a, cmd == "reviews");
    match cmd.as_str() {
        "host" => cmd_host(&a), // NBS-43/44: per-hardware host cards, minimum-score peer filter (host.rs)
        "evidence" => cmd_evidence(&a), // NBS-48: one line per verified result for records kept elsewhere
        "evidence-check" => cmd_evidence_check(&a), // NBS-48: the reference reader of those lines
        "api-check" => {
            // NBS-40: checks a saved `nexus-bench-api-v1` answer of a gateway, offline.
            let f = a.pos.first().cloned().unwrap_or_else(|| usage());
            let mut bytes = Vec::new();
            // SECURITY: a plain file only, and no more than the cap is read (CWE-59, CWE-400).
            std::io::Read::read_to_end(
                &mut std::io::Read::take(
                    open_plain(Path::new(&f)),
                    nexus_bench::api::MAX_BYTES as u64 + 1,
                ),
                &mut bytes,
            )
            .unwrap_or_else(|_| fail("unreadable"));
            let c = nexus_bench::api::check(&bytes).unwrap_or_else(|e| fail(e));
            print_json(&serde_json::json!(c));
        }
        "connectome" => cmd_connectome(&a),
        "router-compare" => cmd_router_compare(&a),
        "meta-metrics" => cmd_meta_metrics(&a),
        "distill-gate" => cmd_distill_gate(&a),
        "queue" => cmd_queue(&a), // NBS-32/33: decentralized queue records and rules (decentral.rs)
        "reviews" => {
            let (src, _) = REVIEWS.get().unwrap_or_else(|| usage());
            match src {
                ReviewSource::Single(r) => {
                    let (ap, rj) = r.counts();
                    print_json(
                        &serde_json::json!({"ok": true, "approved": ap, "rejected": rj, "issued_at": r.issued_at}),
                    );
                }
                ReviewSource::Trust(t) => print_json(&t.summary()),
            }
        }
        "registry" => {
            let r = Registry::builtin();
            let axis = a.one("--axis");
            let sig = a.one("--signature");
            let list: Vec<_> = r
                .iter()
                .filter(|b| axis.as_ref().is_none_or(|x| &b.axis == x))
                .filter(|b| sig.as_ref().is_none_or(|s| b.signatures.contains(s)))
                .collect();
            print_json(&serde_json::json!({
                "scoring_version": r.scoring_version,
                "count": list.len(),
                "benchmarks": list,
            }));
        }
        "profiles" => {
            let p = Profiles::builtin();
            let sigs: serde_json::Map<String, serde_json::Value> = p
                .signatures
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        serde_json::json!({"family": v.family, "axes": v.axes}),
                    )
                })
                .collect();
            print_json(&serde_json::json!({
                "scoring_version": p.scoring_version,
                "power_p": p.p(), "beta": p.beta(), "tau": p.tau(),
                "families": p.families,
                "signatures": sigs,
            }));
        }
        // Makes the signing key without signing anything: a program that starts `p2pbench` needs the file first.
        "key" => {
            let (key, _) = signing_keys(&a);
            print_json(&serde_json::json!({"key": hex::encode(key.public_key().as_ref())}));
        }
        "sign-result" | "sign-import" => {
            let src = a.pos.first().cloned().unwrap_or_else(|| usage());
            let out = PathBuf::from(a.req("--out"));
            let bytes = read_capped(Path::new(&src)).unwrap_or_else(|e| fail(e));
            let (key, pq) = signing_keys(&a);
            let signed = if cmd == "sign-result" {
                let mut r: ResultRecord =
                    serde_json::from_slice(&bytes).unwrap_or_else(|_| fail("bad_json"));
                if r.created_at.is_empty() {
                    r.created_at = nexus_share::publish::now_utc();
                }
                r.sign(&key, pq.as_ref()).unwrap_or_else(|e| fail(&e))
            } else {
                let mut r: ImportRecord =
                    serde_json::from_slice(&bytes).unwrap_or_else(|_| fail("bad_json"));
                if r.created_at.is_empty() {
                    r.created_at = nexus_share::publish::now_utc();
                }
                r.sign(&key, pq.as_ref()).unwrap_or_else(|e| fail(&e))
            };
            write_new(&out, &signed);
            let key_hex = match load_record(&out, Policy::default()).unwrap_or_else(|e| fail(&e)) {
                Loaded::Result(v) => v.result.producer_key,
                Loaded::Import(v) => v.importer_key,
            };
            print_json(&serde_json::json!({"written": out.display().to_string(), "key": key_hex}));
        }
        "verify" => {
            if a.pos.is_empty() {
                usage();
            }
            let p = policy(&a);
            let mut bad = false;
            let mut rows = Vec::new();
            for f in expand(&a.pos) {
                let row = match load_record(&f, p) {
                    Ok(Loaded::Result(v)) => serde_json::json!({
                        "file": f.display().to_string(), "ok": true, "kind": "result",
                        "key": v.result.producer_key, "benchmark": v.result.record.benchmark}),
                    Ok(Loaded::Import(v)) => serde_json::json!({
                        "file": f.display().to_string(), "ok": true, "kind": "import",
                        "key": v.importer_key, "benchmark": v.record.benchmark}),
                    Err(e) => {
                        bad = true;
                        serde_json::json!({"file": f.display().to_string(), "ok": false, "error": e})
                    }
                };
                rows.push(row);
            }
            print_json(&rows);
            if bad {
                std::process::exit(1);
            }
        }
        "score" => {
            if a.pos.is_empty() {
                usage();
            }
            let (reports, notes, e) = score_all_full(&a, true);
            print_json(&serde_json::json!({
                "reports": reports,
                "notes": notes,
                "jobs": e.jobs.scores,
                "refused": e.refused,
            }));
        }
        "block" => {
            if a.pos.is_empty() {
                usage();
            }
            let want = a.req("--model");
            let reports = score_all_full(&a, false).0;
            let Some(me) = reports.iter().find(|r| r.model == want) else {
                fail("model_not_found")
            };
            let k = a
                .one("--compare")
                .map(|v| v.parse::<usize>().unwrap_or_else(|_| usage()))
                .unwrap_or(3);
            let near = markdown::nearest(me, &reports, k);
            let mut md = markdown::block(&Registry::builtin(), me, &near);
            // NBS-25: optional "versus base" table (the caller names the base from the catalog lineage).
            if let Some(b) = a.one("--base") {
                let Some(base) = reports.iter().find(|r| r.model == b) else {
                    fail("base_not_found")
                };
                md.push_str(&markdown::versus_base(&Registry::builtin(), me, base));
            }
            match (a.one("--readme"), a.one("--out")) {
                (Some(readme), Some(out)) => {
                    let text = read_capped(Path::new(&readme)).unwrap_or_else(|e| fail(e));
                    let text = String::from_utf8(text).unwrap_or_else(|_| fail("bad_utf8"));
                    let filled = markdown::fill_markers(&text, &md).unwrap_or_else(|e| fail(&e));
                    write_new(Path::new(&out), filled.as_bytes());
                    print_json(&serde_json::json!({"written": out}));
                }
                (None, None) => out!("{md}"),
                _ => usage(),
            }
        }
        "sheet" => {
            // OMS-E2: the runs, their mean and spread, targets and dated published numbers as one `.nxs` file.
            let targets = a.one("--target").map_or_else(Default::default, |t| {
                nexus_bench::sheet::parse_targets(&t).unwrap_or_else(|e| fail(&e))
            });
            let out = a.req("--out");
            // NBS-35: one shard of a job is not a run of the benchmark, so shards are not averaged in here; `score`
            // puts a job's shards together.
            let e = load_evidence(&a, &a.pos);
            let results = e.whole_results();
            let left_out = e.results.len() - results.len();
            let model = a.one("--model");
            let text = nexus_bench::sheet::build(
                &Registry::builtin(),
                &results,
                &e.imports,
                model.as_deref(),
                &targets,
            )
            .unwrap_or_else(|e| fail(&e));
            write_new(Path::new(&out), text.as_bytes());
            print_json(&serde_json::json!({
                "written": out, "refused": e.refused.len(), "shards_left_out": left_out
            }));
        }
        "cite" => {
            let f = a.pos.first().cloned().unwrap_or_else(|| usage());
            match load_record(Path::new(&f), policy(&a)).unwrap_or_else(|e| fail(&e)) {
                Loaded::Import(v) => outln!("{}", v.record.citation()),
                Loaded::Result(_) => fail("not_an_import"),
            }
        }
        "import" => {
            let (Some(which), Some(dir)) = (a.pos.first(), a.pos.get(1)) else {
                usage()
            };
            let out = PathBuf::from(a.req("--out-dir"));
            let retrieved = a
                .one("--retrieved-at")
                .unwrap_or_else(nexus_share::publish::now_utc);
            if !time_ok(&retrieved) {
                fail("bad_retrieved_at");
            }
            let map = SourceMap::builtin();
            // Vendor pages (NBS-22) bring their own reviewed mapping and a review queue.
            let mut queue: Option<Vec<nexus_bench::vendor::ReviewItem>> = None;
            let mut prefix = which.clone();
            let batch = match which.as_str() {
                "epoch" => import_epoch(&map, Path::new(dir), &retrieved),
                "lmarena" => import_lmarena(&map, Path::new(dir), &retrieved),
                "huggingface" => import_huggingface(&map, Path::new(dir), &retrieved),
                "vendor" => {
                    let vmap = nexus_bench::vendor::VendorMap::parse(
                        &read_capped(Path::new(&a.req("--map"))).unwrap_or_else(|e| fail(e)),
                    )
                    .unwrap_or_else(|e| fail(&e));
                    let page = read_page(Path::new(dir));
                    prefix = format!("vendor-{}", vmap.id);
                    nexus_bench::vendor::import_vendor(&vmap, &page, &retrieved).map(|(b, q)| {
                        queue = Some(q);
                        b
                    })
                }
                _ => usage(),
            }
            .unwrap_or_else(|e| fail(&e));
            let (key, pq) = signing_keys(&a);
            std::fs::create_dir_all(&out).unwrap_or_else(|_| fail("write_failed"));
            let (mut written, mut existing) = (0usize, 0usize);
            for mut r in batch.records {
                // Same content (citation, value, retrieval time) = same file name, so re-runs do not pile up copies.
                let mut unsigned = r.clone();
                unsigned.sig = None;
                let id = serde_json::to_vec(&unsigned).unwrap_or_default();
                let name = format!("{prefix}--{}--{}.json", r.benchmark, &hex_sha256(&id)[..20]);
                let path = out.join(name);
                if path.exists() {
                    existing += 1;
                    continue;
                }
                let bytes = r.sign(&key, pq.as_ref()).unwrap_or_else(|e| fail(&e));
                write_new(&path, &bytes);
                written += 1;
            }
            let mut report = serde_json::json!({
                "source": which, "written": written, "already_present": existing, "skipped": batch.skipped,
            });
            if let Some(q) = queue {
                if let Some(p) = a.one("--review") {
                    write_new(
                        Path::new(&p),
                        &serde_json::to_vec_pretty(&q).unwrap_or_default(),
                    );
                }
                report["review"] = serde_json::json!(q);
            }
            print_json(&report);
        }
        "quality" => quality_review(&a),
        "hf-eval-results" => {
            // NBS-25: Hugging Face `.eval_results` YAML of this model's network results (opt-in, NBS-D8).
            if a.pos.is_empty() {
                usage();
            }
            let out = a.req("--out");
            let url = a.req("--source-url");
            // SECURITY: the imports in `e` are not used: imported numbers are never re-exported as if the network
            // measured them (CWE-345).
            let e = load_evidence(&a, &a.pos);
            let x = nexus_bench::hfexport::build(
                &Registry::builtin(),
                &SourceMap::builtin(),
                &e.whole_results(),
                &e.jobs.scores,
                &a.req("--model"),
                &url,
            )
            .unwrap_or_else(|e| fail(&e));
            write_new(
                Path::new(&out),
                nexus_bench::hfexport::to_yaml(&x, &url).as_bytes(),
            );
            print_json(&serde_json::json!({
                "written": out, "entries": x.entries.len(), "skipped": x.skipped,
                "refused": e.refused.len()
            }));
        }
        "export" => {
            // NBS-26: per-model score summary (both views) for the community hub index.
            if a.pos.is_empty() {
                usage();
            }
            let out = a.req("--out");
            let rounds = a
                .one("--rounds")
                .map(|v| v.parse::<u32>().unwrap_or_else(|_| usage()))
                .unwrap_or(0);
            let e = load_evidence(&a, &a.pos);
            let reg = Registry::builtin();
            let (by_model, _) =
                collect_queue(&reg, &e.results, &e.imports, &e.jobs, e.tally.as_ref());
            let file = nexus_bench::export::ScoresFile::build(
                &reg,
                &Profiles::builtin(),
                &by_model,
                rounds,
                &nexus_share::publish::now_utc(),
            )
            .unwrap_or_else(|e| fail(&e));
            write_new(
                Path::new(&out),
                &serde_json::to_vec_pretty(&file).unwrap_or_default(),
            );
            print_json(
                &serde_json::json!({"written": out, "models": file.models.len(), "refused": e.refused.len()}),
            );
        }
        "vendor" => match a.pos.first().map(String::as_str) {
            // Lists a downloaded page's tables (header + row labels) and its SHA-256, for writing a mapping.
            Some("tables") => {
                let f = a.pos.get(1).cloned().unwrap_or_else(|| usage());
                let page = read_page(Path::new(&f));
                print_json(&nexus_bench::vendor::describe(&page).unwrap_or_else(|e| fail(&e)));
            }
            _ => usage(),
        },
        "irt" => match a.pos.first().map(String::as_str) {
            Some("fit") => irt_fit(&a),
            Some("select") => irt_select(&a),
            Some("estimate") => irt_estimate(&a),
            _ => usage(),
        },
        "judge" => match a.pos.first().map(String::as_str) {
            Some("rubrics") => print_json(&nexus_bench::judge::rubrics()),
            Some("prompt") => judge_prompt(&a),
            Some("commit") => judge_commit(&a),
            Some("reveal") => judge_reveal(&a),
            Some("verify") => judge_verify(&a),
            Some("calibrate") => judge_calibrate(&a),
            _ => usage(),
        },
        "pack" => match a.pos.first().map(String::as_str) {
            Some("build") => pack_build(&a),
            Some("verify") => pack_verify(&a),
            _ => usage(),
        },
        _ => usage(),
    }
}

/// Opens a regular file for reading, refusing links and devices (CWE-59).
fn open_plain(path: &Path) -> std::fs::File {
    let m = std::fs::symlink_metadata(path).unwrap_or_else(|_| fail("unreadable"));
    if !m.is_file() {
        fail("not_a_file");
    }
    std::fs::File::open(path).unwrap_or_else(|_| fail("unreadable"))
}

/// `pack build`: normalise the items, split off the sealed share, apply the licence gate, sign the manifest.
fn pack_build(a: &Args) {
    let spec_path = a.pos.get(1).cloned().unwrap_or_else(|| usage());
    let spec_bytes = read_capped(Path::new(&spec_path)).unwrap_or_else(|e| fail(e));
    let spec: PackSpec = serde_json::from_slice(&spec_bytes).unwrap_or_else(|_| fail("bad_spec"));
    let items_path = PathBuf::from(a.req("--items"));
    let out = PathBuf::from(a.req("--out-dir"));
    let permille = a
        .one("--sealed-permille")
        .map(|v| v.parse::<u16>().unwrap_or_else(|_| usage()))
        .unwrap_or(0);
    let (reg, lic) = (Registry::builtin(), Licences::builtin());
    // SECURITY: licence gate first, before any item is copied (NIST SA-9; fail closed on unknown licences).
    let use_ = lic
        .dataset_use(&spec.dataset.licence)
        .unwrap_or_else(|| fail("licence_not_allowed"));
    if use_ == DatasetUse::Pointer && permille > 0 {
        fail("licence_forbids_packing");
    }
    let (key, pq) = signing_keys(a);
    // SECURITY: a new folder only, so an existing pack is never overwritten or mixed with another.
    std::fs::create_dir(&out).unwrap_or_else(|_| fail("out_exists_or_unwritable"));
    let cleanup = |code: &str| -> ! {
        for f in [ITEMS_FILE, SEALED_FILE, MANIFEST_FILE] {
            let _ = std::fs::remove_file(out.join(f));
        }
        let _ = std::fs::remove_dir(&out);
        fail(code)
    };
    let mut salt = [0u8; 32];
    // SECURITY: fresh CSPRNG salt, never stored: nobody can recompute which items were held out.
    ring::rand::SecureRandom::fill(&SystemRandom::new(), &mut salt)
        .unwrap_or_else(|_| cleanup("rng_failed"));
    let mut public: Box<dyn Write> = match use_ {
        DatasetUse::Redistribute => Box::new(std::io::BufWriter::new(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(out.join(ITEMS_FILE))
                .unwrap_or_else(|_| cleanup("write_failed")),
        )),
        DatasetUse::Pointer => Box::new(std::io::sink()),
    };
    let mut sealed: Box<dyn Write> = if permille > 0 {
        // SECURITY: the held-out share is owner-only (CWE-732) and goes to the sealed vault, never to peers.
        Box::new(std::io::BufWriter::new(
            nexus_pq_sign::key_file::create_private(&out.join(SEALED_FILE))
                .unwrap_or_else(|_| cleanup("write_failed")),
        ))
    } else {
        Box::new(std::io::sink())
    };
    let reader = std::io::BufReader::new(open_plain(&items_path));
    let (ps, ss) = split_items(reader, &mut public, &mut sealed, permille, &salt)
        .unwrap_or_else(|e| cleanup(&e));
    public.flush().unwrap_or_else(|_| cleanup("write_failed"));
    sealed.flush().unwrap_or_else(|_| cleanup("write_failed"));
    drop((public, sealed));
    if permille > 0 && ss.count == 0 {
        let _ = std::fs::remove_file(out.join(SEALED_FILE));
    }
    let cid = match use_ {
        DatasetUse::Redistribute => Some(
            unixfs_cid(std::io::BufReader::new(open_plain(&out.join(ITEMS_FILE))))
                .unwrap_or_else(|e| cleanup(&e)),
        ),
        DatasetUse::Pointer => None,
    };
    let mut m = PackManifest {
        format: PACK_FORMAT.into(),
        benchmark: spec.benchmark,
        benchmark_version: spec.benchmark_version,
        title: spec.title,
        dataset: spec.dataset,
        harness: spec.harness,
        scorer: spec.scorer,
        items: Items {
            mode: if cid.is_some() {
                ItemsMode::Included
            } else {
                ItemsMode::Pointer
            },
            count: ps.count,
            bytes: ps.bytes,
            sha256: ps.sha256,
            cid,
        },
        sealed: (ss.count > 0).then_some(Sealed {
            count: ss.count,
            sha256: ss.sha256,
        }),
        created_at: nexus_share::publish::now_utc(),
        sig: None,
    };
    let bytes = m
        .sign(&reg, &lic, &key, pq.as_ref())
        .unwrap_or_else(|e| cleanup(&e));
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out.join(MANIFEST_FILE))
        .and_then(|mut f| f.write_all(&bytes))
        .unwrap_or_else(|_| cleanup("write_failed"));
    print_json(&serde_json::json!({
        "pack": out.join(MANIFEST_FILE).display().to_string(),
        "benchmark": m.benchmark,
        "items": m.items,
        "sealed": m.sealed,
    }));
}

/// `pack verify`: signature, registry and licence checks, then the items (and sealed share, when present) against
/// the manifest's digests and CID.
fn pack_verify(a: &Args) {
    let dir = PathBuf::from(a.pos.get(1).cloned().unwrap_or_else(|| usage()));
    let (reg, lic) = (Registry::builtin(), Licences::builtin());
    let bytes = read_capped(&dir.join(MANIFEST_FILE)).unwrap_or_else(|e| fail(e));
    let v = verify_manifest(&bytes, policy(a), &reg, &lic).unwrap_or_else(|e| fail(&e));
    let m = &v.manifest;
    let items = dir.join(ITEMS_FILE);
    let items_checked = match (m.items.mode, items.exists()) {
        (ItemsMode::Included, false) => fail("items_missing"),
        (ItemsMode::Pointer, true) => fail("items_not_allowed"),
        (ItemsMode::Pointer, false) => false,
        (ItemsMode::Included, true) => {
            let s = check_items(std::io::BufReader::new(open_plain(&items)))
                .unwrap_or_else(|e| fail(&e));
            if (s.count, s.bytes, s.sha256.as_str())
                != (m.items.count, m.items.bytes, m.items.sha256.as_str())
            {
                fail("items_digest_mismatch");
            }
            let cid = unixfs_cid(std::io::BufReader::new(open_plain(&items)))
                .unwrap_or_else(|e| fail(&e));
            if Some(&cid) != m.items.cid.as_ref() {
                fail("items_cid_mismatch");
            }
            true
        }
    };
    let sealed = dir.join(SEALED_FILE);
    let sealed_checked = match (&m.sealed, sealed.exists()) {
        (None, true) => fail("sealed_not_in_manifest"),
        (Some(c), true) => {
            let s = check_items(std::io::BufReader::new(open_plain(&sealed)))
                .unwrap_or_else(|e| fail(&e));
            if (s.count, s.sha256.as_str()) != (c.count, c.sha256.as_str()) {
                fail("sealed_digest_mismatch");
            }
            true
        }
        _ => false,
    };
    print_json(&serde_json::json!({
        "ok": true,
        "format": pack::PACK_FORMAT,
        "benchmark": m.benchmark,
        "benchmark_version": m.benchmark_version,
        "publisher_key": v.publisher_key,
        "items": m.items,
        "items_checked": items_checked,
        "sealed": m.sealed,
        "sealed_checked": sealed_checked,
    }));
}

fn hex_sha256(b: &[u8]) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(b))
}

/// Reads and checks an IRT file (UNTRUSTED: size cap, strict fields, range checks). Returns it with the SHA-256 of
/// its bytes, which a selection names.
fn read_irt(path: &Path) -> (IrtFile, String) {
    let bytes = read_capped_large(path);
    let f: IrtFile = serde_json::from_slice(&bytes).unwrap_or_else(|_| fail("bad_irt"));
    f.check().unwrap_or_else(|e| fail(&e));
    (f, hex_sha256(&bytes))
}

/// IRT files hold every item parameter, so they may exceed the record cap; 64 MiB still bounds the read (CWE-400).
/// Reads a downloaded vendor page: a plain file (no link), at most `vendor::MAX_PAGE` bytes (CWE-59, CWE-400).
fn read_page(path: &Path) -> Vec<u8> {
    use std::io::Read;
    let cap = nexus_bench::vendor::MAX_PAGE as u64;
    let mut buf = Vec::new();
    open_plain(path)
        .take(cap + 1)
        .read_to_end(&mut buf)
        .unwrap_or_else(|_| fail("unreadable"));
    if buf.len() as u64 > cap {
        fail("page_too_big");
    }
    buf
}

fn read_capped_large(path: &Path) -> Vec<u8> {
    use std::io::Read;
    let mut buf = Vec::new();
    open_plain(path)
        .take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut buf)
        .unwrap_or_else(|_| fail("unreadable"));
    if buf.len() > 64 * 1024 * 1024 {
        fail("too_large");
    }
    buf
}

/// `irt fit`: verified records with per-item scores -> a deterministic 2PL fit per axis (NBS-14).
fn irt_fit(a: &Args) {
    let out = PathBuf::from(a.req("--out"));
    let mut opt = FitOptions::default();
    if let Some(v) = a.one("--min-models") {
        opt.min_models = v
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=10_000).contains(n))
            .unwrap_or_else(|| usage());
    }
    if let Some(v) = a.one("--iterations") {
        opt.iterations = v
            .parse::<u32>()
            .ok()
            .filter(|n| (1..=10_000).contains(n))
            .unwrap_or_else(|| usage());
    }
    for (f, v) in &a.flags {
        if f == "--anchor" {
            // AXIS=LOW,HIGH; model keys are matched exactly against the fitted models (never used as paths).
            let v = v.as_deref().unwrap_or_default();
            let (axis, rest) = v.split_once('=').unwrap_or_else(|| usage());
            let (lo, hi) = rest.split_once(',').unwrap_or_else(|| usage());
            let pair = Anchors {
                low: lo.to_string(),
                high: hi.to_string(),
            };
            // A second pair for the same axis would replace the first without a word.
            if opt.anchors.insert(axis.to_string(), pair).is_some() {
                usage();
            }
        }
    }
    // Imports carry no items: they stay in the version-1 scorer.
    let e = load_evidence(a, &a.pos[1..]);
    let results = e.whole_results();
    let resp = irt::responses(&Registry::builtin(), &results, &e.jobs.scores);
    let fit = irt::fit(&Registry::builtin(), &resp, &opt).unwrap_or_else(|e| fail(&e));
    let bytes = serde_json::to_vec_pretty(&fit).unwrap_or_default();
    write_new(&out, &bytes);
    print_json(&serde_json::json!({
        "irt_sha256": hex_sha256(&bytes), "records": results.len(), "jobs": e.jobs.scores.len(),
        "refused": e.refused.len(),
        "axes": fit.axes.iter().map(|x| serde_json::json!({
            "axis": x.axis, "models": x.models.len(), "item_sets": x.item_sets.len(),
            "converged": x.converged, "iterations": x.iterations,
        })).collect::<Vec<_>>(),
    }));
}

/// `irt select`: choose the Quick-tier items of one fitted item set.
fn irt_select(a: &Args) {
    let (f, digest) = read_irt(Path::new(&a.req("--irt")));
    let bench = a.req("--benchmark");
    let k = a.req("--k").parse::<usize>().unwrap_or_else(|_| usage());
    // The item set: named in full, or the one of this benchmark that most models ran.
    let set: ItemSet = match (a.one("--data"), a.one("--n"), a.one("--seed")) {
        (Some(d), Some(n), Some(s)) => ItemSet {
            benchmark: bench.clone(),
            data_sha256: d,
            n_items: n.parse().unwrap_or_else(|_| usage()),
            seed: s.parse().unwrap_or_else(|_| usage()),
        },
        (None, None, None) => f
            .axes
            .iter()
            .flat_map(|x| &x.item_sets)
            .filter(|s| s.set.benchmark == bench)
            .max_by_key(|s| (s.models, std::cmp::Reverse(s.set.clone())))
            .map(|s| s.set.clone())
            .unwrap_or_else(|| fail("unknown_item_set")),
        _ => usage(),
    };
    let sel = irt::select(&f, &digest, &set, k).unwrap_or_else(|e| fail(&e));
    write_new(
        Path::new(&a.req("--out")),
        &serde_json::to_vec_pretty(&sel).unwrap_or_default(),
    );
    print_json(
        &serde_json::json!({"benchmark": bench, "base": sel.base, "k": sel.indices.len(), "seed": sel.seed}),
    );
}

/// `irt estimate`: full-set score from a Quick run's record (bound to the selection by its seed).
fn irt_estimate(a: &Args) {
    let p = policy(a);
    let (f, digest) = read_irt(Path::new(&a.req("--irt")));
    let raw = read_capped(Path::new(&a.req("--selection"))).unwrap_or_else(|e| fail(e));
    let sel: Selection = serde_json::from_slice(&raw).unwrap_or_else(|_| fail("bad_selection"));
    sel.check().unwrap_or_else(|e| fail(&e));
    if sel.irt_sha256 != digest {
        fail("selection_from_another_fit");
    }
    let file = a.pos.get(1).unwrap_or_else(|| usage());
    let v = match load_record(Path::new(file), p) {
        Ok(Loaded::Result(v)) => v,
        Ok(Loaded::Import(_)) => fail("not_a_result"),
        Err(e) => fail(&e),
    };
    let v = &v.result;
    let r = &v.record;
    // SECURITY: the record must be a run of exactly this selection (CWE-345): same benchmark and data, as many
    // items as chosen, and the selection's seed.
    let q = sel.quick_set();
    if r.benchmark != q.benchmark
        || r.data_sha256 != q.data_sha256
        || r.n_items != q.n_items
        || r.config.seed != q.seed
        || r.item_scores_micro.len() != sel.indices.len()
    {
        fail("record_is_not_this_selection");
    }
    let ys: Vec<f64> = r
        .item_scores_micro
        .iter()
        .map(|x| *x as f64 / 1e6)
        .collect();
    let e = irt::estimate(&f, &sel, &ys).unwrap_or_else(|e| fail(&e));
    print_json(&serde_json::json!({
        "model": nexus_bench::score::model_key_result(v), "estimate": e, "producer_key": v.producer_key,
    }));
}

/// Reads every pack under `--packs` (one folder per pack, one level deep): manifest verified, items checked against
/// the manifest digest before their ids and dates are read (CWE-345, CWE-400). Pointer packs give digests only.
fn read_packs(dir: &Path, p: Policy) -> Vec<PackItems> {
    let (reg, lic) = (Registry::builtin(), Licences::builtin());
    let mut subs: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|_| fail("unreadable"))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|x| std::fs::symlink_metadata(x).is_ok_and(|m| m.is_dir()))
        .collect();
    subs.sort();
    if subs.len() > 1000 {
        fail("too_many_packs");
    }
    let mut out = Vec::new();
    for d in subs {
        let Ok(bytes) = read_capped(&d.join(MANIFEST_FILE)) else {
            continue;
        };
        let v = verify_manifest(&bytes, p, &reg, &lic).unwrap_or_else(|e| fail(&e));
        let items = d.join(ITEMS_FILE);
        if v.manifest.items.mode == ItemsMode::Included && items.exists() {
            let s = check_items(std::io::BufReader::new(open_plain(&items)))
                .unwrap_or_else(|e| fail(&e));
            if s.sha256 != v.manifest.items.sha256 {
                fail("items_digest_mismatch");
            }
            out.push(
                quality::read_pack_items(&v, std::io::BufReader::new(open_plain(&items)))
                    .unwrap_or_else(|e| fail(&e)),
            );
        } else {
            out.push(PackItems {
                benchmark: v.manifest.benchmark.clone(),
                public_sha256: v.manifest.items.sha256.clone(),
                sealed_sha256: v.manifest.sealed.as_ref().map(|x| x.sha256.clone()),
                ids: vec![],
                dates: vec![],
            });
        }
    }
    out
}

/// `quality`: the benchmark quality review for the next scoring version (NBS-28). Prints JSON; changes nothing.
fn quality_review(a: &Args) {
    let p = policy(a);
    let mut opt = ReviewOptions::default();
    if let Some(v) = a.one("--min-models") {
        opt.min_models = v
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=100_000).contains(n))
            .unwrap_or_else(|| usage());
    }
    let packs = a
        .one("--packs")
        .map(|d| read_packs(Path::new(&d), p))
        .unwrap_or_default();
    let irt = a.one("--irt").map(|f| read_irt(Path::new(&f)).0);
    let dates = match a.one("--model-dates") {
        Some(f) => {
            let raw = read_capped_large(Path::new(&f));
            let md: ModelDates =
                serde_json::from_slice(&raw).unwrap_or_else(|_| fail("bad_model_dates"));
            md.check().unwrap_or_else(|e| fail(&e));
            md.models
        }
        None => Default::default(),
    };
    let (reports, _, e) = score_all_full(a, false);
    let reg = Registry::builtin();
    let r = quality::review(
        &reg,
        &reports,
        &e.whole_results(),
        &e.jobs.scores,
        &packs,
        &dates,
        irt.as_ref(),
        &opt,
    );
    print_json(&serde_json::json!({"review": r, "refused": e.refused}));
}

// ---- NBS-13 judge runner (nexus_bench::judge) ----

/// Reads a UTF-8 text file of at most judge::MAX_TEXT bytes (CWE-400, CWE-20).
fn judge_text(path: &str) -> String {
    let b = read_capped(Path::new(path)).unwrap_or_else(|e| fail(e));
    if b.len() > nexus_bench::judge::MAX_TEXT {
        fail("text_too_long");
    }
    String::from_utf8(b).unwrap_or_else(|_| fail("not_utf8"))
}

fn judge_rubric(a: &Args) -> nexus_bench::judge::Rubric {
    nexus_bench::judge::rubric(&a.req("--rubric")).unwrap_or_else(|| fail("unknown_rubric"))
}

/// `judge prompt`: prints the blinded judge prompt (plain text).
fn judge_prompt(a: &Args) {
    let r = judge_rubric(a);
    let reference = a.one("--reference").map(|f| judge_text(&f));
    let p = nexus_bench::judge::prompt(
        &r,
        &judge_text(&a.req("--question")),
        &judge_text(&a.req("--answer")),
        reference.as_deref(),
    )
    .unwrap_or_else(|e| fail(&e));
    outln!("{p}");
}

/// The judge's private half of a commit: kept owner-only until the reveal.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct JudgeSecret {
    commit_sha256: String,
    score: i64,
    salt: String,
}

/// `judge commit`: parses the grade from the judge's reply and signs a commit that hides it.
///
/// SECURITY: the salt is 32 bytes from the OS CSPRNG (ring SystemRandom), so the commitment cannot be opened by
/// guessing the 1-10 grade (CWE-330); the secret file is created owner-only and never over an existing file (CWE-732).
fn judge_commit(a: &Args) {
    use nexus_bench::judge::{
        commitment, parse_score, rubric_sha256, sha256_hex, JudgeCommit, COMMIT_FORMAT,
    };
    let r = judge_rubric(a);
    let answer = judge_text(&a.req("--answer"));
    let score = parse_score(&r, &judge_text(&a.req("--reply"))).unwrap_or_else(|e| fail(&e));
    let mut salt = [0u8; 32];
    ring::rand::SecureRandom::fill(&SystemRandom::new(), &mut salt)
        .unwrap_or_else(|_| fail("rng_failed"));
    let salt = hex::encode(salt);
    let out_sha = sha256_hex(answer.as_bytes());
    let rs = rubric_sha256(&r);
    let item = a.req("--item");
    let mut c = JudgeCommit {
        format: COMMIT_FORMAT.into(),
        rubric: r.id.clone(),
        rubric_sha256: rs.clone(),
        judge_model_cid: a.req("--judge-model"),
        judge_family: a.req("--judge-family"),
        commitment: commitment(&salt, score, &out_sha, &rs, &item),
        item,
        output_sha256: out_sha,
        created_at: nexus_share::publish::now_utc(),
        sig: None,
    };
    let (ed, pq) = signing_keys(a);
    let bytes = c.sign(&ed, pq.as_ref()).unwrap_or_else(|e| fail(&e));
    let secret = JudgeSecret {
        commit_sha256: sha256_hex(&bytes),
        score,
        salt,
    };
    let mut f = nexus_pq_sign::key_file::create_private(Path::new(&a.req("--secret-out")))
        .unwrap_or_else(|e| fail(&e));
    f.write_all(&serde_json::to_vec(&secret).unwrap_or_default())
        .unwrap_or_else(|_| fail("write_failed"));
    write_new(Path::new(&a.req("--out")), &bytes);
    print_json(&serde_json::json!({"item": c.item, "commit_sha256": secret.commit_sha256}));
}

/// `judge reveal`: signs the grade and salt once the candidate is named.
fn judge_reveal(a: &Args) {
    use nexus_bench::judge::{sha256_hex, JudgeReveal, CALIBRATION, REVEAL_FORMAT};
    // SECURITY: a candidate named beside --calibration would be left out of the signed reveal without a word
    // (CWE-636).
    if a.has("--calibration") && (a.has("--candidate") || a.has("--candidate-family")) {
        usage();
    }
    let commit = read_capped(Path::new(&a.req("--commit"))).unwrap_or_else(|e| fail(e));
    let sp = PathBuf::from(a.req("--secret"));
    // SECURITY: the secret file must still be private to this account (CWE-732).
    nexus_pq_sign::key_file::check_private(&sp).unwrap_or_else(|e| fail(&e));
    let secret: JudgeSecret = serde_json::from_slice(&read_capped(&sp).unwrap_or_else(|e| fail(e)))
        .unwrap_or_else(|_| fail("bad_secret"));
    if secret.commit_sha256 != sha256_hex(&commit) {
        fail("secret_for_another_commit");
    }
    let (cand, fam) = if a.has("--calibration") {
        (None, CALIBRATION.to_string())
    } else {
        (Some(a.req("--candidate")), a.req("--candidate-family"))
    };
    let mut r = JudgeReveal {
        format: REVEAL_FORMAT.into(),
        commit_sha256: secret.commit_sha256,
        score: secret.score,
        salt: secret.salt,
        candidate_model_cid: cand,
        candidate_family: fam,
        created_at: nexus_share::publish::now_utc(),
        sig: None,
    };
    let (ed, pq) = signing_keys(a);
    let bytes = r.sign(&ed, pq.as_ref()).unwrap_or_else(|e| fail(&e));
    // Check the pair before writing, so a same-family reveal never leaves this machine.
    nexus_bench::judge::verify_pair(&commit, &bytes, Policy::default())
        .unwrap_or_else(|e| fail(&e));
    write_new(Path::new(&a.req("--out")), &bytes);
    print_json(&serde_json::json!({"commit_sha256": r.commit_sha256, "revealed": true}));
}

/// `judge verify`: checks one commit-reveal pair and prints the verdict.
fn judge_verify(a: &Args) {
    if a.pos.len() != 3 {
        usage();
    }
    let c = read_capped(Path::new(&a.pos[1])).unwrap_or_else(|e| fail(e));
    let r = read_capped(Path::new(&a.pos[2])).unwrap_or_else(|e| fail(e));
    print_json(&nexus_bench::judge::verify_pair(&c, &r, policy(a)).unwrap_or_else(|e| fail(&e)));
}

/// `judge calibrate`: verifies every `<name>.commit.json` / `<name>.reveal.json` pair in DIR and compares the grades
/// with the gold file (JSON Lines `{"item": ID, "score": N}`).
fn judge_calibrate(a: &Args) {
    if a.pos.len() != 2 {
        usage();
    }
    let dir = PathBuf::from(&a.pos[1]);
    let mut gold = std::collections::BTreeMap::new();
    for line in String::from_utf8(read_capped_large(Path::new(&a.req("--gold"))))
        .unwrap_or_else(|_| fail("not_utf8"))
        .lines()
        .filter(|l| !l.trim().is_empty())
    {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Gold {
            item: String,
            score: i64,
        }
        let g: Gold = serde_json::from_str(line).unwrap_or_else(|_| fail("bad_gold"));
        if gold.insert(g.item, g.score).is_some() || gold.len() > MAX_FILES {
            fail("bad_gold");
        }
    }
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap_or_else(|_| fail("unreadable"))
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter_map(|n| n.strip_suffix(".commit.json").map(String::from))
        .collect();
    names.sort();
    if names.len() > MAX_FILES {
        fail("too_many_files");
    }
    let p = policy(a);
    let (mut verdicts, mut refused) = (Vec::new(), Vec::new());
    for n in names {
        let c = read_capped(&dir.join(format!("{n}.commit.json")));
        let r = read_capped(&dir.join(format!("{n}.reveal.json")));
        match (c, r) {
            (Ok(c), Ok(r)) => match nexus_bench::judge::verify_pair(&c, &r, p) {
                Ok(v) => verdicts.push(v),
                Err(e) => refused.push(serde_json::json!({"name": n, "error": e})),
            },
            _ => refused.push(serde_json::json!({"name": n, "error": "missing_pair"})),
        }
    }
    let cal = nexus_bench::judge::calibrate(&verdicts, &gold).unwrap_or_else(|e| fail(&e));
    print_json(&serde_json::json!({"calibration": cal, "refused": refused}));
}

/// One decentralized queue record read from a file (NBS-32).
enum QueueRec {
    Job(decentral::Verified<decentral::JobRecord>),
    Witness(decentral::Verified<decentral::WitnessRecord>),
    Claim(decentral::Verified<decentral::ClaimRecord>),
    Part(decentral::Verified<decentral::PartRecord>),
}

/// Reads and verifies one queue record by its `format` field. Errors are fixed codes (CWE-209).
fn load_queue_rec(path: &Path, p: Policy) -> Result<QueueRec, String> {
    let bytes = read_capped(path).map_err(String::from)?;
    let fmt = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| v.get("format").and_then(|f| f.as_str()).map(String::from))
        .ok_or("bad_json")?;
    match fmt.as_str() {
        decentral::JOB_FORMAT => decentral::verify_job(&bytes, p).map(QueueRec::Job),
        decentral::WITNESS_FORMAT => decentral::verify_witness(&bytes, p).map(QueueRec::Witness),
        decentral::CLAIM_FORMAT => decentral::verify_claim(&bytes, p).map(QueueRec::Claim),
        decentral::PART_FORMAT => decentral::verify_part(&bytes, p).map(QueueRec::Part),
        _ => Err("bad_format".into()),
    }
}

/// A comma-separated list of 64-hex keys, returned in lower case.
///
/// SECURITY: a typo must not silently admit or exclude nobody (CWE-20). Records carry keys in lower-case hex, so
/// a key typed in upper case is lowered here; left as typed it would match no record, and a key the caller meant
/// to exclude would still compete (CWE-178).
fn key_list(a: &Args, flag: &str) -> Option<Vec<String>> {
    a.one(flag).map(|v| {
        let l: Vec<String> = v.split(',').map(str::to_ascii_lowercase).collect();
        if l.iter().any(|k| k.len() != 64 || hex::decode(k).is_err()) {
            fail("bad_key_list");
        }
        l
    })
}

/// A whole-number flag inside `lo..=hi`, or `def` when absent.
fn int_flag(a: &Args, flag: &str, def: i64, lo: i64, hi: i64) -> i64 {
    let v = a
        .one(flag)
        .map_or(def, |v| v.parse().unwrap_or_else(|_| usage()));
    if !(lo..=hi).contains(&v) {
        fail("bad_args");
    }
    v
}

/// The weight files and NXDB model folders directly in `dir` as pick candidates:
/// - plain weight files (`nexus_bench::host::WEIGHT_EXTENSIONS`, the list the runtime's own pick uses too): name =
///   file name, CID = UnixFS content id (`ipfs add --cid-version=1`), bytes = file size;
/// - verified NXDB model folders (`<dir>/<sub >/model.nxdbp`): name = folder name, CID = raw CIDv1 derived from the
///   verified `model.root` catalog digest (`nexus_bench::host::nxdb_root_cid`), bytes = `schema.source.bytes`. Nothing
///   in the NXDB folder's layers is hashed again (NXDB-75 / NBS-47).
///
/// Security: links and special files are skipped (`symlink_metadata`, CWE-59); at most 1,000 candidates are read
/// (CWE-400); every flat file is streamed and every NXDB folder verifies `model.nxdbp` via `Model::open` (CWE-345).
fn installed_models(dir: &Path) -> Vec<nexus_bench::host::Candidate> {
    let entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap_or_else(|_| fail("unreadable"))
        .filter_map(|e| Some(e.ok()?.path()))
        .collect();
    let mut files: Vec<PathBuf> = entries
        .iter()
        .filter(|p| {
            nexus_bench::host::is_weight_file_name(p)
                && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file())
        })
        .cloned()
        .collect();
    let mut folders: Vec<PathBuf> = entries
        .iter()
        .filter(|p| {
            std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir())
                && std::fs::symlink_metadata(p.join(nexus_nxdb::model::MODEL_FILE))
                    .is_ok_and(|m| m.is_file())
        })
        .cloned()
        .collect();
    files.sort();
    folders.sort();
    if files.len() + folders.len() > 1000 {
        fail("too_many_candidates");
    }
    let mut out: Vec<nexus_bench::host::Candidate> = files
        .iter()
        .filter_map(|p| {
            let name = p.file_name()?.to_str()?.to_string();
            let built = nexus_share::unixfs::add_file(
                std::io::BufReader::new(open_plain(p)),
                &mut nexus_share::unixfs::NullSink,
            )
            .unwrap_or_else(|_| fail("unreadable"));
            Some(nexus_bench::host::Candidate {
                name,
                model_cid: built.cid.to_string(),
                bytes: built.filesize,
            })
        })
        .collect();
    for p in &folders {
        let Some(name) = p.file_name().and_then(|n| n.to_str()).map(str::to_string) else {
            continue;
        };
        let opened = nexus_nxdb::model::Model::open(p).unwrap_or_else(|_| fail("unreadable"));
        let model_cid =
            nexus_bench::host::nxdb_root_cid(&opened.root).unwrap_or_else(|_| fail("unreadable"));
        out.push(nexus_bench::host::Candidate {
            name,
            model_cid,
            bytes: opened.schema.source.bytes,
        });
    }
    out
}

/// `nexus-bench host ...` (plan section 8.9, rows NBS-43/44): sign a card from this node's own results, verify
/// cards, and list which peers meet a minimum score. Every input file is untrusted and verified first (CWE-347).
fn cmd_host(a: &Args) {
    use nexus_bench::host::{self, Confirm, HostCard, HostResult, MinScore};
    let sub = a.pos.first().cloned().unwrap_or_else(|| usage());
    let files = expand(&a.pos.iter().skip(1).cloned().collect::<Vec<_>>());
    if files.is_empty() {
        usage();
    }
    let p = policy(a);
    let now_text = a.one("--now").unwrap_or_else(nexus_share::publish::now_utc);
    let now = decentral::unix_secs(&now_text).unwrap_or_else(|| fail("bad_time"));
    match sub.as_str() {
        "sign" => {
            let days = int_flag(a, "--days", 7, 1, 30);
            let (key, pq) = signing_keys(a);
            let node_key = hex::encode(key.public_key().as_ref());
            let mut rs: Vec<HostResult> = files
                .iter()
                .map(|f| {
                    let b = read_capped(f).unwrap_or_else(|e| fail(e));
                    HostResult::verify(&b, p).unwrap_or_else(|e| fail(&e))
                })
                .collect();
            rs.sort_by(|x, y| x.cid.cmp(&y.cid));
            rs.dedup_by(|x, y| x.cid == y.cid);
            let first = &rs[0].result.record;
            // SECURITY: a card speaks for one node, one model and one hardware class only (CWE-345).
            if rs.iter().any(|r| r.result.producer_key != node_key) {
                fail("result_of_another_node");
            }
            if rs.iter().any(|r| {
                r.result.record.model_cid != first.model_cid
                    || r.result.record.hardware != first.hardware
            }) {
                fail("mixed_model_or_hardware");
            }
            let mut c = HostCard {
                format: host::HOST_FORMAT.into(),
                node_key,
                model_cid: first.model_cid.clone(),
                hardware: first.hardware.clone(),
                results: rs.iter().map(|r| r.cid.clone()).collect(),
                issued_at: decentral::utc_text(now).unwrap_or_else(|| fail("bad_time")),
                expires_at: decentral::utc_text(now + days * 86_400)
                    .unwrap_or_else(|| fail("bad_time")),
                sig: None,
            };
            let out = PathBuf::from(a.req("--out"));
            let bytes = c.sign(&key, pq.as_ref()).unwrap_or_else(|e| fail(&e));
            write_new(&out, &bytes);
            print_json(
                &serde_json::json!({"written": out.display().to_string(), "node_key": c.node_key,
                "model_cid": c.model_cid, "hardware": c.hardware, "results": c.results, "expires_at": c.expires_at}),
            );
        }
        "verify" => {
            let mut bad = false;
            let rows: Vec<_> = files
                .iter()
                .map(|f| {
                    let r = read_capped(f)
                        .map_err(String::from)
                        .and_then(|b| host::verify_host(&b, p));
                    match r {
                        Ok(v) => serde_json::json!({"file": f.display().to_string(), "ok": true, "card": v.cid,
                            "node_key": v.key, "model_cid": v.record.model_cid, "hardware": v.record.hardware,
                            "expires_at": v.record.expires_at}),
                        Err(e) => {
                            bad = true;
                            serde_json::json!({"file": f.display().to_string(), "ok": false, "error": e})
                        }
                    }
                })
                .collect();
            print_json(&rows);
            if bad {
                std::process::exit(1);
            }
        }
        "check" => {
            let (mut cards, mut results, mut skipped) = (vec![], vec![], 0usize);
            for f in &files {
                // SECURITY: a file that is neither a valid card nor a valid result is counted, never used (CWE-345).
                match read_capped(f) {
                    Ok(b) => match (host::verify_host(&b, p), HostResult::verify(&b, p)) {
                        (Ok(c), _) => cards.push(c),
                        (_, Ok(r)) => results.push(r),
                        _ => skipped += 1,
                    },
                    Err(_) => skipped += 1,
                }
            }
            let model = a.req("--model");
            let benchmark = a.req("--benchmark");
            let min: f64 = a.req("--min").parse().unwrap_or_else(|_| usage());
            if !min.is_finite() || min.abs() > 1e9 {
                fail("bad_args"); // SECURITY: NaN or a huge number must not become an open door (CWE-20)
            }
            let admitted = key_list(a, "--admitted");
            let confirmed = int_flag(a, "--confirmed", 0, 0, 64) as usize;
            if confirmed > 0 && admitted.is_none() {
                fail("missing_admitted"); // SECURITY: unknown keys can't confirm anything (CWE-345)
            }
            // SECURITY: without --confirmed nobody is asked to confirm, so these two would do nothing while the
            // caller believes that the listed peers vouch for the score (CWE-636). `--confirmed 0` says so openly.
            if !a.has("--confirmed") && (admitted.is_some() || a.has("--tolerance")) {
                fail("missing_confirmed");
            }
            let admitted = admitted.unwrap_or_default();
            let req = MinScore {
                benchmark: &benchmark,
                limit_micro: (min * 1e6).round() as i64,
                min_items: int_flag(a, "--min-items", 100, 1, 10_000_000) as u32,
                max_age_secs: int_flag(a, "--max-age-days", 30, 1, 3650) * 86_400,
                confident: a.has("--confident"),
                confirm: (confirmed > 0).then_some(Confirm {
                    peers: confirmed,
                    admitted: &admitted,
                    tolerance_permille: int_flag(a, "--tolerance", 950, 1, 1000) as u32,
                }),
            };
            let reg = Registry::builtin();
            if reg.get(&benchmark).is_none() {
                fail("unknown_benchmark");
            }
            // One card per node and hardware class: the newest.
            cards.retain(|c| c.record.model_cid == model);
            cards.sort_by(|x, y| {
                let k = |c: &decentral::Verified<HostCard>| {
                    (
                        c.key.clone(),
                        c.record.hardware.clone(),
                        c.record.issued_at.clone(),
                        c.cid.clone(),
                    )
                };
                k(y).cmp(&k(x))
            });
            cards.dedup_by(|x, y| x.key == y.key && x.record.hardware == y.record.hardware);
            let (mut ok, mut refused) = (vec![], vec![]);
            for c in &cards {
                match host::check_host(&reg, c, &results, &req, now) {
                    Ok(m) => ok.push(serde_json::json!({"node_key": c.key, "met": m})),
                    Err(why) => refused.push(
                        serde_json::json!({"node_key": c.key, "hardware": c.record.hardware, "reason": why}),
                    ),
                }
            }
            print_json(
                &serde_json::json!({"model_cid": model, "benchmark": benchmark, "peers": ok,
                "refused": refused, "skipped_files": skipped}),
            );
            if ok.is_empty() {
                std::process::exit(1);
            }
        }
        "pick" => {
            // NBS-47: the smallest installed model whose own score on this computer meets a floor.
            let (mut results, mut skipped) = (vec![], 0usize);
            for f in &files {
                // SECURITY: a file that is not a valid result record is counted, never used (CWE-345).
                match read_capped(f)
                    .map_err(String::from)
                    .and_then(|b| HostResult::verify(&b, p))
                {
                    Ok(r) => results.push(r),
                    Err(_) => skipped += 1,
                }
            }
            // SECURITY: only records signed by this key count as "measured here" (CWE-345).
            let own = a.req("--key").to_ascii_lowercase();
            if own.len() != 64 || !own.bytes().all(|b| b.is_ascii_hexdigit()) {
                fail("bad_key");
            }
            let cands: Vec<host::Candidate> = match (a.one("--candidates"), a.one("--models-dir")) {
                (Some(f), None) => read_capped(&PathBuf::from(f))
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok())
                    .unwrap_or_else(|| fail("bad_candidates")),
                (None, Some(d)) => installed_models(Path::new(&d)),
                _ => usage(), // exactly one source of candidates
            };
            // SECURITY: names are printed back, so they are bounded and plain; CIDs must parse (CWE-20, CWE-117).
            if cands.iter().any(|c| {
                c.name.is_empty()
                    || c.name.len() > 200
                    || c.name.chars().any(char::is_control)
                    || nexus_share::cid::Cid::parse(&c.model_cid).is_err()
            }) {
                fail("bad_candidates");
            }
            let benchmark = a.req("--benchmark");
            let min: f64 = a.req("--min").parse().unwrap_or_else(|_| usage());
            if !min.is_finite() || min.abs() > 1e9 {
                fail("bad_args"); // SECURITY: NaN or a huge number must not become an open door (CWE-20)
            }
            let hardware = a.one("--hardware");
            let req = MinScore {
                benchmark: &benchmark,
                limit_micro: (min * 1e6).round() as i64,
                min_items: int_flag(a, "--min-items", 100, 1, 10_000_000) as u32,
                max_age_secs: int_flag(a, "--max-age-days", 30, 1, 3650) * 86_400,
                confident: a.has("--confident"),
                confirm: None,
            };
            let reg = Registry::builtin();
            let (pick, refused) =
                host::pick_smallest(&reg, &cands, &results, &own, hardware.as_deref(), &req, now)
                    .unwrap_or_else(|e| fail(e));
            let refused: Vec<_> = refused
                .iter()
                .map(|(n, why)| serde_json::json!({"name": n, "reason": why}))
                .collect();
            print_json(
                &serde_json::json!({"benchmark": benchmark, "pick": pick, "refused": refused,
                "skipped_files": skipped}),
            );
            if pick.is_none() {
                std::process::exit(1);
            }
        }
        "export" => {
            // NBS-55: what hosts measured per model and hardware class, as one `nexus-bench-hardware-v1` file
            // for catalog pages. It is its own file: readers of the scores export refuse unknown fields.
            use nexus_bench::hardware::{
                HardwareFile, HardwareRules, DEFAULT_MAX_AGE_DAYS, DEFAULT_MIN_ITEMS,
            };
            let (mut cards, mut results, mut skipped) = (vec![], vec![], 0usize);
            for f in &files {
                // SECURITY: a file that is neither a valid card nor a valid result is counted, never used (CWE-345).
                match read_capped(f) {
                    Ok(b) => match (host::verify_host(&b, p), HostResult::verify(&b, p)) {
                        (Ok(c), _) => cards.push(c),
                        (_, Ok(r)) => results.push(r),
                        _ => skipped += 1,
                    },
                    Err(_) => skipped += 1,
                }
            }
            // SECURITY: without --admitted every signer counts, and fresh keys are free; the file records which
            // of the two was used, so a reader can tell (CWE-345).
            let admitted = key_list(a, "--admitted");
            let rules = HardwareRules {
                admitted: admitted.as_deref(),
                max_age_days: int_flag(
                    a,
                    "--max-age-days",
                    i64::from(DEFAULT_MAX_AGE_DAYS),
                    1,
                    3650,
                ) as u32,
                min_items: int_flag(
                    a,
                    "--min-items",
                    i64::from(DEFAULT_MIN_ITEMS),
                    1,
                    10_000_000,
                ) as u32,
                cards_only: a.has("--cards-only"),
            };
            let (file, left) =
                HardwareFile::build(&Registry::builtin(), &results, &cards, &rules, &now_text)
                    .unwrap_or_else(|e| fail(&e));
            let out = PathBuf::from(a.req("--out"));
            write_new(&out, &serde_json::to_vec_pretty(&file).unwrap_or_default());
            let classes: usize = file.models.iter().map(|m| m.hardware.len()).sum();
            let rows: usize = file
                .models
                .iter()
                .flat_map(|m| &m.hardware)
                .map(|c| c.benchmarks.len())
                .sum();
            print_json(
                &serde_json::json!({"written": out.display().to_string(), "format": file.format,
                "models": file.models.len(), "classes": classes, "rows": rows, "results": results.len(),
                "cards": cards.len(), "left_out": left, "skipped_files": skipped}),
            );
        }
        "export-check" => {
            // The reference reader of `nexus-bench-hardware-v1`: the same checks a consumer must make.
            // SECURITY: the file is unsigned and derived; passing this check says it is well formed, not that
            // it is true. A consumer accepts it only from a producer it trusts, or runs the export itself
            // (CWE-345). Size-capped, links refused (CWE-400, CWE-59).
            if files.len() != 1 {
                usage();
            }
            let f = nexus_bench::hardware::HardwareFile::parse(&read_capped_large(&files[0]))
                .unwrap_or_else(|e| fail(&e));
            let classes: usize = f.models.iter().map(|m| m.hardware.len()).sum();
            let rows: usize = f
                .models
                .iter()
                .flat_map(|m| &m.hardware)
                .map(|c| c.benchmarks.len())
                .sum();
            print_json(
                &serde_json::json!({"ok": true, "format": f.format, "scoring_version": f.scoring_version,
                "created_at": f.created_at, "max_age_days": f.max_age_days, "min_items": f.min_items,
                "admitted_only": f.admitted_only,
                "cards_only": f.cards_only, "models": f.models.len(), "classes": classes, "rows": rows}),
            );
        }
        _ => usage(),
    }
}

/// Most result files one `evidence` call takes, and most lines `evidence-check` reads (CWE-400).
const MAX_EVIDENCE_FILES: usize = 1_000;
const MAX_EVIDENCE_LINES: usize = 100_000;

/// Stops with a fixed code and the input it belongs to.
///
/// Security: the code is a fixed word and the path is the caller's own argument, printed with Rust's debug
/// escaping, so a file name with control characters can't write terminal escapes (CWE-117, CWE-150). No file
/// content is ever printed (CWE-209).
fn fail_at(code: &str, path: &Path) -> ! {
    eprintln!("error: {code}: {:?}", path.display().to_string());
    std::process::exit(1)
}

/// `nexus-bench evidence PATH... [--model-file FILE] [--require-pq]` (plan row NBS-48, nexus-database row NXDB-73).
///
/// Verifies every signed result under the paths and prints one `nexus-bench-evidence-v1` line each, in the order
/// given (a folder stands for its `.json` files in name order). A store that keeps its own records about models
/// (an NXDB lineage) takes these lines as they are and needs no signature code of its own.
///
/// With `--model-file`, the file is hashed once, after every record verified; every record must name that file as
/// its model, and each line then carries the file's plain SHA-256 (`model_sha256`).
///
/// Output: the lines on standard output and nothing else. Exit code 1 with one fixed code on standard error when
/// any input is refused; then NO line is printed, so a caller never stores half a list by mistake.
///
/// Security: every file is untrusted and verified first (CWE-347); all or nothing (CWE-636); at most 1,000
/// records of at most 512 KiB each, links refused (CWE-400, CWE-59); the model is read in one streamed pass for
/// both of its ids and refused when its size changed while it was read (CWE-367).
fn cmd_evidence(a: &Args) {
    use nexus_bench::evidence::{EvidenceLine, ModelFile};
    let files = expand(&a.pos);
    if files.is_empty() {
        usage();
    }
    if files.len() > MAX_EVIDENCE_FILES {
        fail("too_many_files");
    }
    let p = policy(a);
    let reg = Registry::builtin();
    // Records first. They are small; a refused record must stop the call before a model of many gigabytes is
    // read for nothing (CWE-400).
    let mut lines: Vec<EvidenceLine> = files
        .iter()
        .map(|f| {
            let bytes = read_capped(f).unwrap_or_else(|e| fail_at(e, f));
            EvidenceLine::from_signed(&reg, &bytes, p, None).unwrap_or_else(|e| fail_at(&e, f))
        })
        .collect();
    if let Some(f) = a.one("--model-file") {
        let path = PathBuf::from(f);
        // SECURITY: lstat inside `open_plain`: a link or a special file is not hashed (CWE-59).
        let file = open_plain(&path);
        let size = file
            .metadata()
            .unwrap_or_else(|_| fail_at("unreadable", &path))
            .len();
        let m = ModelFile::read(std::io::BufReader::with_capacity(1 << 20, file))
            .unwrap_or_else(|_| fail_at("unreadable", &path));
        // SECURITY: a file that grew or shrank while it was read is not the file that was named (CWE-367).
        if m.bytes != size {
            fail_at("model_changed", &path);
        }
        // SECURITY: every record must name this file as its model; one that does not stops the whole call, and
        // the error names that record (CWE-345, CWE-636).
        lines = lines
            .into_iter()
            .zip(&files)
            .map(|(l, f)| l.bind(&m).unwrap_or_else(|e| fail_at(e, f)))
            .collect();
    }
    let text: Vec<String> = lines
        .iter()
        .zip(&files)
        .map(|(l, f)| l.to_line().unwrap_or_else(|e| fail_at(e, f)))
        .collect();
    // Printed only now: every input passed (all or nothing).
    let mut out = std::io::stdout().lock();
    for l in &text {
        if writeln!(out, "{l}").is_err() {
            std::process::exit(1);
        }
    }
}

/// `nexus-bench evidence-check FILE`: the reference reader of `nexus-bench-evidence-v1` lines.
///
/// Reads a text file of lines (blank lines are skipped), checks each one exactly as a consumer must, and prints
/// the counts. Exit code 1 with the code and the line number at the first line that is refused.
///
/// Security: a line is unsigned and derived. Passing this check says it is well formed, not that it is true: the
/// proof is the signed record the line names by hash (CWE-345). The file is size-capped, links are refused, and at
/// most 100,000 lines are read (CWE-400, CWE-59).
fn cmd_evidence_check(a: &Args) {
    use nexus_bench::evidence::{EvidenceLine, EVIDENCE_FORMAT};
    if a.pos.len() != 1 {
        usage();
    }
    let buf = read_capped_large(Path::new(&a.pos[0]));
    let (mut lines, mut bound) = (0usize, 0usize);
    for (i, raw) in buf.split(|b| *b == b'\n').enumerate() {
        // A Windows line ending is not part of the line.
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        if lines >= MAX_EVIDENCE_LINES {
            fail("too_many_lines");
        }
        let e = EvidenceLine::parse(line).unwrap_or_else(|c| {
            eprintln!("error: {c} (line {})", i + 1);
            std::process::exit(1)
        });
        lines += 1;
        bound += usize::from(e.model_sha256.is_some());
    }
    if lines == 0 {
        fail("no_evidence_lines");
    }
    print_json(
        &serde_json::json!({"ok": true, "format": EVIDENCE_FORMAT, "lines": lines, "with_model_sha256": bound}),
    );
}

/// `nexus-bench connectome`: speed of the sparse spiking-network simulator on a ring that this command makes itself.
///
/// No connectome data set is read, so the output names the graph (`"graph": "synthetic_ring"`): the numbers must not
/// be quoted as a result on real brain data.
fn cmd_connectome(a: &Args) {
    let neurons: usize = a
        .one("--neurons")
        .map(|v| v.parse().unwrap_or_else(|_| usage()))
        .unwrap_or(64);
    let ticks: usize = a
        .one("--ticks")
        .map(|v| v.parse().unwrap_or_else(|_| usage()))
        .unwrap_or(32);
    if neurons == 0
        || neurons > MAX_CONNECTOME_NEURONS
        || ticks == 0
        || ticks > MAX_SIMULATION_TICKS
    {
        fail("connectome_bounds");
    }
    // Every neuron drives the next one. The ring is plain and invented, so it carries no data set's name.
    let edges: Vec<SynapseEdge> = (0..neurons)
        .map(|i| SynapseEdge {
            pre: i,
            post: (i + 1) % neurons,
            weight: 1.25,
        })
        .collect();
    let mut net =
        ConnectomeSubgraph::new(neurons, edges, 0.5, 1.0).unwrap_or_else(|_| fail("bad_subgraph"));
    let mut drive = vec![0.0f32; neurons];
    drive[0] = 1.5;
    let res = benchmark_sparse_connectome_graph(&mut net, &drive, ticks)
        .unwrap_or_else(|_| fail("sim_failed"));
    let mut out = serde_json::json!(res);
    out["graph"] = "synthetic_ring".into();
    out["note"] = "A ring this command makes itself. No connectome data set was read.".into();
    print_json(&out);
}

/// `nexus-bench router-compare`: the order in which three routers would take turns in a fair comparison.
///
/// It starts and tests no router. The output says so (`"measured": false`), so that the plan cannot pass for a result.
fn cmd_router_compare(a: &Args) {
    let repetitions: usize = a
        .one("--repetitions")
        .map(|v| v.parse().unwrap_or_else(|_| usage()))
        .unwrap_or(30);
    let seed: u64 = a
        .one("--seed")
        .map(|v| v.parse().unwrap_or_else(|_| usage()))
        .unwrap_or(42);
    let schedule =
        balanced_randomized_schedule(repetitions, seed).unwrap_or_else(|_| fail("bad_repetitions"));
    let names: Vec<Vec<&'static str>> = schedule
        .iter()
        .map(|row| {
            row.iter()
                .map(|c| match c {
                    RouterCandidate::NexusNative => "nexus_native",
                    RouterCandidate::NineRouter => "nine_router",
                    RouterCandidate::OmniRoute => "omni_route",
                })
                .collect()
        })
        .collect();
    print_json(&serde_json::json!({
        "ok": true,
        "measured": false,
        "note": "Only a plan of turns. No router was started or tested.",
        "planned_rounds": names.len(),
        "seed": seed,
        "schedule_sample": names.iter().take(6).collect::<Vec<_>>()
    }));
}

/// `nexus-bench meta-metrics` (`U41`, `RUBRIC-01..03`): compute calibrated `w_judge` and emit
/// typo/ambiguity warnings for `MEA` and `MRA` without mixing meta-metrics into task scores.
fn cmd_meta_metrics(a: &Args) {
    let cal_items: usize = a
        .one("--cal-items")
        .map(|v| v.parse().unwrap_or_else(|_| usage()))
        .unwrap_or(0);
    let mae_micro: i64 = a
        .one("--mae-micro")
        .map(|v| v.parse().unwrap_or_else(|_| usage()))
        .unwrap_or(0);
    let agreement_micro: i64 = a
        .one("--agreement-micro")
        .map(|v| v.parse().unwrap_or_else(|_| usage()))
        .unwrap_or(0);
    let alias = a.one("--alias").unwrap_or_default();
    let weight =
        nexus_bench::meta_metrics::judge_weight_micro(cal_items, mae_micro, agreement_micro)
            .unwrap_or_else(|_| fail("bad_meta_metrics"));
    let warning = nexus_bench::meta_metrics::alias_warning(&alias);
    print_json(&serde_json::json!({
        "ok": true,
        "cal_items": cal_items,
        "mae_micro": mae_micro,
        "agreement_micro": agreement_micro,
        "w_judge_micro": weight,
        "calibrated": weight > 0,
        "alias_warning": warning,
        "rubrics_v2_count": nexus_bench::meta_metrics::rubrics_v2().len(),
    }));
}

/// `nexus-bench distill-gate` (`U41`, `RUBRIC-04`): evaluate one candidate teacher/SFT sample
/// against a calibrated v2 rubric (`w_judge` from MAE + Multi-Rater Agreement, CAD draft cap).
fn cmd_distill_gate(a: &Args) {
    let rubric_id = a.req("--rubric");
    let raw_score: i64 = a.req("--score").parse().unwrap_or_else(|_| usage());
    let has_draft_banner = a.has("--draft-banner");
    let cal_items: usize = a
        .one("--cal-items")
        .map(|v| v.parse().unwrap_or_else(|_| usage()))
        .unwrap_or(0);
    let judge_mae_micro: i64 = a
        .one("--mae-micro")
        .map(|v| v.parse().unwrap_or_else(|_| usage()))
        .unwrap_or(0);
    let agreement_micro: i64 = a
        .one("--agreement-micro")
        .map(|v| v.parse().unwrap_or_else(|_| usage()))
        .unwrap_or(0);
    let min_score: Option<i64> = a
        .one("--min-score")
        .map(|v| v.parse().unwrap_or_else(|_| usage()));
    let decision = nexus_bench::rubric_distill_gate::evaluate_distill_sample(
        &nexus_bench::rubric_distill_gate::DistillGateRequest {
            rubric_id: rubric_id.clone(),
            raw_score,
            has_draft_banner,
            cal_items,
            judge_mae_micro,
            agreement_micro,
            min_score,
        },
    )
    .unwrap_or_else(|_| fail("bad_distill_gate_input"));
    print_json(&serde_json::json!({
        "ok": true,
        "rubric_id": rubric_id,
        "decision": decision,
    }));
}

/// `nexus-bench queue ...` (plan section 8.7, rows NBS-32/33): sign and verify decentralized queue records and
/// compute the shared rules. Every input file is untrusted and verified before use (CWE-345, CWE-347).
fn cmd_queue(a: &Args) {
    let sub = a.pos.first().cloned().unwrap_or_else(|| usage());
    let files: Vec<String> = a.pos.iter().skip(1).cloned().collect();
    let p = policy(a);
    match sub.as_str() {
        "sign-job" | "sign-witness" | "sign-claim" | "sign-part" => {
            let src = files.first().cloned().unwrap_or_else(|| usage());
            let out = PathBuf::from(a.req("--out"));
            let bytes = read_capped(Path::new(&src)).unwrap_or_else(|e| fail(e));
            let (key, pq) = signing_keys(a);
            let now = nexus_share::publish::now_utc();
            let signed = match sub.as_str() {
                "sign-job" => {
                    let mut r: decentral::JobRecord =
                        serde_json::from_slice(&bytes).unwrap_or_else(|_| fail("bad_json"));
                    if r.posted_at.is_empty() {
                        r.posted_at = now;
                    }
                    r.sign(&key, pq.as_ref())
                }
                "sign-witness" => {
                    let mut r: decentral::WitnessRecord =
                        serde_json::from_slice(&bytes).unwrap_or_else(|_| fail("bad_json"));
                    if r.seen_at.is_empty() {
                        r.seen_at = now;
                    }
                    r.sign(&key, pq.as_ref())
                }
                "sign-part" => {
                    let mut r: decentral::PartRecord =
                        serde_json::from_slice(&bytes).unwrap_or_else(|_| fail("bad_json"));
                    if r.created_at.is_empty() {
                        r.created_at = now;
                    }
                    r.sign(&key, pq.as_ref())
                }
                _ => {
                    let mut r: decentral::ClaimRecord =
                        serde_json::from_slice(&bytes).unwrap_or_else(|_| fail("bad_json"));
                    r.sign(&key, pq.as_ref())
                }
            }
            .unwrap_or_else(|e| fail(&e));
            write_new(&out, &signed);
            let (kind, cid, k) =
                match load_queue_rec(&out, Policy::default()).unwrap_or_else(|e| fail(&e)) {
                    QueueRec::Job(v) => ("job", v.cid, v.key),
                    QueueRec::Witness(v) => ("witness", v.cid, v.key),
                    QueueRec::Claim(v) => ("claim", v.cid, v.key),
                    QueueRec::Part(v) => ("part", v.cid, v.key),
                };
            print_json(
                &serde_json::json!({"written": out.display().to_string(), "kind": kind, "cid": cid, "key": k}),
            );
        }
        "verify" => {
            if files.is_empty() {
                usage();
            }
            let mut bad = false;
            let mut rows = Vec::new();
            for f in expand(&files) {
                rows.push(match load_queue_rec(&f, p) {
                    Ok(QueueRec::Job(v)) => serde_json::json!({"file": f.display().to_string(), "ok": true,
                        "kind": "job", "cid": v.cid, "key": v.key}),
                    Ok(QueueRec::Witness(v)) => serde_json::json!({"file": f.display().to_string(), "ok": true,
                        "kind": "witness", "cid": v.cid, "key": v.key, "job": v.record.job_cid}),
                    Ok(QueueRec::Claim(v)) => serde_json::json!({"file": f.display().to_string(), "ok": true,
                        "kind": "claim", "cid": v.cid, "key": v.key, "job": v.record.job_cid}),
                    Ok(QueueRec::Part(v)) => serde_json::json!({"file": f.display().to_string(), "ok": true,
                        "kind": "part", "cid": v.cid, "key": v.key, "job": v.record.job_cid,
                        "shard": v.record.shard, "role": v.record.role, "result": v.record.result_cid}),
                    Err(e) => {
                        bad = true;
                        serde_json::json!({"file": f.display().to_string(), "ok": false, "error": e})
                    }
                });
            }
            print_json(&rows);
            if bad {
                std::process::exit(1);
            }
        }
        "order" | "winner" => {
            let (mut jobs, mut wits, mut claims, mut skipped) = (vec![], vec![], vec![], 0usize);
            for f in expand(&files) {
                // SECURITY: a record that does not verify is skipped and counted, never used (CWE-345).
                match load_queue_rec(&f, p) {
                    Ok(QueueRec::Job(v)) => jobs.push(v),
                    Ok(QueueRec::Witness(v)) => wits.push(v),
                    Ok(QueueRec::Claim(v)) => claims.push(v),
                    Ok(QueueRec::Part(_)) => {} // about finished work: no say in who works next
                    Err(_) => skipped += 1,
                }
            }
            if sub == "order" {
                let k: usize = a
                    .one("--witnesses")
                    .map_or(2, |v| v.parse().unwrap_or_else(|_| usage()));
                if !(1..=64).contains(&k) {
                    fail("bad_witnesses");
                }
                let q: Vec<_> = decentral::queue_order(&jobs, &wits, k)
                    .into_iter()
                    .enumerate()
                    .map(|(i, (cid, t))| serde_json::json!({"position": i + 1, "job": cid, "order_at": t}))
                    .collect();
                let waiting = jobs.len() - q.len();
                print_json(&serde_json::json!({"witnesses_needed": k, "queue": q,
                    "waiting_for_witnesses": waiting, "skipped_unverified": skipped}));
            } else {
                let job = a.req("--job");
                let shard: u32 = a.req("--shard").parse().unwrap_or_else(|_| usage());
                let role = a.one("--role").unwrap_or_else(|| "primary".into());
                let now = match a.one("--now") {
                    Some(t) => decentral::unix_secs(&t).unwrap_or_else(|| fail("bad_now")),
                    None => decentral::unix_secs(&nexus_share::publish::now_utc())
                        .unwrap_or_else(|| fail("bad_clock")),
                };
                let exclude = key_list(a, "--exclude").unwrap_or_default();
                let admitted = key_list(a, "--admitted");
                let result_cid = a.one("--result-cid");
                if (role == "primary") == result_cid.is_some() {
                    fail("bad_result_cid"); // re-run roles need it, primary has none
                }
                let permille = match a.one("--permille") {
                    Some(v) => v.parse().unwrap_or_else(|_| usage()),
                    None if role == "verify" => fail("missing_permille"),
                    None => 0,
                };
                let w = decentral::claim_winner(
                    &claims,
                    &decentral::ClaimQuery {
                        job_cid: &job,
                        shard,
                        role: &role,
                        now,
                        exclude: &exclude,
                        admitted: admitted.as_deref(),
                        verify_permille: permille,
                        result_cid: result_cid.as_deref(),
                    },
                );
                print_json(
                    &serde_json::json!({"job": job, "shard": shard, "role": role,
                    "winner": w.map(|c| c.record.node_key.clone()),
                    "rank": w.map(|c| decentral::claim_rank(&job, shard, &role, &c.record.node_key)),
                    "skipped_unverified": skipped}),
                );
            }
        }
        "tally" | "parts" => {
            // NBS-33: this peer's own verdicts and reputation tally from public records (tally.rs).
            // NBS-36: `parts` puts the shards of each job together (parts.rs).
            let (mut jobs, mut claims, mut filed) = (vec![], vec![], vec![]);
            let (mut results, mut skipped) = (vec![], 0usize);
            for f in expand(&files) {
                // SECURITY: a record that does not verify is skipped and counted, never used (CWE-345).
                match load_queue_rec(&f, p) {
                    Ok(QueueRec::Job(v)) => jobs.push(v),
                    Ok(QueueRec::Claim(v)) => claims.push(v),
                    Ok(QueueRec::Part(v)) => filed.push(v),
                    Ok(QueueRec::Witness(_)) => {}
                    Err(_) => match read_capped(&f)
                        .map_err(String::from)
                        .and_then(|b| HostResult::verify(&b, p))
                    {
                        Ok(r) => results.push(r),
                        Err(_) => skipped += 1,
                    },
                }
            }
            let admitted = key_list(a, "--admitted");
            let tol = tolerance(a);
            let rules = TallyRules {
                admitted: admitted.as_deref(),
                tol_permille: tol,
            };
            let tally = || {
                tally::tally(&jobs, &claims, &filed, &results, &rules).unwrap_or_else(|e| fail(e))
            };
            if sub == "tally" {
                let t = tally();
                print_json(&serde_json::json!({
                    "tolerance_permille": tol, "admitted_keys": admitted.as_ref().map(Vec::len),
                    "findings": t.findings, "keys": t.keys, "unused_claims": t.unused_claims,
                    "unused_parts": t.unused_parts, "skipped_unverified": skipped}));
                return;
            }
            // SECURITY: without a list of trusted keys no re-run takes a result out of its job (CWE-345).
            let t = admitted.is_some().then(tally);
            let index = parts::Index::build(&jobs, &filed, &results).unwrap_or_else(|e| fail(e));
            let mut c = parts::combine(&index, t.as_ref(), admitted.as_deref(), tol);
            if let Some(job) = a.one("--job") {
                c.scores.retain(|s| s.job_cid == job);
            }
            print_json(&serde_json::json!({
                "tolerance_permille": tol, "admitted_keys": admitted.as_ref().map(Vec::len),
                "jobs": c.scores, "unused_parts": index.unused, "skipped_unverified": skipped}));
        }
        "draw" => {
            let cid = a.req("--result-cid");
            let permille: u32 = a.req("--permille").parse().unwrap_or_else(|_| usage());
            if permille > 1000 || nexus_share::cid::Cid::parse(&cid).is_err() {
                fail("bad_args");
            }
            let key = load_key(Path::new(&a.req("--key-dir")));
            let node_key = hex::encode(key.public_key().as_ref());
            let ticket = decentral::draw(&key, &cid);
            print_json(
                &serde_json::json!({"result_cid": cid, "permille": permille, "node_key": node_key,
                "wins": decentral::draw_wins(&node_key, &cid, &ticket, permille), "ticket": ticket}),
            );
        }
        _ => usage(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `host pick` looks at the same file types as the runtime's own pick.
    #[test]
    fn installed_models_takes_every_weight_file_type() {
        let base = std::env::temp_dir().join(format!("nexus-bench-types-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("folder.nexus")).unwrap();
        for name in [
            "a.gguf",
            "b.safetensors",
            "c.nexus",
            "d.nxm",
            "e.dbrt",
            "f.GGUF",
            "notes.txt",
        ] {
            std::fs::write(base.join(name), name).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(base.join("c.nexus"), base.join("link.nexus")).unwrap();
        let names: Vec<String> = installed_models(&base)
            .into_iter()
            .map(|c| c.name)
            .collect();
        assert_eq!(
            names,
            [
                "a.gguf",
                "b.safetensors",
                "c.nexus",
                "d.nxm",
                "e.dbrt",
                "f.GGUF"
            ]
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn nxdb75_installed_models_reads_nxdb_folder_catalog_without_hashing_weights() {
        let base = std::env::temp_dir().join(format!("nxdb75-cli-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let src_dir = base.join("src");
        let models_dir = base.join("models");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&models_dir).unwrap();

        // Build a minimal 1-tensor GGUF v3 file and import it into NXDB (`Model::open` requires >=1 tensor).
        let src = src_dir.join("tiny.gguf");
        let name = b"output.weight";
        let mut gguf = Vec::new();
        gguf.extend_from_slice(b"GGUF");
        gguf.extend_from_slice(&3u32.to_le_bytes());
        gguf.extend_from_slice(&1u64.to_le_bytes()); // tensor_count
        gguf.extend_from_slice(&0u64.to_le_bytes()); // kv_count
        gguf.extend_from_slice(&(name.len() as u64).to_le_bytes());
        gguf.extend_from_slice(name);
        gguf.extend_from_slice(&1u32.to_le_bytes()); // n_dims
        gguf.extend_from_slice(&1u64.to_le_bytes()); // dim0
        gguf.extend_from_slice(&0u32.to_le_bytes()); // GGML_TYPE_F32
        gguf.extend_from_slice(&0u64.to_le_bytes()); // offset
        let aligned_hdr = (gguf.len() + 31) & !31;
        gguf.resize(aligned_hdr + 4, 0); // 1 f32 tensor element
        let expected_len = gguf.len() as u64;
        std::fs::write(&src, &gguf).unwrap();

        let nxdb_dir = models_dir.join("tiny-nxdb");
        let report = nexus_nxdb::model::import_gguf(&src, &nxdb_dir).unwrap();

        // Plain empty folder must be ignored (no model.nxdbp).
        std::fs::create_dir_all(models_dir.join("not-a-model.gguf")).unwrap();

        let cands = installed_models(&models_dir);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].name, "tiny-nxdb");
        assert_eq!(cands[0].bytes, expected_len);
        assert_eq!(
            cands[0].model_cid,
            nexus_bench::host::nxdb_root_cid(&report.model_root).unwrap()
        );
        let _ = std::fs::remove_dir_all(&base);
    }
}
