// =============================================================================
// File: crates/nexus-share/src/proof.rs
// Security summary: CWE-345, CWE-347, CWE-20, CWE-22, CWE-200, CWE-400; NIST SI-7, SI-10, AU-10 (details below).
// Purpose: the format rule of proof records inside a package (community sharing hub plan row CSH-28). A `lora` or
//          `model` package may hold a folder `evidence/` with signed records of what was measured: benchmark results
//          (`nexus-bench-result-v1`), distillation records (`nexus-distil-plan-v1`, `-result-v1`, `-check-v1`) and the
//          records of an adapter that another machine trained as a job (`nexus-lora-result-v1`, `-verdict-v1`).
//          The people who made the measurement signed these records, not the publisher of the package, and each one
//          names the exact file it is about. This module says which records a package may hold and whether they are
//          about this package. What a record MEANS is not decided here: the runtime reads it with the verifier of the
//          crate that owns the format (nexus-bench, nexus-distil), which both depend on this crate.
// Inputs / trust boundaries: files of a content folder: the publisher's working copy, or a package that arrived from a
//          stranger (UNTRUSTED). Outputs: the records' kind, id, signer and the ids they name; or a fixed code.
// Security controls:
//   - CWE-347 / NIST SI-7, AU-10: a file counts as a record only when it is canonical JSON and its signature is right.
//     The signed text holds the format id, which is also the domain of a hybrid signature, so one record has one text
//     and one id, and a signature made for something else never fits.
//   - CWE-345: `check_links` accepts a record only when it names a file of this package by its content id, or another
//     record of the folder; a record about another model or adapter makes the package invalid.
//   - CWE-20 / NIST SI-10: the six formats, the file names and the place in the package are allow-lists.
//   - CWE-22: one level of plain file names below `evidence/`; no path is ever built from the content of a record.
//   - CWE-400: number of records, bytes per record and bytes together are capped before anything is parsed.
//   - CWE-200: a record cannot be cleaned (the signature would break), so `publish` refuses one with personal data.
// Dependencies: serde_json, nexus-pq-sign (hybrid signatures), crate::{canonical, cid, kinds, manifest}.
// =============================================================================

//! Signed proof records in the `evidence/` folder of a package.

use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};

use nexus_pq_sign::hybrid::{self, Policy, Presented};
use serde_json::Value;

use crate::canonical::canonical;
use crate::cid::{Cid, CODEC_RAW};
use crate::kinds::Kind;
use crate::manifest::{FileEntry, SigFields};

/// Start of the path of every proof record.
pub const DIR: &str = "evidence/";
/// Most records one package may hold.
pub const MAX_RECORDS: usize = 32;
/// Largest record in bytes: the limit of nexus-bench. Distillation records have a smaller limit in their own crate.
pub const MAX_RECORD: u64 = 512 * 1024;
/// Most bytes of all records of a package together, so that they stay small beside the file they are about.
pub const MAX_TOTAL: u64 = 4 << 20;

/// What a record says. The text form is the format id of the record, which is also the domain of a hybrid signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Format {
    /// A benchmark run on one exact file (`nexus-bench-result-v1`).
    Benchmark,
    /// Why a teacher model was chosen (`nexus-distil-plan-v1`).
    Plan,
    /// What a training run measured before and after (`nexus-distil-result-v1`).
    Training,
    /// Another signer measured a training result again (`nexus-distil-check-v1`).
    Check,
    /// What a provider's training job measured (`nexus-lora-result-v1`).
    ServiceResult,
    /// The requester's own measurement of a training job (`nexus-lora-verdict-v1`).
    ServiceVerdict,
}

impl Format {
    /// Every format a package may carry.
    // SECURITY: the job and the claim of a training job stay out: they name the machines and the data (CWE-200).
    pub const ALL: [Format; 6] = [
        Format::Benchmark,
        Format::Plan,
        Format::Training,
        Format::Check,
        Format::ServiceResult,
        Format::ServiceVerdict,
    ];

    /// The format id as written in the record.
    pub fn id(self) -> &'static str {
        match self {
            Format::Benchmark => "nexus-bench-result-v1",
            Format::Plan => "nexus-distil-plan-v1",
            Format::Training => "nexus-distil-result-v1",
            Format::Check => "nexus-distil-check-v1",
            Format::ServiceResult => "nexus-lora-result-v1",
            Format::ServiceVerdict => "nexus-lora-verdict-v1",
        }
    }

    /// The format with this id, when a package may carry it.
    pub fn parse(id: &str) -> Option<Format> {
        Format::ALL.into_iter().find(|f| f.id() == id)
    }
}

/// A record whose text and signature are right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Path in the package.
    pub path: String,
    pub format: Format,
    /// Content id (raw) of the signed text; other records name it by this.
    pub id: String,
    /// Ed25519 key that signed it, lowercase hex.
    pub signer: String,
    /// The content id the record is about: the measured file, or for a check or a verdict the record that it
    /// judges. `None` for a plan, which is named by its training record instead.
    pub about: Option<String>,
    /// The plan that a training record followed.
    pub plan: Option<String>,
}

/// True for a path inside the record folder, whatever its name.
pub fn in_folder(rel: &str) -> bool {
    rel.starts_with(DIR)
}

/// True when packages of this kind may hold records: the two kinds whose one weights file a record can name.
pub fn allowed(kind: Kind) -> bool {
    matches!(kind, Kind::Lora | Kind::Model)
}

/// True for the path of a record: `evidence/<name>.json`, one level, name of `a-z 0-9 . _ -` that starts with a letter
/// or digit, at most 120 characters.
pub fn path_ok(rel: &str) -> bool {
    // SECURITY: allow-list, so a name can't hide in a listing or be read as an option or a hidden file (CWE-20).
    rel.strip_prefix(DIR)
        .and_then(|n| n.strip_suffix(".json"))
        .is_some_and(|n| {
            (1..=120).contains(&n.len())
                && n.as_bytes()[0].is_ascii_alphanumeric()
                && n.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        })
}

/// Number of proof records that a signed file list names. What they say is known only after they were read: an install
/// checks every one of them ([`read_folder`], [`check_links`]).
pub fn count(kind: Kind, files: &[FileEntry]) -> usize {
    if !allowed(kind) {
        return 0;
    }
    files.iter().filter(|f| path_ok(&f.path)).count()
}

/// Text at `pointer` when it is a content id.
fn cid_at(v: &Value, pointer: &str) -> Option<String> {
    let s = v.pointer(pointer)?.as_str()?;
    Cid::parse(s).is_ok().then(|| s.to_string())
}

/// Checks the text of one record: size, one canonical JSON text, a known format, the signature, and the ids it names.
///
/// # Errors
/// `too_big`, `bad_json`, `not_canonical`, `unknown_format`, `unsigned`, the signature refusal codes, `names_no_file`.
///
/// # Security
/// The signature is checked with the default policy: a package must stay installable on a computer that asks for
/// post-quantum signatures. Whether a record then COUNTS is decided by the reader with its own policy.
pub fn parse(path: &str, bytes: &[u8]) -> Result<Record, String> {
    // SECURITY: size before parsing (CWE-400).
    if bytes.len() as u64 > MAX_RECORD {
        return Err("too_big".into());
    }
    let mut v: Value = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    // SECURITY: one accepted text per record, so one id and one signature per meaning (CWE-347).
    if canonical(&v).map_err(String::from)? != bytes {
        return Err("not_canonical".into());
    }
    let format = v["format"]
        .as_str()
        .and_then(Format::parse)
        .ok_or("unknown_format")?;
    let sig = v
        .as_object_mut()
        .and_then(|o| o.remove("sig"))
        .ok_or("unsigned")?;
    let sig: SigFields = serde_json::from_value(sig).map_err(|_| "unsigned")?;
    let payload = canonical(&v).map_err(String::from)?;
    // SECURITY: the format is part of the signed text and the domain of a hybrid signature, so a signature for another
    // kind of record never fits (CWE-347).
    let checked = hybrid::verify(
        format.id(),
        Presented {
            public_key: &sig.public_key,
            signature: &sig.signature,
            pq_alg: sig.pq_alg.as_deref(),
            pq_public_key: sig.pq_public_key.as_deref(),
            pq_signature: sig.pq_signature.as_deref(),
        },
        &payload,
        Policy::default(),
    )
    .map_err(|r| r.code().to_string())?;
    let (about, plan) = match format {
        Format::Benchmark => (cid_at(&v, "/model_cid"), None),
        Format::Plan => (None, None),
        Format::Training => (
            cid_at(&v, "/body/run/adapter_cid"),
            cid_at(&v, "/body/plan_cid"),
        ),
        Format::ServiceResult => (cid_at(&v, "/body/adapter_cid"), None),
        Format::Check | Format::ServiceVerdict => (cid_at(&v, "/body/result_cid"), None),
    };
    // A training record without an adapter is one whose adapter was dropped: nothing to share, nothing to prove.
    if about.is_none() && format != Format::Plan {
        return Err("names_no_file".into());
    }
    Ok(Record {
        path: path.to_string(),
        format,
        id: Cid::of(CODEC_RAW, bytes).to_string(),
        signer: checked.public_key.to_ascii_lowercase(),
        about,
        plan,
    })
}

/// Reads and checks every record of a content folder. `files` are (relative path, real path) pairs of all files.
///
/// # Errors
/// `file_not_allowed:<path>` for any other file in the folder, `too_many_proofs`, `proofs_too_big`,
/// `bad_proof:<path>:<code of [`parse`]>`, `proof_twice:<path>`.
pub fn read_folder(files: &[(String, PathBuf)]) -> Result<Vec<Record>, String> {
    let (mut out, mut total, mut seen) = (Vec::new(), 0u64, BTreeSet::new());
    for (rel, p) in files.iter().filter(|(r, _)| in_folder(r)) {
        let shown = crate::unixfs::sanitize(rel);
        if !path_ok(rel) {
            return Err(format!("file_not_allowed:{shown}"));
        }
        if out.len() == MAX_RECORDS {
            return Err("too_many_proofs".into());
        }
        let bytes = read_capped(p)?;
        total += bytes.len() as u64;
        // SECURITY: the sum is capped too; 32 records of the largest size would be 16 MiB (CWE-400).
        if total > MAX_TOTAL {
            return Err("proofs_too_big".into());
        }
        let r = parse(rel, &bytes).map_err(|c| format!("bad_proof:{shown}:{c}"))?;
        if !seen.insert(r.id.clone()) {
            return Err(format!("proof_twice:{shown}"));
        }
        out.push(r);
    }
    Ok(out)
}

/// Bytes of a record file, at most one byte more than allowed (which [`parse`] then refuses).
fn read_capped(p: &Path) -> Result<Vec<u8>, String> {
    let mut b = Vec::new();
    // SECURITY: the cap holds also when the file grows while it is read (CWE-367, CWE-400).
    std::fs::File::open(p)
        .and_then(|f| f.take(MAX_RECORD + 1).read_to_end(&mut b))
        .map_err(|_| "read_failed")?;
    Ok(b)
}

/// The content ids under which a record may name `f`: the id in the manifest (UnixFS, what `nexus-share cid` and the
/// benchmark records use) and the id of its bytes as one block (what a distillation record uses). Both come from the
/// signed SHA-256 or the signed id, so both name exactly this file.
pub fn names_of(f: &FileEntry) -> [Option<String>; 2] {
    let raw = hex::decode(&f.sha256)
        .ok()
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .map(|digest| {
            Cid {
                codec: CODEC_RAW,
                digest,
            }
            .to_string()
        });
    [Some(f.cid.clone()), raw]
}

/// True for the files that a record of this kind of package can be about: the adapter, or a weights file.
fn is_subject(kind: Kind, path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    match kind {
        Kind::Lora => {
            p.ends_with(".nxu")
                || p.ends_with(".gguf")
                || path.ends_with("adapter_model.safetensors")
        }
        Kind::Model => [".gguf", ".safetensors", ".nxm", ".nexus", ".nxdbp"]
            .iter()
            .any(|e| p.ends_with(e)),
        _ => false,
    }
}

/// The files that a record can be about, each with the content ids that name it ([`names_of`]).
pub fn subjects(kind: Kind, files: &[FileEntry]) -> impl Iterator<Item = (&str, Vec<String>)> {
    files
        .iter()
        .filter(move |f| is_subject(kind, &f.path))
        .map(|f| (f.path.as_str(), names_of(f).into_iter().flatten().collect()))
}

/// The path of the package's own file that the content id `cid` names, if any.
pub fn subject<'a>(kind: Kind, files: &'a [FileEntry], cid: &str) -> Option<&'a str> {
    files
        .iter()
        .filter(|f| is_subject(kind, &f.path))
        .find(|f| names_of(f).iter().flatten().any(|n| n == cid))
        .map(|f| f.path.as_str())
}

/// Checks that every record is about this package: a benchmark or training record names one of its files, a plan is
/// the plan of a training record in the folder, a check is about a training record in the folder, and a verdict is about
/// the result of a training job in the folder.
///
/// # Errors
/// `proof_of_another_file:<path>`.
///
/// # Security
/// Without this a publisher could put good results of another model beside a file (CWE-345).
pub fn check_links(kind: Kind, files: &[FileEntry], records: &[Record]) -> Result<(), String> {
    let training = || records.iter().filter(|r| r.format == Format::Training);
    for r in records {
        let ok = match (r.format, &r.about) {
            (Format::Benchmark, Some(c)) => subject(kind, files, c).is_some(),
            // Only an adapter is made by a training run of this kind.
            (Format::Training | Format::ServiceResult, Some(c)) => {
                kind == Kind::Lora && subject(kind, files, c).is_some()
            }
            (Format::Check, Some(c)) => training().any(|t| &t.id == c),
            // SECURITY: a verdict judges a job's result, never a lesson's: the two have different rules (CWE-345).
            (Format::ServiceVerdict, Some(c)) => records
                .iter()
                .any(|t| t.format == Format::ServiceResult && &t.id == c),
            (Format::Plan, _) => training().any(|t| t.plan.as_deref() == Some(&r.id)),
            _ => false,
        };
        if !ok {
            return Err(format!(
                "proof_of_another_file:{}",
                crate::unixfs::sanitize(&r.path)
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::manifest::tests::key;
    use nexus_pq_sign::mldsa::PqSigningKey;
    use ring::signature::Ed25519KeyPair;
    use serde_json::json;

    /// Signs `v` (its `format` is the domain) the way nexus-bench and nexus-distil sign their records.
    pub(crate) fn signed(v: Value, k: &Ed25519KeyPair) -> Vec<u8> {
        let domain = v["format"].as_str().unwrap().to_string();
        signed_as(&domain, v, k, None)
    }

    fn signed_as(
        domain: &str,
        mut v: Value,
        k: &Ed25519KeyPair,
        pq: Option<&PqSigningKey>,
    ) -> Vec<u8> {
        let s = hybrid::sign(domain, k, pq, &canonical(&v).unwrap()).unwrap();
        v["sig"] = serde_json::to_value(SigFields {
            public_key: s.public_key,
            signature: s.signature,
            pq_alg: s.pq_alg,
            pq_public_key: s.pq_public_key,
            pq_signature: s.pq_signature,
        })
        .unwrap();
        canonical(&v).unwrap()
    }

    fn cid(s: &str) -> String {
        Cid::of(CODEC_RAW, s.as_bytes()).to_string()
    }

    pub(crate) fn benchmark(model_cid: &str) -> Value {
        json!({"format": "nexus-bench-result-v1", "model_cid": model_cid, "benchmark": "gsm8k", "value_micro": 480_000})
    }

    pub(crate) fn plan(n: u32) -> Value {
        json!({"format": "nexus-distil-plan-v1", "chain": {"seq": n}, "body": {"teacher": {"name": "T"}}})
    }

    pub(crate) fn training(plan_cid: &str, adapter_cid: &str) -> Value {
        json!({"format": "nexus-distil-result-v1", "chain": {"seq": 1},
            "body": {"plan_cid": plan_cid, "run": {"adapter_cid": adapter_cid}}})
    }

    pub(crate) fn check(result_cid: &str) -> Value {
        json!({"format": "nexus-distil-check-v1", "chain": {"seq": 0}, "body": {"result_cid": result_cid}})
    }

    fn job_result(adapter_cid: &str) -> Value {
        json!({"format": "nexus-lora-result-v1", "chain": {"seq": 2}, "body": {"adapter_cid": adapter_cid}})
    }

    fn verdict(result_cid: &str) -> Value {
        json!({"format": "nexus-lora-verdict-v1", "chain": {"seq": 1}, "body": {"result_cid": result_cid}})
    }

    fn entry(path: &str, content: &str) -> FileEntry {
        use sha2::{Digest, Sha256};
        FileEntry {
            path: path.into(),
            bytes: content.len() as u64,
            sha256: hex::encode(Sha256::digest(content)),
            // A file of more than one block has a UnixFS id that differs from its raw id.
            cid: Cid::of(crate::cid::CODEC_DAG_PB, content.as_bytes()).to_string(),
        }
    }

    #[test]
    fn only_a_signed_canonical_record_of_a_known_format_counts() {
        let k = key();
        let good = signed(benchmark(&cid("model")), &k);
        let r = parse("evidence/a.json", &good).unwrap();
        assert_eq!(r.format, Format::Benchmark);
        assert_eq!(r.about.as_deref(), Some(cid("model").as_str()));
        assert_eq!(r.id, Cid::of(CODEC_RAW, &good).to_string());
        assert_eq!(
            r.signer,
            hex::encode(ring::signature::KeyPair::public_key(&k).as_ref())
        );
        let code = |b: &[u8]| parse("evidence/a.json", b).unwrap_err();

        // One changed digit breaks the signature.
        let t = String::from_utf8(good.clone()).unwrap();
        assert_eq!(
            code(t.replace("480000", "980000").as_bytes()),
            "bad_signature"
        );
        // The same value in another spelling is another text, so it is refused.
        let pretty = serde_json::to_vec_pretty(&serde_json::from_slice::<Value>(&good).unwrap());
        assert_eq!(code(&pretty.unwrap()), "not_canonical");
        // SECURITY: a signature made for another format does not fit (CWE-347): the format is in the signed text...
        let renamed = t.replace("nexus-bench-result-v1", "nexus-distil-plan-v1");
        assert_eq!(code(renamed.as_bytes()), "bad_signature");
        // ... and it is the domain of a hybrid signature.
        let pq = PqSigningKey::generate().unwrap();
        let hybrid_as = |d: &str| signed_as(d, benchmark(&cid("model")), &k, Some(&pq));
        assert!(parse("evidence/a.json", &hybrid_as("nexus-bench-result-v1")).is_ok());
        assert_eq!(code(&hybrid_as("nexus-distil-check-v1")), "bad_signature");
        assert_eq!(
            code(&canonical(&benchmark(&cid("model"))).unwrap()),
            "unsigned"
        );
        let mut no_sig = benchmark(&cid("model"));
        no_sig["sig"] = json!("later");
        assert_eq!(code(&canonical(&no_sig).unwrap()), "unsigned");
        // Imports, job offers and everything else a crate may sign later stay out.
        for f in [
            "nexus-bench-import-v1",
            "nexus-lora-job-v1",
            "nexus-lora-claim-v1",
            "nexus-lora-replay-v1",
            "nexus-share-v1",
            "nexus-bench-result-v2",
        ] {
            assert_eq!(code(&signed(json!({"format": f}), &k)), "unknown_format");
        }
        for b in [&b"[]"[..], b"{}", b"null", b"\"nexus-bench-result-v1\""] {
            assert_eq!(code(b), "unknown_format");
        }
        assert_eq!(code(b"{"), "bad_json");
        assert_eq!(code(b""), "bad_json");
        assert_eq!(code(&vec![b' '; MAX_RECORD as usize + 1]), "too_big");
        // A training run whose adapter was dropped, and a benchmark without a content id, name nothing.
        let mut dropped = training(&cid("plan"), &cid("a"));
        dropped["body"]["run"]
            .as_object_mut()
            .unwrap()
            .remove("adapter_cid");
        assert_eq!(code(&signed(dropped, &k)), "names_no_file");
        assert_eq!(code(&signed(benchmark("../../etc"), &k)), "names_no_file");
    }

    #[test]
    fn names_of_records_are_an_allow_list() {
        for ok in [
            "evidence/a.json",
            "evidence/bafkreia6r6ezu2vrnt2rgz4dzzogqn6tg76jvm7dnahvsg44hu34p7eysa.json",
            "evidence/1-gsm8k_q4.v2.json",
        ] {
            assert!(path_ok(ok), "{ok}");
        }
        let long = format!("evidence/{}.json", "a".repeat(121));
        for bad in [
            "evidence/",
            "evidence/.json",
            "evidence/.a.json",
            "evidence/-a.json",
            "evidence/a.JSON",
            "evidence/A.json",
            "evidence/a b.json",
            "evidence/x/a.json",
            "evidence/../a.json",
            "evidence/a.json.exe",
            "evidence/a",
            "evidencer/a.json",
            "a.json",
            "Evidence/a.json",
            "evidence/\u{202e}a.json",
            "evidence/é.json",
            long.as_str(),
        ] {
            assert!(!path_ok(bad), "{bad}");
        }
        assert!(allowed(Kind::Lora) && allowed(Kind::Model));
        assert!(!allowed(Kind::Skill) && !allowed(Kind::Dataset));
        for f in Format::ALL {
            assert_eq!(Format::parse(f.id()), Some(f));
        }
    }

    #[test]
    fn a_record_has_to_be_about_a_file_of_the_package() {
        let k = key();
        let rec = |path: &str, v: Value| parse(path, &signed(v, &k)).unwrap();
        let files = [entry("README.md", "text"), entry("a.nxu", "adapter bytes")];
        let raw = cid("adapter bytes");
        let p = rec("evidence/plan.json", plan(0));
        let t = rec("evidence/t.json", training(&p.id, &raw));
        let c = rec("evidence/c.json", check(&t.id));
        // Both content ids of the file name it: the raw one (distillation) and the UnixFS one (benchmarks).
        let b = rec("evidence/b.json", benchmark(&files[1].cid));
        let all = [p.clone(), t.clone(), c.clone(), b.clone()];
        check_links(Kind::Lora, &files, &all).unwrap();
        assert_eq!(subject(Kind::Lora, &files, &raw), Some("a.nxu"));
        check_links(Kind::Lora, &files, &[]).unwrap();

        let refused =
            |kind, files: &[FileEntry], r: &[Record]| check_links(kind, files, r).unwrap_err();
        // Another adapter's training, another model's score, and a score of the README.
        let foreign = rec("evidence/f.json", training(&p.id, &cid("other adapter")));
        assert_eq!(
            refused(Kind::Lora, &files, &[p.clone(), foreign]),
            "proof_of_another_file:evidence/f.json"
        );
        let foreign = rec("evidence/g.json", benchmark(&cid("other model")));
        assert_eq!(
            refused(Kind::Lora, &files, &[foreign]),
            "proof_of_another_file:evidence/g.json"
        );
        let foreign = rec("evidence/h.json", benchmark(&files[0].cid));
        assert_eq!(
            refused(Kind::Lora, &files, &[foreign]),
            "proof_of_another_file:evidence/h.json"
        );
        // A plan or a check without its training record says nothing about this adapter.
        assert_eq!(
            refused(Kind::Lora, &files, std::slice::from_ref(&p)),
            "proof_of_another_file:evidence/plan.json"
        );
        assert_eq!(
            refused(Kind::Lora, &files, &[c]),
            "proof_of_another_file:evidence/c.json"
        );
        // A model package holds benchmark results; a training record there names no file a training makes.
        let model = [entry("m.gguf", "model bytes"), entry("config.json", "{}")];
        let b = rec("evidence/b.json", benchmark(&model[0].cid));
        check_links(Kind::Model, &model, &[b]).unwrap();
        let t = rec("evidence/t.json", training(&p.id, &cid("model bytes")));
        assert_eq!(
            refused(Kind::Model, &model, &[t]),
            "proof_of_another_file:evidence/t.json"
        );
        let cfg = rec("evidence/c.json", benchmark(&model[1].cid));
        assert_eq!(
            refused(Kind::Model, &model, &[cfg]),
            "proof_of_another_file:evidence/c.json"
        );
    }

    #[test]
    fn a_job_result_names_the_adapter_and_a_verdict_names_the_job_result() {
        let k = key();
        let rec = |path: &str, v: Value| parse(path, &signed(v, &k)).unwrap();
        let files = [entry("a.nxu", "adapter bytes")];
        let raw = cid("adapter bytes");
        let r = rec("evidence/r.json", job_result(&raw));
        let v = rec("evidence/v.json", verdict(&r.id));
        check_links(Kind::Lora, &files, &[v.clone(), r.clone()]).unwrap();
        let refused =
            |kind, files: &[FileEntry], r: &[Record]| check_links(kind, files, r).unwrap_err();
        // Another adapter's job, and a verdict without its result.
        let foreign = rec("evidence/f.json", job_result(&cid("other adapter")));
        assert_eq!(
            refused(Kind::Lora, &files, &[foreign]),
            "proof_of_another_file:evidence/f.json"
        );
        assert_eq!(
            refused(Kind::Lora, &files, &[v]),
            "proof_of_another_file:evidence/v.json"
        );
        // SECURITY: the check of a lesson and the verdict on a job do not stand in for each other (CWE-345).
        let t = rec("evidence/t.json", training(&cid("plan"), &raw));
        let of_lesson = rec("evidence/w.json", verdict(&t.id));
        assert_eq!(
            refused(Kind::Lora, &files, &[t, of_lesson]),
            "proof_of_another_file:evidence/w.json"
        );
        let of_job = rec("evidence/c.json", check(&r.id));
        assert_eq!(
            refused(Kind::Lora, &files, &[r, of_job]),
            "proof_of_another_file:evidence/c.json"
        );
        // A model file is never the outcome of a job.
        let model = [entry("m.gguf", "model bytes")];
        let m = rec("evidence/m.json", job_result(&cid("model bytes")));
        assert_eq!(
            refused(Kind::Model, &model, &[m]),
            "proof_of_another_file:evidence/m.json"
        );
        // A job that ended without an adapter names nothing.
        let mut none = job_result(&raw);
        none["body"].as_object_mut().unwrap().remove("adapter_cid");
        assert_eq!(
            parse("evidence/n.json", &signed(none, &k)).unwrap_err(),
            "names_no_file"
        );
    }

    #[test]
    fn a_folder_of_records_is_capped_and_holds_nothing_else() {
        let k = key();
        let d = crate::lora::tests::tmp("proofs");
        std::fs::create_dir_all(d.join("evidence")).unwrap();
        let put = |name: &str, b: &[u8]| std::fs::write(d.join("evidence").join(name), b).unwrap();
        let read = || read_folder(&crate::kinds::list_files(&d).unwrap());
        std::fs::write(d.join("a.nxu"), b"x").unwrap();
        assert!(read().unwrap().is_empty());
        let first = signed(benchmark(&cid("m")), &k);
        put("r-00.json", &first);
        assert_eq!(read().unwrap().len(), 1);

        put("notes.md", b"trust me");
        assert_eq!(read().unwrap_err(), "file_not_allowed:evidence/notes.md");
        std::fs::remove_file(d.join("evidence/notes.md")).unwrap();
        put("r-01.json", &first);
        assert_eq!(read().unwrap_err(), "proof_twice:evidence/r-01.json");
        put("r-01.json", b"{\"format\":\"nexus-bench-result-v1\"}");
        assert_eq!(read().unwrap_err(), "bad_proof:evidence/r-01.json:unsigned");
        for i in 1..MAX_RECORDS {
            put(
                &format!("r-{i:02}.json"),
                &signed(benchmark(&cid(&format!("m{i}"))), &k),
            );
        }
        assert_eq!(read().unwrap().len(), MAX_RECORDS);
        put("s.json", &signed(benchmark(&cid("one more")), &k));
        assert_eq!(read().unwrap_err(), "too_many_proofs");
        std::fs::remove_file(d.join("evidence/s.json")).unwrap();
        // SECURITY: the sum of the sizes is capped as well (CWE-400).
        for i in 0..9 {
            let mut v = benchmark(&cid(&format!("big{i}")));
            v["pad"] = json!("x".repeat(500 * 1024));
            put(&format!("r-{i:02}.json"), &signed(v, &k));
        }
        assert_eq!(read().unwrap_err(), "proofs_too_big");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
