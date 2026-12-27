// =============================================================================
// File: crates/nexus-bench/src/api.rs
// Purpose: reader for `nexus-bench-api-v1`, the developer benchmark answer that a gateway of nexus-p2p-network returns
//          for a Hugging Face model (plan row NBS-40, section 8.8; the gateway writes it, this checks a saved copy
//          offline: `nexus-bench api-check FILE`).
// Inputs / trust boundaries: one JSON file from any gateway, untrusted. Nothing is fetched and nothing is run.
// Security: size cap and typed fields; a known field twice is refused (CWE-20, CWE-400). The model's content id is
//          computed again from the repo, commit and file digests, so an answer cannot name one model and describe
//          another (CWE-345); the job's score must follow from the shard scores. No signature is checked here: the
//          records behind `record_url` carry them (`nexus-bench verify`). NIST SP 800-53 SI-7, SI-10.
// Dependencies: nexus-share `cid` (content ids), serde/serde_json.
// =============================================================================
//! Reader for the `nexus-bench-api-v1` developer answer.

use nexus_share::cid::{Cid, CODEC_RAW};
use serde::{Deserialize, Serialize};

/// The `format` word of the answer.
pub const FORMAT: &str = "nexus-bench-api-v1";
/// Most bytes of an answer that is read.
pub const MAX_BYTES: usize = 4 * 1024 * 1024;

/// One pinned weight file. The field order is the canonical order of the model manifest.
#[derive(Deserialize, Serialize)]
pub struct ModelFile {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Serialize)]
struct Manifest<'a> {
    repo: &'a str,
    revision: &'a str,
    files: &'a [ModelFile],
}

#[derive(Deserialize)]
struct ShardScore {
    value_micro: u64,
    n_items: u64,
    data_sha256: String,
    benchmark_version: String,
}

#[derive(Deserialize)]
struct ShardResult {
    benchmark: String,
    score: Option<ShardScore>,
}

#[derive(Deserialize)]
struct JobScore {
    value_micro: u64,
    n_items: u64,
    benchmark: String,
    benchmark_version: String,
    data_sha256: String,
}

#[derive(Deserialize)]
struct Shards {
    total: u64,
    finished: u64,
}

/// The fields that are checked. Fields may be added within v1, so others are ignored.
#[derive(Deserialize)]
struct Answer {
    format: String,
    repo: Option<String>,
    revision: Option<String>,
    files: Option<Vec<ModelFile>>,
    model_cid: String,
    suite: String,
    shards: Shards,
    results: Vec<ShardResult>,
    score: Option<JobScore>,
}

/// What a checked answer says.
#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Checked {
    pub model_cid: String,
    pub suite: String,
    /// False when the answer carries no file list, so the content id could not be computed again.
    pub model_checked: bool,
    pub shards_finished: u64,
    pub shards_total: u64,
    pub value_micro: Option<u64>,
}

/// The canonical manifest bytes, written as the gateway's Go encoder writes them.
fn manifest(repo: &str, revision: &str, files: &[ModelFile]) -> Result<Vec<u8>, &'static str> {
    // SECURITY: control characters have no place in a repo path, and leaving them out keeps both encoders equal.
    let odd = |s: &str| s.chars().any(char::is_control);
    if odd(repo) || odd(revision) || files.iter().any(|f| odd(&f.path) || odd(&f.sha256)) {
        return Err("bad_field");
    }
    let json = serde_json::to_string(&Manifest {
        repo,
        revision,
        files,
    })
    .map_err(|_| "bad_json")?;
    // Go's encoding/json also escapes these five characters. They can only be inside strings here.
    let go = json
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    Ok(go.into_bytes())
}

/// The job score must be the mean over all items of all shards. A shard states its mean in whole millionths, so the
/// two may differ by the rounding, at most one millionth.
fn check_score(a: &Answer, job: &JobScore) -> Result<(), &'static str> {
    if job.benchmark != a.suite || a.shards.finished != a.shards.total || a.results.is_empty() {
        return Err("score_mismatch");
    }
    let (mut sum, mut items) = (0u128, 0u128);
    for r in &a.results {
        let s = r.score.as_ref().ok_or("score_mismatch")?;
        if s.data_sha256 != job.data_sha256 || s.benchmark_version != job.benchmark_version {
            return Err("score_mismatch");
        }
        sum += u128::from(s.value_micro) * u128::from(s.n_items);
        items += u128::from(s.n_items);
    }
    if items == 0
        || items != u128::from(job.n_items)
        || (u128::from(job.value_micro) * items).abs_diff(sum) > items
    {
        return Err("score_mismatch");
    }
    Ok(())
}

/// Checks one saved answer.
///
/// # Errors
/// `too_large`, `bad_json`, `wrong_format`, `bad_field`, `model_mismatch` (the content id does not follow from the
/// repo, commit and files), `shard_mismatch` or `score_mismatch`.
pub fn check(bytes: &[u8]) -> Result<Checked, &'static str> {
    if bytes.len() > MAX_BYTES {
        return Err("too_large");
    }
    // serde would also read a struct from a bare list; the answer is an object.
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err("bad_json");
    }
    let a: Answer = serde_json::from_slice(bytes).map_err(|_| "bad_json")?;
    if a.format != FORMAT {
        return Err("wrong_format");
    }
    let model_checked = match (&a.repo, &a.revision, &a.files) {
        (Some(repo), Some(revision), Some(files)) => {
            if Cid::of(CODEC_RAW, &manifest(repo, revision, files)?).to_string() != a.model_cid {
                return Err("model_mismatch");
            }
            true
        }
        _ => false,
    };
    let finished = u64::try_from(a.results.len()).map_err(|_| "shard_mismatch")?;
    if finished != a.shards.finished
        || finished > a.shards.total
        || a.results.iter().any(|r| r.benchmark != a.suite)
    {
        return Err("shard_mismatch");
    }
    if let Some(job) = &a.score {
        check_score(&a, job)?;
    }
    Ok(Checked {
        value_micro: a.score.as_ref().map(|s| s.value_micro),
        model_cid: a.model_cid,
        suite: a.suite,
        model_checked,
        shards_finished: a.shards.finished,
        shards_total: a.shards.total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // The example of nexus-p2p-network `docs/files/nexus-bench-api-v1.md`: its manifest and content id are checked
    // by the Go gateway there, so this pins both encoders to the same bytes.
    const CID: &str = "bafkreif5brd76kx2p5zbqb7gsxz2ljlcl23vzcmwgudjipnvqbopp46cyy";
    const SHA: &str = "5af571cbf074e6d21a03528d2330792e532ca608f24ac70a143f6b369968ab8c";

    fn answer(cid: &str, job_value: u64) -> String {
        let shard = |v: u64, n: u64| {
            format!(
                r#"{{"benchmark":"gsm8k","shard":0,"score":{{"value_micro":{v},"n_items":{n},"benchmark_version":"1","data_sha256":"d"}}}}"#
            )
        };
        format!(
            r#"{{"format":"{FORMAT}","repo":"HuggingFaceTB/SmolLM2-135M-Instruct","revision":"12fd25f77366fa6b3b4b768ec3050bf629380bac","files":[{{"path":"model.safetensors","sha256":"{SHA}","size":269060552}}],"model_cid":"{cid}","suite":"gsm8k","shards":{{"total":2,"finished":2}},"results":[{},{}],"score":{{"value_micro":{job_value},"n_items":8,"benchmark":"gsm8k","benchmark_version":"1","data_sha256":"d"}},"new_field":1}}"#,
            shard(500_000, 4),
            shard(250_000, 4)
        )
    }

    #[test]
    fn a_gateway_answer_is_checked() {
        let got = check(answer(CID, 375_000).as_bytes()).unwrap();
        assert_eq!(
            (got.model_checked, got.value_micro, got.shards_finished),
            (true, Some(375_000), 2)
        );
    }

    #[test]
    fn a_wrong_answer_is_refused() {
        let other = Cid::of(CODEC_RAW, b"x").to_string();
        let err = |s: String| check(s.as_bytes()).unwrap_err();
        assert_eq!(err(answer(&other, 375_000)), "model_mismatch");
        assert_eq!(err(answer(CID, 375_002)), "score_mismatch");
        assert_eq!(
            err(answer(CID, 375_000).replace(SHA, "00")),
            "model_mismatch"
        );
        assert_eq!(
            err(answer(CID, 375_000).replace("\"finished\":2", "\"finished\":1")),
            "shard_mismatch"
        );
        assert_eq!(
            err(answer(CID, 375_000).replace("api-v1", "api-v2")),
            "wrong_format"
        );
        let twice = answer(CID, 375_000).replace("\"suite\":", "\"suite\":\"x\",\"suite\":");
        assert_eq!(err(twice), "bad_json");
        assert_eq!(err("[]".into()), "bad_json");
        assert_eq!(err(" ".repeat(MAX_BYTES + 1)), "too_large");
    }

    #[test]
    fn go_escapes_are_written_the_same_way() {
        let f = [ModelFile {
            path: "a<b>&c.gguf".into(),
            sha256: "0".into(),
            size: 1,
        }];
        let text = String::from_utf8(manifest("o/n", "r", &f).unwrap()).unwrap();
        assert!(
            text.contains(r#""path":"a\u003cb\u003e\u0026c.gguf""#),
            "{text}"
        );
        assert!(manifest("o/n\n", "r", &f).is_err());
    }
}
