// =============================================================================
// @security NIST SP 800-53 AU-10 / SI-7 / CP-10 / SC-13, CWE-20 / CWE-22 / CWE-89 / CWE-345 / CWE-400
// File: crates/nexus-runtime/tests/fourth_mode_live_connect.rs
// Scope: fourth mode base rows that were only reachable from tests and are now reachable from the running
//        runtime (2026-12-26): Domain II CAP-041/045/051/052/062/068/074 (sweeps), Domain IV CAP-126/127/140
//        (growth consolidate options), Domain V CAP-195/197/198 (convert provenance, tokenizer scan, PII scrub).
// Purpose: every check goes through the real router served on 127.0.0.1:0 with a management token, over HTTP.
//        No engine function is called directly, so a pass means a person can reach the feature the same way.
// Trust boundaries: every request body is attacker-shaped input. The tests check the management token is
//        required (CWE-306), ids and names are confined (CWE-22), bad values are refused (CWE-20) and that a
//        tampered file or statement does not verify (CWE-345).
// Dependencies: nexus_runtime, nexus_ollama (synthetic GGUF), tokio, serde_json, nexus_tls (HTTP client).
// Not in TEST_FILES on purpose: this file adds no tick; ticks wait for the owner's counting decision.
// =============================================================================

use nexus_ollama::build_synthetic_transformer_gguf;
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::sync::Arc;

const TOKEN: &str = "fm-live-connect-token";

struct Live {
    base: String,
    c: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
}

impl Drop for Live {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// Serves the real router over `dir`/models (created when missing) with a management token.
async fn serve(dir: &std::path::Path) -> Live {
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    let mut st = RuntimeAppState::new(&models, Some(512));
    st.management_token = Some(TOKEN.into());
    let app = build_router(Arc::new(st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Live {
        base: format!("http://{addr}"),
        c: nexus_tls::http_client(),
        server,
    }
}

fn scratch(label: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "fm_live_{label}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

impl Live {
    async fn post_tok(&self, path: &str, body: Value, token: bool) -> (u16, Value) {
        let mut r = self.c.post(format!("{}{path}", self.base)).json(&body);
        if token {
            r = r.bearer_auth(TOKEN);
        }
        let r = r.send().await.unwrap();
        let st = r.status().as_u16();
        let t = r.text().await.unwrap();
        (st, serde_json::from_str(&t).unwrap_or(Value::Null))
    }
    async fn post(&self, path: &str, body: Value) -> (u16, Value) {
        self.post_tok(path, body, true).await
    }
    async fn get(&self, path: &str, token: bool) -> (u16, Value) {
        let mut r = self.c.get(format!("{}{path}", self.base));
        if token {
            r = r.bearer_auth(TOKEN);
        }
        let r = r.send().await.unwrap();
        let st = r.status().as_u16();
        (st, r.json().await.unwrap_or(Value::Null))
    }
}

fn cfg(total: f64, slice: f64, m: usize) -> Value {
    json!({"total_model_b": total, "core_trunk_b": 0.1, "slice_size_b": slice, "concurrency_m": m, "quorum_mode": "single_slice"})
}

fn finding(slice: usize, sym: &str, cwe: &str) -> Value {
    json!({"slice_id": slice, "target_symbol": sym, "cwe_or_category": cwe, "summary": "s", "epistemic_confidence": 0.8, "proof_artifact_id": "p"})
}

async fn start_sweep(l: &Live, id: &str) {
    let (s, v) = l
        .post(
            "/v1/nexus/sweeps/start",
            json!({"sweep_id": id, "workspace_id": "ws", "config": cfg(20.0, 1.0, 2), "policy": "incremental_turns"}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
}

/// CAP-041 CAP-045 CAP-051 CAP-052 CAP-068: a step writes the ledger, the SQLite cursor and the atomic checkpoint; `findings` reads the ledger
/// back with its Merkle root; consolidation reports a contradiction without deleting a row; `drift` compares two
/// sweeps; a second runtime started on the same folder restores the sweep from the cursor.
#[tokio::test]
async fn sweeps_ledger_cursor_consolidate_drift_restore_through_the_routes() {
    let dir = scratch("sweeps");
    let l = serve(&dir).await;
    start_sweep(&l, "aud-a").await;

    // CAP-051: findings recorded by steps; CAP-041/045: cursor + checkpoint file written by the same step.
    let (s, v) = l
        .post(
            "/v1/nexus/sweeps/step",
            json!({"sweep_id": "aud-a", "steps": 1, "finding": finding(1, "parse", "CWE-79")}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["live"]["findings_recorded"], 1, "{v}");
    assert_eq!(v["live"]["cursor_saved"], true);
    assert_eq!(v["live"]["checkpoint_file"], "aud-a.nxckpt");
    assert!(dir.join("models/.sweeps/aud-a.nxckpt").is_file());
    assert!(dir.join("models/.sweeps/sweeps.sqlite").is_file());
    // The same symbol reported again, this time as cleared: a contradiction for CAP-052.
    let (s, v) = l
        .post(
            "/v1/nexus/sweeps/step",
            json!({"sweep_id": "aud-a", "steps": 1, "vulnerable": false, "finding": finding(2, "parse", "CWE-79")}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let (s, v) = l
        .post(
            "/v1/nexus/sweeps/aud-a/findings",
            json!({"consolidate": true}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["count"], 2, "{v}");
    assert_eq!(v["merkle_root"].as_str().unwrap().len(), 64);
    assert_eq!(
        v["consolidated"]["contradictions"],
        json!([["parse", "CWE-79"]]),
        "{v}"
    );
    // Nothing was merged away in the ledger itself.
    let (_, one) = l
        .post("/v1/nexus/sweeps/aud-a/findings", json!({"slice": 2}))
        .await;
    assert_eq!(one["count"], 1);

    // A finding outside 0..=1 is refused before the sweep moves.
    let (s, before) = l.post("/v1/nexus/sweeps/aud-a/findings", json!({})).await;
    assert_eq!(s, 200);
    let mut worse = finding(3, "x", "CWE-1");
    worse["epistemic_confidence"] = json!(7.0);
    let (s, _) = l
        .post(
            "/v1/nexus/sweeps/step",
            json!({"sweep_id": "aud-a", "finding": worse}),
        )
        .await;
    assert_eq!(s, 400);
    let (_, after) = l.post("/v1/nexus/sweeps/aud-a/findings", json!({})).await;
    assert_eq!(before["count"], after["count"]);

    // CAP-068: a second sweep with one old finding resolved and one new issue.
    start_sweep(&l, "aud-b").await;
    let (s, _) = l
        .post(
            "/v1/nexus/sweeps/step",
            json!({"sweep_id": "aud-b", "finding": finding(1, "alloc", "CWE-787")}),
        )
        .await;
    assert_eq!(s, 200);
    let (s, d) = l
        .post("/v1/nexus/sweeps/aud-b/drift", json!({"previous": "aud-a"}))
        .await;
    assert_eq!(s, 200, "{d}");
    assert_eq!(
        d["drift"]["new_issues"],
        json!([["alloc", "CWE-787"]]),
        "{d}"
    );
    assert_eq!(d["drift"]["resolved"], json!([["parse", "CWE-79"]]), "{d}");
    // Ids that are not file-name safe never reach the disk.
    let (s, _) = l
        .post("/v1/nexus/sweeps/aud-b/drift", json!({"previous": "../x"}))
        .await;
    assert_eq!(s, 400);

    // CAP-041: a new runtime on the same folder has no sweeps in memory; restore brings aud-a back.
    let (_, cert_a) = l.get("/v1/nexus/sweeps/aud-a/certificate", true).await;
    let cov_a = cert_a["coverage_ratio"].clone();
    let l2 = serve(&dir).await;
    let (s, _) = l2
        .post(
            "/v1/nexus/sweeps/aud-a/restore",
            json!({"config": cfg(99.0, 1.0, 2)}),
        )
        .await;
    assert_eq!(s, 400, "a cursor for another model size is refused");
    let (s, r) = l2
        .post(
            "/v1/nexus/sweeps/aud-a/restore",
            json!({"config": cfg(20.0, 1.0, 2)}),
        )
        .await;
    assert_eq!(s, 200, "{r}");
    assert_eq!(r["restored"], true);
    assert_eq!(
        r["coverage_ratio"], cov_a,
        "restored coverage equals the live one"
    );
    let (s, _) = l2
        .post(
            "/v1/nexus/sweeps/never-saved/restore",
            json!({"config": cfg(20.0, 1.0, 2)}),
        )
        .await;
    assert_eq!(s, 404);

    // The management token is needed for every new action.
    for p in ["findings", "drift", "restore"] {
        let (s, _) = l
            .post_tok(&format!("/v1/nexus/sweeps/aud-a/{p}"), json!({}), false)
            .await;
        assert_eq!(s, 401, "{p}");
    }
    drop(l2);
    drop(l);
    let _ = std::fs::remove_dir_all(dir);
}

/// CAP-062: a sweep that sees nothing new for `stop_when_saturated` steps stops itself; the next step
/// is refused until `/resume`.
#[tokio::test]
async fn sweeps_saturation_stops_the_sweep_until_resumed() {
    let dir = scratch("saturation");
    let l = serve(&dir).await;
    start_sweep(&l, "sat").await;
    let step = |f: Option<Value>| {
        let mut b = json!({"sweep_id": "sat", "stop_when_saturated": 2});
        if let Some(f) = f {
            b["finding"] = f;
        }
        b
    };
    let (_, a) = l
        .post("/v1/nexus/sweeps/step", step(Some(finding(1, "a", "c"))))
        .await;
    assert_eq!(a["stopped_saturated"], false, "{a}");
    let (_, b) = l.post("/v1/nexus/sweeps/step", step(None)).await;
    assert_eq!(b["stopped_saturated"], false, "{b}");
    let (_, c) = l.post("/v1/nexus/sweeps/step", step(None)).await;
    assert_eq!(c["stopped_saturated"], true, "{c}");
    let (s, e) = l.post("/v1/nexus/sweeps/step", step(None)).await;
    assert_eq!(s, 400, "{e}");
    let (s, _) = l.post("/v1/nexus/sweeps/sat/resume", json!({})).await;
    assert_eq!(s, 200);
    let (s, _) = l
        .post("/v1/nexus/sweeps/step", json!({"sweep_id": "sat"}))
        .await;
    assert_eq!(
        s, 200,
        "without the option the sweep is not stopped by saturation"
    );
    let (s, _) = l
        .post(
            "/v1/nexus/sweeps/step",
            json!({"sweep_id": "sat", "stop_when_saturated": 0}),
        )
        .await;
    assert_eq!(s, 400);
    drop(l);
    let _ = std::fs::remove_dir_all(dir);
}

/// CAP-074: presets are saved to the models folder, listed back, and a bad name or plan is refused.
#[tokio::test]
async fn sweep_presets_save_list_and_refuse_bad_input() {
    let dir = scratch("presets");
    let l = serve(&dir).await;
    let (s, _) = l.get("/v1/nexus/sweeps/presets", false).await;
    assert_eq!(s, 401);
    let (s, v) = l.get("/v1/nexus/sweeps/presets", true).await;
    assert_eq!(
        (s, v["presets"].as_object().map(|o| o.len())),
        (200, Some(0)),
        "{v}"
    );
    let (s, v) = l
        .post(
            "/v1/nexus/sweeps/presets",
            json!({"name": "laptop 4x1B", "config": cfg(70.0, 1.0, 4)}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    let (_, v) = l.get("/v1/nexus/sweeps/presets", true).await;
    assert_eq!(v["presets"]["laptop 4x1B"]["concurrency_m"], 4, "{v}");
    let (s, _) = l
        .post(
            "/v1/nexus/sweeps/presets",
            json!({"name": "../x", "config": cfg(7.0, 1.0, 1)}),
        )
        .await;
    assert_eq!(s, 400);
    let (s, _) = l
        .post(
            "/v1/nexus/sweeps/presets",
            json!({"name": "zero", "config": cfg(7.0, 1.0, 0)}),
        )
        .await;
    assert_eq!(s, 400);
    drop(l);
    let _ = std::fs::remove_dir_all(dir);
}

const SOL: &str = "add an explicit lifetime parameter to parse_header and return a borrowed slice";

async fn append_row(
    l: &Live,
    i: usize,
    licence: &str,
    negative: Option<&str>,
    solution: &str,
) -> String {
    let row = json!({"row": {
        "row_id": "", "domain_tags": ["rust"], "problem_ast_hash": format!("ast-{i}"),
        "failed_attempt_dpo_negative": negative, "verified_solution_dpo_positive": solution,
        "verifier_proof_hash": format!("proof-{i}"), "origin_trust": "VERIFIED_SANDBOX_TEST", "surprise_score": 0.5,
        "spdx_license": licence, "merkle_lineage_hash": "lin", "origin_peer_pubkey": "peer"
    }, "verifier_passed": true});
    let (s, v) = l.post("/v1/nexus/datasets/append", row).await;
    assert_eq!(s, 200, "{v}");
    v["row_id"].as_str().unwrap().to_string()
}

/// CAP-126 CAP-127 CAP-140 CAP-198: through `POST /v1/nexus/growth/consolidate`: a row with a
/// licence that is not accepted stays out, an exact duplicate is dropped, a phone number and an e-mail address
/// are scrubbed before training, and the DPO pairs of rows with a failed attempt come back.
#[tokio::test]
async fn growth_consolidate_options_licence_curriculum_scrub_pairs() {
    let dir = scratch("consolidate");
    let l = serve(&dir).await;
    let mut inputs = serde_json::Map::new();
    let mut ids = Vec::new();
    for i in 0..6usize {
        let lic = if i == 5 { "GPL-3.0-only" } else { "MIT" };
        let neg = (i == 1).then_some("return &self.buf");
        let id = append_row(&l, i, lic, neg, SOL).await;
        let text = match i {
            2 => "rust borrow checker lifetime error in parse_header, mail me at dev@example.com or call 415-555-0134".to_string(),
            3 => "rust borrow checker lifetime error in parse_header case 0".to_string(),
            // Row 4 is an exact duplicate of row 3 apart from case.
            4 => "RUST borrow checker lifetime error in parse_header case 0".to_string(),
            n => format!("rust borrow checker lifetime error in parse_header variant number {n} {}", "x".repeat(n)),
        };
        inputs.insert(id.clone(), json!(text));
        ids.push(id);
    }
    let body = json!({
        "inputs": inputs, "layer": 20, "epochs": 50, "lr": 0.5, "mitosis_loss": 1e9,
        "canary": [{"prompt": "rust borrow checker lifetime parse_header", "expect": SOL}],
        "baseline_pass_rate": 0.0, "tolerance": 1.0,
        "accepted_licences": ["MIT", "Apache-2.0"], "curriculum_near_dup": 0.95,
        "scrub_pii": true, "contrastive_pairs": true
    });
    let (s, r) = l.post("/v1/nexus/growth/consolidate", body.clone()).await;
    assert_eq!(s, 200, "{r}");
    let c = &r["connected_rows"];
    assert_eq!(c["licence_excluded"], json!([ids[5]]), "{r}");
    assert_eq!(c["duplicates_dropped"], 1, "{r}");
    assert_eq!(c["scrubbed_rows"], 1, "{r}");
    let pairs = c["contrastive_pairs"].as_array().unwrap();
    assert_eq!(pairs.len(), 1, "{r}");
    assert_eq!(pairs[0]["rejected"], "return &self.buf");
    assert_eq!(pairs[0]["chosen"], SOL);
    // Options are off unless asked for: nothing excluded, nothing dropped.
    let mut plain = body.clone();
    for k in [
        "accepted_licences",
        "curriculum_near_dup",
        "scrub_pii",
        "contrastive_pairs",
    ] {
        plain.as_object_mut().unwrap().remove(k);
    }
    let (s, r) = l.post("/v1/nexus/growth/consolidate", plain).await;
    assert_eq!(s, 200, "{r}");
    assert_eq!(r["connected_rows"]["licence_excluded"], json!([]));
    assert_eq!(r["connected_rows"]["duplicates_dropped"], 0);
    assert!(r["connected_rows"]["contrastive_pairs"].is_null());
    // A threshold outside 0.5..=1.0 is refused.
    let mut bad = body;
    bad["curriculum_near_dup"] = json!(0.1);
    let (s, _) = l.post("/v1/nexus/growth/consolidate", bad).await;
    assert_eq!(s, 400);
    drop(l);
    let _ = std::fs::remove_dir_all(dir);
}

/// Reads a `convert/stream` SSE body and returns the data of the last event.
async fn last_event(l: &Live, body: Value) -> Value {
    let r =
        l.c.post(format!("{}/v1/nexus/convert/stream", l.base))
            .bearer_auth(TOKEN)
            .json(&body)
            .send()
            .await
            .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let text = r.text().await.unwrap();
    let data = text
        .lines()
        .rev()
        .find_map(|ln| {
            ln.strip_prefix("data: ")
                .or_else(|| ln.strip_prefix("data:"))
        })
        .expect("an event");
    serde_json::from_str(data.trim()).unwrap()
}

/// CAP-195 CAP-197: a conversion ends with a signed statement, `verify-provenance` accepts it for the
/// output file and refuses it after one byte of the file changed or for a forged signature; `tokenizer-scan`
/// finds a token that hides a bidirectional control character in a GGUF vocabulary.
#[tokio::test]
async fn convert_provenance_and_tokenizer_scan_through_the_routes() {
    let dir = scratch("convert");
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    let gguf = models.join("tiny.gguf");
    build_synthetic_transformer_gguf(&gguf).unwrap();
    let l = serve(&dir).await;

    let done = last_event(
        &l,
        json!({"source": "tiny.gguf", "out": "tiny.nxm", "policy": "q8_0"}),
    )
    .await;
    assert_eq!(done["phase"], "done", "{done}");
    let chain = json!([done["provenance"].clone()]);
    assert_eq!(
        done["provenance"]["output_sha256"],
        done["scorecard"]["file_sha256"]
    );
    let (s, v) = l
        .post(
            "/v1/nexus/convert/verify-provenance",
            json!({"out": "tiny.nxm", "chain": chain}),
        )
        .await;
    assert_eq!((s, &v["verified"]), (200, &json!(true)), "{v}");
    // No token, no check.
    let (s, _) = l
        .post_tok(
            "/v1/nexus/convert/verify-provenance",
            json!({"out": "tiny.nxm", "chain": chain}),
            false,
        )
        .await;
    assert_eq!(s, 401);
    // A forged signature, an other-signer statement and a name outside the folder are refused.
    let mut forged = chain.clone();
    forged[0]["signature_hex"] = json!("00".repeat(64));
    let (s, v) = l
        .post(
            "/v1/nexus/convert/verify-provenance",
            json!({"out": "tiny.nxm", "chain": forged}),
        )
        .await;
    assert_eq!((s, &v["verified"]), (422, &json!(false)), "{v}");
    let (s, _) = l
        .post(
            "/v1/nexus/convert/verify-provenance",
            json!({"out": "../tiny.nxm", "chain": chain}),
        )
        .await;
    assert_eq!(s, 400);
    // One flipped byte in the output: the statement no longer matches.
    let nxm = models.join("tiny.nxm");
    let mut bytes = std::fs::read(&nxm).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 1;
    std::fs::write(&nxm, &bytes).unwrap();
    let (s, v) = l
        .post(
            "/v1/nexus/convert/verify-provenance",
            json!({"out": "tiny.nxm", "chain": chain}),
        )
        .await;
    assert_eq!((s, &v["verified"]), (422, &json!(false)), "{v}");

    // CAP-197: the synthetic vocabulary is clean; a copy with a right-to-left override in one token is flagged.
    let (s, clean) = l
        .post(
            "/v1/nexus/convert/tokenizer-scan",
            json!({"source": "tiny.gguf"}),
        )
        .await;
    assert_eq!(s, 200, "{clean}");
    assert_eq!(clean["flagged_count"], 0, "{clean}");
    assert!(clean["checks_not_run"].as_array().unwrap().len() == 2);
    let raw = std::fs::read(&gguf).unwrap();
    let marker = b"\xE2\x80\xAE"; // U+202E, a right-to-left override
    let evil = replace_first_token(&raw, marker);
    std::fs::write(models.join("evil.gguf"), evil).unwrap();
    let (s, v) = l
        .post(
            "/v1/nexus/convert/tokenizer-scan",
            json!({"source": "evil.gguf"}),
        )
        .await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(v["flagged_count"], 1, "{v}");
    assert_eq!(v["flagged"][0]["reasons"], json!(["ControlOrInvisible"]));
    // Names are confined; a non-GGUF name is refused.
    let (s, _) = l
        .post(
            "/v1/nexus/convert/tokenizer-scan",
            json!({"source": "../tiny.gguf"}),
        )
        .await;
    assert_eq!(s, 400);
    let (s, _) = l
        .post(
            "/v1/nexus/convert/tokenizer-scan",
            json!({"source": "tiny.nxm"}),
        )
        .await;
    assert_eq!(s, 400);
    drop(l);
    let _ = std::fs::remove_dir_all(dir);
}

/// Overwrites the first bytes of the first token string of the vocabulary array with `marker` (same length, so
/// every offset in the file stays valid). The vocabulary is found by its GGUF key name.
fn replace_first_token(gguf: &[u8], marker: &[u8]) -> Vec<u8> {
    let key = b"tokenizer.ggml.tokens";
    let at = gguf
        .windows(key.len())
        .position(|w| w == key)
        .expect("vocabulary key");
    // key, then u32 value type (9 = array), u32 element type (8 = string), u64 count, then u64 length + bytes.
    let mut p = at + key.len() + 4 + 4 + 8;
    let len = u64::from_le_bytes(gguf[p..p + 8].try_into().unwrap()) as usize;
    p += 8;
    assert!(len >= marker.len(), "first token too short for the marker");
    let mut out = gguf.to_vec();
    out[p..p + marker.len()].copy_from_slice(marker);
    out
}
