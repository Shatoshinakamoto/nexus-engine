// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_xiv_engine_layer.rs
// Purpose: contract tests for the Domain XIV ENGINE quality columns of the deep API grid (CAP-14861..CAP-16860):
//   column 6 NEXUS-Wire shared-memory transport, 8 savepoint + cognitive_revert, 14 micro-cell attribution footer,
//   16 proprioception backpressure, 17 deterministic seed + fixed-point lock, 19 canary pre-commit gate. One test per
//   column loops over every runtime grid endpoint and proves the column on that endpoint's real route; the ids on each
//   test's doc line are id = 14861 + endpoint_idx * 25 + (column - 1) for exactly the endpoints the loop checks.
//   Kept in its own file (not fourth_mode_xiv_layer.rs) so threads editing the shared layer tests do not collide.
// Inputs/outputs: in-process routers on 127.0.0.1:0 with a management token; temp folders; no network beyond loopback.
// Trust boundaries: management token (CWE-306); caller headers (CWE-20); operator settings set by the test.
// Security controls verified: CWE-22/59/345 (wire artifacts), NIST SC-5/SC-6 (backpressure), SI-7 (savepoint restore,
//   canary gate), AU-10 (journal), CWE-113 (attribution header allow-list).
// Dependencies: reqwest, sha2, hex, tokio, nexus-ollama (synthetic model) — all existing dev/runtime deps.
// =============================================================================
use sha2::{Digest, Sha256};
use std::sync::Arc;

const TOKEN: &str = "fmv-xiv-engine-token";
/// (grid endpoint index, method, path with `{id}` placeholders) for every runtime grid endpoint (same list as the layer tests).
const ENDPOINTS: &[(usize, &str, &str)] = &[
    (0, "POST", "/v1/nexus/slices/configure"),
    (1, "GET", "/v1/nexus/slices/telemetry"),
    (2, "POST", "/v1/nexus/slices/resize-inflight"),
    (3, "POST", "/v1/nexus/slices/pin"),
    (4, "POST", "/v1/nexus/models/carve"),
    (5, "POST", "/v1/nexus/models/merge-delta"),
    (6, "GET", "/v1/nexus/models/manifest"),
    (7, "POST", "/v1/nexus/models/verify-merkle"),
    (8, "POST", "/v1/nexus/sweeps/start"),
    (9, "POST", "/v1/nexus/sweeps/{id}/pause"),
    (10, "POST", "/v1/nexus/sweeps/{id}/resume"),
    (11, "GET", "/v1/nexus/sweeps/{id}/heatmap"),
    (12, "POST", "/v1/nexus/sweeps/{id}/export-checkpoint"),
    (13, "POST", "/v1/nexus/sweeps/{id}/import-checkpoint"),
    (14, "POST", "/v1/nexus/sweeps/{id}/steer"),
    (15, "GET", "/v1/nexus/sweeps/{id}/certificate"),
    (16, "POST", "/v1/nexus/state/fork"),
    (17, "POST", "/v1/nexus/state/revert"),
    (18, "POST", "/v1/nexus/state/checkout"),
    (19, "POST", "/v1/nexus/state/diff"),
    (20, "POST", "/v1/nexus/state/merge"),
    (21, "GET", "/v1/nexus/state/commits"),
    (22, "POST", "/v1/nexus/state/registers"),
    (23, "POST", "/v1/nexus/state/suspend-idle"),
    (24, "GET", "/v1/nexus/datasets/ledger"),
    (25, "POST", "/v1/nexus/datasets/append"),
    (26, "POST", "/v1/nexus/datasets/export-eval"),
    (27, "POST", "/v1/nexus/datasets/compact"),
    (28, "POST", "/v1/nexus/growth/consolidate"),
    (29, "POST", "/v1/nexus/growth/mitosis"),
    (30, "POST", "/v1/nexus/growth/apoptosis"),
    (31, "POST", "/v1/nexus/growth/unlearn"),
    (32, "GET", "/v1/nexus/growth/stacktrace/{id}"),
    (33, "POST", "/v1/nexus/growth/bisect"),
    (34, "POST", "/v1/nexus/growth/compile-rules"),
    (35, "GET", "/v1/nexus/growth/certificate"),
    (36, "POST", "/v1/nexus/convert/stream"),
    (37, "GET", "/v1/nexus/convert/{job_id}/scorecard"),
    (38, "POST", "/v1/nexus/convert/export-legacy"),
    (39, "POST", "/v1/nexus/convert/linearize-ssm"),
    (40, "POST", "/v1/nexus/harvest/teacher"),
    (41, "POST", "/v1/nexus/harvest/multi-teacher"),
    (42, "POST", "/v1/nexus/chimera/graft"),
    (43, "POST", "/v1/nexus/chimera/align-vocab"),
    (44, "GET", "/v1/nexus/mesh/config"),
    (45, "POST", "/v1/nexus/mesh/peers"),
    (46, "POST", "/v1/nexus/mesh/sync"),
    (47, "POST", "/v1/nexus/mesh/consult"),
    (48, "POST", "/v1/nexus/mesh/tombstone"),
    (49, "GET", "/v1/nexus/mesh/audit"),
    (50, "POST", "/v1/nexus/skills/export"),
    (51, "POST", "/v1/nexus/skills/import"),
    (52, "POST", "/v1/nexus/skills/compose"),
    (65, "POST", "/v1/nexus/contracts/trap"),
    (66, "POST", "/v1/nexus/contracts/grammar"),
    (67, "POST", "/v1/nexus/verify/proof"),
    (68, "POST", "/v1/nexus/latent/exchange"),
    (69, "POST", "/v1/nexus/pipe/execute"),
    (70, "POST", "/v1/nexus/stream/state-patch"),
    (71, "POST", "/v1/nexus/workspaces/create"),
    (72, "POST", "/v1/nexus/daemon/subscribe"),
    (73, "GET", "/v1/nexus/epistemic/calibration"),
    (74, "POST", "/v1/nexus/debug/breakpoint"),
    (75, "POST", "/v1/nexus/eval/canary"),
    (76, "POST", "/v1/nexus/tuner/profile"),
    (77, "POST", "/v1/nexus/repro/pack"),
    (78, "GET", "/v1/nexus/atlas/map"),
    (79, "POST", "/v1/nexus/engrams/mount"),
];
/// Endpoints whose success answer is a stream (SSE or NDJSON): the whole-answer columns have their own tests below.
const STREAMING: &[usize] = &[11, 36, 70];

const XIV_SOL_A: &str =
    "add an explicit lifetime parameter to parse_header and return a borrowed slice";
const XIV_SOL_B: &str = "pip install pyyaml inside the project venv then rerun the import";

struct Srv {
    base: String,
    dir: std::path::PathBuf,
    layer: Arc<nexus_runtime::xiv_layer::LayerState>,
    state: Arc<nexus_runtime::server::RuntimeAppState>,
}

async fn server(
    tag: &str,
    model: bool,
    setup: impl FnOnce(&nexus_runtime::xiv_layer::LayerState, &std::path::Path),
) -> Srv {
    use nexus_runtime::server::{build_router, RuntimeAppState};
    let dir =
        std::env::temp_dir().join(format!("nexus_fmv_xivengine_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    if model {
        use nexus_ollama::{
            build_synthetic_transformer_gguf, compile_gguf, CompileOptions, QuantPolicy,
        };
        let gguf = dir.join("m.gguf");
        build_synthetic_transformer_gguf(&gguf).unwrap();
        compile_gguf(
            &gguf,
            &dir.join("m.nexus"),
            &CompileOptions {
                policy: QuantPolicy::Q8_0,
                group_size: 32,
                verify_digest: false,
            },
        )
        .unwrap();
        std::fs::remove_file(&gguf).unwrap();
    }
    let mut st = RuntimeAppState::with_persistence(&dir, Some(512), Some(dir.join("state.json")));
    st.management_token = Some(TOKEN.into());
    let layer = Arc::clone(&st.xiv_layer);
    setup(&layer, &dir);
    let st = Arc::new(st);
    let app = build_router(Arc::clone(&st));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Srv {
        base,
        dir,
        layer,
        state: st,
    }
}

struct Reply {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Vec<u8>,
}

fn url(base: &str, path: &str) -> String {
    format!(
        "{base}{}",
        path.replace("{id}", "probe1").replace("{job_id}", "probe1")
    )
}

async fn call(base: &str, method: &str, path: &str, body: &[u8], extra: &[(&str, &str)]) -> Reply {
    let c = nexus_tls::http_client();
    let u = url(base, path);
    let mut r = if method == "POST" {
        c.post(u)
            .header("content-type", "application/json")
            .body(body.to_vec())
    } else {
        c.get(u)
    };
    r = r.bearer_auth(TOKEN);
    for (k, v) in extra {
        r = r.header(*k, *v);
    }
    let r = r.send().await.unwrap();
    let status = r.status().as_u16();
    let headers = r.headers().clone();
    let body = r.bytes().await.unwrap().to_vec();
    Reply {
        status,
        headers,
        body,
    }
}

async fn post_json(
    base: &str,
    path: &str,
    v: serde_json::Value,
    extra: &[(&str, &str)],
) -> (Reply, serde_json::Value) {
    let r = call(base, "POST", path, v.to_string().as_bytes(), extra).await;
    let j = serde_json::from_slice(&r.body).unwrap_or(serde_json::Value::Null);
    (r, j)
}

fn h<'a>(r: &'a Reply, k: &str) -> Option<&'a str> {
    r.headers.get(k).and_then(|v| v.to_str().ok())
}

fn body_for(method: &str) -> Vec<u8> {
    if method == "POST" {
        b"{}".to_vec()
    } else {
        Vec::new()
    }
}

async fn runs(base: &str) -> u64 {
    let r = call(base, "GET", "/v1/nexus/layer/stats", b"", &[]).await;
    serde_json::from_slice::<serde_json::Value>(&r.body).unwrap()["handler_runs"]
        .as_u64()
        .unwrap()
}

fn art(bytes: &[u8]) -> String {
    format!("art_{}", &hex::encode(Sha256::digest(bytes))[..12])
}

/// Prints the generated doc-line ids for a column over `idxs` (used when the checked set changes).
#[allow(dead_code)]
fn ids(idxs: &[usize], q: usize) -> String {
    idxs.iter()
        .map(|i| format!("CAP-{}", 14861 + i * 25 + q - 1))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Appends 12 verified dataset rows (two families) and returns the consolidate inputs.
async fn growth_rows(base: &str) -> serde_json::Map<String, serde_json::Value> {
    use serde_json::json;
    let mut inputs = serde_json::Map::new();
    for i in 0..12 {
        let fam_a = i % 2 == 0;
        let (dom, sol, lin, peer) = if fam_a {
            ("rust", XIV_SOL_A, "linA", "peerA")
        } else {
            ("python", XIV_SOL_B, "linB", "peerB")
        };
        let row = json!({"row": {
            "row_id": "", "domain_tags": [dom], "problem_ast_hash": format!("ast-{i}"),
            "failed_attempt_dpo_negative": null, "verified_solution_dpo_positive": sol,
            "verifier_proof_hash": format!("proof-{i}"), "origin_trust": "VERIFIED_SANDBOX_TEST", "surprise_score": 0.5,
            "spdx_license": "MIT", "merkle_lineage_hash": lin, "origin_peer_pubkey": peer
        }, "verifier_passed": true});
        let (r, v) = post_json(base, "/v1/nexus/datasets/append", row, &[]).await;
        assert_eq!(r.status, 200, "{v}");
        let text = if fam_a {
            format!("rust error E0106 borrow checker missing lifetime specifier in parse_header case {i}")
        } else {
            format!(
                "python ModuleNotFoundError no module named yaml when importing config case {i}"
            )
        };
        inputs.insert(v["row_id"].as_str().unwrap().to_string(), json!(text));
    }
    inputs
}

fn consolidate_body(inputs: &serde_json::Map<String, serde_json::Value>) -> serde_json::Value {
    serde_json::json!({"inputs": inputs, "layer": 14, "epochs": 300, "lr": 0.5, "mitosis_loss": 1e-9,
        "canary": [
            {"prompt": "rust borrow checker says missing lifetime specifier in parse_header", "expect": XIV_SOL_A},
            {"prompt": "python import fails: no module named yaml", "expect": XIV_SOL_B}
        ], "baseline_pass_rate": 1.0, "tolerance": 0.0})
}

// -------------------------------------------------------------------------------------------------------------------
// Column 6: NEXUS-Wire
// -------------------------------------------------------------------------------------------------------------------

/// CAP-14866 CAP-14891 CAP-14916 CAP-14941 CAP-14966 CAP-14991 CAP-15016 CAP-15041 CAP-15066 CAP-15091 CAP-15116 CAP-15166 CAP-15191 CAP-15216 CAP-15241 CAP-15266 CAP-15291 CAP-15316 CAP-15341 CAP-15366 CAP-15391 CAP-15416 CAP-15441 CAP-15466 CAP-15491 CAP-15516 CAP-15541 CAP-15566 CAP-15591 CAP-15616 CAP-15641 CAP-15666 CAP-15691 CAP-15716 CAP-15741 CAP-15791 CAP-15816 CAP-15841 CAP-15866 CAP-15891 CAP-15916 CAP-15941 CAP-15966 CAP-15991 CAP-16016 CAP-16041 CAP-16066 CAP-16091 CAP-16116 CAP-16141 CAP-16166 CAP-16491 CAP-16516 CAP-16541 CAP-16566 CAP-16591 CAP-16641 CAP-16666 CAP-16691 CAP-16716 CAP-16741 CAP-16766 CAP-16791 CAP-16816 CAP-16841: Zero-copy NEXUS-Wire v1 shared-memory transport on every non-streaming runtime grid endpoint: with
/// `x-nexus-wire: shm` the answer bytes are written once to a content-addressed artifact `art_<12 hex>` (0600) in the
/// operator's shared-memory folder and the HTTP answer is only a `application/vnd.nexus.wire+json` descriptor with the
/// same status, the artifact name, length, SHA-256 and content type; a POST body passed by artifact name
/// (`x-nexus-wire-in`, empty HTTP body) reaches the handler exactly like the same bytes over the socket (same status,
/// request hash echoed); a tampered artifact (422), a missing one (404), a bad name (400), a body plus an artifact (400)
/// and a server without a wire folder (501) are refused.
#[tokio::test]
async fn xiv_engine_wire_every_endpoint() {
    let wire = std::env::temp_dir().join(format!("nexus_fmv_xivwire_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&wire);
    let w2 = wire.clone();
    let s = server("wire", false, move |l, _| {
        l.engine.set_wire_dir(&w2).unwrap()
    })
    .await;
    let base = &s.base;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&wire).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    // Request artifacts: a valid JSON body and a non-JSON body.
    let put = |b: &[u8]| {
        let n = art(b);
        std::fs::write(wire.join(&n), b).unwrap();
        n
    };
    let a_json = put(b"{}");
    let a_bad = put(b"not json at all");
    let mut bad = Vec::new();
    let mut checked = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        if STREAMING.contains(idx) {
            continue;
        }
        let plain = call(base, m, p, &body_for(m), &[]).await;
        let mut extra = vec![("x-nexus-wire", "shm")];
        if *m == "POST" {
            extra.push(("x-nexus-wire-in", a_json.as_str()));
        }
        let r = call(base, m, p, b"", &extra).await;
        let d: serde_json::Value = serde_json::from_slice(&r.body).unwrap_or_default();
        let name = d["art"].as_str().unwrap_or("").to_string();
        let file = std::fs::read(wire.join(&name)).unwrap_or_default();
        let mut ok = r.status == plain.status
            && h(&r, "content-type") == Some("application/vnd.nexus.wire+json")
            && h(&r, "x-nexus-wire") == Some(name.as_str())
            && d["wire"] == "nexus-wire-v1"
            && art(&file) == name
            && d["len"].as_u64() == Some(file.len() as u64)
            && d["sha256"].as_str() == Some(hex::encode(Sha256::digest(&file)).as_str())
            && d["status"].as_u64() == Some(plain.status as u64)
            && d["content_type"].as_str() == h(&plain, "content-type");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            ok &= std::fs::metadata(wire.join(&name))
                .map(|m| m.permissions().mode() & 0o777 == 0o600)
                .unwrap_or(false);
        }
        if *m == "POST" {
            ok &= d["request_sha256"].as_str() == Some(hex::encode(Sha256::digest(b"{}")).as_str());
            // Non-JSON bytes by artifact behave exactly like the same bytes over the socket.
            let pb = call(base, m, p, b"not json at all", &[]).await;
            let rb = call(base, m, p, b"", &[("x-nexus-wire-in", a_bad.as_str())]).await;
            ok &= pb.status == rb.status && pb.body == rb.body;
            // Refusals.
            std::fs::write(wire.join("art_000000000000"), b"{}").unwrap();
            ok &= call(base, m, p, b"", &[("x-nexus-wire-in", "art_000000000000")])
                .await
                .status
                == 422;
            ok &= call(base, m, p, b"", &[("x-nexus-wire-in", "art_111111111111")])
                .await
                .status
                == 404;
            ok &= call(base, m, p, b"", &[("x-nexus-wire-in", "art_../../etc/x")])
                .await
                .status
                == 400;
            ok &= call(base, m, p, b"{}", &[("x-nexus-wire-in", a_json.as_str())])
                .await
                .status
                == 400;
        }
        ok &= call(base, m, p, &body_for(m), &[("x-nexus-wire", "tcp")])
            .await
            .status
            == 400;
        if !ok {
            bad.push(format!(
                "{idx} {m} {p}: {} vs {} {:?}",
                r.status, plain.status, d
            ));
        }
        checked.push(*idx);
    }
    assert!(bad.is_empty(), "{bad:?}");
    let s2 = server("wire_off", false, |_, _| {}).await;
    assert_eq!(
        call(
            &s2.base,
            "GET",
            "/v1/nexus/state/commits",
            b"",
            &[("x-nexus-wire", "shm")]
        )
        .await
        .status,
        501
    );
    assert_eq!(checked.len(), ENDPOINTS.len() - STREAMING.len());
}

// -------------------------------------------------------------------------------------------------------------------
// Column 8: savepoint + cognitive_revert
// -------------------------------------------------------------------------------------------------------------------

/// CAP-14868 CAP-14893 CAP-14918 CAP-14943 CAP-14968 CAP-14993 CAP-15018 CAP-15043 CAP-15068 CAP-15093 CAP-15118 CAP-15143 CAP-15168 CAP-15193 CAP-15218 CAP-15243 CAP-15268 CAP-15293 CAP-15318 CAP-15343 CAP-15368 CAP-15393 CAP-15418 CAP-15443 CAP-15468 CAP-15493 CAP-15518 CAP-15543 CAP-15568 CAP-15593 CAP-15618 CAP-15643 CAP-15668 CAP-15693 CAP-15718 CAP-15743 CAP-15768 CAP-15793 CAP-15818 CAP-15843 CAP-15868 CAP-15893 CAP-15918 CAP-15943 CAP-15968 CAP-15993 CAP-16018 CAP-16043 CAP-16068 CAP-16093 CAP-16118 CAP-16143 CAP-16168 CAP-16493 CAP-16518 CAP-16543 CAP-16568 CAP-16593 CAP-16618 CAP-16643 CAP-16668 CAP-16693 CAP-16718 CAP-16743 CAP-16768 CAP-16793 CAP-16818 CAP-16843: Transactional savepoint and `cognitive_revert` on every runtime grid endpoint: with
/// `x-nexus-savepoint: 1` the runtime's fourth-mode state (Cognitive Git SSM state, dataset ledger, sweeps, quorums,
/// governor ...), the growth plane and its `.growth` / `.engrams` files are captured before the handler; a downstream
/// failure after the handler ran (an injected fault, or the handler's own 4xx/5xx) restores all of it exactly (state
/// digest equal to the pre-image, `x-nexus-savepoint: rolled-back`), a success commits; every call is journaled in the
/// SQLite undo journal (`GET /v1/nexus/layer/savepoints`, outcome rolled_back / committed). Real mutations are proven
/// reverted: a Cognitive Git fork, a dataset append and a growth consolidate (cells + plane file) each leave no trace
/// after a fault, and are kept without one. Fault injection is refused (403) unless the operator enabled it.
#[tokio::test]
async fn xiv_engine_savepoint_every_endpoint() {
    use serde_json::json;
    let s = server("savepoint", false, |l, _| {
        l.engine.set_fault_injection(true)
    })
    .await;
    let base = &s.base;
    let digest = || async { s.layer.engine.host_digest().await.unwrap() };
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let d0 = digest().await;
        let before = runs(base).await;
        let r = call(
            base,
            m,
            p,
            &body_for(m),
            &[
                ("x-nexus-savepoint", "1"),
                ("x-nexus-fault", "after-handler"),
            ],
        )
        .await;
        let after = runs(base).await;
        let d1 = digest().await;
        let ok = r.status == 500
            && String::from_utf8_lossy(&r.body).contains("fault_injected")
            && h(&r, "x-nexus-savepoint")
                .is_some_and(|v| v.starts_with("rolled-back;reason=fault_injected"))
            && d1 == d0
            && after == before + 1;
        // Handler error without a fault: rolled back too; success: committed.
        let e = call(base, m, p, &body_for(m), &[("x-nexus-savepoint", "1")]).await;
        let ev = h(&e, "x-nexus-savepoint").unwrap_or("");
        let ok2 = if e.status >= 400 {
            ev.starts_with("rolled-back;reason=handler_error") && digest().await == d0
        } else {
            ev.starts_with("committed;")
        };
        if !(ok && ok2) {
            bad.push(format!(
                "{idx} {m} {p}: {} {:?} digest_same={} runs {before}->{after} | {} {ev}",
                r.status,
                h(&r, "x-nexus-savepoint"),
                d0 == d1,
                e.status
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
    // Journal: every call above has a closed row.
    let j: serde_json::Value = serde_json::from_slice(
        &call(base, "GET", "/v1/nexus/layer/savepoints", b"", &[])
            .await
            .body,
    )
    .unwrap();
    let rows = j["savepoints"].as_array().unwrap();
    assert!(rows.len() >= ENDPOINTS.len() * 2, "{}", rows.len());
    assert!(rows
        .iter()
        .all(|r| r["outcome"] != "open" && r["before_digest"].as_str().unwrap().len() == 64));
    assert!(
        rows.iter()
            .filter(|r| r["outcome"] == "rolled_back" && r["reason"] == "fault_injected")
            .count()
            >= ENDPOINTS.len()
    );

    // Real mutations. 1) Cognitive Git fork (SSM neural state).
    let fork = json!({"branch_name": "sp", "ssm_delta": [1.0, 2.0], "new_bindings": {"x": "1"}});
    let d0 = digest().await;
    let (r, _) = post_json(
        base,
        "/v1/nexus/state/fork",
        fork.clone(),
        &[
            ("x-nexus-savepoint", "1"),
            ("x-nexus-fault", "after-handler"),
        ],
    )
    .await;
    assert_eq!(r.status, 500);
    assert_eq!(digest().await, d0, "fork must be reverted");
    let (_, commits) = {
        let r = call(base, "GET", "/v1/nexus/state/commits", b"", &[]).await;
        (r.status, String::from_utf8_lossy(&r.body).to_string())
    };
    assert!(!commits.contains("\"sp\""), "{commits}");
    let (r, v) = post_json(
        base,
        "/v1/nexus/state/fork",
        fork,
        &[("x-nexus-savepoint", "1")],
    )
    .await;
    assert_eq!(r.status, 200, "{v}");
    assert!(h(&r, "x-nexus-savepoint")
        .unwrap()
        .starts_with("committed;"));
    assert_ne!(digest().await, d0);
    // 2) Dataset append + 3) growth consolidate (micro-cells, plane overlay file under .growth).
    let inputs = growth_rows(base).await;
    let d1 = digest().await;
    let (r, v) = post_json(
        base,
        "/v1/nexus/growth/consolidate",
        consolidate_body(&inputs),
        &[
            ("x-nexus-savepoint", "1"),
            ("x-nexus-fault", "after-handler"),
        ],
    )
    .await;
    assert_eq!(r.status, 500, "{v}");
    assert_eq!(digest().await, d1, "consolidate must be reverted");
    assert!(
        !s.dir.join(".growth").join("plane.nxdelta").exists(),
        "the overlay file written by the handler is removed"
    );
    let (r, v) = post_json(
        base,
        "/v1/nexus/growth/consolidate",
        consolidate_body(&inputs),
        &[("x-nexus-savepoint", "1")],
    )
    .await;
    assert_eq!(r.status, 200, "{v}");
    assert_eq!(v["hot_swapped"], true, "{v}");
    assert!(s.dir.join(".growth").join("plane.nxdelta").exists());
    let row = json!({"row": {"row_id": "", "domain_tags": ["go"], "problem_ast_hash": "ast-sp", "failed_attempt_dpo_negative": null,
        "verified_solution_dpo_positive": "x", "verifier_proof_hash": "proof-sp", "origin_trust": "VERIFIED_SANDBOX_TEST", "surprise_score": 0.5,
        "spdx_license": "MIT", "merkle_lineage_hash": "linSP", "origin_peer_pubkey": "peerSP"}, "verifier_passed": true});
    let d2 = digest().await;
    let (r, _) = post_json(
        base,
        "/v1/nexus/datasets/append",
        row,
        &[
            ("x-nexus-savepoint", "1"),
            ("x-nexus-fault", "after-handler"),
        ],
    )
    .await;
    assert_eq!(r.status, 500);
    assert_eq!(digest().await, d2, "append must be reverted");
    let ledger = String::from_utf8_lossy(
        &call(base, "GET", "/v1/nexus/datasets/ledger", b"", &[])
            .await
            .body,
    )
    .to_string();
    assert!(!ledger.contains("linSP"), "{ledger}");
    // Fault injection needs the operator switch; a malformed header is 400.
    let off = server("savepoint_off", false, |_, _| {}).await;
    assert_eq!(
        call(
            &off.base,
            "POST",
            "/v1/nexus/state/fork",
            b"{}",
            &[
                ("x-nexus-savepoint", "1"),
                ("x-nexus-fault", "after-handler")
            ]
        )
        .await
        .status,
        403
    );
    assert_eq!(
        call(
            &off.base,
            "POST",
            "/v1/nexus/state/fork",
            b"{}",
            &[("x-nexus-savepoint", "yes")]
        )
        .await
        .status,
        400
    );
}

// -------------------------------------------------------------------------------------------------------------------
// Column 14: attribution footer
// -------------------------------------------------------------------------------------------------------------------

/// CAP-14874 CAP-14899 CAP-14924 CAP-14949 CAP-14974 CAP-14999 CAP-15024 CAP-15049 CAP-15074 CAP-15099 CAP-15124 CAP-15149 CAP-15174 CAP-15199 CAP-15224 CAP-15249 CAP-15274 CAP-15299 CAP-15324 CAP-15349 CAP-15374 CAP-15399 CAP-15424 CAP-15449 CAP-15474 CAP-15499 CAP-15524 CAP-15549 CAP-15574 CAP-15599 CAP-15624 CAP-15649 CAP-15674 CAP-15699 CAP-15724 CAP-15749 CAP-15774 CAP-15799 CAP-15824 CAP-15849 CAP-15874 CAP-15899 CAP-15924 CAP-15949 CAP-15974 CAP-15999 CAP-16024 CAP-16049 CAP-16074 CAP-16099 CAP-16124 CAP-16149 CAP-16174 CAP-16499 CAP-16524 CAP-16549 CAP-16574 CAP-16599 CAP-16624 CAP-16649 CAP-16674 CAP-16699 CAP-16724 CAP-16749 CAP-16774 CAP-16799 CAP-16824 CAP-16849: Neural stack-trace and micro-cell attribution footer on every runtime grid endpoint: with
/// `x-nexus-attribution: 1` the answer carries `x-nexus-cells` (growth-plane `cell_l*_k*` ids the call created, routed
/// through, split, removed or read), `x-nexus-engram-nodes` (SEG 4 `seg4:<pack>[#key]` nodes mounted, queried or
/// tombstoned) and `x-nexus-attribution` (counts + SHA-256 digest of both lists), `none` when the call touched no cell;
/// the lists are exact: a consolidate reports exactly the cells it added, an engram mount exactly its pack, a respond
/// exactly the routed cell its stack trace names. Without the header nothing is added; a malformed header is 400.
#[tokio::test]
async fn xiv_engine_attribution_every_endpoint() {
    use serde_json::json;
    let s = server("attr", false, |_, _| {}).await;
    let base = &s.base;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        let r = call(base, m, p, &body_for(m), &[("x-nexus-attribution", "1")]).await;
        let cells = h(&r, "x-nexus-cells").unwrap_or("?");
        let nodes = h(&r, "x-nexus-engram-nodes").unwrap_or("?");
        let summary = h(&r, "x-nexus-attribution").unwrap_or("");
        let count = |v: &str| if v == "none" { 0 } else { v.split(',').count() };
        let ok = summary.starts_with(&format!(
            "cells={};engrams={};truncated=false;digest=",
            count(cells),
            count(nodes)
        )) && summary
            .rsplit("digest=")
            .next()
            .is_some_and(|d| d.len() == 16)
            && cells != "?"
            && nodes != "?";
        let plain = call(base, m, p, &body_for(m), &[]).await;
        let ok2 = h(&plain, "x-nexus-cells").is_none()
            && call(base, m, p, &body_for(m), &[("x-nexus-attribution", "on")])
                .await
                .status
                == 400;
        if !(ok && ok2) {
            bad.push(format!("{idx} {m} {p}: {cells} | {nodes} | {summary}"));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
    // Exactness on real cell work.
    let inputs = growth_rows(base).await;
    let (r, v) = post_json(
        base,
        "/v1/nexus/growth/consolidate",
        consolidate_body(&inputs),
        &[("x-nexus-attribution", "1")],
    )
    .await;
    assert_eq!(r.status, 200, "{v}");
    let added: Vec<String> = v["cells_added"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_string())
        .collect();
    assert!(!added.is_empty());
    let reported: Vec<String> = h(&r, "x-nexus-cells")
        .unwrap()
        .split(',')
        .map(str::to_string)
        .collect();
    for c in &added {
        assert!(reported.contains(c), "{c} not in {reported:?}");
    }
    assert!(
        reported.iter().all(|c| c.starts_with("cell_l")),
        "{reported:?}"
    );
    let (r, v) = post_json(base, "/v1/nexus/engrams/build", json!({"name": "rust-errors", "facts": [{"key": "lifetime specifier", "value": "E0106 needs a named lifetime", "doc_id": "doc-e0106"}]}), &[]).await;
    assert_eq!(r.status, 200, "{v}");
    let (r, _) = post_json(
        base,
        "/v1/nexus/engrams/mount",
        json!({"name": "rust-errors"}),
        &[("x-nexus-attribution", "1")],
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(h(&r, "x-nexus-engram-nodes"), Some("seg4:rust-errors"));
    assert_eq!(h(&r, "x-nexus-cells"), Some("none"));
    let (r, a) = post_json(base, "/v1/nexus/growth/respond", json!({"prompt": "rust borrow checker missing lifetime specifier in parse_header", "top_k": 4}), &[("x-nexus-attribution", "1")]).await;
    assert_eq!(r.status, 200, "{a}");
    let id = a["response_id"].as_str().unwrap();
    let t = call(
        base,
        "GET",
        &format!("/v1/nexus/growth/stacktrace/{id}"),
        b"",
        &[("x-nexus-attribution", "1")],
    )
    .await;
    assert_eq!(t.status, 200);
    let tv: serde_json::Value = serde_json::from_slice(&t.body).unwrap();
    let routed = tv["activated_cells"][0]["cell_id"]
        .as_str()
        .unwrap()
        .to_string();
    // The respond call names exactly the routed cell; its engram citations name the mounted pack's keys.
    assert_eq!(h(&r, "x-nexus-cells"), Some(routed.as_str()));
    for c in tv["engram_citations"].as_array().unwrap() {
        let node = format!(
            "seg4:{}#{}",
            c["pack"].as_str().unwrap(),
            c["key"].as_str().unwrap()
        );
        assert!(
            h(&r, "x-nexus-engram-nodes")
                .unwrap()
                .split(',')
                .any(|n| n == node),
            "{node}"
        );
    }
    // The stack-trace read names every activated cell of that response.
    let listed: Vec<&str> = h(&t, "x-nexus-cells").unwrap().split(',').collect();
    for c in tv["activated_cells"].as_array().unwrap() {
        assert!(listed.contains(&c["cell_id"].as_str().unwrap()));
    }
}

// -------------------------------------------------------------------------------------------------------------------
// Column 16: proprioception backpressure
// -------------------------------------------------------------------------------------------------------------------

fn fake_root(
    dir: &std::path::Path,
    name: &str,
    avail_kb: u64,
    total_kb: u64,
) -> std::path::PathBuf {
    let r = dir.join(name);
    nexus_runtime::fourth_mode_deep_grid::write_fake_sysfs(
        &r, avail_kb, total_kb, 40_000, 95_000, None,
    )
    .unwrap();
    r
}

/// CAP-14876 CAP-14901 CAP-14926 CAP-14951 CAP-14976 CAP-15001 CAP-15026 CAP-15051 CAP-15076 CAP-15101 CAP-15126 CAP-15151 CAP-15176 CAP-15201 CAP-15226 CAP-15251 CAP-15276 CAP-15301 CAP-15326 CAP-15351 CAP-15376 CAP-15401 CAP-15426 CAP-15451 CAP-15476 CAP-15501 CAP-15526 CAP-15551 CAP-15576 CAP-15601 CAP-15626 CAP-15651 CAP-15676 CAP-15701 CAP-15726 CAP-15751 CAP-15776 CAP-15801 CAP-15826 CAP-15851 CAP-15876 CAP-15901 CAP-15926 CAP-15951 CAP-15976 CAP-16001 CAP-16026 CAP-16051 CAP-16076 CAP-16101 CAP-16126 CAP-16151 CAP-16176 CAP-16501 CAP-16526 CAP-16551 CAP-16576 CAP-16601 CAP-16626 CAP-16651 CAP-16676 CAP-16701 CAP-16726 CAP-16751 CAP-16776 CAP-16801 CAP-16826 CAP-16851: Hardware proprioception backpressure and graceful degradation on every runtime grid endpoint: with
/// `x-nexus-backpressure: 1` the layer reads RAM / thermal / battery headroom (`power_budget`), reports it in
/// `x-nexus-proprioception` (factor, level, free RAM, concurrency cap) and runs the handler with the width factor; at
/// 15 % free RAM (factor 0.50) every call still runs; at the critical level (5 % free, factor 0.25) every state-changing
/// call is shed with `503 backpressure_shed` + `retry-after` before the handler runs while reads are still served; calls
/// above the concurrency cap are shed; and the slice planner really steps `#B` down: the same `slices/configure` plan
/// is granted a narrower slice width under pressure instead of an OOM risk.
#[tokio::test]
async fn xiv_engine_backpressure_every_endpoint() {
    let tmp = std::env::temp_dir().join(format!("nexus_fmv_xivproprio_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let total = 16 * 1024 * 1024; // 16 GiB in kB
    let healthy = fake_root(&tmp, "healthy", total * 8 / 10, total);
    let tight = fake_root(&tmp, "tight", total * 15 / 100, total);
    let critical = fake_root(&tmp, "critical", total * 5 / 100, total);
    let s = server("bp", false, |_, _| {}).await;
    let base = &s.base;
    let mut bad = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        s.layer.engine.set_proprio(Some(healthy.clone()), 4);
        let a = call(base, m, p, &body_for(m), &[("x-nexus-backpressure", "1")]).await;
        let mut ok = h(&a, "x-nexus-proprioception").is_some_and(|v| {
            v.starts_with("factor=1.00;level=0;ram_free=0.800;concurrency=4;measured=true")
        });
        s.layer.engine.set_proprio(Some(tight.clone()), 4);
        let b = call(base, m, p, &body_for(m), &[("x-nexus-backpressure", "1")]).await;
        ok &= h(&b, "x-nexus-proprioception")
            .is_some_and(|v| v.starts_with("factor=0.50;level=2;ram_free=0.150;concurrency=2"))
            && b.status != 503;
        s.layer.engine.set_proprio(Some(critical.clone()), 4);
        let before = runs(base).await;
        let c = call(base, m, p, &body_for(m), &[("x-nexus-backpressure", "1")]).await;
        let after = runs(base).await;
        if *m == "GET" {
            ok &= c.status != 503
                && after == before + 1
                && h(&c, "x-nexus-proprioception")
                    .is_some_and(|v| v.starts_with("factor=0.25;level=3"));
        } else {
            ok &= c.status == 503
                && String::from_utf8_lossy(&c.body).contains("backpressure_shed")
                && h(&c, "retry-after") == Some("5")
                && after == before;
        }
        ok &= call(base, m, p, &body_for(m), &[("x-nexus-backpressure", "2")])
            .await
            .status
            == 400;
        if !ok {
            bad.push(format!(
                "{idx} {m} {p}: {:?} / {:?} {} / {} {:?}",
                h(&a, "x-nexus-proprioception"),
                h(&b, "x-nexus-proprioception"),
                b.status,
                c.status,
                h(&c, "x-nexus-proprioception")
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
    // #B step-down on the real slice planner: same plan, healthy vs tight headroom.
    let plan = serde_json::json!({"total_model_b": 600.0, "core_trunk_b": 0.5, "slice_size_b": 8.0, "concurrency_m": 4, "quorum_mode": "parallel_sweep"});
    s.layer.engine.set_proprio(Some(healthy.clone()), 4);
    let (r1, v1) = post_json(
        base,
        "/v1/nexus/slices/configure",
        plan.clone(),
        &[("x-nexus-backpressure", "1")],
    )
    .await;
    s.layer.engine.set_proprio(Some(tight.clone()), 4);
    let (r2, v2) = post_json(
        base,
        "/v1/nexus/slices/configure",
        plan,
        &[("x-nexus-backpressure", "1")],
    )
    .await;
    assert_eq!((r1.status, r2.status), (200, 200), "{v1} {v2}");
    let b1 = v1["config"]["slice_size_b"].as_f64().unwrap();
    let b2 = v2["config"]["slice_size_b"].as_f64().unwrap();
    assert!(b2 < b1, "#B must step down under pressure: {b1} -> {b2}");
    // Concurrency cap: 2 cores at factor 0.50 -> cap 1; a slow upload holds the slot, the next call is shed.
    s.layer.engine.set_proprio(Some(tight.clone()), 2);
    let slow = slow_post(
        base,
        "/v1/nexus/state/fork",
        &[("x-nexus-backpressure", "1")],
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let shed = call(
        base,
        "GET",
        "/v1/nexus/state/commits",
        b"",
        &[("x-nexus-backpressure", "1")],
    )
    .await;
    assert_eq!(shed.status, 503, "{}", String::from_utf8_lossy(&shed.body));
    assert_eq!(h(&shed, "retry-after"), Some("1"));
    slow.abort();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_ne!(
        call(
            base,
            "GET",
            "/v1/nexus/state/commits",
            b"",
            &[("x-nexus-backpressure", "1")]
        )
        .await
        .status,
        503
    );
}

async fn slow_post(
    base: &str,
    path: &str,
    extra: &[(&str, &str)],
) -> tokio::task::JoinHandle<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = base.trim_start_matches("http://").to_string();
    let mut head = format!("POST {path} HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {TOKEN}\r\ncontent-type: application/json\r\ncontent-length: 4096\r\nconnection: close\r\n");
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n{\"");
    tokio::spawn(async move {
        let mut c = tokio::net::TcpStream::connect(&addr).await.unwrap();
        c.write_all(head.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ =
            tokio::time::timeout(std::time::Duration::from_secs(10), c.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).to_string()
    })
}

// -------------------------------------------------------------------------------------------------------------------
// Column 17: deterministic lock
// -------------------------------------------------------------------------------------------------------------------

/// CAP-14877 CAP-14927 CAP-14952 CAP-14977 CAP-15002 CAP-15027 CAP-15052 CAP-15077 CAP-15102 CAP-15127 CAP-15177 CAP-15202 CAP-15227 CAP-15252 CAP-15277 CAP-15302 CAP-15327 CAP-15352 CAP-15377 CAP-15402 CAP-15427 CAP-15452 CAP-15477 CAP-15502 CAP-15527 CAP-15552 CAP-15577 CAP-15602 CAP-15627 CAP-15652 CAP-15677 CAP-15702 CAP-15727 CAP-15752 CAP-15802 CAP-15827 CAP-15852 CAP-15877 CAP-15902 CAP-15927 CAP-15952 CAP-15977 CAP-16002 CAP-16027 CAP-16052 CAP-16077 CAP-16102 CAP-16127 CAP-16152 CAP-16177 CAP-16502 CAP-16527 CAP-16552 CAP-16577 CAP-16602 CAP-16652 CAP-16677 CAP-16702 CAP-16727 CAP-16752 CAP-16777 CAP-16802 CAP-16827 CAP-16852: Deterministic seed and bit-exact fixed-point accumulator lock on every non-streaming runtime grid
/// endpoint: with `x-nexus-deterministic: 1` (+ `x-nexus-seed`) the JSON answer is re-encoded canonically (sorted keys,
/// every non-integer number snapped to the 2^-24 grid with integer arithmetic and printed as its exact decimal) and
/// `x-nexus-output-digest` is the SHA-256 of those bytes; two independent servers given the same calls return
/// byte-identical answers and digests for every endpoint, numbers that differ only below 2^-24 (platform float noise)
/// encode to the same bytes, and a malformed seed is 400.
#[tokio::test]
async fn xiv_engine_deterministic_every_endpoint() {
    use nexus_runtime::xiv_engine::{canonical_json, fixed_decimal, to_fixed};
    // The encoding itself: exact, integer-only, noise-free.
    assert_eq!(fixed_decimal(to_fixed(0.5).unwrap()), "0.5");
    assert_eq!(fixed_decimal(to_fixed(-3.25).unwrap()), "-3.25");
    assert_eq!(to_fixed(0.1), to_fixed(0.1 + 1e-12));
    assert_eq!(
        canonical_json(br#"{"z":0.30000000000000004,"a":{"y":2,"x":[1.5]}}"#).unwrap(),
        canonical_json(br#"{"a":{"x":[1.5],"y":2},"z":0.3}"#).unwrap()
    );
    let s1 = server("det1", false, |_, _| {}).await;
    let s2 = server("det2", false, |_, _| {}).await;
    let mut bad = Vec::new();
    let mut checked = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        // Streams have their own test below; `slices/telemetry` (idx 1) reports live process memory, which no lock can make
        // reproducible, so its cell stays open.
        if STREAMING.contains(idx) || *idx == 1 {
            continue;
        }
        checked.push(*idx);
        let hdrs = [("x-nexus-deterministic", "1"), ("x-nexus-seed", "7")];
        let a = call(&s1.base, m, p, &body_for(m), &hdrs).await;
        let b = call(&s2.base, m, p, &body_for(m), &hdrs).await;
        let dig = hex::encode(Sha256::digest(&a.body));
        let canon = canonical_json(&a.body).is_none_or(|c| c == a.body);
        let ok = a.status == b.status
            && a.body == b.body
            && h(&a, "x-nexus-output-digest") == Some(dig.as_str())
            && h(&b, "x-nexus-output-digest") == Some(dig.as_str())
            && h(&a, "x-nexus-seed") == Some("7")
            && h(&a, "x-nexus-deterministic").is_some()
            && canon
            && call(
                &s1.base,
                m,
                p,
                &body_for(m),
                &[("x-nexus-deterministic", "1"), ("x-nexus-seed", "-1")],
            )
            .await
            .status
                == 400;
        if !ok {
            bad.push(format!(
                "{idx} {m} {p}: {} {} | {} | {}",
                a.status,
                b.status,
                String::from_utf8_lossy(&a.body)
                    .chars()
                    .take(200)
                    .collect::<String>(),
                String::from_utf8_lossy(&b.body)
                    .chars()
                    .take(200)
                    .collect::<String>()
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
    assert_eq!(checked.len(), ENDPOINTS.len() - STREAMING.len() - 1);
}

// -------------------------------------------------------------------------------------------------------------------
// Column 19: canary pre-commit gate
// -------------------------------------------------------------------------------------------------------------------

/// CAP-14879 CAP-14904 CAP-14929 CAP-14954 CAP-14979 CAP-15004 CAP-15029 CAP-15054 CAP-15079 CAP-15104 CAP-15129 CAP-15179 CAP-15204 CAP-15229 CAP-15254 CAP-15279 CAP-15304 CAP-15329 CAP-15354 CAP-15379 CAP-15404 CAP-15429 CAP-15454 CAP-15479 CAP-15504 CAP-15529 CAP-15554 CAP-15579 CAP-15604 CAP-15629 CAP-15654 CAP-15679 CAP-15704 CAP-15729 CAP-15754 CAP-15804 CAP-15829 CAP-15854 CAP-15879 CAP-15904 CAP-15929 CAP-15954 CAP-15979 CAP-16004 CAP-16029 CAP-16054 CAP-16079 CAP-16104 CAP-16129 CAP-16154 CAP-16179 CAP-16504 CAP-16529 CAP-16554 CAP-16579 CAP-16604 CAP-16654 CAP-16679 CAP-16704 CAP-16729 CAP-16754 CAP-16779 CAP-16804 CAP-16829 CAP-16854: Automated canary regression pre-commit check on every runtime grid endpoint: with `x-nexus-canary: 1`
/// the call runs inside a savepoint, then the operator's sealed 128-prompt canary suite runs greedily on its model in
/// process; with a passing suite the answer carries `x-nexus-canary: pass;rate=1.0000;...;prompts=128;sealed=...` and a
/// successful call commits; with a suite whose sealed baseline the model no longer meets, every call is rolled back
/// (state digest unchanged) and a call that had succeeded answers `409 canary_regression`; a real Cognitive Git fork is
/// kept under the passing suite and reverted under the failing one; a suite of the wrong size or with a wrong sealed
/// hash is refused at install, and a server without a suite answers 501.
#[tokio::test]
async fn xiv_engine_canary_every_endpoint() {
    let s = server("canary", true, |_, _| {}).await;
    let base = &s.base;
    // Expected answers computed independently on the same engine.
    let engine = nexus_runtime::NexusEngine::load_universal(s.dir.join("m.nexus"), None).unwrap();
    let params = nexus_runtime::GenParams {
        max_tokens: 2,
        temperature: 0.0,
        top_k: 0,
        top_p: 1.0,
        seed: 0,
        ..nexus_runtime::GenParams::default()
    };
    let prompts: Vec<(String, String)> = (0..128)
        .map(|i| {
            let p = format!("w{} x{} page {i}", i % 7, i % 5);
            let e = engine.generate(&p, &params, |_, _| true).unwrap().text;
            (p, e)
        })
        .collect();
    use nexus_runtime::xiv_engine_host::install_canary;
    assert!(
        install_canary(
            &s.state,
            "m.nexus",
            prompts[..127].to_vec(),
            1.0,
            0.0,
            2,
            None
        )
        .is_err(),
        "127 prompts refused"
    );
    assert!(
        install_canary(
            &s.state,
            "m.nexus",
            prompts.clone(),
            1.0,
            0.0,
            2,
            Some(&"0".repeat(64))
        )
        .is_err(),
        "wrong sealed hash refused"
    );
    assert!(
        install_canary(&s.state, "../m.nexus", prompts.clone(), 1.0, 0.0, 2, None).is_err(),
        "model outside the folder refused"
    );
    let mut fail_suite = prompts.clone();
    for (_, e) in fail_suite.iter_mut().take(64) {
        e.push_str(" <regressed>");
    }
    let install_on_server = |suite: Vec<(String, String)>| {
        let sealed = install_canary(&s.state, "m.nexus", suite, 1.0, 0.0, 2, None).unwrap();
        assert_eq!(sealed.len(), 64);
    };
    install_on_server(prompts.clone());
    let digest = || async { s.layer.engine.host_digest().await.unwrap() };
    let mut bad = Vec::new();
    let mut checked = Vec::new();
    for (idx, m, p) in ENDPOINTS {
        if STREAMING.contains(idx) {
            continue;
        }
        let plain = call(base, m, p, &body_for(m), &[]).await;
        let r = call(base, m, p, &body_for(m), &[("x-nexus-canary", "1")]).await;
        let v = h(&r, "x-nexus-canary").unwrap_or("");
        let ok = v.starts_with("pass;rate=1.0000;baseline=1.0000;prompts=128;sealed=")
            && r.status == plain.status
            && h(&r, "x-nexus-savepoint").is_some();
        if !ok {
            bad.push(format!(
                "pass {idx} {m} {p}: {} vs {} {v}",
                r.status, plain.status
            ));
        }
        checked.push(*idx);
    }
    install_on_server(fail_suite.clone());
    for (idx, m, p) in ENDPOINTS {
        if STREAMING.contains(idx) {
            continue;
        }
        let d0 = digest().await;
        let plain_status = call(base, m, p, &body_for(m), &[]).await.status;
        let d0b = digest().await;
        let r = call(base, m, p, &body_for(m), &[("x-nexus-canary", "1")]).await;
        let v = h(&r, "x-nexus-canary").unwrap_or("");
        let expect_status = if plain_status < 400 {
            409
        } else {
            plain_status
        };
        let ok = v.starts_with("regression;rate=0.5000;baseline=1.0000;prompts=128")
            && r.status == expect_status
            && digest().await == d0b
            && h(&r, "x-nexus-savepoint").is_some_and(|s| s.starts_with("rolled-back"));
        let _ = d0;
        if !ok {
            bad.push(format!(
                "fail {idx} {m} {p}: {} (plain {plain_status}) {v} {:?}",
                r.status,
                h(&r, "x-nexus-savepoint")
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
    // A real mutation: kept under the passing suite, reverted under the failing one.
    let fork =
        serde_json::json!({"branch_name": "cn", "ssm_delta": [1.0], "new_bindings": {"k": "v"}});
    let d0 = digest().await;
    let (r, _) = post_json(
        base,
        "/v1/nexus/state/fork",
        fork.clone(),
        &[("x-nexus-canary", "1")],
    )
    .await;
    assert_eq!(r.status, 409);
    assert_eq!(digest().await, d0);
    install_on_server(prompts.clone());
    let (r, v) = post_json(
        base,
        "/v1/nexus/state/fork",
        fork,
        &[("x-nexus-canary", "1")],
    )
    .await;
    assert_eq!(r.status, 200, "{v}");
    assert_ne!(digest().await, d0);
    let none = server("canary_off", false, |_, _| {}).await;
    assert_eq!(
        call(
            &none.base,
            "GET",
            "/v1/nexus/state/commits",
            b"",
            &[("x-nexus-canary", "1")]
        )
        .await
        .status,
        501
    );
    assert_eq!(checked.len(), ENDPOINTS.len() - STREAMING.len());
}

// -------------------------------------------------------------------------------------------------------------------
// Columns 6, 17 and 19 on the streaming endpoints (heatmap SSE, convert/stream SSE, state-patch NDJSON): the layer
// stores and forwards the stream, so the whole-answer qualities apply to it.
// -------------------------------------------------------------------------------------------------------------------

/// A server with a model, a source to convert (`t.gguf`) and a started sweep `probe1`.
async fn stream_server(tag: &str) -> Srv {
    let s = server(tag, true, |_, dir| {
        nexus_ollama::build_synthetic_transformer_gguf(&dir.join("t.gguf")).unwrap();
    })
    .await;
    let start = serde_json::json!({"sweep_id": "probe1", "workspace_id": "ws", "config": {"total_model_b": 20.0,
        "core_trunk_b": 0.5, "slice_size_b": 1.0, "concurrency_m": 2, "quorum_mode": "parallel_sweep"},
        "policy": "incremental_turns"});
    let (r, v) = post_json(&s.base, "/v1/nexus/sweeps/start", start, &[]).await;
    assert_eq!(r.status, 200, "{v}");
    s
}

/// (grid index, method, path with query, body) of the three streaming endpoints.
fn stream_calls(stream_id: &str) -> [(usize, &'static str, &'static str, Vec<u8>); 3] {
    let patch = serde_json::json!({"stream_id": stream_id, "schema": {"type": "object", "required": ["step"],
        "properties": {"step": {"type": "integer"}}}, "base": {"step": 0},
        "batches": [{"ops": [{"op": "replace", "path": "/step", "value": 1}]}]});
    [
        (
            11,
            "GET",
            "/v1/nexus/sweeps/{id}/heatmap?max_events=1&interval_ms=50",
            Vec::new(),
        ),
        (
            36,
            "POST",
            "/v1/nexus/convert/stream",
            br#"{"source":"t.gguf","out":"r.nxm"}"#.to_vec(),
        ),
        (
            70,
            "POST",
            "/v1/nexus/stream/state-patch",
            patch.to_string().into_bytes(),
        ),
    ]
}

/// The frame a complete answer of each streaming endpoint ends with or contains.
fn stream_marker(idx: usize) -> &'static str {
    match idx {
        11 => "event: heatmap",
        36 => "event: done",
        _ => "\"done\":true",
    }
}

/// CAP-15141 CAP-15766 CAP-16616: Zero-copy NEXUS-Wire shared-memory transport on the three streaming endpoints: the
/// complete stream is stored once in a content-addressed artifact and the HTTP answer is the descriptor, with the
/// stream's own content type, length and SHA-256.
#[tokio::test]
async fn xiv_engine_wire_streaming_endpoints() {
    let wire = std::env::temp_dir().join(format!("nexus_fmv_xivwirestream_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&wire);
    let s = stream_server("wirestream").await;
    s.layer.engine.set_wire_dir(&wire).unwrap();
    for (idx, m, p, body) in stream_calls("wire-1") {
        let r = call(&s.base, m, p, &body, &[("x-nexus-wire", "shm")]).await;
        assert_eq!(r.status, 200, "{idx}: {}", String::from_utf8_lossy(&r.body));
        assert_eq!(
            h(&r, "content-type"),
            Some("application/vnd.nexus.wire+json"),
            "{idx}"
        );
        let d: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
        let file = std::fs::read(wire.join(d["art"].as_str().unwrap())).unwrap();
        assert_eq!(art(&file), d["art"].as_str().unwrap(), "{idx}");
        assert_eq!(d["len"].as_u64(), Some(file.len() as u64), "{idx}");
        assert_eq!(
            d["sha256"].as_str(),
            Some(hex::encode(Sha256::digest(&file)).as_str())
        );
        let text = String::from_utf8(file).unwrap();
        assert!(text.contains(stream_marker(idx)), "{idx}: {text}");
        let ct = d["content_type"].as_str().unwrap();
        assert!(
            ct.starts_with(if idx == 70 {
                "application/x-ndjson"
            } else {
                "text/event-stream"
            }),
            "{ct}"
        );
    }
}

/// CAP-15152 CAP-15777 CAP-16627: Deterministic lock on the three streaming endpoints: two independent servers given
/// the same calls return byte-identical streams and digests (documents canonical, wall-clock and memory measurements
/// and timer-driven progress frames left out, the conversion's job id derived from what it converts).
#[tokio::test]
async fn xiv_engine_deterministic_streaming_endpoints() {
    let a = stream_server("detstream1").await;
    let b = stream_server("detstream2").await;
    let hdrs = [("x-nexus-deterministic", "1"), ("x-nexus-seed", "7")];
    for (idx, m, p, body) in stream_calls("det-1") {
        let x = call(&a.base, m, p, &body, &hdrs).await;
        let y = call(&b.base, m, p, &body, &hdrs).await;
        assert_eq!((x.status, y.status), (200, 200), "{idx}");
        let text = String::from_utf8_lossy(&x.body).to_string();
        assert!(text.contains(stream_marker(idx)), "{idx}: {text}");
        assert_eq!(text, String::from_utf8_lossy(&y.body), "{idx}");
        assert_eq!(h(&x, "x-nexus-deterministic"), Some("fixed-q24"), "{idx}");
        let dig = hex::encode(Sha256::digest(&x.body));
        assert_eq!(h(&x, "x-nexus-output-digest"), Some(dig.as_str()), "{idx}");
        assert_eq!(h(&y, "x-nexus-output-digest"), Some(dig.as_str()), "{idx}");
        assert!(
            !text.contains("elapsed_ms") && !text.contains("peak_rss"),
            "{idx}: {text}"
        );
    }
}

/// CAP-15154 CAP-15779 CAP-16629: Canary pre-commit gate on the three streaming endpoints: the stream is held back
/// until the sealed 128-prompt suite has run. With a passing suite it is delivered and committed; with a regressed
/// suite the client gets `409 canary_regression` and no frame, the state digest is unchanged, a converted model is
/// never published (an existing one keeps its bytes) and no state patch is stored.
#[tokio::test]
async fn xiv_engine_canary_streaming_endpoints() {
    use nexus_runtime::xiv_engine_host::install_canary;
    let s = stream_server("canarystream").await;
    let engine = nexus_runtime::NexusEngine::load_universal(s.dir.join("m.nexus"), None).unwrap();
    let params = nexus_runtime::GenParams {
        max_tokens: 2,
        temperature: 0.0,
        top_k: 0,
        top_p: 1.0,
        seed: 0,
        ..nexus_runtime::GenParams::default()
    };
    let good: Vec<(String, String)> = (0..128)
        .map(|i| {
            let p = format!("w{} x{} page {i}", i % 7, i % 5);
            let e = engine.generate(&p, &params, |_, _| true).unwrap().text;
            (p, e)
        })
        .collect();
    let mut bad = good.clone();
    for (_, e) in bad.iter_mut().take(64) {
        e.push_str(" <regressed>");
    }
    let digest = || async { s.layer.engine.host_digest().await.unwrap() };
    let canary = [("x-nexus-canary", "1")];
    let out = s.dir.join("r.nxm");
    std::fs::write(&out, b"previous model").unwrap();

    install_canary(&s.state, "m.nexus", bad, 1.0, 0.0, 2, None).unwrap();
    for (idx, m, p, body) in stream_calls("can-1") {
        let before = digest().await;
        let r = call(&s.base, m, p, &body, &canary).await;
        let text = String::from_utf8_lossy(&r.body).to_string();
        assert_eq!(r.status, 409, "{idx}: {text}");
        assert!(
            text.contains("canary_regression") && !text.contains(stream_marker(idx)),
            "{idx}: {text}"
        );
        assert!(
            h(&r, "x-nexus-savepoint").is_some_and(|v| v.starts_with("rolled-back")),
            "{idx}"
        );
        assert_eq!(digest().await, before, "{idx}");
    }
    assert_eq!(std::fs::read(&out).unwrap(), b"previous model");
    let leftovers = std::fs::read_dir(&s.dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains("xivstage"))
        .count();
    assert_eq!(leftovers, 0);

    install_canary(&s.state, "m.nexus", good, 1.0, 0.0, 2, None).unwrap();
    for (idx, m, p, body) in stream_calls("can-1") {
        let r = call(&s.base, m, p, &body, &canary).await;
        let text = String::from_utf8_lossy(&r.body).to_string();
        assert_eq!(r.status, 200, "{idx}: {text}");
        assert!(text.contains(stream_marker(idx)), "{idx}: {text}");
        assert!(
            h(&r, "x-nexus-canary").is_some_and(|v| v.starts_with("pass;rate=1.0000")),
            "{idx}"
        );
    }
    // The same stream id was accepted as new, so the rolled-back call really had stored nothing; the model is published.
    assert!(std::fs::read(&out).unwrap().len() > 1000);
}

// -------------------------------------------------------------------------------------------------------------------
// Column 25 on the GET and streaming endpoints: a background call is cancellable while its request is still arriving
// and, for a streamed answer, while the stream runs.
// -------------------------------------------------------------------------------------------------------------------

/// Sends a request whose body never finishes arriving (4096 bytes declared, 2 sent) and returns the raw answer.
fn held_request(
    base: &str,
    method: &str,
    path: &str,
    extra: &[(&str, &str)],
) -> tokio::task::JoinHandle<String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = base.trim_start_matches("http://").to_string();
    let path = path.replace("{id}", "probe1").replace("{job_id}", "probe1");
    let mut head = format!("{method} {path} HTTP/1.1\r\nhost: {addr}\r\nauthorization: Bearer {TOKEN}\r\ncontent-type: application/json\r\ncontent-length: 4096\r\nconnection: close\r\n");
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n{\"");
    tokio::spawn(async move {
        let mut c = tokio::net::TcpStream::connect(&addr).await.unwrap();
        c.write_all(head.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        let _ =
            tokio::time::timeout(std::time::Duration::from_secs(10), c.read_to_end(&mut out)).await;
        String::from_utf8_lossy(&out).to_string()
    })
}

/// The number after `key` in `text` (a latency header or field).
fn number_after(text: &str, key: &str) -> u64 {
    text.split_once(key)
        .and_then(|(_, r)| {
            r.trim_start_matches([':', ' ', '"'])
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|n| n.parse().ok())
        })
        .unwrap_or(u64::MAX)
}

/// CAP-14910 CAP-15035 CAP-15160 CAP-15260 CAP-15410 CAP-15485 CAP-15685 CAP-15760 CAP-15785 CAP-15810 CAP-15985 CAP-16110 CAP-16635 CAP-16710 CAP-16835: Instant cancellation and preemptive QoS yield on every runtime GET endpoint and on the
/// two streamed POSTs the earlier POST test leaves out: a `x-nexus-priority: background` call still in flight is
/// dropped when an interactive call of the same tenant arrives (`503 preempted` with `retry-after`) or when it is
/// cancelled by id (`409 cancelled`), another tenant cannot preempt it, its handler never runs, the median
/// signal-to-answer time is under 2 ms, and a malformed priority is 400.
#[test]
fn xiv_engine_cancel_preempt_get_and_streamed_endpoints() {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let s = stream_server("cancelget").await;
            let base = &s.base;
            let settle = || tokio::time::sleep(std::time::Duration::from_millis(30));
            let answer = |t: tokio::task::JoinHandle<String>| async move {
                tokio::time::timeout(std::time::Duration::from_secs(2), t)
                    .await
                    .map(|r| r.unwrap())
                    .unwrap_or_default()
            };
            let mut bad = Vec::new();
            let mut lats = Vec::new();
            let mut checked = 0;
            for (idx, m, p) in ENDPOINTS
                .iter()
                .filter(|e| e.1 == "GET" || matches!(e.0, 36 | 70))
            {
                checked += 1;
                let before = runs(base).await;
                let id = format!("bg-{idx}");
                let bg = held_request(
                    base,
                    m,
                    p,
                    &[
                        ("x-nexus-priority", "background"),
                        ("x-nexus-tenant", "t1"),
                        ("x-nexus-request-id", &id),
                    ],
                );
                settle().await;
                let other = call(
                    base,
                    "GET",
                    "/v1/nexus/mesh/config",
                    b"",
                    &[
                        ("x-nexus-priority", "interactive"),
                        ("x-nexus-tenant", "t2"),
                    ],
                )
                .await;
                let still = !bg.is_finished();
                let inter = call(
                    base,
                    "GET",
                    "/v1/nexus/mesh/config",
                    b"",
                    &[
                        ("x-nexus-priority", "interactive"),
                        ("x-nexus-tenant", "t1"),
                    ],
                )
                .await;
                let ans = answer(bg).await;
                let lat = number_after(&ans, "x-nexus-cancel-latency-us");
                lats.push(lat);
                let mut ok = still
                    && h(&other, "x-nexus-preempted") == Some("0")
                    && h(&inter, "x-nexus-preempted") == Some("1")
                    && ans.starts_with("HTTP/1.1 503")
                    && ans.contains("preempted")
                    && ans.contains("retry-after: 1")
                    && lat < 20_000;
                let id2 = format!("c-{idx}");
                let bg2 = held_request(
                    base,
                    m,
                    p,
                    &[
                        ("x-nexus-priority", "background"),
                        ("x-nexus-request-id", &id2),
                    ],
                );
                settle().await;
                let (c, v) = post_json(
                    base,
                    "/v1/nexus/layer/cancel",
                    serde_json::json!({"request_id": id2}),
                    &[],
                )
                .await;
                let ans2 = answer(bg2).await;
                ok &= c.status == 200
                    && v["cancelled"] == 1
                    && ans2.starts_with("HTTP/1.1 409")
                    && ans2.contains("cancelled");
                // Only the two interactive calls reached a handler.
                ok &= runs(base).await - before == 2;
                ok &= call(base, m, p, &body_for(m), &[("x-nexus-priority", "urgent")])
                    .await
                    .status
                    == 400;
                if !ok {
                    bad.push(format!(
                        "{idx} {p}: still={still} lat={lat} ans={:?} ans2={:?} cancel={v}",
                        ans.lines().next(),
                        ans2.lines().next()
                    ));
                }
            }
            assert!(bad.is_empty(), "{bad:?}");
            assert_eq!(checked, 15);
            lats.sort_unstable();
            println!(
                "preemption latency us: median {} max {}",
                lats[lats.len() / 2],
                lats[lats.len() - 1]
            );
            assert!(
                lats[lats.len() / 2] < 2000,
                "median {} us",
                lats[lats.len() / 2]
            );

            // Mid-stream: the heatmap has sent its first frame and waits for the sweep to change. It ends at once,
            // with a `cancelled` event, when cancelled by id and when an interactive call preempts it.
            let url = format!("{base}/v1/nexus/sweeps/probe1/heatmap?max_events=5&interval_ms=50");
            for (n, by_id) in [true, false].into_iter().enumerate() {
                let id = format!("mid-{n}");
                let mut r = nexus_tls::http_client()
                    .get(&url)
                    .bearer_auth(TOKEN)
                    .header("x-nexus-priority", "background")
                    .header("x-nexus-request-id", &id)
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status().as_u16(), 200);
                let first = r.chunk().await.unwrap().unwrap();
                assert!(String::from_utf8_lossy(&first).contains("event: heatmap"));
                if by_id {
                    let (c, v) = post_json(
                        base,
                        "/v1/nexus/layer/cancel",
                        serde_json::json!({"request_id": id}),
                        &[],
                    )
                    .await;
                    assert_eq!((c.status, v["cancelled"].as_u64()), (200, Some(1)), "{v}");
                } else {
                    let i = call(
                        base,
                        "GET",
                        "/v1/nexus/mesh/config",
                        b"",
                        &[("x-nexus-priority", "interactive")],
                    )
                    .await;
                    assert_eq!(h(&i, "x-nexus-preempted"), Some("1"));
                }
                let mut rest = Vec::new();
                while let Some(c) =
                    tokio::time::timeout(std::time::Duration::from_secs(2), r.chunk())
                        .await
                        .expect("the cancelled stream ends")
                        .unwrap()
                {
                    rest.extend_from_slice(&c);
                }
                let rest = String::from_utf8(rest).unwrap();
                let want = if by_id { "cancelled" } else { "preempted" };
                assert!(
                    rest.contains("event: cancelled") && rest.contains(want),
                    "{rest}"
                );
                assert!(
                    number_after(&rest, "cancel_latency_us\"") < 20_000,
                    "{rest}"
                );
                // The call left the table: a second cancel finds nothing.
                let (_, v) = post_json(
                    base,
                    "/v1/nexus/layer/cancel",
                    serde_json::json!({"request_id": id}),
                    &[],
                )
                .await;
                assert_eq!(v["cancelled"], 0, "{v}");
            }
        });
}
