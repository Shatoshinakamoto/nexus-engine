// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_xiv_profile_rows.rs
// Purpose: Domain XIV profile rows (CAP-1785..1860) built on the engine qualities of xiv_engine.rs: transactional
//   canary self-healing (rows 1841..1848) proved per API group, and transactional rollback per group with
//   recovery measured under 1 ms (rows 1817..1824; 1823 also needs the proxy db half) on the group's named
//   routes (slicer, sweeps, Cognitive Git, evolution, convert/harvest/chimera, mesh/skills, SLA governor + workspaces).
//   Groups whose routes are not all provable here stay open (db twin/query live in nexus-proxy; streamed answers cannot
//   be held back for a canary gate).
// Inputs/outputs: in-process routers on 127.0.0.1:0 with a management token; temp folders; loopback only.
// Trust boundaries: management token (CWE-306); caller headers (CWE-20); operator settings set by the test.
// Security controls verified: NIST SI-7 / CP-10 (exact restore; recovery time measured), AU-10 (journal), SI-7 canary gate.
// Dependencies: reqwest, sha2, hex, tokio, nexus-ollama (synthetic model) — existing dev/runtime deps.
// =============================================================================
use std::sync::Arc;

const TOKEN: &str = "fmv-xiv-profile-token";
const XIV_SOL_A: &str =
    "add an explicit lifetime parameter to parse_header and return a borrowed slice";
const XIV_SOL_B: &str = "pip install pyyaml inside the project venv then rerun the import";

/// (profile row, group name, routes) for the groups proved in this file.
const ROLLBACK_GROUPS: &[(u32, &str, &[(&str, &str)])] = &[
    (
        1817,
        "slicer",
        &[
            ("POST", "/v1/nexus/slices/configure"),
            ("POST", "/v1/nexus/models/carve"),
        ],
    ),
    (
        1818,
        "sweeps",
        &[
            ("POST", "/v1/nexus/sweeps/start"),
            ("POST", "/v1/nexus/sweeps/{id}/pause"),
            ("POST", "/v1/nexus/sweeps/{id}/resume"),
            ("GET", "/v1/nexus/sweeps/{id}/heatmap"),
        ],
    ),
    (
        1819,
        "state",
        &[
            ("POST", "/v1/nexus/state/fork"),
            ("POST", "/v1/nexus/state/revert"),
            ("POST", "/v1/nexus/state/diff"),
            ("POST", "/v1/nexus/state/merge"),
        ],
    ),
    (
        1820,
        "growth",
        &[
            ("POST", "/v1/nexus/growth/consolidate"),
            ("POST", "/v1/nexus/growth/unlearn"),
            ("GET", "/v1/nexus/growth/stacktrace/{id}"),
        ],
    ),
    (
        1821,
        "convert",
        &[
            ("POST", "/v1/nexus/convert/stream"),
            ("POST", "/v1/nexus/harvest/teacher"),
            ("POST", "/v1/nexus/chimera/graft"),
        ],
    ),
    (
        1822,
        "mesh",
        &[
            ("POST", "/v1/nexus/mesh/peers"),
            ("POST", "/v1/nexus/mesh/sync"),
            ("POST", "/v1/nexus/skills/export"),
            ("POST", "/v1/nexus/skills/import"),
        ],
    ),
    (
        1824,
        "sla-workspace",
        &[
            ("POST", "/v1/nexus/workspaces/create"),
            ("POST", "/v1/nexus/state/fork#sla"),
        ],
    ),
];

/// Canary rows and the rollback group each one gates. A streamed answer (sweep heatmap, convert/stream) is held back
/// until the gate has decided.
const CANARY_ROWS: &[(u32, u32)] = &[
    (1841, 1817),
    (1842, 1818),
    (1843, 1819),
    (1845, 1821),
    (1844, 1820),
    (1846, 1822),
    (1848, 1824),
];

/// Body for a route; `#sla` marks a POST that carries a per-request `sla_contract` (the governor of group 7).
fn route_body(m: &str, p: &str) -> (String, Vec<u8>) {
    if let Some(path) = p.strip_suffix("#sla") {
        return (path.to_string(), br#"{"branch_name": "sla-branch", "ssm_delta": [0.5], "sla_contract": {"max_latency_ms": 60000}}"#.to_vec());
    }
    (
        p.to_string(),
        if m == "POST" {
            b"{}".to_vec()
        } else {
            Vec::new()
        },
    )
}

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

/// CAP-1817 CAP-1818 CAP-1819 CAP-1820 CAP-1821 CAP-1822 CAP-1824: Transactional rollback and crash-recovery savepoint per API group
/// (slicer configure + carve; sweeps start/pause/resume + heatmap; Cognitive Git fork/revert/diff/merge; evolution consolidate/
/// unlearn/stacktrace; convert/stream, harvest/teacher, chimera/graft; mesh peers/sync + skills export/import; workspaces/create and
/// a call carrying a per-request `sla_contract`): with `x-nexus-savepoint: 1` every state transition of these routes is coupled to a
/// savepoint (in-memory state, growth plane, state folder files, and the persisted state file, journaled in the layer's SQLite undo
/// journal); an injected fault restores the state digest exactly, the persisted state file equals the pre-call file (so a crash after
/// the rollback recovers the pre-call state), and real mutations (a sweep start, a consolidate) leave no trace. Recovery is measured
/// (`restore_us`): the median over every faulted call, real mutations included, is under 1 ms in a debug test build.
#[tokio::test]
async fn xiv_profile_rollback_per_group() {
    use serde_json::json;
    let s = server("rollback", false, |l, _| l.engine.set_fault_injection(true)).await;
    let base = &s.base;
    let digest = || async { s.layer.engine.host_digest().await.unwrap() };
    let mut times = Vec::new();
    let mut bad = Vec::new();
    for (row, group, routes) in ROLLBACK_GROUPS {
        for (m, p) in routes.iter() {
            let (path, body) = route_body(m, p);
            let d0 = digest().await;
            let r = call(
                base,
                m,
                &path,
                &body,
                &[
                    ("x-nexus-savepoint", "1"),
                    ("x-nexus-fault", "after-handler"),
                ],
            )
            .await;
            let v = h(&r, "x-nexus-savepoint").unwrap_or("").to_string();
            let us: Option<u128> = v
                .split(';')
                .find_map(|kv| kv.strip_prefix("restore_us="))
                .and_then(|x| x.parse().ok());
            if r.status == 500
                && v.starts_with("rolled-back;reason=fault_injected")
                && digest().await == d0
                && us.is_some()
            {
                times.push(us.unwrap());
            } else {
                bad.push(format!("{row} {group} {m} {path}: {} {v}", r.status));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
    times.sort_unstable();
    let median = times[times.len() / 2];
    eprintln!(
        "restore_us over {} group routes: min {} median {} max {}",
        times.len(),
        times[0],
        median,
        times[times.len() - 1]
    );
    assert!(median > 0, "recovery time is measured");
    // The runtime's persisted Fourth Mode state file, parsed (serde_json::Value maps are key-sorted, so HashMap order
    // does not matter): after a rollback it must equal the pre-call file (crash recovery restarts from it).
    let sf = s
        .state
        .state_file
        .clone()
        .expect("the test runtime persists its state");
    let state_file = || -> serde_json::Value {
        std::fs::read(&sf)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(serde_json::Value::Null)
    };
    let restore_us = |r: &Reply| -> u128 {
        h(r, "x-nexus-savepoint")
            .unwrap_or("")
            .split(';')
            .find_map(|kv| kv.strip_prefix("restore_us="))
            .and_then(|x| x.parse().ok())
            .expect("restore_us")
    };
    let mut mut_times: Vec<u128> = Vec::new();
    // Journal rows closed as rolled_back for every faulted call.
    let j: serde_json::Value = serde_json::from_slice(
        &call(base, "GET", "/v1/nexus/layer/savepoints", b"", &[])
            .await
            .body,
    )
    .unwrap();
    let rows = j["savepoints"].as_array().unwrap();
    assert!(
        rows.iter()
            .filter(|r| r["outcome"] == "rolled_back" && r["reason"] == "fault_injected")
            .count()
            >= times.len()
    );
    // Real mutations are reverted.
    let start = json!({"sweep_id": "rb1", "workspace_id": "ws", "config": {"total_model_b": 20.0, "core_trunk_b": 0.5, "slice_size_b": 1.0, "concurrency_m": 2, "quorum_mode": "parallel_sweep"}, "policy": "incremental_turns"});
    let d0 = digest().await;
    let f0 = state_file();
    let (r, _) = post_json(
        base,
        "/v1/nexus/sweeps/start",
        start.clone(),
        &[
            ("x-nexus-savepoint", "1"),
            ("x-nexus-fault", "after-handler"),
        ],
    )
    .await;
    assert_eq!(r.status, 500);
    assert_eq!(digest().await, d0, "sweep start must be reverted");
    assert_eq!(
        state_file(),
        f0,
        "the persisted state file must match the restored memory"
    );
    mut_times.push(restore_us(&r));
    assert_eq!(
        call(base, "POST", "/v1/nexus/sweeps/rb1/pause", b"{}", &[])
            .await
            .status,
        404,
        "the reverted sweep does not exist"
    );
    let (r, _) = post_json(
        base,
        "/v1/nexus/sweeps/start",
        start,
        &[("x-nexus-savepoint", "1")],
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(h(&r, "x-nexus-savepoint")
        .unwrap()
        .starts_with("committed;"));
    let inputs = growth_rows(base).await;
    let d1 = digest().await;
    let f1 = state_file();
    let (r, _) = post_json(
        base,
        "/v1/nexus/growth/consolidate",
        consolidate_body(&inputs),
        &[
            ("x-nexus-savepoint", "1"),
            ("x-nexus-fault", "after-handler"),
        ],
    )
    .await;
    assert_eq!(r.status, 500);
    assert_eq!(digest().await, d1, "consolidate must be reverted");
    assert_eq!(
        state_file(),
        f1,
        "the persisted state file must match the restored memory"
    );
    mut_times.push(restore_us(&r));
    eprintln!("restore_us after real mutations (sweep start, consolidate): {mut_times:?}");
    // The < 1 ms promise: the median recovery over every faulted call, real mutations included, stays under 1 ms
    // (a debug test build; release builds are faster). Outliers are reported, not hidden.
    let mut all = times.clone();
    all.extend(mut_times.iter().copied());
    all.sort_unstable();
    let med = all[all.len() / 2];
    eprintln!(
        "restore_us over {} rollbacks: median {med} max {}",
        all.len(),
        all[all.len() - 1]
    );
    assert!(med < 1000, "median recovery {med} us is not under 1 ms");
}

/// CAP-1841 CAP-1842 CAP-1843 CAP-1844 CAP-1845 CAP-1846 CAP-1848: Canary regression gate and self-healing fallback per API group (slicer configure + carve; Cognitive Git
/// fork/revert/diff/merge; evolution consolidate/unlearn/stacktrace; mesh peers/sync + skills export/import; workspaces/create and a call carrying a
/// per-request `sla_contract`; the sweep group including its heatmap stream; the convert group, where a grafted model and its sidecar are only
/// published when the gate passes): with `x-nexus-canary: 1` each call runs inside a savepoint and the operator's sealed 128-prompt held-out canary suite
/// runs greedily on the model; output parity (`pass;rate=1.0000`) commits, while a suite the model no longer meets (rate 0.5 against baseline 1.0)
/// rolls every call of these groups back to the exact pre-call state and turns a success into `409 canary_regression`.
#[tokio::test]
async fn xiv_profile_canary_per_group() {
    let s = server("canary", true, |_, _| {}).await;
    let base = &s.base;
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
    let mut fail_suite = prompts.clone();
    for (_, e) in fail_suite.iter_mut().take(64) {
        e.push_str(" <regressed>");
    }
    let digest = || async { s.layer.engine.host_digest().await.unwrap() };
    // A started sweep, so the sweep group's heatmap answers with a real stream, and a graft that succeeds.
    let start = serde_json::json!({"sweep_id": "probe1", "workspace_id": "ws", "config": {"total_model_b": 20.0,
        "core_trunk_b": 0.5, "slice_size_b": 1.0, "concurrency_m": 2, "quorum_mode": "parallel_sweep"},
        "policy": "incremental_turns"});
    let (r, v) = post_json(base, "/v1/nexus/sweeps/start", start, &[]).await;
    assert_eq!(r.status, 200, "{v}");
    nexus_ollama::build_synthetic_moe_safetensors(&s.dir.join("base-a")).unwrap();
    std::fs::create_dir_all(s.dir.join("donor-b")).unwrap();
    for e in std::fs::read_dir(s.dir.join("base-a")).unwrap().flatten() {
        std::fs::copy(e.path(), s.dir.join("donor-b").join(e.file_name())).unwrap();
    }
    let graft = serde_json::json!({"base": "base-a", "donors": ["donor-b"], "align": false, "out": "chimera.nxm",
        "policy": "q8_0", "plan": [{"target": "model.layers.1.self_attn.q_proj.weight", "donor": "donor-b"}]})
    .to_string();
    let chimera = [
        s.dir.join("chimera.nxm"),
        s.dir.join("chimera.nxm.chimera.json"),
    ];
    let heatmap = "/v1/nexus/sweeps/probe1/heatmap?max_events=1&interval_ms=50";
    let canary = [("x-nexus-canary", "1")];
    install_canary(&s.state, "m.nexus", fail_suite.clone(), 1.0, 0.0, 2, None).unwrap();
    let r = call(base, "GET", heatmap, b"", &canary).await;
    let text = String::from_utf8_lossy(&r.body).to_string();
    assert_eq!(r.status, 409, "{text}");
    assert!(!text.contains("event: heatmap"), "{text}");
    let r = call(
        base,
        "POST",
        "/v1/nexus/chimera/graft",
        graft.as_bytes(),
        &canary,
    )
    .await;
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.body));
    assert!(chimera.iter().all(|p| !p.exists()), "nothing published");
    install_canary(&s.state, "m.nexus", prompts.clone(), 1.0, 0.0, 2, None).unwrap();
    let r = call(base, "GET", heatmap, b"", &canary).await;
    assert_eq!(r.status, 200);
    assert!(String::from_utf8_lossy(&r.body).contains("event: heatmap"));
    let r = call(
        base,
        "POST",
        "/v1/nexus/chimera/graft",
        graft.as_bytes(),
        &canary,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(chimera.iter().all(|p| p.is_file()), "published on commit");
    let groups: Vec<(u32, &[(&str, &str)])> = CANARY_ROWS
        .iter()
        .map(|(row, rb)| (*row, ROLLBACK_GROUPS.iter().find(|g| g.0 == *rb).unwrap().2))
        .collect();
    let mut bad = Vec::new();
    install_canary(&s.state, "m.nexus", prompts.clone(), 1.0, 0.0, 2, None).unwrap();
    for (row, routes) in &groups {
        for (m, p) in routes.iter() {
            let (path, body) = route_body(m, p);
            let plain = call(base, m, &path, &body, &[]).await;
            let r = call(base, m, &path, &body, &[("x-nexus-canary", "1")]).await;
            let v = h(&r, "x-nexus-canary").unwrap_or("");
            if !(v.starts_with("pass;rate=1.0000;baseline=1.0000;prompts=128;sealed=")
                && r.status == plain.status
                && h(&r, "x-nexus-savepoint").is_some())
            {
                bad.push(format!(
                    "pass {row} {path}: {} vs {} {v}",
                    r.status, plain.status
                ));
            }
        }
    }
    // Row 1847, runtime half (`db/twin` + `db/query` run in nexus-proxy and are gated there): the latent bus.
    let pkt = nexus_runtime::latent_bus::LatentPacket::new("slice-a", "slice-b", &[0.25, -0.5]);
    let r = latent(base, &pkt, &canary).await;
    assert!(h(&r, "x-nexus-canary").is_some_and(|v| v.starts_with("pass;rate=1.0000")));
    assert_eq!(r.status, 204, "delivered and committed");
    install_canary(&s.state, "m.nexus", fail_suite, 1.0, 0.0, 2, None).unwrap();
    let d0 = digest().await;
    let pkt = nexus_runtime::latent_bus::LatentPacket::new("slice-c", "slice-d", &[1.0]);
    let r = latent(base, &pkt, &canary).await;
    assert_eq!(r.status, 409, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(digest().await, d0, "no packet stays queued");
    for (row, routes) in &groups {
        for (m, p) in routes.iter() {
            let (path, body) = route_body(m, p);
            let plain = call(base, m, &path, &body, &[]).await.status;
            let d0 = digest().await;
            let r = call(base, m, &path, &body, &[("x-nexus-canary", "1")]).await;
            let v = h(&r, "x-nexus-canary").unwrap_or("");
            let expect = if plain < 400 { 409 } else { plain };
            if !(v.starts_with("regression;rate=0.5000;baseline=1.0000;prompts=128")
                && r.status == expect
                && digest().await == d0
                && h(&r, "x-nexus-savepoint").is_some_and(|x| x.starts_with("rolled-back")))
            {
                bad.push(format!(
                    "fail {row} {path}: {} (plain {plain}) {v}",
                    r.status
                ));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:?}");
}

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

/// CAP-1849 CAP-1850: Adaptive hardware proprioception and power-budget scaling for the elastic slicer group (`POST /slices/configure`,
/// `/models/carve`) and the sweep group (`POST /sweeps/start`, `/sweeps/{id}/pause`, `/resume`, `GET /sweeps/{id}/heatmap`): with
/// `x-nexus-backpressure: 1` the live RAM headroom (here a fake sysfs: 80 %, 15 %, 5 % free of 16 GiB) sets the width factor; the active
/// cell width follows it (configure and sweep start step `#B` down through the RAM-ceiling planner, carve grants floor(budget x factor)
/// cells and returns exactly that many), every route of both groups reports `x-nexus-proprioception`, concurrency is capped by the
/// factor (2 cores at 0.50 -> 1 call: a held slot sheds the next call with 503 + retry-after 1), and at the critical level state-changing
/// calls of both groups are shed before the handler while the heatmap read is still served.
#[tokio::test]
async fn xiv_profile_proprioception_slicer_and_sweeps() {
    use serde_json::json;
    let tmp = std::env::temp_dir().join(format!("nexus_fmv_xivprof_bp_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let total = 16 * 1024 * 1024;
    let healthy = fake_root(&tmp, "healthy", total * 8 / 10, total);
    let tight = fake_root(&tmp, "tight", total * 15 / 100, total);
    let critical = fake_root(&tmp, "critical", total * 5 / 100, total);
    let s = server("bp", false, |_, _| {}).await;
    let base = &s.base;
    let bp: &[(&str, &str)] = &[("x-nexus-backpressure", "1")];
    let plan = json!({"total_model_b": 600.0, "core_trunk_b": 0.5, "slice_size_b": 8.0, "concurrency_m": 4, "quorum_mode": "parallel_sweep"});
    let (dm, df) = (32usize, 32usize);
    let vals = |k: u64, n: usize| -> Vec<f32> {
        (0..n)
            .map(|i| (((i as u64 * 2654435761 + k) % 1000) as f32 / 500.0) - 1.0)
            .collect()
    };
    let carve = json!({"d_model": dm, "d_ff": df, "neurons_per_cell": 2, "gate": vals(1, dm * df), "up": vals(2, dm * df), "down": vals(3, dm * df), "domain_query": vals(4, 64), "budget_cells": 8});
    let start = |id: &str| json!({"sweep_id": id, "workspace_id": "ws", "config": plan.clone(), "policy": "incremental_turns"});
    let mut out = Vec::new();
    for (name, root, factor) in [("healthy", &healthy, "1.00"), ("tight", &tight, "0.50")] {
        s.layer.engine.set_proprio(Some(root.clone()), 4);
        let (r1, v1) = post_json(base, "/v1/nexus/slices/configure", plan.clone(), bp).await;
        let (r2, v2) = post_json(base, "/v1/nexus/models/carve", carve.clone(), bp).await;
        let (r3, v3) = post_json(base, "/v1/nexus/sweeps/start", start(name), bp).await;
        assert_eq!(
            (r1.status, r2.status, r3.status),
            (200, 200, 200),
            "{name}: {v1} {v2} {v3}"
        );
        for r in [&r1, &r2, &r3] {
            assert!(
                h(r, "x-nexus-proprioception")
                    .unwrap()
                    .starts_with(&format!("factor={factor};")),
                "{name}"
            );
        }
        for (m, p) in [
            ("POST", format!("/v1/nexus/sweeps/{name}/pause")),
            ("POST", format!("/v1/nexus/sweeps/{name}/resume")),
            (
                "GET",
                format!("/v1/nexus/sweeps/{name}/heatmap?max_events=1&interval_ms=50"),
            ),
        ] {
            let r = call(base, m, &p, if m == "POST" { b"{}" } else { b"" }, bp).await;
            assert_eq!(r.status, 200, "{name} {p}");
            assert!(
                h(&r, "x-nexus-proprioception")
                    .unwrap()
                    .starts_with(&format!("factor={factor};")),
                "{name} {p}"
            );
        }
        assert_eq!(
            v2["carved_cell_ids"].as_array().unwrap().len() as u64,
            v2["budget_cells_granted"].as_u64().unwrap()
        );
        out.push((
            v1["config"]["slice_size_b"].as_f64().unwrap(),
            v2["budget_cells_granted"].as_u64().unwrap(),
            v3["ram_ceiling"]["granted"]["slice_size_b"]
                .as_f64()
                .unwrap(),
        ));
    }
    let ((c1, k1, w1), (c2, k2, w2)) = (out[0], out[1]);
    assert_eq!((k1, k2), (8, 4), "carve width follows the factor");
    assert!(
        c2 < c1 && w2 < w1,
        "#B must step down under pressure: configure {c1}->{c2}, sweep start {w1}->{w2}"
    );
    // Concurrency follows the factor: 2 cores at 0.50 -> one call at a time.
    s.layer.engine.set_proprio(Some(tight.clone()), 2);
    let slow = slow_post(base, "/v1/nexus/sweeps/start", bp).await;
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let shed = call(
        base,
        "GET",
        "/v1/nexus/sweeps/tight/heatmap?max_events=1&interval_ms=50",
        b"",
        bp,
    )
    .await;
    assert_eq!((shed.status, h(&shed, "retry-after")), (503, Some("1")));
    slow.abort();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    // Critical headroom: writes of both groups shed before the handler, the heatmap read still served.
    s.layer.engine.set_proprio(Some(critical.clone()), 4);
    for p in [
        "/v1/nexus/slices/configure",
        "/v1/nexus/models/carve",
        "/v1/nexus/sweeps/start",
        "/v1/nexus/sweeps/tight/pause",
        "/v1/nexus/sweeps/tight/resume",
    ] {
        let r = call(base, "POST", p, b"{}", bp).await;
        assert_eq!(r.status, 503, "{p}");
        assert!(
            String::from_utf8_lossy(&r.body).contains("backpressure_shed"),
            "{p}"
        );
    }
    let r = call(
        base,
        "GET",
        "/v1/nexus/sweeps/tight/heatmap?max_events=1&interval_ms=50",
        b"",
        bp,
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(h(&r, "x-nexus-proprioception")
        .unwrap()
        .starts_with("factor=0.25;level=3"));
}

/// One binary latent exchange with the management token and optional layer headers.
async fn latent(
    base: &str,
    packet: &nexus_runtime::latent_bus::LatentPacket,
    extra: &[(&str, &str)],
) -> Reply {
    let c = nexus_tls::http_client();
    let mut r = c
        .post(format!("{base}/v1/nexus/latent/exchange"))
        .header("content-type", nexus_runtime::latent_bus::LATENT_MIME)
        .bearer_auth(TOKEN)
        .body(packet.encode().unwrap());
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

/// CAP-1823: Transactional rollback and crash-recovery savepoint for the co-processor group, runtime half (the binary latent bus;
/// `db/twin` + `db/query` live in nexus-proxy and are proved by `xiv_proxy_profile_rollback_db_group`): with `x-nexus-savepoint: 1`
/// the latent bus mailboxes are part of the savepoint, so a `POST /v1/nexus/latent/exchange` that faults after its handler queued a
/// packet is rolled back exactly (state digest equal, the recipient's poll finds nothing) in under 1 ms (`restore_us`, a debug build);
/// without the fault the packet is delivered and the recipient receives the same bytes.
#[tokio::test]
async fn xiv_profile_rollback_latent_exchange() {
    use nexus_runtime::latent_bus::LatentPacket;
    let s = server("rollback_latent", false, |l, _| {
        l.engine.set_fault_injection(true)
    })
    .await;
    let base = &s.base;
    let pkt = LatentPacket::new("slice-a", "slice-b", &[0.25, -0.5, 1.0, 0.125]);
    let mut times = Vec::new();
    for _ in 0..9 {
        let d0 = s.layer.engine.host_digest().await.unwrap();
        let r = latent(
            base,
            &pkt,
            &[
                ("x-nexus-savepoint", "1"),
                ("x-nexus-fault", "after-handler"),
            ],
        )
        .await;
        let v = h(&r, "x-nexus-savepoint").unwrap_or("").to_string();
        assert_eq!(r.status, 500, "{v}");
        assert!(v.starts_with("rolled-back;reason=fault_injected"), "{v}");
        assert_eq!(
            s.layer.engine.host_digest().await.unwrap(),
            d0,
            "the queued packet is rolled back"
        );
        times.push(
            v.split(';')
                .find_map(|kv| kv.strip_prefix("restore_us="))
                .and_then(|x| x.parse::<u128>().ok())
                .expect("restore_us"),
        );
    }
    // Nothing is waiting for slice-b after the faulted calls.
    let r = latent(base, &LatentPacket::poll("slice-b"), &[]).await;
    assert_eq!(r.status, 204, "a rolled-back packet must not be delivered");
    assert_eq!(h(&r, "x-nexus-latent-backlog"), Some("0"));
    // Without a fault the savepoint commits and the packet is delivered byte-exact.
    let r = latent(base, &pkt, &[("x-nexus-savepoint", "1")]).await;
    assert!(r.status < 300, "{}", r.status);
    assert!(h(&r, "x-nexus-savepoint")
        .unwrap_or("")
        .starts_with("committed;"));
    let r = latent(base, &LatentPacket::poll("slice-b"), &[]).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, pkt.encode().unwrap());
    times.sort_unstable();
    let med = times[times.len() / 2];
    eprintln!("latent exchange restore_us: {times:?}");
    assert!(med < 1000, "median recovery {med} us is not under 1 ms");
}

/// Parses `k=v;k=v` uncertainty headers.
fn unc(r: &Reply, k: &str) -> std::collections::BTreeMap<String, String> {
    h(r, k)
        .unwrap_or("")
        .split(';')
        .filter_map(|kv| kv.split_once('='))
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

fn uf(m: &std::collections::BTreeMap<String, String>, k: &str) -> f64 {
    m.get(k).and_then(|v| v.parse().ok()).unwrap_or(f64::NAN)
}

/// Deterministic 64-bit LCG (no extra dependency).
struct Lcg(u64);
impl Lcg {
    fn next_f64(&mut self) -> f64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 11) as f64 / (1u64 << 53) as f64
    }
}

/// CAP-1857: Cross-slice epistemic uncertainty for the elastic slicer group (`POST /v1/nexus/slices/configure`, `POST /v1/nexus/models/carve`)
/// with `x-nexus-epistemic: 1`. configure reports the granted plan's one-cycle bound (model `plan-fpc-bound`: n = M visited of
/// N = ceil((total - trunk) / #B) slices, epistemic = 0.25 / n * (N - n) / (N - 1)); a simulation over 4,000 sampled populations checks the
/// bound covers the real sampling variance and 2-sigma coverage is at least 95 %. carve reports a Monte Carlo split (model
/// `carve-truncation-mc`): epistemic = mean squared gap between the ternary parent FFN and the carved cells, aleatoric = the parent's
/// quantization residual against the float FFN; 256 fresh held-out probes reproduce the reported epistemic within a factor of 2, a carve that
/// keeps every cell reports epistemic 0, a smaller budget reports more. The bound is carried across a multi-hop pipeline (variances add).
#[tokio::test]
async fn xiv_profile_epistemic_slicer() {
    use serde_json::json;
    let s = server("epi_slicer", false, |_, _| {}).await;
    let base = &s.base;
    let ep: &[(&str, &str)] = &[("x-nexus-epistemic", "1")];
    // configure: a plan that fits the RAM ceiling (no scale-down), so the granted plan equals the request.
    let cfg = json!({"total_model_b": 4.0, "core_trunk_b": 0.5, "slice_size_b": 0.5, "concurrency_m": 2, "quorum_mode": "parallel_sweep"});
    let r = call(
        base,
        "POST",
        "/v1/nexus/slices/configure",
        cfg.to_string().as_bytes(),
        ep,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(
        h(&r, "x-nexus-ram-ceiling")
            .unwrap_or("")
            .contains("\"scaled_down\":false"),
        "{:?}",
        h(&r, "x-nexus-ram-ceiling")
    );
    let hop = unc(&r, "x-nexus-uncertainty-hop");
    assert_eq!(
        hop.get("model").map(String::as_str),
        Some("plan-fpc-bound"),
        "{hop:?}"
    );
    let (big_n, n) = (7.0f64, 2.0f64); // ceil((4.0 - 0.5) / 0.5) = 7 slices, M = 2 per cycle
    let bound = 0.25 / n * (big_n - n) / (big_n - 1.0);
    assert!((uf(&hop, "epistemic") - bound).abs() < 1e-12, "{hop:?}");
    assert!((uf(&hop, "mean") - n / big_n).abs() < 1e-12);
    assert_eq!(hop.get("slices").map(String::as_str), Some("2"));
    // The bound covers: sample n of N slices without replacement from populations with every possible finding count.
    let mut rng = Lcg(0x1857);
    let (mut covered, mut trials) = (0usize, 0usize);
    for k in 0..=7usize {
        let pop: Vec<f64> = (0..7).map(|i| if i < k { 1.0 } else { 0.0 }).collect();
        let p = k as f64 / 7.0;
        let mut sq = 0.0;
        for _ in 0..500 {
            let mut idx: Vec<usize> = (0..7).collect();
            for i in 0..2 {
                let j = i + (rng.next_f64() * (7 - i) as f64) as usize;
                idx.swap(i, j.min(6));
            }
            let est = (pop[idx[0]] + pop[idx[1]]) / 2.0;
            sq += (est - p).powi(2);
            covered += usize::from((est - p).abs() <= 2.0 * bound.sqrt() + 1e-12);
            trials += 1;
        }
        assert!(
            sq / 500.0 <= bound * 1.15,
            "population with {k} findings: variance {} above the bound {bound}",
            sq / 500.0
        );
    }
    assert!(
        covered as f64 / trials as f64 >= 0.95,
        "coverage {covered}/{trials}"
    );
    // Two hops: the incoming bound is added.
    let r2 = call(
        base,
        "POST",
        "/v1/nexus/slices/configure",
        cfg.to_string().as_bytes(),
        &[
            ("x-nexus-epistemic", "1"),
            ("x-nexus-uncertainty-in", "0.5,0.01,0.02"),
            ("x-nexus-uncertainty-hops", "1"),
        ],
    )
    .await;
    let out = unc(&r2, "x-nexus-uncertainty");
    assert!(
        (uf(&out, "epistemic") - (0.02 + bound)).abs() < 1e-12
            && (uf(&out, "aleatoric") - 0.26).abs() < 1e-12,
        "{out:?}"
    );
    assert_eq!(out.get("hops").map(String::as_str), Some("2"));

    // carve: random FFN, 8 cells of 8 neurons.
    let (d_model, d_ff, npc) = (16usize, 64usize, 8usize);
    let mut g = Lcg(0xca7e);
    let mut w = |n: usize| -> Vec<f32> {
        (0..n)
            .map(|_| ((g.next_f64() * 2.0 - 1.0) * 0.5) as f32)
            .collect()
    };
    let (gate, up, down) = (w(d_model * d_ff), w(d_model * d_ff), w(d_model * d_ff));
    let query: Vec<f32> = w(64);
    let body = |budget: usize| {
        json!({"d_model": d_model, "d_ff": d_ff, "neurons_per_cell": npc, "gate": gate, "up": up, "down": down, "domain_query": query, "budget_cells": budget}).to_string()
    };
    let carve = |budget: usize| {
        let b = body(budget);
        async move {
            call(
                base,
                "POST",
                "/v1/nexus/models/carve",
                b.as_bytes(),
                &[("x-nexus-epistemic", "1")],
            )
            .await
        }
    };
    let r3 = carve(3).await;
    assert_eq!(r3.status, 200, "{}", String::from_utf8_lossy(&r3.body));
    let h3 = unc(&r3, "x-nexus-uncertainty-hop");
    assert_eq!(
        h3.get("model").map(String::as_str),
        Some("carve-truncation-mc"),
        "{h3:?}"
    );
    let (e3, a3, m3) = (uf(&h3, "epistemic"), uf(&h3, "aleatoric"), uf(&h3, "mean"));
    assert!(e3 > 0.0 && a3 > 0.0 && m3 > 0.0 && m3 < 1.0, "{h3:?}");
    // Held-out check: fresh probes, independent seed, on the same parent cells.
    let j: serde_json::Value = serde_json::from_slice(&r3.body).unwrap();
    let ids: Vec<u32> = j["carved_cell_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap() as u32)
        .collect();
    let parent = nexus_ollama::safetensors_nx::compile_ffn_to_cell_major(
        0,
        d_model,
        d_ff,
        npc,
        &gate,
        &up,
        &down,
        "carve-route",
        "unknown",
    )
    .unwrap();
    let idx: Vec<usize> = ids
        .iter()
        .map(|id| parent.iter().position(|c| c.cell_id == *id).unwrap())
        .collect();
    let (trunc, quant, _, _) = nexus_runtime::xiv_epistemic::carve_gaps(
        &parent,
        &idx,
        &gate,
        &up,
        &down,
        d_model,
        d_ff,
        0xbeef_0001,
        256,
    )
    .unwrap();
    assert!(
        trunc > e3 / 2.0 && trunc < e3 * 2.0,
        "held-out truncation {trunc} vs reported {e3}"
    );
    assert!(
        quant > a3 / 2.0 && quant < a3 * 2.0,
        "held-out quantization {quant} vs reported {a3}"
    );
    // Keeping every cell leaves nothing unknown; a smaller budget knows less.
    let all = unc(&carve(8).await, "x-nexus-uncertainty-hop");
    assert_eq!(uf(&all, "epistemic"), 0.0, "{all:?}");
    let one = unc(&carve(1).await, "x-nexus-uncertainty-hop");
    assert!(uf(&one, "epistemic") > e3, "{one:?} vs {h3:?}");
    // Without the header nothing is computed or added.
    assert!(h(
        &call(
            base,
            "POST",
            "/v1/nexus/models/carve",
            body(3).as_bytes(),
            &[]
        )
        .await,
        "x-nexus-uncertainty"
    )
    .is_none());
}

/// Tenant folders under `<models>/.tenants/` (names only).
fn tenant_folders(dir: &std::path::Path) -> std::collections::BTreeSet<String> {
    std::fs::read_dir(dir.join(".tenants"))
        .map(|rd| {
            rd.flatten()
                .map(|e| e.file_name().to_string_lossy().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// The `data:` JSON events of an SSE body.
fn sse_events(body: &[u8]) -> Vec<serde_json::Value> {
    String::from_utf8_lossy(body)
        .lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .filter_map(|d| serde_json::from_str(d.trim()).ok())
        .collect()
}

/// CAP-1837: Multi-tenant namespace isolation for the convert / harvest / chimera group (`POST /v1/nexus/convert/stream` + its job scorecard,
/// `POST /v1/nexus/harvest/teacher`, `POST /v1/nexus/chimera/graft`): with `x-nexus-tenant` / `x-nexus-workspace` every model file, dataset row
/// and student cell of these routes lives in the caller's own folder `<models>/.tenants/t-<16 hex>/`: a teacher, source or base in the shared
/// folder or in another tenant's folder is not found; a tenant's harvest writes its rows to its own ledger file (the shared ledger is untouched)
/// and trains its own growth plane (the shared plane digest is unchanged); the teacher engine is loaded from the tenant folder, not the shared
/// cache; a tenant's convert job scorecard is visible only to that tenant (404 to another tenant and to an unscoped caller); the shared Ollama
/// store is refused under a tenant (403); graft output and provenance sidecar stay in the tenant folder. Without tenant headers nothing changes.
#[tokio::test]
async fn xiv_profile_tenant_convert_harvest_graft() {
    use serde_json::json;
    let s = server("tenant_models", true, |_, _| {}).await;
    let base = &s.base;
    let a: &[(&str, &str)] = &[("x-nexus-tenant", "acme"), ("x-nexus-workspace", "w1")];
    let b: &[(&str, &str)] = &[("x-nexus-tenant", "globex")];
    // First calls create each tenant's private folder (and find nothing there).
    let before = tenant_folders(&s.dir);
    let r = call(
        base,
        "POST",
        "/v1/nexus/convert/stream",
        json!({"source": "src.gguf", "out": "a.nxm"})
            .to_string()
            .as_bytes(),
        a,
    )
    .await;
    assert_eq!(
        r.status,
        404,
        "the shared folder's files are not the tenant's: {}",
        String::from_utf8_lossy(&r.body)
    );
    let fa: Vec<String> = tenant_folders(&s.dir)
        .difference(&before)
        .cloned()
        .collect();
    assert_eq!(fa.len(), 1);
    let dir_a = s.dir.join(".tenants").join(&fa[0]);
    let before = tenant_folders(&s.dir);
    assert_eq!(
        call(
            base,
            "POST",
            "/v1/nexus/convert/stream",
            json!({"source": "src.gguf", "out": "b.nxm"})
                .to_string()
                .as_bytes(),
            b
        )
        .await
        .status,
        404
    );
    let fb: Vec<String> = tenant_folders(&s.dir)
        .difference(&before)
        .cloned()
        .collect();
    assert_eq!(fb.len(), 1);
    assert_ne!(fa[0], fb[0]);
    assert!(fa[0].starts_with("t-") && fa[0].len() == 18);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&dir_a).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    // Harvest: the teacher m.nexus is in the shared folder only -> not found for tenant A until it is in A's folder.
    let probes: Vec<serde_json::Value> = (0..6)
        .map(|i| json!({"prompt": format!("probe {i}: hello world number {i}")}))
        .collect();
    let hv = json!({"teacher_model": "m.nexus", "probes": probes, "max_tokens": 6, "layer": 9, "domain": "tenant-harvest"}).to_string();
    assert_eq!(
        call(base, "POST", "/v1/nexus/harvest/teacher", hv.as_bytes(), a)
            .await
            .status,
        404
    );
    std::fs::copy(s.dir.join("m.nexus"), dir_a.join("m.nexus")).unwrap();
    let shared_rows = s.state.dataset_ledger.read().await.rows.len();
    let shared_plane = std::fs::read_dir(s.dir.join(".growth"))
        .map(|r| r.count())
        .unwrap_or(0);
    let loaded = || async {
        serde_json::from_slice::<serde_json::Value>(
            &call(base, "GET", "/api/ps", b"", &[]).await.body,
        )
        .unwrap()["models"]
            .as_array()
            .map(|v| v.len())
            .unwrap_or(0)
    };
    let engines_before = loaded().await;
    let r = call(base, "POST", "/v1/nexus/harvest/teacher", hv.as_bytes(), a).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let j: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let n = j["harvested"].as_u64().unwrap() as usize;
    assert!(n >= 2, "{j}");
    assert_eq!(j["student"]["hot_swapped"], true, "{j}");
    assert_eq!(
        s.state.dataset_ledger.read().await.rows.len(),
        shared_rows,
        "the shared ledger is untouched"
    );
    let led: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir_a.join("dataset_ledger.json")).unwrap()).unwrap();
    assert_eq!(
        led["rows"].as_object().unwrap().len(),
        n,
        "the rows are in the tenant's own ledger"
    );
    assert!(
        dir_a.join(".growth").is_dir(),
        "student cells trained into the tenant's own growth plane"
    );
    assert_eq!(
        std::fs::read_dir(s.dir.join(".growth"))
            .map(|r| r.count())
            .unwrap_or(0),
        shared_plane,
        "shared plane untouched"
    );
    assert_eq!(
        loaded().await,
        engines_before,
        "the tenant's teacher did not enter the shared engine cache"
    );
    // Tenant B cannot use A's teacher; an unscoped caller still uses the shared folder and shared ledger.
    assert_eq!(
        call(base, "POST", "/v1/nexus/harvest/teacher", hv.as_bytes(), b)
            .await
            .status,
        404
    );
    let r = call(
        base,
        "POST",
        "/v1/nexus/harvest/teacher",
        hv.as_bytes(),
        &[],
    )
    .await;
    assert_eq!(r.status, 200);
    assert!(
        s.state.dataset_ledger.read().await.rows.len() > shared_rows,
        "unscoped harvest writes the shared ledger as before"
    );
    assert_eq!(
        loaded().await,
        engines_before + 1,
        "the unscoped teacher does use the shared cache (the check above is live)"
    );

    // Convert: a GGUF in A's folder converts into A's folder; its scorecard is A's alone.
    nexus_ollama::build_synthetic_transformer_gguf(&dir_a.join("src.gguf")).unwrap();
    let r = call(
        base,
        "POST",
        "/v1/nexus/convert/stream",
        json!({"source": "src.gguf", "out": "a.nxm"})
            .to_string()
            .as_bytes(),
        a,
    )
    .await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let done = sse_events(&r.body)
        .into_iter()
        .find(|e| e["phase"] == "done")
        .expect("done event");
    let job = done["job_id"].as_str().unwrap().to_string();
    assert!(dir_a.join("a.nxm").is_file() && !s.dir.join("a.nxm").exists());
    let sc = format!("/v1/nexus/convert/{job}/scorecard");
    assert_eq!(call(base, "GET", &sc, b"", a).await.status, 200);
    assert_eq!(
        call(base, "GET", &sc, b"", b).await.status,
        404,
        "another tenant cannot read the job"
    );
    assert_eq!(
        call(base, "GET", &sc, b"", &[]).await.status,
        404,
        "an unscoped caller cannot read the job"
    );
    assert_eq!(
        call(
            base,
            "POST",
            "/v1/nexus/convert/stream",
            json!({"source": "src.gguf", "out": "x.nxm"})
                .to_string()
                .as_bytes(),
            &[]
        )
        .await
        .status,
        404,
        "A's source is not in the shared folder"
    );
    assert_eq!(
        call(
            base,
            "POST",
            "/v1/nexus/convert/stream",
            json!({"source": "ollama:any", "out": "o.nxm"})
                .to_string()
                .as_bytes(),
            a
        )
        .await
        .status,
        403
    );

    // Graft: base and donor in A's folder; the chimera and its sidecar stay there; B and an unscoped caller find no base.
    nexus_ollama::build_synthetic_moe_safetensors(&dir_a.join("base-a")).unwrap();
    std::fs::create_dir_all(dir_a.join("donor-b")).unwrap();
    for e in std::fs::read_dir(dir_a.join("base-a")).unwrap().flatten() {
        std::fs::copy(e.path(), dir_a.join("donor-b").join(e.file_name())).unwrap();
    }
    let target = "model.layers.1.self_attn.q_proj.weight";
    let gb = json!({"base": "base-a", "donors": ["donor-b"], "plan": [{"target": target, "donor": "donor-b"}], "align": false, "out": "chimera.nxm", "policy": "q8_0"}).to_string();
    let r = call(base, "POST", "/v1/nexus/chimera/graft", gb.as_bytes(), a).await;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert!(
        dir_a.join("chimera.nxm").is_file() && dir_a.join("chimera.nxm.chimera.json").is_file()
    );
    assert!(!s.dir.join("chimera.nxm").exists());
    assert_eq!(
        call(base, "POST", "/v1/nexus/chimera/graft", gb.as_bytes(), b)
            .await
            .status
            / 100,
        4
    );
    assert_eq!(
        call(base, "POST", "/v1/nexus/chimera/graft", gb.as_bytes(), &[])
            .await
            .status
            / 100,
        4
    );
    assert!(!s
        .dir
        .join(".tenants")
        .join(&fb[0])
        .join("chimera.nxm")
        .exists());
}
