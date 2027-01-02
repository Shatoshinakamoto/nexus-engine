// =============================================================================
// File: crates/nexus-runtime/tests/desktop_tasks_server.rs
// Scope: desktop parity part 2 (owner 2026-12-01, thread "Bring command-line-only tools into the desktop app").
// Purpose: Drives the routes that bring the last command-line-only tools into NEXUS Desktop, over real HTTP on a
//          loopback server with deterministic synthetic models:
//            - the management token guards every new route, reads included (CWE-306);
//            - big-model slice plan, slice run (a task) and slice fuse (a confirmed task that writes a new folder in
//              the models folder and refuses an existing name, CWE-73);
//            - bad paths (relative, link, wrong type) are refused (CWE-22, CWE-59);
//            - the GPU tensor list and the GPU check task (the check may find no hardware adapter in CI: the task
//              must still end, never hang);
//            - `.nxu` signing with the runtime's own key (here a throwaway key file), packing to `.nxz` and unpacking
//              back to the identical bytes;
//            - music and speech tasks answer 503 when their models are not installed (no fake audio).
// Trust boundaries: HTTP from a local test client to 127.0.0.1; files in a per-test folder under Cargo's target tmp.
// Security controls exercised: CWE-306, CWE-22, CWE-59, CWE-73, UNX-SR-24 (confirmed), NIST SI-7 (signed updates).
// Dependencies: nexus_runtime, nexus_ollama (synthetic fixtures), reqwest and tokio (existing dev dependencies).
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::Arc;

use nexus_ollama::{
    build_synthetic_moe_safetensors, build_synthetic_packed_moe_gguf, compile_safetensors,
    CompileOptions, QuantPolicy,
};
use nexus_runtime::native_io::{encode, write_streaming, Dt, PlannedTensor};
use nexus_runtime::{build_router, RuntimeAppState};
use serde_json::{json, Value};

const TOKEN: &str = "test-token";

fn tmp(label: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("desk_tasks_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

async fn serve(models: &Path) -> String {
    let mut state = RuntimeAppState::new(models, Some(512));
    state.management_token = Some(TOKEN.to_string());
    let app = build_router(Arc::new(state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    base
}

async fn call(
    c: &reqwest::Client,
    base: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
    token: bool,
) -> (u16, Value) {
    let url = format!("{base}{path}");
    let mut req = if method == "GET" {
        c.get(url)
    } else {
        c.post(url)
    };
    if let Some(b) = body {
        req = req
            .header("content-type", "application/json")
            .body(b.to_string());
    }
    if token {
        req = req.header("authorization", format!("Bearer {TOKEN}"));
    }
    let r = req.send().await.unwrap();
    let s = r.status().as_u16();
    (s, r.json().await.unwrap_or(Value::Null))
}

/// Polls a task until it is no longer running (at most ~120 s).
async fn wait(c: &reqwest::Client, base: &str, id: &str) -> Value {
    for _ in 0..1200 {
        let (s, v) = call(c, base, "GET", &format!("/v1/nexus/tasks/{id}"), None, true).await;
        assert_eq!(s, 200, "{v}");
        if v["state"] != "running" {
            return v;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    panic!("task {id} did not finish");
}

#[tokio::test]
async fn desktop_tasks_cover_slices_gpu_updates_and_media() {
    let dir = tmp("all");
    let models = dir.join("models");
    std::fs::create_dir_all(&models).unwrap();
    // A synthetic MoE GGUF for the big-model tools and a compiled .nexus for the GPU tensor list.
    let gguf = build_synthetic_packed_moe_gguf(&dir.join("moe.gguf")).unwrap();
    let src = dir.join("src");
    std::fs::create_dir_all(&src).unwrap();
    build_synthetic_moe_safetensors(&src).unwrap();
    let opts = CompileOptions {
        policy: QuantPolicy::Q8_0,
        group_size: 32,
        verify_digest: false,
    };
    compile_safetensors(&src, &models.join("moe.nexus"), &opts).unwrap();
    // SECURITY: a throwaway signing key for this test, never the user's key.
    std::env::set_var("NEXUS_UPDATE_KEY", dir.join("test-key.pk8"));

    let base = serve(&models).await;
    let c = nexus_tls::http_client();
    let g = gguf.to_string_lossy().to_string();

    // 1. Management token on every new route, reads included (CWE-306).
    for (m, p) in [
        ("POST", "/v1/nexus/slices/plan"),
        ("POST", "/v1/nexus/tasks/slice-run"),
        ("POST", "/v1/nexus/tasks/gpu-check"),
        ("GET", "/v1/nexus/gpu/adapters"),
        ("POST", "/v1/nexus/gpu/tensors"),
        ("POST", "/v1/nexus/updates/pack"),
        ("POST", "/v1/nexus/tasks/music"),
        ("GET", "/v1/nexus/tasks"),
        ("GET", "/v1/nexus/tasks/task_000000000000000000000000"),
    ] {
        let (s, _) = call(&c, &base, m, p, Some(json!({})), false).await;
        assert_eq!(s, 401, "{m} {p} must need the token");
    }

    // 2. Slice plan.
    let (s, plan) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/slices/plan",
        Some(json!({"model": g, "max_slice_mib": 16})),
        true,
    )
    .await;
    assert_eq!(s, 200, "{plan}");
    assert!(plan["slices"].as_u64().unwrap() >= 1);
    assert!(plan["total_params"].as_u64().unwrap() > 0);
    // Paths: relative, wrong type and links are refused (CWE-22, CWE-59).
    for bad in ["moe.gguf", "/etc/passwd"] {
        let (s, _) = call(
            &c,
            &base,
            "POST",
            "/v1/nexus/slices/plan",
            Some(json!({"model": bad})),
            true,
        )
        .await;
        assert_eq!(s, 422, "{bad}");
    }
    #[cfg(unix)]
    {
        let link = dir.join("link.gguf");
        // This block only runs on Unix, where a symbolic link is always available, so the test uses one.
        // (An earlier version tried a hard link first; a hard link is an ordinary second name for the same
        // file, indistinguishable from a regular file by path, so the route rightly served it with 200 and
        // the test failed on Linux. Symlink refusal is the property under test: CWE-59, CWE-73.)
        std::os::unix::fs::symlink(&gguf, &link).unwrap();
        let (s, _) = call(
            &c,
            &base,
            "POST",
            "/v1/nexus/slices/plan",
            Some(json!({"model": link})),
            true,
        )
        .await;
        assert_eq!(s, 422);
    }
    let (s, _) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/slices/plan",
        Some(json!({"model": g, "extra": 1})),
        true,
    )
    .await;
    assert_eq!(s, 422, "unknown keys are refused");

    // 3. Slice run as a task: every byte read once per sweep, budget kept, sweeps agree.
    let (s, v) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/tasks/slice-run",
        Some(json!({"model": g, "budget_mib": 64, "workers": 2, "sweeps": 2, "min_free_mib": 0})),
        true,
    )
    .await;
    assert_eq!(s, 202, "{v}");
    let run = wait(&c, &base, v["task"].as_str().unwrap()).await;
    assert_eq!(run["state"], "done", "{run}");
    assert_eq!(run["result"]["checks_passed"], true, "{run}");
    assert_eq!(run["result"]["determinism_mismatched"], 0);
    assert!(run["progress"]["done"].as_u64().unwrap() >= 2);

    // 4. Slice fuse: needs confirmation, writes a new folder, refuses an existing name.
    let fuse = json!({"a": g, "b": g, "output_name": "fused-moe", "method": "slerp", "t": 0.3, "out_type": "q8_0", "workers": 2});
    let (s, _) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/tasks/slice-fuse",
        Some(fuse.clone()),
        true,
    )
    .await;
    assert_eq!(s, 428);
    let mut ok = fuse.clone();
    ok["confirmed"] = json!(true);
    let (s, v) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/tasks/slice-fuse",
        Some(ok.clone()),
        true,
    )
    .await;
    assert_eq!(s, 202, "{v}");
    let fused = wait(&c, &base, v["task"].as_str().unwrap()).await;
    assert_eq!(fused["state"], "done", "{fused}");
    assert_eq!(fused["result"]["all_finite"], true);
    assert!(
        fused["result"]["mean_cos_out_a"].as_f64().unwrap() > 0.99,
        "fusing a model with itself keeps it"
    );
    assert!(models.join("fused-moe").join("fused.gguf").is_file());
    let (s, _) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/tasks/slice-fuse",
        Some(ok),
        true,
    )
    .await;
    assert_eq!(s, 409, "an existing output name is refused");
    let mut bad = fuse.clone();
    bad["confirmed"] = json!(true);
    bad["output_name"] = json!("../escape");
    let (s, _) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/tasks/slice-fuse",
        Some(bad),
        true,
    )
    .await;
    assert_eq!(s, 422);

    // 4b. Uncensored variant (ABLT-09): needs confirmation, takes only listed models and safe names. The synthetic model
    // refuses nothing, so the task ends well and writes nothing.
    let un = "/v1/nexus/tasks/uncensor";
    for (body, want) in [
        (json!({"model": "moe"}), 428),
        (
            json!({"model": "moe", "output_name": "../x", "confirmed": true}),
            422,
        ),
        (json!({"model": "../../etc/passwd", "confirmed": true}), 404),
        (json!({"model": "no-such-model", "confirmed": true}), 404),
        (
            json!({"model": "moe", "prompts": "x", "confirmed": true}),
            422,
        ),
    ] {
        let (s, v) = call(&c, &base, "POST", un, Some(body.clone()), true).await;
        assert_eq!(s, want, "{body}: {v}");
    }
    let body = json!({"model": "moe", "confirmed": true});
    let (s, _) = call(&c, &base, "POST", un, Some(body.clone()), false).await;
    assert_eq!(s, 401, "a management route");
    let count = || std::fs::read_dir(&models).unwrap().count();
    let (s, v) = call(&c, &base, "POST", un, Some(body), true).await;
    assert_eq!(s, 202, "{v}");
    let ended = wait(&c, &base, v["task"].as_str().unwrap()).await;
    assert_eq!(ended["state"], "done", "{ended}");
    assert_eq!(ended["result"]["outcome"], "nothing-to-remove", "{ended}");
    assert!(ended["result"]["output"].is_null());
    let names = std::fs::read_dir(&models).unwrap().flatten();
    let left = names.filter(|e| e.file_name().to_string_lossy().contains("uncensor"));
    assert_eq!(left.count(), 0, "nothing is left of {}", count());

    // 5. GPU: the offloadable tensors of a .nexus model, and the check task ends (pass, or no adapter here).
    let (s, t) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/gpu/tensors",
        Some(json!({"model": "moe"})),
        true,
    )
    .await;
    assert_eq!(s, 200, "{t}");
    assert!(
        !t["tensors"].as_array().unwrap().is_empty(),
        "a Q8_0 model has Q8_0 matrices"
    );
    let (s, _) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/gpu/tensors",
        Some(json!({"model": "../moe"})),
        true,
    )
    .await;
    assert_eq!(s, 422);
    // GPU safety (2026-12-01): listing runs nothing on any GPU and needs the token; GPU work needs confirmation.
    let (s, _) = call(&c, &base, "GET", "/v1/nexus/gpu/adapters", None, false).await;
    assert_eq!(s, 401, "the adapter list needs the token");
    let (s, l) = call(&c, &base, "GET", "/v1/nexus/gpu/adapters", None, true).await;
    assert_eq!(s, 200, "{l}");
    for a in l["adapters"].as_array().unwrap() {
        assert!(
            a["status"] == "listed_not_tested" || a["status"] == "skipped_software_or_unknown",
            "listing ran a kernel: {a}"
        );
    }
    let (s, _) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/tasks/gpu-check",
        Some(json!({})),
        true,
    )
    .await;
    assert_eq!(s, 428, "the GPU test needs confirmation");
    let (s, v) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/tasks/gpu-check",
        Some(json!({"confirmed": true})),
        true,
    )
    .await;
    assert_eq!(s, 202, "{v}");
    let gpu = wait(&c, &base, v["task"].as_str().unwrap()).await;
    assert!(gpu["state"] == "done" || gpu["state"] == "failed", "{gpu}");
    let (s, _) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/tasks/gpu-bench",
        Some(json!({"model": "moe", "tensor": "x", "adapter": 0, "buffer_mb": 1})),
        true,
    )
    .await;
    assert_eq!(s, 428, "the GPU benchmark needs confirmation");
    let (s, _) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/tasks/gpu-bench",
        Some(
            json!({"model": "moe", "tensor": "x", "adapter": 0, "buffer_mb": 0, "confirmed": true}),
        ),
        true,
    )
    .await;
    assert_eq!(s, 422, "a zero buffer is refused");

    // 6. .nxu sign -> pack -> unpack (identical bytes).
    const Q: &str = "model.layers.0.self_attn.q_proj";
    let (o, i, r) = (64usize, 48usize, 4usize);
    let base_st = dir.join("base.safetensors");
    let w: Vec<f32> = (0..o * i).map(|k| ((k % 7) as f32 - 3.0) * 0.1).collect();
    write_streaming(
        &base_st,
        &[],
        &[PlannedTensor {
            name: format!("{Q}.weight"),
            dtype: Dt::F32,
            shape: vec![o, i],
        }],
        1 << 20,
        |_, _| Ok(encode(Dt::F32, &w)),
    )
    .unwrap();
    let adapter = dir.join("adapter.safetensors");
    let a: Vec<f32> = (0..r * i)
        .map(|k| ((k * 37 % 101) as f32 - 50.0) * 0.0004)
        .collect();
    let b: Vec<f32> = (0..o * r)
        .map(|k| ((k % 11) as f32 - 5.0) * 0.002)
        .collect();
    let plan_t = [
        PlannedTensor {
            name: format!("{Q}.lora_A.weight"),
            dtype: Dt::Bf16,
            shape: vec![r, i],
        },
        PlannedTensor {
            name: format!("{Q}.lora_B.weight"),
            dtype: Dt::Bf16,
            shape: vec![o, r],
        },
    ];
    write_streaming(&adapter, &[], &plan_t, 1 << 20, |idx, _| {
        Ok(encode(Dt::Bf16, if idx == 0 { &a } else { &b }))
    })
    .unwrap();
    let sign = json!({"adapter": adapter, "base": base_st, "arch": "llama", "alpha": 4.0, "rows": 10, "steps": 5, "output_name": "round1"});
    let (s, _) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/tasks/nxu-sign",
        Some(sign.clone()),
        true,
    )
    .await;
    assert_eq!(s, 428, "signing needs confirmation");
    let mut sign_ok = sign.clone();
    sign_ok["confirmed"] = json!(true);
    let (s, v) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/tasks/nxu-sign",
        Some(sign_ok),
        true,
    )
    .await;
    assert_eq!(s, 202, "{v}");
    let signed = wait(&c, &base, v["task"].as_str().unwrap()).await;
    assert_eq!(signed["state"], "done", "{signed}");
    let nxu_path = models.join("updates").join("round1.nxu");
    assert!(nxu_path.is_file());
    let (s, p) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/updates/pack",
        Some(json!({"file": nxu_path, "output_name": "round1"})),
        true,
    )
    .await;
    assert_eq!(s, 200, "{p}");
    assert_eq!(p["codec"], "shuffle_deflate");
    let nxz = models.join("updates").join("round1.nxz");
    let (s, u) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/updates/unpack",
        Some(json!({"file": nxz, "output_name": "round1-back"})),
        true,
    )
    .await;
    assert_eq!(s, 200, "{u}");
    assert_eq!(
        std::fs::read(models.join("updates").join("round1-back.nxu")).unwrap(),
        std::fs::read(&nxu_path).unwrap()
    );
    let (s, _) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/updates/unpack",
        Some(json!({"file": nxz, "output_name": "round1-back"})),
        true,
    )
    .await;
    assert_eq!(s, 422, "never overwrites");
    // A tampered .nxz is refused and writes nothing.
    let mut zb = std::fs::read(&nxz).unwrap();
    let n = zb.len();
    zb[n - 3] ^= 0x5a;
    let bad_z = dir.join("bad.nxz");
    std::fs::write(&bad_z, zb).unwrap();
    let (s, _) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/updates/unpack",
        Some(json!({"file": bad_z, "output_name": "bad"})),
        true,
    )
    .await;
    assert_eq!(s, 422);
    assert!(!models.join("updates").join("bad.nxu").exists());

    // 7. Media without installed models: honest 503, no task.
    let (s, v) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/tasks/music",
        Some(json!({"prompt": "calm piano", "duration_secs": 4.0})),
        true,
    )
    .await;
    assert_eq!(s, 503, "{v}");
    let (s, v) = call(
        &c,
        &base,
        "POST",
        "/v1/nexus/tasks/speech",
        Some(json!({"input": "Hello there."})),
        true,
    )
    .await;
    assert_eq!(s, 503, "{v}");

    // 8. The task list shows what ran.
    let (s, l) = call(&c, &base, "GET", "/v1/nexus/tasks", None, true).await;
    assert_eq!(s, 200);
    assert!(l["tasks"].as_array().unwrap().len() >= 4);
    let _ = std::fs::remove_dir_all(&dir);
}
