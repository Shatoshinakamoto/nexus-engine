// =============================================================================
// File: crates/nexus-runtime/tests/ltx_media_studio.rs
// Purpose: LTX-E12, E13 and E14 through the real web routes: the media studio is off by default; recipes say what is
//          missing here and resolve to a body that the existing routes take; an assistant's jobs are numbered, a
//          retry makes no second job, an edit waits for the picture it builds on, and a turn has a cap.
// Inputs/Outputs: model folders made here with the right file names and one byte of "weights", so a job that gets
//          through every check fails at the engine; that is how the test tells a check from a run.
// Security controls exercised: deny by default (NIST AC-3), strict bodies (CWE-20), no second job for a repeated
//          request (CWE-362), a cap per turn (CWE-400), a turn can't reach another turn's jobs (CWE-639).
// Dependencies: tokio, reqwest, serde_json (dev-dependencies already used by the runtime tests).
// The studio's switch is process-wide: this file holds one test, so no other test can turn it on first.
// =============================================================================

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use nexus_runtime::jobs::{JobKind, JobSpec, JobState};
use nexus_runtime::media_content_gate::{ContentGate, LabelledStubClassifier};
use nexus_runtime::media_output_registry::StoreArgs;
use nexus_runtime::server::{build_router, RuntimeAppState};
use serde_json::{json, Value};

/// The files of a diffusers SD 2 folder.
const SD2: [&str; 7] = [
    "text_encoder/model.safetensors",
    "tokenizer/vocab.json",
    "tokenizer/merges.txt",
    "unet/config.json",
    "unet/diffusion_pytorch_model.safetensors",
    "vae/diffusion_pytorch_model.safetensors",
    "scheduler/scheduler_config.json",
];

/// Makes an SD 2 folder of one-byte files; `spacing` is what tells SD-Turbo from the multi-step model.
fn sd2(root: &Path, name: &str, spacing: &str) {
    let dir = root.join(name);
    for f in SD2 {
        let p = dir.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"x").unwrap();
    }
    let unet = json!({ "cross_attention_dim": 1024 }).to_string();
    std::fs::write(dir.join("unet/config.json"), unet).unwrap();
    let scheduler = json!({ "timestep_spacing": spacing }).to_string();
    std::fs::write(dir.join("scheduler/scheduler_config.json"), scheduler).unwrap();
}

#[tokio::test]
async fn recipes_details_and_an_assistants_jobs() {
    let root = std::env::temp_dir().join(format!("nexus-studio-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("image-adapters")).unwrap();
    let state = Arc::new(RuntimeAppState::new(&root, Some(512)));
    let app = build_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let c = nexus_tls::http_client();
    let get = |path: &str| c.get(format!("{base}{path}")).send();
    let post = |path: &str, body: Value| {
        let r = c.post(format!("{base}{path}")).json(&body).send();
        async move {
            let r = r.await.unwrap();
            let code = r.status().as_u16();
            (code, r.json::<Value>().await.unwrap_or(Value::Null))
        }
    };
    let recipes = "/v1/nexus/media/recipes";
    let resolve = "/v1/nexus/media/recipes/resolve";
    let details = "/v1/nexus/media/prompt/details";
    let turn = "/v1/nexus/jobs/media-turn";
    let one = |key: &str, prompt: &str| json!({ "turn": "t1", "key": key, "recipe": "quick-picture", "ask": { "prompt": prompt, "seed": 7 } });

    // Off by default: nothing answers.
    assert_eq!(get(recipes).await.unwrap().status(), 404);
    assert_eq!(
        get("/v1/nexus/jobs/media-turn?turn=t1")
            .await
            .unwrap()
            .status(),
        404
    );
    let ask = json!({ "recipe": "quick-picture", "ask": { "prompt": "a red apple" } });
    assert_eq!(post(resolve, ask.clone()).await.0, 404);
    assert_eq!(
        post(details, json!({ "prompt": "a", "model": "m" }))
            .await
            .0,
        404
    );
    assert_eq!(post(turn, one("a", "a red apple")).await.0, 404);
    nexus_runtime::media_recipes::enable();

    // An empty computer: every recipe is listed with what it needs.
    let list: Value = get(recipes).await.unwrap().json().await.unwrap();
    let of = |list: &Value, id: &str| {
        let all = list["recipes"].as_array().unwrap();
        all.iter()
            .find(|r| r["recipe"]["id"] == id)
            .cloned()
            .unwrap()
    };
    assert_eq!(list["recipes"].as_array().unwrap().len(), 8);
    let quick = of(&list, "quick-picture");
    assert_eq!(
        (&quick["ready"], &quick["own"]),
        (&json!(false), &json!(false))
    );
    let codes: Vec<&str> = quick["missing"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["code"].as_str().unwrap())
        .collect();
    assert_eq!(codes, ["model-not-installed", "safety-model-not-installed"]);
    assert!(quick["licences"][0]["notice"].as_str().unwrap().len() > 20);
    assert_eq!(
        of(&list, "large-picture")["missing"][1]["code"],
        "engine-off"
    );
    assert_eq!(post(resolve, ask.clone()).await.0, 409);
    assert_eq!(post(turn, one("a", "a red apple")).await.0, 409);

    // Models, a picture classifier that finds nothing, an adapter and a recipe of the person's own.
    sd2(&root, "sd-turbo", "trailing");
    sd2(&root, "sd21-base", "leading");
    let stand_in = LabelledStubClassifier {
        id: "finds-nothing".into(),
        markers: Vec::new(),
        fail_with: None,
    };
    *state.content_gate.write().await =
        ContentGate::new().with_image_classifier(Arc::new(stand_in));
    std::fs::write(root.join("image-adapters/ink.safetensors"), b"x").unwrap();
    let ink = json!({ "id": "ink", "title": "Ink", "about": "Ink drawings.", "engine": "sd2", "devices": ["cpu"],
        "licences": ["openrail++"], "settings": { "width": 256, "height": 256, "steps": 10 },
        "adapter": { "name": "ink", "trigger": "ink drawing", "licence": "mit",
            "strength": { "min": 0.5, "default": 0.9, "max": 1.0 } } });
    let own = json!({ "schema": "nexus-media-recipes/1", "recipes": [ink] }).to_string();
    std::fs::write(root.join("media-recipes.json"), own).unwrap();
    let list: Value = get(recipes).await.unwrap().json().await.unwrap();
    for id in [
        "quick-picture",
        "careful-picture",
        "repaint-picture",
        "short-clip",
        "ink",
    ] {
        assert_eq!(
            of(&list, id)["ready"],
            true,
            "{id}: {}",
            of(&list, id)["missing"]
        );
    }
    assert_eq!(of(&list, "ink")["own"], true);

    // A resolved recipe is a request the existing route takes: it gets as far as the adapter file and the weights.
    let (code, quick) = post(resolve, ask).await;
    assert_eq!(
        (code, quick["route"].as_str().unwrap()),
        (200, "/v1/nexus/image/generate")
    );
    let (code, answer) = post("/v1/nexus/image/generate", quick["body"].clone()).await;
    assert_eq!(code, 500, "{answer}");
    let (code, ink) = post(
        resolve,
        json!({ "recipe": "ink", "ask": { "prompt": "a cat" } }),
    )
    .await;
    assert_eq!(
        (code, &ink["body"]["prompt"]),
        (200, &json!("ink drawing, a cat"))
    );
    let (code, answer) = post("/v1/nexus/image/generate", ink["body"].clone()).await;
    assert!(
        code >= 400 && !answer.to_string().contains("refused: part"),
        "{code} {answer}"
    );
    let edit = json!({ "recipe": "repaint-picture", "ask": { "prompt": "in winter" } });
    assert_eq!(
        post(resolve, edit).await.1["still_needed"],
        json!(["picture"])
    );
    for wrong in [
        json!({ "recipe": "quick-picture", "ask": { "prompt": "a", "path": "/etc" } }),
        json!({ "recipe": "quick-picture", "ask": { "prompt": "a", "settings": { "steps": 90 } } }),
        json!({ "recipe": "quick-picture", "ask": { "prompt": "" } }),
    ] {
        assert_eq!(post(resolve, wrong.clone()).await.0, 400, "{wrong}");
    }
    assert_eq!(
        post(
            resolve,
            json!({ "recipe": "../x", "ask": { "prompt": "a" } })
        )
        .await
        .0,
        404
    );

    // Details never fail the request: without the model the typed prompt comes back.
    let (code, d) = post(
        details,
        json!({ "prompt": "a red apple", "model": "not-installed" }),
    )
    .await;
    assert_eq!(
        (code, &d["prompt"], &d["result"]),
        (200, &json!("a red apple"), &json!("model-unavailable"))
    );

    // The assistant's queue. The first job fails at the one-byte weights, so the edit that waits for it does too.
    let (code, first) = post(turn, one("a", "a red apple")).await;
    assert_eq!(
        (code, &first["number"], &first["new"]),
        (202, &json!(1), &json!(true)),
        "{first}"
    );
    let (code, again) = post(turn, one("a", "a red apple")).await;
    assert_eq!(
        (code, &again["job"], &again["new"]),
        (200, &first["job"], &json!(false))
    );
    assert_eq!(post(turn, one("a", "a green apple")).await.0, 409);
    let edit = |key: &str, from: Value| json!({ "turn": "t1", "key": key, "recipe": "repaint-picture", "ask": { "prompt": "in winter" }, "from": from });
    let (code, second) = post(turn, edit("b", json!({ "number": 1 }))).await;
    let mut unfinished = 0;
    if code == 202 {
        assert_eq!(second["number"], 2);
        unfinished += 1;
    } else {
        // The first job may have failed before the edit came; then the edit is refused at once.
        assert_eq!(code, 409, "{second}");
    }
    let settled = |id: String| {
        let state = state.clone();
        async move {
            for _ in 0..200 {
                let r = state.jobs.get(&id).unwrap();
                if r.state.is_terminal() {
                    return r;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            panic!("job {id} did not finish");
        }
    };
    let r = settled(first["job"].as_str().unwrap().into()).await;
    assert_eq!(r.state, JobState::Failed);
    if unfinished == 1 {
        let r = settled(second["job"].as_str().unwrap().into()).await;
        assert_eq!(
            r.error.as_deref(),
            Some("the job this edit builds on did not finish")
        );
    }
    assert_eq!(
        post(turn, edit("c", json!({ "number": 1 }))).await.0,
        409,
        "an unfinished source is refused"
    );
    assert_eq!(post(turn, edit("d", json!({ "number": 9 }))).await.0, 409);
    let mut other = edit("e", json!({ "number": 1 }));
    other["turn"] = json!("t2");
    assert_eq!(
        post(turn, other).await.0,
        409,
        "a number belongs to its own turn"
    );
    let mut none = edit("f", Value::Null);
    none.as_object_mut().unwrap().remove("from");
    assert_eq!(post(turn, none).await.0, 400);

    // An edit takes the output of the job it waited for: a job that is running when the edit is queued and then
    // finishes with an output that does not exist gives that output's refusal, not another one.
    let spec: JobSpec =
        serde_json::from_value(json!({ "image": { "task": "text-to-image", "prompt": "a" } }))
            .unwrap();
    let (source, _) = state
        .jobs
        .create_in_turn("t3", "s", "s", JobKind::Image, "quick-picture", spec)
        .unwrap();
    state.jobs.set_running(&source.id).unwrap();
    let mut waits = edit("w", json!({ "number": 1 }));
    waits["turn"] = json!("t3");
    let (code, waiting) = post(turn, waits).await;
    assert_eq!(code, 202, "{waiting}");
    tokio::time::sleep(Duration::from_millis(500)).await;
    let id = waiting["job"].as_str().unwrap().to_string();
    assert_eq!(
        state.jobs.get(&id).unwrap().state,
        JobState::Running,
        "it waits"
    );
    state
        .jobs
        .finish_completed_with_output(&source.id, 3, 3, "out_00000000000000aa")
        .unwrap();
    let r = settled(id).await;
    assert!(
        r.error
            .as_deref()
            .unwrap()
            .contains("init-output-unavailable"),
        "{:?}",
        r.error
    );

    // LTX-D1: one job with its finished file, for a client that reads JSON only.
    let stored = nexus_runtime::media_output_registry::store_output(
        &root,
        StoreArgs {
            media: "image",
            ext: "png",
            payload: b"\x89PNG\r\n\x1a\nnot a real picture".to_vec(),
            model: "m",
            model_sha256: "00",
            backend: "test",
            consent_id: None,
            provenance_on: false,
        },
    )
    .unwrap();
    let (job, _) = state
        .jobs
        .create_in_turn(
            "t5",
            "s",
            "s",
            JobKind::Image,
            "quick-picture",
            serde_json::from_value(json!({ "image": { "task": "text-to-image", "prompt": "a" } }))
                .unwrap(),
        )
        .unwrap();
    let first = "/v1/nexus/jobs/media-turn?turn=t5&number=1";
    let v: Value = get(first).await.unwrap().json().await.unwrap();
    assert_eq!(
        (&v["number"], &v["result"]),
        (&json!(1), &Value::Null),
        "nothing yet"
    );
    state
        .jobs
        .finish_completed_with_output(&job.id, 1, 1, &stored.id)
        .unwrap();
    let v: Value = get(first).await.unwrap().json().await.unwrap();
    assert_eq!(
        (&v["state"], &v["result"]["media_type"]),
        (&json!("completed"), &json!("image/png"))
    );
    assert!(v["result"]["base64"]
        .as_str()
        .unwrap()
        .starts_with("iVBORw0KGgo"));
    let other = get("/v1/nexus/jobs/media-turn?turn=t5&number=2").await;
    assert_eq!(other.unwrap().status(), 404);
    // A file that was changed on disk is not given out (NIST SI-7).
    let file = root
        .join("produced-outputs")
        .join(&stored.id)
        .join(&stored.file_name);
    std::fs::write(file, b"\x89PNG\r\n\x1a\nsomething else").unwrap();
    let v: Value = get(first).await.unwrap().json().await.unwrap();
    assert_eq!(v["result"], json!({ "error": "output-digest-mismatch" }));

    // The cap, and the view of a turn.
    for i in 0..11 {
        let mut j = one(&format!("m{i}"), "a red apple");
        j["turn"] = json!("t4");
        assert_eq!(post(turn, j).await.0, 202);
    }
    let music =
        json!({ "turn": "t4", "key": "x", "recipe": "music-clip", "ask": { "prompt": "piano" } });
    assert_eq!(
        post(turn, music).await.0,
        409,
        "a refused request takes no number"
    );
    let mut last = one("m11", "a red apple");
    last["turn"] = json!("t4");
    assert_eq!(post(turn, last).await.1["number"], 12);
    let mut more = one("m12", "a red apple");
    more["turn"] = json!("t4");
    assert_eq!(post(turn, more).await.0, 429);
    let view: Value = get("/v1/nexus/jobs/media-turn?turn=t4")
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        (view["jobs"].as_array().unwrap().len(), &view["most_jobs"]),
        (12, &json!(12))
    );
    assert!(view["limits"].as_array().unwrap().len() >= 3);
    assert_eq!(
        get("/v1/nexus/jobs/media-turn?turn=..%2F")
            .await
            .unwrap()
            .status(),
        400
    );
    let _ = std::fs::remove_dir_all(&root);
}
