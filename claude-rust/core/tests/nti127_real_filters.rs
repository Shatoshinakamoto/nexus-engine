// =============================================================================
// File: claude-rust/core/tests/nti127_real_filters.rs
// Purpose: NTI-127 gate (ignored by default, needs the network): every Discover filter beyond LM Studio's narrows
//          REAL search results from Hugging Face and ModelScope, and the rows it keeps really match:
//            - new formats (GPTQ, AWQ, FP8, ONNX, diffusion, LoRA) and modalities (rerank, speech to text, text to
//              speech, image, video) return rows, and the modality rows carry that task;
//            - one licence, "commercial use", a parameter range and "fits this PC" each keep a strict subset of the
//              unfiltered rows, and every kept row satisfies the filter (licence from the NEXUS registry, params);
//            - "no login" removes gated rows; ModelScope honours the size range and the rerank task.
// Inputs:  live https://huggingface.co/api/models and https://www.modelscope.cn/openapi/v1/models answers.
// Security: URLs come only from hub::search_url_with / source_modelscope::search_url (fixed hosts, encoded
//           parameters); answers pass through the app's normalisers and discover_filters::apply, as in the app.
// Run:     cargo test -p claude-rust-core --test nti127_real_filters -- --ignored --nocapture
// =============================================================================

use claude_rust_core::discover_filters::{apply, licence, PostFilter};
use claude_rust_core::hub::{check_capability, check_format, normalize_search, search_url_with, SearchOpts};
use claude_rust_core::source_modelscope as ms;
use serde_json::Value;

async fn get(url: &str) -> Value {
    let c = reqwest::Client::builder()
        .https_only(true)
        .user_agent("NEXUS-Desktop")
        .build()
        .unwrap();
    let body = c.get(url).send().await.expect("request").bytes().await.expect("body");
    serde_json::from_slice(&body).expect("json")
}

async fn hf(query: &str, o: &SearchOpts) -> Vec<Value> {
    let url = search_url_with(query, o);
    let r = normalize_search(&get(&url).await);
    println!("{url}\n  -> {} rows", r.len());
    r
}

fn ids(r: &[Value]) -> Vec<String> {
    r.iter().map(|x| x["id"].as_str().unwrap_or("").to_string()).collect()
}

fn base(format: &'static str) -> SearchOpts {
    SearchOpts {
        format: check_format(format).unwrap(),
        sort: "downloads",
        limit: 50,
        ..Default::default()
    }
}

#[tokio::test]
#[ignore = "needs the network (real Hugging Face and ModelScope APIs)"]
async fn nti127_every_filter_narrows_real_results() {
    // Formats beyond LM Studio's GGUF/MLX choice.
    for f in ["gptq", "awq", "fp8", "onnx", "diffusers", "lora"] {
        let r = hf("", &base(f)).await;
        assert!(!r.is_empty(), "format {f} returned no rows");
    }
    // Modalities: rows carry that task.
    for (c, task) in [
        ("rerank", "text-ranking"),
        ("speech-to-text", "automatic-speech-recognition"),
        ("text-to-speech", "text-to-speech"),
        ("image", "text-to-image"),
        ("video", "text-to-video"),
    ] {
        let o = SearchOpts {
            capability: check_capability(c).unwrap(),
            ..base("any")
        };
        let r = hf("", &o).await;
        assert!(r.len() >= 5, "{c}: {} rows", r.len());
        assert!(
            r.iter().all(|x| x["task"] == task),
            "{c}: {:?}",
            r.iter().map(|x| x["task"].clone()).collect::<Vec<_>>()
        );
    }

    // The post-filters on one real GGUF result list.
    let rows = hf("qwen2.5", &base("gguf")).await;
    assert!(rows.len() >= 30, "base search returned {}", rows.len());
    let with_params = rows.iter().filter(|r| r["params"].as_u64().is_some()).count();
    println!("rows with a parameter count: {with_params}/{}", rows.len());
    assert!(with_params * 2 >= rows.len(), "most GGUF rows report a parameter count");

    let (com, hid) = apply(
        rows.clone(),
        &PostFilter {
            commercial: true,
            ..Default::default()
        },
        None,
    );
    println!("commercial: kept {} hid {hid}", com.len());
    assert!(
        !com.is_empty() && hid > 0,
        "commercial filter must keep some and hide some"
    );
    assert!(com.iter().all(|r| licence(r["license"].as_str().unwrap())
        .unwrap()
        .flags
        .iter()
        .any(|f| f == "commercial-allowed")));

    let (small, hid) = apply(
        rows.clone(),
        &PostFilter {
            params_max: Some(2_000_000_000),
            ..Default::default()
        },
        None,
    );
    println!("<= 2B: kept {} hid {hid} {:?}", small.len(), ids(&small));
    assert!(!small.is_empty() && hid > 0);
    assert!(small.iter().all(|r| r["params"].as_u64().unwrap() <= 2_000_000_000));

    let (mid, _) = apply(
        rows.clone(),
        &PostFilter {
            params_min: Some(6_000_000_000),
            params_max: Some(9_000_000_000),
            ..Default::default()
        },
        None,
    );
    assert!(
        !mid.is_empty()
            && mid
                .iter()
                .all(|r| (6_000_000_000..=9_000_000_000).contains(&r["params"].as_u64().unwrap()))
    );

    // "Fits this PC" with a fixed 8 GiB so the gate does not depend on the test machine.
    let eight = 8u64 << 30;
    let (fit, hid) = apply(
        rows.clone(),
        &PostFilter {
            fits: Some("fits"),
            ..Default::default()
        },
        Some(eight),
    );
    println!("fits in 8 GiB: kept {} hid {hid}", fit.len());
    assert!(!fit.is_empty() && hid > 0);
    assert!(fit.iter().all(|r| r["fit"] == "fits"));

    // One licence goes to the Hub itself; every row then has it.
    let o = SearchOpts {
        licence: Some("apache-2.0".into()),
        ..base("gguf")
    };
    let ap = hf("qwen2.5", &o).await;
    assert!(
        !ap.is_empty() && ap.iter().all(|r| r["license"] == "apache-2.0"),
        "{:?}",
        ap.iter().map(|r| r["license"].clone()).collect::<Vec<_>>()
    );

    // No login: gated rows disappear. meta-llama gates every model, so its no-login list is empty; a broad
    // "llama" search keeps rows and none of them is gated.
    let gated = hf(
        "llama",
        &SearchOpts {
            author: Some("meta-llama".into()),
            ..base("any")
        },
    )
    .await;
    let none = hf(
        "llama",
        &SearchOpts {
            author: Some("meta-llama".into()),
            ungated: true,
            ..base("any")
        },
    )
    .await;
    println!(
        "meta-llama gated rows {} / no-login rows {}",
        gated.iter().filter(|r| r["gated"] == true).count(),
        none.len()
    );
    assert!(gated.iter().any(|r| r["gated"] == true), "the base list has gated rows");
    assert!(none.len() < gated.len());
    let broad = hf(
        "llama",
        &SearchOpts {
            ungated: true,
            ..base("any")
        },
    )
    .await;
    println!("broad no-login rows {}", broad.len());
    assert!(
        !broad.is_empty() && broad.iter().all(|r| r["gated"] != true),
        "no gated rows after the no-login filter"
    );

    // ModelScope: rerank task and a size range.
    let o = SearchOpts {
        capability: check_capability("rerank").unwrap(),
        ..base("any")
    };
    let msr = ms::normalize_search(&get(&ms::search_url("", &o)).await);
    println!("ModelScope rerank rows {}", msr.len());
    assert!(!msr.is_empty());
    assert!(msr
        .iter()
        .all(|r| r["tasks"].as_array().unwrap().iter().any(|t| t == "text-ranking")));
    let (ms_small, hid) = apply(
        msr.clone(),
        &PostFilter {
            params_max: Some(1_000_000_000),
            ..Default::default()
        },
        None,
    );
    println!("ModelScope rerank <= 1B: kept {} hid {hid}", ms_small.len());
    assert!(!ms_small.is_empty() && ms_small.iter().all(|r| r["params"].as_u64().unwrap() <= 1_000_000_000));
}
