//! File: claude-rust/core/tests/parity.rs
//!
//! Purpose: checks that claude-rust-core gives the same answers as the TypeScript code of the Electron variant.
//! The inputs and the TypeScript answers are in `claude-rust/parity/fixtures.json`, written by
//! `parity/generate-fixtures.ts` (deterministic; regenerate it whenever claude-ui `src/shared/*` or the Electron
//! describe/approvals/errors/spawn/limits modules change, and `--check` fails in CI when it is stale).
//! Inputs: the fixtures file. Outputs: test results; each failure prints the input and both answers. Import
//! previews store the SHA-256 of the resulting settings' canonical JSON instead of the settings (smaller file).
//! Security: this test is the control that keeps the Rust variant's allow-lists, validators, approval texts and
//! digests identical to the reviewed TypeScript ones, so a request cannot be accepted, described or hashed
//! differently by the two apps (CWE-436 interpretation conflict, CWE-347, NIST SA-11 developer testing).
//! Dependencies: serde_json; claude-rust-core.

use claude_rust_core::approvals;
use claude_rust_core::audit::{
    chain_entry, parse_audit_line, request_digest, verify_chain, AuditEntry, NewAuditEntry,
};
use claude_rust_core::canonical::canonical_json;
use claude_rust_core::catalog::{
    assert_catalog_url, catalog_request, installed_names, normalize_catalog, OLLAMA_PULL_REF,
};
use claude_rust_core::config::{
    check_engine_state_path, default_config, parse_config_json, validate_config, DesktopConfig,
    ServiceKind, TuningKind, TUNING_FIELDS,
};
use claude_rust_core::config_diff::config_changes;
use claude_rust_core::describe::{
    describe_check_program, describe_config_save, describe_import, describe_proxy, describe_pull,
    describe_reset, describe_runtime, describe_secret_remove, quote_value,
};
use claude_rust_core::endpoints::{resolve_endpoint, Table, GOVERNOR_SAMPLE_KEYS};
use claude_rust_core::errors::clean_text;
use claude_rust_core::js::{number_to_string, string_to_number, to_js_json};
use claude_rust_core::launch::{build_launch_plan, LaunchEnv, LaunchPaths, LaunchSecrets};
use claude_rust_core::netenv::{child_env, no_proxy_with_loopback};
use claude_rust_core::setup::{
    approx_size, candidate_paths, check_folder_value, check_program_path, download_bytes,
    is_hidden_or_control, is_program_path, join_path, parse_ollama_tags, parse_ollama_version,
    parse_version_output, search_path_entries, SetupService, MAX_FOLDER_CHARS, MAX_OLLAMA_MODELS,
    MAX_PATH_ENTRIES, MAX_VERSION_OUTPUT, MODEL_DOWNLOAD_BYTES, SUGGESTED_MODEL,
};
use claude_rust_core::stream::{
    chunk_stats, chunk_text, filter_nexus_headers, parse_receipt, NdjsonDecoder,
};
use claude_rust_core::studio_import::{
    map_other_variant, map_studio_settings, other_variant_left_out, parse_studio_json,
    studio_key_names, studio_paths, Imported, StudioFacts, MAX_STUDIO_SETTINGS_BYTES,
};
use claude_rust_core::{audit, csp, limits, links, methods, redact};
use serde_json::{json, Map, Value};
use std::sync::LazyLock;

static FIXTURES: LazyLock<Value> = LazyLock::new(|| {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../parity/fixtures.json");
    let text = std::fs::read_to_string(path)
        .expect("parity/fixtures.json is missing; run parity/generate-fixtures.ts");
    serde_json::from_str(&text).expect("fixtures.json is valid JSON")
});

fn section(name: &str) -> &'static Vec<Value> {
    FIXTURES[name]
        .as_array()
        .unwrap_or_else(|| panic!("fixtures.json has no list {name}"))
}

/// Collects mismatches so one run reports all of them (at most 15 printed per section).
struct Report {
    name: &'static str,
    failures: Vec<String>,
    checked: usize,
}

impl Report {
    fn new(name: &'static str) -> Self {
        Report {
            name,
            failures: vec![],
            checked: 0,
        }
    }

    fn eq(
        &mut self,
        what: impl std::fmt::Display,
        rust: impl std::fmt::Debug + PartialEq,
        ts: impl std::fmt::Debug,
    ) {
        let _ = what;
        self.checked += 1;
        let ts_dbg = format!("{ts:?}");
        let rust_dbg = format!("{rust:?}");
        if rust_dbg != ts_dbg {
            self.failures
                .push(format!("{what}\n    rust: {rust_dbg}\n    ts:   {ts_dbg}"));
        }
    }

    fn finish(self) {
        assert!(self.checked > 0, "{}: no cases checked", self.name);
        if !self.failures.is_empty() {
            let shown: Vec<_> = self.failures.iter().take(15).cloned().collect();
            panic!(
                "{}: {} of {} cases differ from TypeScript:\n  {}",
                self.name,
                self.failures.len(),
                self.checked,
                shown.join("\n  ")
            );
        }
    }
}

/// Canonical text of a JSON value (key order ignored), for comparing objects built in a different key order.
fn canon(v: &Value) -> String {
    canonical_json(v).unwrap_or_else(|e| format!("<{e}>"))
}

fn s(v: &Value) -> &str {
    v.as_str()
        .unwrap_or_else(|| panic!("expected a string, got {v}"))
}

fn config(v: &Value) -> DesktopConfig {
    validate_config(v)
        .unwrap_or_else(|e| panic!("fixture config does not validate in Rust: {e}\n{v}"))
}

#[test]
fn lists_and_limits() {
    let l = &FIXTURES["lists"];
    let strs = |k: &str| {
        l[k].as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(strs("bridgeMethods"), methods::BRIDGE_METHODS);
    assert_eq!(strs("proxyActions"), methods::PROXY_ACTIONS);
    assert_eq!(strs("runtimeActions"), methods::RUNTIME_ACTIONS);
    assert_eq!(strs("proxyEndpointNames"), methods::PROXY_ACTIONS);
    assert_eq!(strs("runtimeEndpointNames"), methods::RUNTIME_ACTIONS);
    assert_eq!(
        strs("sensitiveProxyActions"),
        methods::SENSITIVE_PROXY_ACTIONS
    );
    assert_eq!(
        strs("sensitiveRuntimeActions"),
        methods::SENSITIVE_RUNTIME_ACTIONS
    );
    assert_eq!(strs("vaultNames"), methods::VAULT_NAMES);
    assert_eq!(l["maxVaultBytes"], json!(methods::MAX_VAULT_BYTES));
    assert_eq!(strs("externalHosts"), links::EXTERNAL_HOSTS);
    assert_eq!(strs("governorSampleKeys"), GOVERNOR_SAMPLE_KEYS);
    assert_eq!(s(&l["csp"]), csp::strict_csp());
    let ts_links = l["links"].as_object().unwrap();
    let rust_links = links::links();
    assert_eq!(ts_links.len(), rust_links.len());
    for (k, v) in rust_links {
        assert_eq!(ts_links[k].as_str(), Some(v.as_str()), "link {k}");
    }
    // Tuning fields: same keys, kinds and ranges, in the same order.
    let fields = l["tuningFields"].as_array().unwrap();
    assert_eq!(fields.len(), TUNING_FIELDS.len());
    for (f, (key, kind)) in fields.iter().zip(TUNING_FIELDS) {
        assert_eq!(s(&f["key"]), key);
        let want = match kind {
            TuningKind::Int(min, max) => json!({"kind": "int", "min": min, "max": max}),
            TuningKind::Number(min, max) => json!({"kind": "number", "min": min, "max": max}),
            TuningKind::Bool => json!({"kind": "bool"}),
            TuningKind::Enum(options) => json!({"kind": "enum", "options": options}),
            TuningKind::Text(max) => json!({"kind": "text", "max": max}),
        };
        let mut got = f.as_object().unwrap().clone();
        got.remove("key");
        assert_eq!(
            canon(&Value::Object(got)),
            canon(&want),
            "tuning field {key}"
        );
    }
    // Every numeric limit of limits.ts has the same value here (a new TypeScript limit fails until it is added).
    let rust_limits: &[(&str, f64)] = &[
        (
            "MAX_IPC_PAYLOAD_BYTES",
            limits::MAX_IPC_PAYLOAD_BYTES as f64,
        ),
        (
            "DEFAULT_PAYLOAD_BYTES",
            limits::DEFAULT_PAYLOAD_BYTES as f64,
        ),
        ("MAX_BODY_BYTES", limits::MAX_BODY_BYTES as f64),
        ("MAX_BODY_DEPTH", limits::MAX_BODY_DEPTH as f64),
        ("MAX_REPLY_BYTES", limits::MAX_REPLY_BYTES as f64),
        ("CALL_TIMEOUT_MS", limits::CALL_TIMEOUT_MS as f64),
        ("LONG_CALL_TIMEOUT_MS", limits::LONG_CALL_TIMEOUT_MS as f64),
        (
            "MAX_UPSTREAM_ERROR_CHARS",
            limits::MAX_UPSTREAM_ERROR_CHARS as f64,
        ),
        ("MAX_CHAT_MESSAGES", limits::MAX_CHAT_MESSAGES as f64),
        (
            "MAX_CHAT_MESSAGE_CHARS",
            limits::MAX_CHAT_MESSAGE_CHARS as f64,
        ),
        (
            "MAX_CHAT_REQUEST_BYTES",
            limits::MAX_CHAT_REQUEST_BYTES as f64,
        ),
        (
            "MAX_CHAT_STREAM_BYTES",
            limits::MAX_CHAT_STREAM_BYTES as f64,
        ),
        ("CHAT_IDLE_TIMEOUT_MS", limits::CHAT_IDLE_TIMEOUT_MS as f64),
        ("MAX_CHAT_STREAMS", limits::MAX_CHAT_STREAMS as f64),
        ("MAX_SCAN_ROOTS", limits::MAX_SCAN_ROOTS as f64),
        ("MAX_SCAN_ROOT_CHARS", limits::MAX_SCAN_ROOT_CHARS as f64),
        ("MAX_SCAN_DEPTH", limits::MAX_SCAN_DEPTH as f64),
        ("MAX_SCAN_ENTRIES", limits::MAX_SCAN_ENTRIES as f64),
        ("SCAN_TIMEOUT_MS", limits::SCAN_TIMEOUT_MS as f64),
        ("MAX_PULLS", limits::MAX_PULLS as f64),
        (
            "MIN_FREE_BYTES_FOR_PULL",
            limits::MIN_FREE_BYTES_FOR_PULL as f64,
        ),
        ("PULL_IDLE_TIMEOUT_MS", limits::PULL_IDLE_TIMEOUT_MS as f64),
        (
            "MAX_CATALOG_QUERY_CHARS",
            limits::MAX_CATALOG_QUERY_CHARS as f64,
        ),
        (
            "MAX_CATALOG_REPLY_BYTES",
            limits::MAX_CATALOG_REPLY_BYTES as f64,
        ),
        ("CATALOG_TIMEOUT_MS", limits::CATALOG_TIMEOUT_MS as f64),
        ("MAX_SECRET_BYTES", limits::MAX_SECRET_BYTES as f64),
        ("MAX_SECRETS", limits::MAX_SECRETS as f64),
        ("MAX_AUDIT_LIST", limits::MAX_AUDIT_LIST as f64),
        ("AUDIT_ROTATE_BYTES", limits::AUDIT_ROTATE_BYTES as f64),
        ("AUDIT_KEEP_FILES", limits::AUDIT_KEEP_FILES as f64),
        ("MAX_LOG_LINES", limits::MAX_LOG_LINES as f64),
        ("MAX_LOG_LINE_CHARS", limits::MAX_LOG_LINE_CHARS as f64),
        (
            "MAX_LOG_EVENTS_PER_SECOND",
            limits::MAX_LOG_EVENTS_PER_SECOND as f64,
        ),
        (
            "LOG_FILE_ROTATE_BYTES",
            limits::LOG_FILE_ROTATE_BYTES as f64,
        ),
        ("LOG_FILE_KEEP", limits::LOG_FILE_KEEP as f64),
        ("LOG_FILE_MAX_AGE_MS", limits::LOG_FILE_MAX_AGE_MS as f64),
        (
            "OPEN_EXTERNAL_PER_MINUTE",
            limits::OPEN_EXTERNAL_PER_MINUTE as f64,
        ),
        (
            "MAX_DIAGNOSTICS_BYTES",
            limits::MAX_DIAGNOSTICS_BYTES as f64,
        ),
        (
            "DIAGNOSTICS_LOG_LINES",
            limits::DIAGNOSTICS_LOG_LINES as f64,
        ),
        ("APPROVAL_TIMEOUT_MS", limits::APPROVAL_TIMEOUT_MS as f64),
        (
            "MAX_PENDING_APPROVALS",
            limits::MAX_PENDING_APPROVALS as f64,
        ),
        ("CONFIG_HISTORY_KEEP", limits::CONFIG_HISTORY_KEEP as f64),
    ];
    let ts_limits = l["numberLimits"].as_object().unwrap();
    for (name, v) in ts_limits {
        let rust = rust_limits
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("limit {name} has no Rust constant"));
        assert_eq!(rust.1, v.as_f64().unwrap(), "limit {name}");
    }
    assert_eq!(
        ts_limits.len(),
        rust_limits.len(),
        "a Rust limit has no TypeScript counterpart"
    );
    let caps = l["methodPayloadBytes"].as_object().unwrap();
    assert_eq!(caps.len(), limits::METHODS_WITH_OWN_CAP.len());
    for (m, v) in caps {
        assert_eq!(
            limits::method_payload_bytes(m) as f64,
            v.as_f64().unwrap(),
            "payload cap of {m}"
        );
    }
    let rx = l["regexLimits"].as_object().unwrap();
    let unescape = |v: &Value| s(v).replace("\\/", "/");
    assert_eq!(unescape(&rx["MODEL_NAME"]), limits::MODEL_NAME);
    assert_eq!(unescape(&rx["STREAM_ID"]), limits::STREAM_ID);
    assert_eq!(unescape(&rx["SECRET_NAME"]), limits::SECRET_NAME);
    assert_eq!(rx.len(), 3);
    assert_eq!(
        to_js_json(&l["defaultConfig"]),
        to_js_json(&default_config().to_value())
    );
}

#[test]
fn javascript_numbers_and_json() {
    let mut r = Report::new("numberToString");
    for c in section("numberToString") {
        let x = c["x"].as_f64().unwrap();
        r.eq(x, number_to_string(x), s(&c["s"]).to_string());
    }
    r.finish();
    let mut r = Report::new("stringToNumber");
    for c in section("stringToNumber") {
        let got = string_to_number(s(&c["s"]));
        let shown = if got.is_nan() {
            "NaN".to_string()
        } else if got.is_infinite() {
            number_to_string(got)
        } else {
            format!("{got:?}")
        };
        let want = match &c["n"] {
            Value::String(t) => t.clone(),
            n => format!("{:?}", n.as_f64().unwrap()),
        };
        r.eq(format!("{:?}", c["s"]), shown, want);
    }
    r.finish();
    let mut r = Report::new("jsonStringify");
    for c in section("jsonStringify") {
        let v: Value = serde_json::from_str(s(&c["text"])).unwrap();
        r.eq(s(&c["text"]), to_js_json(&v), s(&c["output"]).to_string());
    }
    r.finish();
    let mut r = Report::new("canonical");
    for c in section("canonical") {
        let v: Value = serde_json::from_str(s(&c["text"])).unwrap();
        let want = c.get("output").or(c.get("error")).map(|x| s(x).to_string());
        r.eq(
            s(&c["text"]),
            canonical_json(&v).unwrap_or_else(|e| e),
            want.unwrap(),
        );
    }
    r.finish();
}

#[test]
fn text_cleaning() {
    let mut r = Report::new("redact");
    for c in section("redact") {
        r.eq(
            format!("{:?}", c["s"]),
            redact::redact(s(&c["s"])),
            s(&c["output"]).to_string(),
        );
    }
    r.finish();
    let mut r = Report::new("cleanText");
    for c in section("cleanText") {
        let max = c["max"].as_u64().unwrap() as usize;
        r.eq(
            format!("{:?} max {max}", c["s"]),
            clean_text(s(&c["s"]), max),
            s(&c["output"]).to_string(),
        );
    }
    r.finish();
    let mut r = Report::new("cleanField");
    for c in section("cleanField") {
        r.eq(
            format!("{:?}", c["s"]),
            audit::clean_field(s(&c["s"])),
            s(&c["output"]).to_string(),
        );
    }
    r.finish();
    let mut r = Report::new("quote");
    for c in section("quote") {
        let max = c["max"].as_u64().unwrap() as usize;
        r.eq(
            format!("{} max {max}", c["value"]),
            quote_value(Some(&c["value"]), max),
            s(&c["output"]).to_string(),
        );
    }
    r.finish();
    let mut r = Report::new("dialogLayout");
    for c in section("dialogLayout") {
        let detail: Vec<String> = c["detail"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| s(v).to_string())
            .collect();
        let got = match approvals::layout_dialog_detail(&detail) {
            approvals::DialogLayout::Pages(pages) => json!({ "ok": true, "pages": pages }),
            approvals::DialogLayout::TooLong(lines) => json!({ "ok": false, "lines": lines }),
        };
        r.eq(
            format!("{} lines", detail.len()),
            got.to_string(),
            c["output"].to_string(),
        );
    }
    r.finish();
    let mut r = Report::new("links");
    for c in section("links") {
        r.eq(
            format!("{:?}", c["url"]),
            links::is_allowed_external(s(&c["url"])),
            c["allowed"].as_bool().unwrap(),
        );
    }
    r.finish();
}

fn config_result(res: Result<DesktopConfig, String>) -> String {
    match res {
        Ok(c) => format!("ok {}", to_js_json(&c.to_value())),
        Err(e) => format!("error {e}"),
    }
}

fn ts_config_result(c: &Value) -> String {
    if c["ok"].as_bool().unwrap() {
        format!("ok {}", to_js_json(&c["config"]))
    } else {
        format!("error {}", s(&c["error"]))
    }
}

#[test]
fn settings_validation_and_changes() {
    let mut r = Report::new("validateConfig");
    for c in section("validateConfig") {
        r.eq(
            &c["input"],
            config_result(validate_config(&c["input"])),
            ts_config_result(c),
        );
    }
    r.finish();
    let mut r = Report::new("parseConfigJson");
    for c in section("parseConfigJson") {
        let text = s(&c["text"]);
        let (rust, ts) = (config_result(parse_config_json(text)), ts_config_result(c));
        // Accepted difference: JSON.parse reads 1e400 as Infinity and the validator then names the key; serde_json
        // refuses a number outside the f64 range, so the whole file is "not valid JSON". Both refuse the file.
        if text.contains("1e400") {
            assert!(
                rust.starts_with("error ") && ts.starts_with("error "),
                "1e400 must be refused by both: {rust} / {ts}"
            );
            continue;
        }
        r.eq(format!("{:?}", &text[..text.len().min(60)]), rust, ts);
    }
    r.finish();
    let mut r = Report::new("configChanges");
    for c in section("configChanges") {
        let (prev, next) = (config(&c["prev"]), config(&c["next"]));
        let got: Vec<Value> = config_changes(&prev, &next)
            .iter()
            .map(|x| x.to_value())
            .collect();
        r.eq(
            "pair",
            to_js_json(&Value::Array(got)),
            to_js_json(&c["changes"]),
        );
    }
    r.finish();
}

fn table(c: &Value) -> Table {
    if s(&c["table"]) == "proxy" {
        Table::Proxy
    } else {
        Table::Runtime
    }
}

#[test]
fn endpoints_resolve_the_same() {
    let mut r = Report::new("endpoints");
    for c in section("endpoints") {
        let action = if c.get("missingAction").is_some() {
            None
        } else {
            Some(&c["action"])
        };
        let got = match resolve_endpoint(table(c), action, Some(&c["body"])) {
            Ok(call) => format!("call {}", to_js_json(&call.to_value())),
            Err(e) => format!("error {e}"),
        };
        let want = match c.get("call") {
            Some(call) => format!("call {}", to_js_json(call)),
            None => format!("error {}", s(&c["error"])),
        };
        r.eq(
            format!("{} {} {}", s(&c["table"]), c["action"], c["body"]),
            got,
            want,
        );
    }
    r.finish();
}

#[test]
fn approval_wording_and_digests() {
    let policy = config(&FIXTURES["policyConfig"]);
    let mut r = Report::new("describe");
    for c in section("describe") {
        let kind = s(&c["kind"]);
        let got = match kind {
            "proxy" => {
                let call =
                    resolve_endpoint(Table::Proxy, Some(&c["action"]), Some(&c["body"])).unwrap();
                let cfg = if c["configIsPolicy"].as_bool().unwrap() {
                    policy.clone()
                } else {
                    default_config()
                };
                describe_proxy(s(&c["action"]), &call, &cfg)
            }
            "runtime" => {
                let call =
                    resolve_endpoint(Table::Runtime, Some(&c["action"]), Some(&c["body"])).unwrap();
                describe_runtime(s(&c["action"]), &call)
            }
            "configSave" | "import" => {
                let (prev, next) = (config(&c["prev"]), config(&c["next"]));
                let changes = config_changes(&prev, &next);
                if kind == "import" {
                    describe_import(&changes, &next)
                } else {
                    describe_config_save(&prev, &next, &changes, s(&c["action"]))
                }
            }
            "reset" => describe_reset(),
            "secretRemove" => describe_secret_remove(s(&c["name"])),
            "pull" => describe_pull(s(&c["model"]), false),
            "checkProgram" => describe_check_program(service(&c["service"]), s(&c["path"])),
            other => panic!("unknown describe kind {other}"),
        };
        r.eq(
            format!("{kind} {} {}", c["action"], c["body"]),
            canon(&got.to_value()),
            canon(&c["request"]),
        );
        // The digest the decision is bound to must match too.
        let ts_digest =
            request_digest(s(&c["request"]["action"]), Some(&c["request"]["body"])).unwrap();
        r.eq(
            "digest",
            request_digest(&got.action, Some(&got.body)).unwrap(),
            ts_digest,
        );
    }
    r.finish();
    let mut r = Report::new("requestDigest");
    for c in section("requestDigest") {
        let body = if c["missing"].as_bool().unwrap() {
            None
        } else {
            Some(&c["body"])
        };
        r.eq(
            s(&c["action"]),
            request_digest(s(&c["action"]), body).unwrap(),
            s(&c["digest"]).to_string(),
        );
    }
    r.finish();
}

#[test]
fn launch_plans() {
    let secret_values = FIXTURES["secretValues"].as_object().unwrap().clone();
    let resolve = move |name: &str| {
        secret_values
            .get(name)
            .and_then(Value::as_str)
            .map(str::to_string)
    };
    let mut r = Report::new("launch");
    for c in section("launch") {
        let cfg = config(&c["config"]);
        let service = ServiceKind::parse(s(&c["service"])).unwrap();
        let p = &c["paths"];
        let paths = LaunchPaths {
            data_dir: s(&p["dataDir"]).to_string(),
            sep: p.get("sep").map(|x| s(x).chars().next().unwrap()),
            gateway_script: p.get("gatewayScript").map(|x| s(x).to_string()),
            node_path: p.get("nodePath").map(|x| s(x).to_string()),
            // The TypeScript previews have no single-executable gateway; the Rust-only rule is unit-tested.
            gateway_program: None,
            // CSH-PC-3b: a data folder chosen with `--nexus-data-dir` (left out means the usual folder).
            separate_data_dir: p.get("separateDataDir").and_then(Value::as_bool).unwrap_or(false),
        };
        let preview = c["preview"].as_bool().unwrap();
        let secrets = if preview {
            LaunchSecrets::default()
        } else {
            LaunchSecrets {
                gateway_token: c["token"].as_str().map(str::to_string),
                resolve_secret: Some(&resolve),
                // NTI-86: only the "Ask me first" cases carry an approver token.
                approver_token: c.get("approverToken").and_then(Value::as_str).map(str::to_string),
                proxy_approver_token: None,
            }
        };
        let got = match build_launch_plan(&cfg, service, &paths, &secrets, preview) {
            // NEXUS_ALLOW_WRITE_TOOLS (and NTI-86's NEXUS_ALLOW_DESTRUCTIVE_TOOLS) are built by launch.ts too since
            // 2026-12-12, so the whole environment is compared.
            Ok(plan) => json!({"ok": true, "plan": plan.to_value()}),
            Err(e) => json!({"ok": false, "error": e}),
        };
        r.eq(
            format!("{} preview={preview}", s(&c["service"])),
            canon(&got),
            canon(&c["result"]),
        );
    }
    r.finish();
}

fn objects(list: &[Map<String, Value>]) -> String {
    to_js_json(&Value::Array(
        list.iter().cloned().map(Value::Object).collect(),
    ))
}

#[test]
fn streams_receipts_and_catalog() {
    let mut r = Report::new("ndjson");
    for c in section("ndjson") {
        let mut d = NdjsonDecoder::new();
        for (chunk, push) in c["chunks"]
            .as_array()
            .unwrap()
            .iter()
            .zip(c["pushes"].as_array().unwrap())
        {
            let got = match d.push(s(chunk)) {
                Ok(objs) => objects(&objs),
                Err(e) => format!("error {e}"),
            };
            let want = match push.get("objects") {
                Some(o) => to_js_json(o),
                None => format!("error {}", s(&push["error"])),
            };
            r.eq(format!("{:?}", chunk), got, want);
        }
        r.eq("flush", objects(&d.flush()), to_js_json(&c["flush"]));
    }
    r.finish();
    let mut r = Report::new("chunks");
    for c in section("chunks") {
        let v: Value = serde_json::from_str(s(&c["text"])).unwrap();
        let m = v.as_object().unwrap();
        r.eq(s(&c["text"]), chunk_text(m), s(&c["chunkText"]).to_string());
        let st = chunk_stats(m);
        let n = |x: Option<f64>| {
            x.map(claude_rust_core::js::number_value)
                .unwrap_or(Value::Null)
        };
        let got = json!({"promptTokens": n(st.prompt_tokens), "completionTokens": n(st.completion_tokens), "totalMs": n(st.total_ms)});
        r.eq(s(&c["text"]), canon(&got), canon(&c["chunkStats"]));
    }
    r.finish();
    let mut r = Report::new("headers");
    for c in section("headers") {
        let entries: Vec<(String, String)> = c["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| (s(&e[0]).to_string(), s(&e[1]).to_string()))
            .collect();
        let filtered = filter_nexus_headers(entries.iter().map(|(a, b)| (a.as_str(), b.as_str())));
        r.eq(
            "filtered",
            to_js_json(&Value::Object(filtered.clone())),
            to_js_json(&c["filtered"]),
        );
        r.eq(
            "receipt",
            canon(&parse_receipt(&filtered).to_value()),
            canon(&c["receipt"]),
        );
    }
    r.finish();
    let mut r = Report::new("catalog");
    for c in section("catalogRequest") {
        let got = match catalog_request(Some(&c["source"]), Some(&c["query"])) {
            Ok(req) => format!("{} {}", req.url, req.host),
            Err(e) => format!("error {e}"),
        };
        let want = match c.get("request") {
            Some(req) => format!("{} {}", s(&req["url"]), s(&req["host"])),
            None => format!("error {}", s(&c["error"])),
        };
        r.eq(format!("{} {}", c["source"], c["query"]), got, want);
    }
    for c in section("catalogUrls") {
        let got = assert_catalog_url(s(&c["source"]), s(&c["url"]));
        let want = if c["ok"].as_bool().unwrap() {
            Ok(())
        } else {
            Err(s(&c["error"]).to_string())
        };
        r.eq(format!("{} {}", s(&c["source"]), s(&c["url"])), got, want);
    }
    for c in section("normalizeCatalog") {
        let items: Vec<Value> = normalize_catalog(s(&c["source"]), &c["body"])
            .iter()
            .map(|i| i.to_value())
            .collect();
        r.eq(
            s(&c["source"]),
            canon(&Value::Array(items)),
            canon(&c["items"]),
        );
    }
    for c in section("installedNames") {
        let got: Vec<String> = installed_names(&c["tags"]).into_iter().collect();
        let want: Vec<String> = c["names"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| s(x).to_string())
            .collect();
        r.eq(&c["tags"], got, want);
    }
    for c in section("pullRefs") {
        r.eq(
            s(&c["ref"]),
            OLLAMA_PULL_REF.is_match(s(&c["ref"])),
            c["ok"].as_bool().unwrap(),
        );
    }
    r.finish();
}

#[test]
fn service_environment() {
    let mut r = Report::new("noProxy");
    for c in section("noProxy") {
        let lists: Vec<Option<&str>> = c["lists"]
            .as_array()
            .unwrap()
            .iter()
            .map(Value::as_str)
            .collect();
        r.eq(
            &c["lists"],
            no_proxy_with_loopback(&lists),
            s(&c["output"]).to_string(),
        );
    }
    for c in section("childEnv") {
        let base: Vec<(String, String)> = c["base"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), s(v).to_string()))
            .collect();
        let plan: Vec<LaunchEnv> = c["plan"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| LaunchEnv {
                name: s(&e["name"]).into(),
                value: s(&e["value"]).into(),
                secret: false,
            })
            .collect();
        // Each case names the rules it was generated with (POSIX or Windows), so the comparison is the same on
        // every system.
        let windows = c["windows"]
            .as_bool()
            .expect("childEnv case without a windows flag");
        let mut got: Vec<(String, String)> = child_env(base, &plan, windows);
        got.sort();
        let mut want: Vec<(String, String)> = c["env"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), s(v).to_string()))
            .collect();
        want.sort();
        r.eq(&c["base"], got, want);
    }
    r.finish();
}

#[test]
fn p2p_join_documents() {
    // Connections' "Join file helper" (shared/p2p-join.ts <-> core/src/p2p_join.rs): both sides
    // must accept and refuse the same `.p2pjoin` documents with the same codes, mirroring the
    // node parser in crates/nexus-p2p-profile (CWE-436).
    let mut r = Report::new("p2pJoin");
    for c in section("p2pJoin") {
        let raw = s(&c["raw"]);
        let now = c["now"].as_i64().expect("p2pJoin case without now");
        let allow = c["allow_loopback_dev"].as_bool().unwrap_or(false);
        let got = match claude_rust_core::p2p_join::parse_p2p_join(raw, now, allow) {
            Ok(doc) => {
                let d = claude_rust_core::p2p_join::describe_p2p_join(&doc, now);
                json!({
                    "ok": true,
                    "doc": {
                        "version": doc.version,
                        "gateway_id": doc.gateway_id,
                        "attach_url": doc.attach_url,
                        "ca_sha256": doc.ca_sha256,
                        "expires_at": doc.expires_at,
                        "token_len": doc.enrollment_token.len(),
                    },
                    "display": {
                        "gateway_id": d.gateway_id,
                        "attach_url": d.attach_url,
                        "has_ca_pin": d.has_ca_pin,
                        "expires_at": d.expires_at,
                        "expired": d.expired,
                        "token_chars": d.token_chars,
                    },
                })
            }
            Err(e) => json!({ "ok": false, "code": e.code() }),
        };
        r.eq(raw, got, c["result"].clone());
    }
    r.finish();
}

#[test]
fn activity_log_chain() {
    let a = &FIXTURES["audit"];
    let entries: Vec<AuditEntry> = a["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| parse_audit_line(&to_js_json(e)).expect("entry parses"))
        .collect();
    let hashes: Vec<String> = a["hashes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| s(h).to_string())
        .collect();
    assert_eq!(
        entries.iter().map(AuditEntry::hash).collect::<Vec<_>>(),
        hashes
    );
    // Re-creating each entry from its fields gives the same entry (seq, ts, prev).
    for (i, e) in entries.iter().enumerate() {
        let fields = NewAuditEntry {
            action: e.action.clone(),
            target: e.target.clone(),
            decision: e.decision.clone(),
            detail: e.detail.clone(),
            digest: e.digest.clone(),
        };
        let again = chain_entry(
            if i == 0 { None } else { Some(&entries[i - 1]) },
            &fields,
            e.ts,
        );
        assert_eq!(&again, e);
        assert_eq!(to_js_json(&again.to_value()), to_js_json(&a["entries"][i]));
    }
    for check in a["checks"].as_array().unwrap() {
        let list: Vec<AuditEntry> = check["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| parse_audit_line(&to_js_json(e)).unwrap())
            .collect();
        assert_eq!(
            canon(&verify_chain(&list).to_value()),
            canon(&check["result"]),
            "chain check {}",
            check["name"]
        );
    }
}

fn service(v: &Value) -> SetupService {
    SetupService::parse(s(v)).unwrap_or_else(|| panic!("unknown service {v}"))
}

fn ok_path(r: Result<String, String>, key: &str) -> Value {
    match r {
        Ok(p) => json!({"ok": true, key: p}),
        Err(e) => json!({"ok": false, "error": e}),
    }
}

/// A text given either as `{text}` or as `{pad, count}` / `{pad, count, then}` (pad repeated count times).
fn described_text(input: &Value) -> String {
    if let Some(t) = input.get("text") {
        return s(t).to_string();
    }
    let pad = s(&input["pad"]).repeat(input["count"].as_u64().unwrap() as usize);
    match input.get("then") {
        Some(then) => format!("{pad}{}", s(then)),
        None => format!("{{\"pad\":\"{pad}\"}}"),
    }
}

#[test]
fn first_run_wizard_rules() {
    let f = &FIXTURES["setup"];
    let list = |k: &str| {
        f[k].as_array()
            .unwrap_or_else(|| panic!("fixtures.json has no setup.{k}"))
    };
    let k = &f["constants"];
    assert_eq!(
        s(&k["programNames"]["proxy"]),
        SetupService::Proxy.program_name()
    );
    assert_eq!(
        s(&k["programNames"]["runtime"]),
        SetupService::Runtime.program_name()
    );
    assert_eq!(k["programNames"].as_object().unwrap().len(), 2);
    assert_eq!(s(&k["suggestedModel"]), SUGGESTED_MODEL);
    let sizes = k["modelDownloadBytes"].as_object().unwrap();
    assert_eq!(sizes.len(), MODEL_DOWNLOAD_BYTES.len());
    for (name, bytes) in MODEL_DOWNLOAD_BYTES {
        assert_eq!(sizes[name].as_u64(), Some(bytes), "download size of {name}");
    }
    assert_eq!(k["maxFolderChars"], json!(MAX_FOLDER_CHARS));
    assert_eq!(k["maxPathEntries"], json!(MAX_PATH_ENTRIES));
    assert_eq!(k["maxOllamaModels"], json!(MAX_OLLAMA_MODELS));
    assert_eq!(k["maxVersionOutput"], json!(MAX_VERSION_OUTPUT));

    let mut r = Report::new("isHiddenOrControl");
    for c in list("isHiddenOrControl") {
        let point = c["cp"].as_u64().unwrap() as u32;
        r.eq(
            point,
            is_hidden_or_control(point),
            c["hidden"].as_bool().unwrap(),
        );
    }
    r.finish();
    let mut r = Report::new("checkFolder");
    for c in list("checkFolder") {
        let windows = c["windows"].as_bool().unwrap();
        r.eq(
            format!("{} windows={windows}", c["raw"]),
            canon(&ok_path(check_folder_value(&c["raw"], windows), "path")),
            canon(&c["result"]),
        );
    }
    r.finish();
    let mut r = Report::new("joinPath");
    for c in list("joinPath") {
        let windows = c["windows"].as_bool().unwrap();
        r.eq(
            format!("{} {} windows={windows}", c["dir"], c["name"]),
            join_path(s(&c["dir"]), s(&c["name"]), windows),
            s(&c["path"]).to_string(),
        );
    }
    r.finish();
    let mut r = Report::new("searchPathEntries");
    for c in list("searchPathEntries") {
        let windows = c["windows"].as_bool().unwrap();
        let (dirs, skipped) = search_path_entries(s(&c["pathValue"]), windows);
        r.eq(
            format!("{} windows={windows}", c["pathValue"]),
            canon(&json!({"dirs": dirs, "skipped": skipped})),
            canon(&c["result"]),
        );
    }
    r.finish();
    let mut r = Report::new("candidatePaths");
    for c in list("candidatePaths") {
        let i = &c["input"];
        let (paths, skipped) = candidate_paths(
            i["bundledDir"].as_str(),
            i["checkout"].as_str(),
            s(&i["pathValue"]),
            i["windows"].as_bool().unwrap(),
        );
        let got = json!({"paths": paths.iter().map(|p| p.to_value()).collect::<Vec<_>>(), "skippedPathEntries": skipped});
        r.eq(i, canon(&got), canon(&c["result"]));
    }
    r.finish();
    let mut r = Report::new("isProgramPath");
    for c in list("isProgramPath") {
        let windows = c["windows"].as_bool().unwrap();
        r.eq(
            format!("{} {} windows={windows}", c["path"], c["service"]),
            is_program_path(s(&c["path"]), service(&c["service"]), windows),
            c["result"].as_bool().unwrap(),
        );
    }
    r.finish();
    let mut r = Report::new("checkProgramPath");
    for c in list("checkProgramPath") {
        let windows = c["windows"].as_bool().unwrap();
        r.eq(
            format!("{} {} windows={windows}", c["raw"], c["service"]),
            canon(&ok_path(
                check_program_path(&c["raw"], service(&c["service"]), windows),
                "path",
            )),
            canon(&c["result"]),
        );
    }
    r.finish();
    let mut r = Report::new("parseVersionOutput");
    let version = |res: Result<String, String>| canon(&ok_path(res, "version"));
    for c in list("parseVersionOutput") {
        r.eq(
            format!("{} {}", c["stdout"], c["service"]),
            version(parse_version_output(
                s(&c["stdout"]),
                service(&c["service"]),
            )),
            canon(&c["result"]),
        );
    }
    for c in list("parseVersionOutputLong") {
        let stdout = described_text(&c["input"]);
        r.eq(
            format!("{} {}", c["input"], c["service"]),
            version(parse_version_output(&stdout, service(&c["service"]))),
            canon(&c["result"]),
        );
    }
    r.finish();
    let mut r = Report::new("parseOllamaVersion");
    for c in list("parseOllamaVersion") {
        r.eq(
            &c["body"],
            json!(parse_ollama_version(&c["body"])),
            c["version"].clone(),
        );
    }
    r.finish();
    let mut r = Report::new("parseOllamaTags");
    for c in list("parseOllamaTags") {
        let got: Vec<Value> = parse_ollama_tags(&c["body"])
            .iter()
            .map(|m| m.to_value())
            .collect();
        r.eq(&c["body"], canon(&Value::Array(got)), canon(&c["models"]));
    }
    for c in list("parseOllamaTagsMany") {
        let count = c["count"].as_u64().unwrap() as usize;
        let sized = s(&c["kind"]) == "sized";
        let models: Vec<Value> = (0..count)
            .map(|i| {
                if sized {
                    json!({"name": format!("m{i}"), "size": i})
                } else if i % 2 == 1 {
                    json!({"name": "bad name"})
                } else {
                    json!({"name": format!("ok{i}")})
                }
            })
            .collect();
        let got = parse_ollama_tags(&json!({ "models": models }));
        let summary = json!({
            "length": got.len(),
            "first": got.first().map(|m| m.to_value()),
            "last": got.last().map(|m| m.to_value()),
        });
        let want = json!({"length": c["length"], "first": c["first"], "last": c["last"]});
        r.eq(
            format!("{} {count}", c["kind"]),
            canon(&summary),
            canon(&want),
        );
    }
    r.finish();
    let mut r = Report::new("downloadBytes and approxSize");
    for c in list("downloadBytes") {
        r.eq(
            &c["model"],
            json!(download_bytes(s(&c["model"]))),
            c["bytes"].clone(),
        );
    }
    for c in list("approxSize") {
        let bytes = c["bytes"].as_f64().unwrap();
        r.eq(bytes, approx_size(bytes), s(&c["text"]).to_string());
    }
    r.finish();

    let mut r = Report::new("engineStatePath");
    for c in section("engineStatePath") {
        let got = match check_engine_state_path(Some(&c["value"])) {
            Ok(p) => json!({"ok": true, "path": p}),
            Err(e) => json!({"ok": false, "error": e}),
        };
        r.eq(&c["value"], canon(&got), canon(&c["result"]));
    }
    r.finish();
}

/// `{ok, configDigest, items, engineState}` or `{ok: false, error}`, as the generator stores import results.
fn import_result(r: Result<Imported, String>) -> String {
    let v = match r {
        Ok(i) => json!({
            "ok": true,
            "configDigest": audit::sha256_hex(&canonical_json(&i.config.to_value()).unwrap()),
            "items": i.items.iter().map(|x| x.to_value()).collect::<Vec<_>>(),
            "engineState": i.engine_state,
        }),
        Err(e) => json!({"ok": false, "error": e}),
    };
    canon(&v)
}

#[test]
fn studio_and_other_variant_imports() {
    let f = &FIXTURES["studioImport"];
    let list = |k: &str| {
        f[k].as_array()
            .unwrap_or_else(|| panic!("fixtures.json has no studioImport.{k}"))
    };
    let k = &f["constants"];
    assert_eq!(k["maxBytes"], json!(MAX_STUDIO_SETTINGS_BYTES));
    let keys: Vec<&str> = k["keys"].as_array().unwrap().iter().map(s).collect();
    assert_eq!(keys, studio_key_names(), "Studio keys, in Studio's order");
    let left: Vec<Value> = other_variant_left_out()
        .iter()
        .map(|i| i.to_value())
        .collect();
    assert_eq!(canon(&Value::Array(left)), canon(&k["leftOut"]));

    let mut r = Report::new("parseStudioJson");
    for c in list("parseStudioJson") {
        let input = &c["input"];
        let got = match parse_studio_json(&described_text(input)) {
            Ok(_) if input.get("pad").is_some() => json!({"ok": true, "padded": true}),
            Ok(map) => json!({"ok": true, "value": Value::Object(map)}),
            Err(e) => json!({"ok": false, "error": e}),
        };
        r.eq(input, canon(&got), canon(&c["result"]));
    }
    r.finish();

    let bases: Vec<DesktopConfig> = list("bases").iter().map(config).collect();
    let objects: Vec<Map<String, Value>> = list("objects")
        .iter()
        .map(|o| o.as_object().expect("studio object").clone())
        .collect();
    let index = |v: &Value| v.as_u64().unwrap() as usize;
    let mut r = Report::new("studioPaths");
    for c in list("studioPaths") {
        let windows = c["windows"].as_bool().unwrap();
        let p = studio_paths(&objects[index(&c["object"])], windows);
        r.eq(
            format!("object {} windows={windows}", c["object"]),
            canon(&json!({"modelsDir": p.models_dir, "dbPath": p.db_path})),
            canon(&c["paths"]),
        );
    }
    r.finish();
    let mut r = Report::new("mapStudioSettings");
    for c in list("mapStudioSettings") {
        let facts = StudioFacts {
            models_dir_is_folder: c["facts"]["modelsDirIsFolder"].as_bool().unwrap(),
            db_path_problem: c["facts"]["dbPathProblem"].as_str().map(str::to_string),
        };
        let windows = c["windows"].as_bool().unwrap();
        let got = map_studio_settings(
            &objects[index(&c["object"])],
            &bases[index(&c["base"])],
            &facts,
            windows,
        );
        r.eq(
            format!("object {} base {} {}", c["object"], c["base"], c["facts"]),
            import_result(got),
            canon(&c["result"]),
        );
    }
    r.finish();
    let mut r = Report::new("mapOtherVariant");
    for c in list("mapOtherVariant") {
        let got = map_other_variant(
            &described_text(&c["input"]),
            &bases[index(&c["base"])],
            c["problem"].as_str(),
        );
        r.eq(
            format!("base {} problem {}", c["base"], c["problem"]),
            import_result(got),
            canon(&c["result"]),
        );
    }
    r.finish();
}
