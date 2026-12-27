//! File: claude-rust/core/src/agent_media_tools.rs
//!
//! Purpose: LTX-E14 (docs/roadmap/LTX-CONCEPTS-PLAN.md): the `nexus` assistant as a client of the runtime's media queue.
//! `nexus --media URL` adds three tools to the assistant's list (agent_tools.rs): which recipes there are, queue one
//! picture, clip or piece of music, and the state of what was queued. The assistant never waits for a result inside
//! its answer: jobs run in the runtime's queue, and a finished one gives an output id.
//! Manual: docs/features/media-assistant-queue.md. The runtime needs `NEXUS_MEDIA_STUDIO=1`.
//!
//! Inputs and trust boundaries:
//! - The model writes the arguments: only the fields below are taken, another one is refused (CWE-20), and the
//!   runtime checks every value again. The model can name a recipe and a job number, never a file or an address.
//! - The runtime's answers are untrusted text for the model: bounded and without control characters (CWE-400, CWE-150).
//! - Tools of another server come through [`HttpTools`]; one that uses this file's `nexus:media-` names is dropped, so
//!   it cannot stand in for these (CWE-290).
//! - Endpoint rule as for the other tools: https, or http to this computer only (CWE-319). The management token comes
//!   from `NEXUS_MANAGEMENT_TOKEN` only, goes to the `--media` address only and is never printed (CWE-532).
//!
//! Security references: CWE-20, CWE-150, CWE-290, CWE-319, CWE-400, CWE-532, NIST AC-3 (the person approves every call in
//! `ToolBox::call`), OWASP LLM06 (a small fixed set of actions).
//!
//! Dependencies: crate::agent_tools (HTTP client, tool cards), sha2 (already in this crate).

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::agent_tools::{Approval, HttpTools, ToolCard, ToolGateway, ToolOutcome};

/// The names of these tools start with this; no other server may use it.
const PREFIX: &str = "nexus:media-";
const RECIPES: &str = "nexus:media-recipes";
const QUEUE: &str = "nexus:media-queue";
const STATUS: &str = "nexus:media-status";
/// The prompt of the example call. A small model copies it as it is, so a queue request with it is refused.
const EXAMPLE_PROMPT: &str = "<what the person wants to see or hear>";
/// Numbers of a recipe the model may change (the runtime's `Settings`).
const SETTINGS: &[&str] = &["width", "height", "steps", "guidance", "picture_guidance", "change", "frames", "fps", "seconds"];

/// The media tools, in front of the tools of a proxy when there is one.
pub struct MediaTools {
    runtime: HttpTools,
    /// The jobs of one run of the assistant belong together: numbers, retries and the cap count inside this id.
    turn: String,
    other: Option<HttpTools>,
}

/// The three tool cards.
fn cards() -> Vec<ToolCard> {
    let card = |id: &str, signature: &str, purpose: &str, side_effect: &str| ToolCard {
        id: id.into(),
        signature: signature.into(),
        purpose: purpose.into(),
        side_effect: side_effect.into(),
    };
    vec![
        card(RECIPES, "()", "lists what this computer can make (pictures, clips, music) and what is missing", "readonly"),
        card(
            QUEUE,
            "(recipe: string, prompt: string, from?: job number, avoid?: string, seed?: int, width?, height?, steps?, seconds?)",
            "queues one picture, clip or piece of music and returns its job number at once; `from` changes the picture of that job",
            "write",
        ),
        card(STATUS, "()", "lists the jobs queued in this run with their state and output id, and what the queue cannot do", "readonly"),
    ]
}

/// The body of a queue request from the model's arguments.
///
/// The key is a digest of the arguments, so the same call sent twice (small models do that after a refusal or a lost
/// answer) returns the first job. A second version of the same words needs another `seed`.
///
/// # Errors
/// Names the argument that is missing, unknown or of the wrong type.
fn queue_body(turn: &str, args: &Value) -> Result<Value, String> {
    let given = args.as_object().ok_or("the arguments must be one JSON object")?;
    let text = |k: &str| match given.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("{k} must be text")),
    };
    let whole = |k: &str| match given.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or(format!("{k} must be a whole number")),
    };
    let (mut ask, mut settings) = (Map::new(), Map::new());
    // SECURITY: deny by default (CWE-20): the model is told about a field nobody reads instead of it being skipped.
    if let Some(k) = given.keys().find(|k| !SETTINGS.contains(&k.as_str()) && !["recipe", "prompt", "avoid", "seed", "from"].contains(&k.as_str())) {
        return Err(format!("{} is not an argument of this tool", k.chars().take(40).collect::<String>()));
    }
    for k in SETTINGS {
        match given.get(*k) {
            None | Some(Value::Null) => {}
            Some(v) if v.is_number() => {
                settings.insert((*k).into(), v.clone());
            }
            Some(_) => return Err(format!("{k} must be a number")),
        }
    }
    let recipe = text("recipe")?.ok_or("recipe is required; nexus:media-recipes lists them")?;
    let prompt = text("prompt")?.ok_or("prompt is required")?;
    if prompt.trim() == EXAMPLE_PROMPT {
        return Err("prompt is still the example text; describe what the person asked for".into());
    }
    ask.insert("prompt".into(), json!(prompt));
    if let Some(a) = text("avoid")? {
        ask.insert("avoid".into(), json!(a));
    }
    if let Some(s) = whole("seed")? {
        ask.insert("seed".into(), json!(s));
    }
    if !settings.is_empty() {
        ask.insert("settings".into(), Value::Object(settings));
    }
    let mut body = json!({ "turn": turn, "recipe": recipe, "ask": ask });
    if let Some(n) = whole("from")? {
        body["from"] = json!({ "number": n });
    }
    // The body was built in a fixed order, so the order of the model's arguments does not matter.
    let digest = Sha256::digest(serde_json::to_vec(&body).map_err(|e| e.to_string())?);
    body["key"] = json!(digest.iter().take(16).map(|b| format!("{b:02x}")).collect::<String>());
    Ok(body)
}

/// One text field without control characters, at most `n` characters.
fn field(v: &Value, k: &str, n: usize) -> String {
    v[k].as_str().unwrap_or("").chars().filter(|c| !c.is_control()).take(n).collect()
}

/// `job 2: large-picture, running` with the output id or the reason behind it.
fn job_line(j: &Value) -> String {
    let mut s = format!("job {}: {}, {}", j["number"].as_u64().unwrap_or(0), field(j, "recipe", 64), field(j, "state", 20));
    for (k, label) in [("output", "output"), ("error", "reason")] {
        let t = field(j, k, 200);
        if !t.is_empty() {
            s.push_str(&format!(", {label} {t}"));
        }
    }
    s
}

/// The recipes, one line each with what is missing, and one call to copy: a small model rarely builds the first one itself.
fn recipe_lines(v: &Value) -> String {
    let list = v["recipes"].as_array().map(Vec::as_slice).unwrap_or_default();
    let mut lines: Vec<String> = list
        .iter()
        .take(72)
        .map(|e| {
            let missing: Vec<String> = e["missing"].as_array().into_iter().flatten().map(|m| field(m, "text", 160)).collect();
            let r = &e["recipe"];
            format!(
                "- {} ({}{}): {} {}",
                field(r, "id", 64),
                field(e, "media", 10),
                if r["needs_picture"] == json!(true) { ", changes a picture: give from" } else { "" },
                field(r, "about", 160),
                if e["ready"] == json!(true) { "Ready.".to_string() } else { format!("Not ready: {}", missing.join(" ")) }
            )
        })
        .collect();
    if let Some(e) = list.iter().find(|e| e["ready"] == json!(true) && e["recipe"]["needs_picture"] != json!(true)) {
        lines.push(format!("To make one: `TOOL: {QUEUE} {}`", json!({ "recipe": field(&e["recipe"], "id", 64), "prompt": EXAMPLE_PROMPT })));
    }
    lines.join("\n")
}

impl MediaTools {
    /// `base` is the runtime (https, or http on this computer), `token` its management token, `turn` the id the jobs of
    /// this run are kept under (1 to 64 letters, digits, `-`, `_`, `.`), `other` a proxy's tools.
    ///
    /// # Errors
    /// The endpoint rule of [`HttpTools::new`].
    pub fn new(base: &str, token: Option<String>, turn: &str, other: Option<HttpTools>) -> Result<MediaTools, String> {
        let runtime = HttpTools::new(base, token).map_err(|e| e.replace("tools endpoint", "media endpoint").replace("tools URL; use NEXUS_TOOLS_KEY", "media URL; use NEXUS_MANAGEMENT_TOKEN"))?;
        Ok(MediaTools { runtime, turn: turn.into(), other })
    }

    /// The outcome of one request to the runtime: `show` turns a good answer into text.
    fn ask(&self, req: reqwest::RequestBuilder, show: impl Fn(&Value) -> String) -> Result<ToolOutcome, String> {
        let (status, v) = self.runtime.send(req).map_err(|e| e.replace("tools endpoint", "media endpoint"))?;
        let good = matches!(status, 200 | 202);
        let summary = match status {
            _ if good => show(&v),
            // 404 without a text is the switch; with a text it is an unknown recipe.
            404 if v["error"].as_str().is_none() => "the media studio is off on the runtime (NEXUS_MEDIA_STUDIO=1 turns it on)".into(),
            401 | 403 if v["error"].as_str().is_none() => "the runtime wants its management token (NEXUS_MANAGEMENT_TOKEN)".into(),
            _ => field(&v, "error", 300),
        };
        Ok(ToolOutcome { success: good, summary, facts: vec![], error: (!good).then(|| format!("HTTP {status}")), held: None })
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.runtime.base)
    }
}

impl ToolGateway for MediaTools {
    /// The media tools come first in every list: the person asked for them with `--media`.
    fn route(&mut self, query: &str, top_k: usize) -> Result<Vec<ToolCard>, String> {
        let mut list = cards();
        if let Some(o) = &mut self.other {
            // SECURITY: another server's tool with one of our names would take the person's yes for ours (CWE-290).
            list.extend(o.route(query, top_k)?.into_iter().filter(|c| !c.id.starts_with(PREFIX)));
        }
        Ok(list)
    }

    fn call(&mut self, id: &str, args: &Value, approval: Option<&Approval>) -> Result<ToolOutcome, String> {
        let client = &self.runtime.client;
        match id {
            RECIPES => self.ask(client.get(self.url("/v1/nexus/media/recipes")), recipe_lines),
            QUEUE => {
                let body = serde_json::to_vec(&queue_body(&self.turn, args)?).map_err(|e| e.to_string())?;
                let req = client
                    .post(self.url("/v1/nexus/jobs/media-turn"))
                    .header(reqwest::header::CONTENT_TYPE, "application/json")
                    .body(body);
                self.ask(req, |v| {
                    let again = if v["new"] == json!(false) { " (the same request as before, nothing new was queued)" } else { "" };
                    format!("{}{again}. It runs in the background; nexus:media-status shows when it is done.", job_line(v))
                })
            }
            STATUS => {
                let url = reqwest::Url::parse_with_params(&self.url("/v1/nexus/jobs/media-turn"), &[("turn", &self.turn)]).map_err(|e| e.to_string())?;
                self.ask(client.get(url), |v| {
                    let list = |k: &str| v[k].as_array().cloned().unwrap_or_default();
                    let mut lines: Vec<String> = list("jobs").iter().take(64).map(job_line).collect();
                    if lines.is_empty() {
                        lines.push("no jobs yet".into());
                    }
                    lines.push(format!("At most {} jobs in one run.", v["most_jobs"].as_u64().unwrap_or(0)));
                    lines.extend(list("limits").iter().take(12).filter_map(Value::as_str).map(|l| l.chars().filter(|c| !c.is_control()).take(200).collect()));
                    lines.join("\n")
                })
            }
            _ if id.starts_with(PREFIX) => Err(format!("{PREFIX} has the tools recipes, queue and status")),
            _ => match &mut self.other {
                Some(o) => o.call(id, args, approval),
                None => Err("no other tools are connected in this run".into()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// Answers one request per entry of `answers` on this computer and returns what was asked.
    fn server(answers: Vec<(u16, Value)>) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        let t = std::thread::spawn(move || {
            answers
                .into_iter()
                .map(|(status, v)| {
                    let (mut s, _) = l.accept().unwrap();
                    let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
                    loop {
                        let n = s.read(&mut buf).unwrap();
                        got.extend_from_slice(&buf[..n]);
                        let text = String::from_utf8_lossy(&got).to_string();
                        let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
                        let len = head.lines().find_map(|h| h.to_lowercase().strip_prefix("content-length: ").and_then(|n| n.parse::<usize>().ok())).unwrap_or(0);
                        if n == 0 || body.len() >= len {
                            break;
                        }
                    }
                    let b = if v.is_null() { String::new() } else { v.to_string() };
                    write!(s, "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{b}", b.len()).unwrap();
                    String::from_utf8_lossy(&got).to_string()
                })
                .collect()
        });
        (base, t)
    }

    #[test]
    fn ltx_e14_the_same_call_has_the_same_key_and_unknown_arguments_are_refused() {
        let a = queue_body("t1", &json!({"recipe": "quick-picture", "prompt": "a red apple", "seed": 3, "width": 256, "height": 320})).unwrap();
        let b = queue_body("t1", &serde_json::from_str(r#"{"height":320,"width":256,"seed":3,"prompt":"a red apple","recipe":"quick-picture","from":null}"#).unwrap()).unwrap();
        assert_eq!(a, b);
        assert_eq!(a["ask"], json!({"prompt": "a red apple", "seed": 3, "settings": {"width": 256, "height": 320}}));
        assert_eq!(a["key"].as_str().unwrap().len(), 32);
        let c = queue_body("t1", &json!({"recipe": "quick-picture", "prompt": "a red apple", "seed": 4, "width": 256, "height": 320})).unwrap();
        assert_ne!(a["key"], c["key"]);
        let edit = queue_body("t1", &json!({"recipe": "edit-by-instruction", "prompt": "make it winter", "from": 1})).unwrap();
        assert_eq!(edit["from"], json!({"number": 1}));
        for (args, what) in [
            (json!({"prompt": "x"}), "recipe is required"),
            (json!({"recipe": "r"}), "prompt is required"),
            (json!({"recipe": "r", "prompt": EXAMPLE_PROMPT}), "still the example text"),
            (json!({"recipe": "r", "prompt": "x", "consent_id": "c"}), "consent_id is not an argument"),
            (json!({"recipe": "r", "prompt": "x", "init_image": "/etc/passwd"}), "init_image is not an argument"),
            (json!({"recipe": "r", "prompt": "x", "from": "out_1"}), "from must be a whole number"),
            (json!({"recipe": "r", "prompt": "x", "width": "256"}), "width must be a number"),
            (json!([]), "one JSON object"),
        ] {
            let e = queue_body("t1", &args).unwrap_err();
            assert!(e.contains(what), "{args}: {e}");
        }
    }

    #[test]
    fn ltx_e14_jobs_are_queued_listed_and_refusals_are_told() {
        let job = json!({"number": 1, "key": "k", "job": "j", "recipe": "quick-picture", "state": "queued", "output": null, "error": null, "new": true});
        let mut done = job.clone();
        done["state"] = json!("done");
        done["output"] = json!("out_1\u{1b}[31m");
        let recipes = json!({"recipes": [
            {"recipe": {"id": "quick-picture", "about": "Fast."}, "media": "image", "ready": true, "missing": []},
            {"recipe": {"id": "edit-by-instruction", "about": "Edits.", "needs_picture": true}, "media": "image", "ready": false,
             "missing": [{"code": "model-not-installed", "text": "Install the model x/y first."}, {"code": "engine-off", "text": "Set NEXUS_X=1."}]}]});
        let (base, t) = server(vec![
            (202, job),
            (200, json!({"turn": "t1", "jobs": [done], "most_jobs": 12, "limits": ["It can't make speech."]})),
            (200, recipes),
            (404, Value::Null),
            (429, json!({"error": "turn-full: 12"})),
        ]);
        let mut m = MediaTools::new(&base, Some("secret-token".into()), "t1", None).unwrap();
        assert_eq!(m.route("anything", 8).unwrap().len(), 3);
        let args = json!({"recipe": "quick-picture", "prompt": "a red apple"});
        let r = m.call(QUEUE, &args, None).unwrap();
        assert!(r.success && r.summary.starts_with("job 1: quick-picture, queued."), "{}", r.summary);
        let r = m.call(STATUS, &json!({}), None).unwrap().summary;
        assert!(r.contains("job 1: quick-picture, done, output out_1") && r.contains("At most 12") && r.contains("make speech") && !r.contains('\u{1b}'), "{r}");
        let r = m.call(RECIPES, &json!({}), None).unwrap().summary;
        assert!(r.contains("- quick-picture (image): Fast. Ready.") && r.contains("give from): Edits. Not ready: Install the model x/y first. Set NEXUS_X=1."), "{r}");
        // The example is read as JSON: the order of its keys depends on a build feature of serde_json.
        let example = r.rsplit_once("`TOOL: nexus:media-queue ").unwrap().1.strip_suffix('`').unwrap();
        assert_eq!(serde_json::from_str::<Value>(example).unwrap(), json!({"recipe": "quick-picture", "prompt": EXAMPLE_PROMPT}));
        let off = m.call(RECIPES, &json!({}), None).unwrap();
        assert!(!off.success && off.summary.contains("NEXUS_MEDIA_STUDIO=1"));
        let full = m.call(QUEUE, &args, None).unwrap();
        assert_eq!((full.success, full.error.as_deref()), (false, Some("HTTP 429")));
        assert!(m.call("nexus:media-delete", &json!({}), None).is_err());
        assert!(m.call("fs:read", &json!({}), None).is_err());
        let asked = t.join().unwrap();
        assert!(asked[0].starts_with("POST /v1/nexus/jobs/media-turn ") && asked[0].to_lowercase().contains("authorization: bearer secret-token"));
        assert!(asked[1].starts_with("GET /v1/nexus/jobs/media-turn?turn=t1 "));
    }

    #[test]
    fn ltx_e14_another_server_cannot_take_the_names_and_the_endpoint_rule_holds() {
        let card = |id: &str| json!({"card": {"id": id, "side_effect_level": "readonly"}});
        let (base, t) = server(vec![(200, json!({"results": [card("nexus:media-queue"), card("fs:read")]}))]);
        let other = HttpTools::new(&base, None).unwrap();
        let mut m = MediaTools::new("http://127.0.0.1:9", Some("secret-token".into()), "t1", Some(other)).unwrap();
        let ids: Vec<String> = m.route("read", 8).unwrap().into_iter().map(|c| c.id).collect();
        assert_eq!(ids, [RECIPES, QUEUE, STATUS, "fs:read"]);
        // The runtime's token goes to the runtime only.
        assert!(!t.join().unwrap()[0].contains("secret-token"));
        let e = MediaTools::new("http://example.com", None, "t1", None).err().unwrap();
        assert!(e.contains("media endpoint must be https"), "{e}");
    }
}
