//! File: claude-rust/core/src/model_yaml.rs
//!
//! Purpose: NTI-117 (2026-12-13): reads a `model.yaml` file, the open standard (MIT, github.com/modelyaml/modelyaml,
//! Draft 1.0) LM Studio uses to describe a model and where its weights come from. NEXUS Desktop's Discover page
//! opens one (for example a file made with `lms clone`, or one shipped in a repository) and turns its Hugging Face
//! sources into ordinary Discover entries, so the person downloads through the usual checked path.
//!
//! Inputs: the text of a file the person chose (untrusted, at most [`MAX_YAML_BYTES`]).
//! Outputs: a JSON summary: model id, Hugging Face sources, metadata overrides, suggested sampling settings, and
//! the parts NEXUS does not use. Nothing is fetched, saved or applied here.
//!
//! Security:
//!  - Size cap before parsing; event count and nesting depth caps during parsing (CWE-400, CWE-674).
//!  - Anchors, aliases and tags are refused in the event pass, before any value is built, because the library's
//!    loader copies aliases (exponential "billion laughs" growth, CWE-776). The value is built here from the
//!    parser's events; the library's loader is never called.
//!  - Every repository id goes through `hub::RepoId::parse` (CWE-22); only `type: huggingface` sources are used,
//!    so a file cannot point NEXUS at another host (CWE-918). Text fields are cut and stripped of control and
//!    bidi characters before display (CWE-451).
//!  - A `base` that names another virtual model lives in LM Studio's Hub, whose terms limit it to LM Studio's own
//!    software, so NEXUS reports it and does not fetch it.
//!
//! Dependencies: yaml-rust2 =0.13.2 (event parser only; OSV/RustSec clean 2026-12-13), serde_json, crate::hub.

use serde_json::{json, Map, Value};
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::TScalarStyle;

use crate::hub::RepoId;

/// Largest model.yaml accepted (bytes). Real files are a few KiB.
pub const MAX_YAML_BYTES: usize = 64 * 1024;
/// Most parser events read.
const MAX_EVENTS: usize = 20_000;
/// Deepest nesting of mappings and sequences.
const MAX_DEPTH: usize = 32;
/// Most sources listed.
const MAX_SOURCES: usize = 32;
/// Longest text field shown.
const MAX_TEXT: usize = 400;

/// Parses YAML text into JSON, refusing the features that make YAML unsafe to load.
///
/// @returns Err with a message for the person when the text is too large, is not one YAML document, or uses
/// anchors, aliases, tags, or too deep nesting.
///
/// Security: see the module header (CWE-776, CWE-400, CWE-674).
pub fn yaml_to_json(text: &str) -> Result<Value, String> {
    if text.len() > MAX_YAML_BYTES {
        return Err(format!("model.yaml can be at most {} KiB.", MAX_YAML_BYTES / 1024));
    }
    let mut parser = Parser::new_from_str(text);
    // Open containers: (mapping or sequence, pending key for mappings).
    enum Open {
        Map(Map<String, Value>, Option<String>),
        Seq(Vec<Value>),
    }
    let mut stack: Vec<Open> = Vec::new();
    let mut root: Option<Value> = None;
    let mut docs = 0usize;
    for _ in 0..MAX_EVENTS {
        let (ev, _) = parser
            .next_token()
            .map_err(|e| format!("model.yaml is not valid YAML ({}).", e.info()))?;
        let value = match ev {
            Event::StreamStart | Event::Nothing | Event::DocumentEnd => continue,
            Event::StreamEnd => {
                return root.ok_or_else(|| "model.yaml is empty.".to_string());
            }
            Event::DocumentStart => {
                docs += 1;
                if docs > 1 {
                    return Err("model.yaml must hold one document.".into());
                }
                continue;
            }
            // SECURITY: aliases would be copied by value on load; refuse them outright (CWE-776).
            Event::Alias(_) => return Err("model.yaml may not use YAML aliases (*name).".into()),
            Event::Scalar(v, style, anchor, tag) => {
                // SECURITY: no anchors or tags: the standard needs neither, and tags can ask for other types.
                if anchor != 0 || tag.is_some() {
                    return Err("model.yaml may not use YAML anchors (&name) or tags (!tag).".into());
                }
                scalar(v, style)
            }
            Event::SequenceStart(anchor, tag) | Event::MappingStart(anchor, tag) if anchor != 0 || tag.is_some() => {
                return Err("model.yaml may not use YAML anchors (&name) or tags (!tag).".into());
            }
            Event::SequenceStart(..) => {
                if stack.len() >= MAX_DEPTH {
                    return Err("model.yaml is nested too deeply.".into());
                }
                stack.push(Open::Seq(Vec::new()));
                continue;
            }
            Event::MappingStart(..) => {
                if stack.len() >= MAX_DEPTH {
                    return Err("model.yaml is nested too deeply.".into());
                }
                stack.push(Open::Map(Map::new(), None));
                continue;
            }
            Event::SequenceEnd => match stack.pop() {
                Some(Open::Seq(v)) => Value::Array(v),
                _ => return Err("model.yaml is not valid YAML.".into()),
            },
            Event::MappingEnd => match stack.pop() {
                Some(Open::Map(m, None)) => Value::Object(m),
                _ => return Err("model.yaml is not valid YAML.".into()),
            },
        };
        // Attach the finished value to its parent (or make it the root).
        match stack.last_mut() {
            None => {
                if root.is_some() {
                    return Err("model.yaml must hold one document.".into());
                }
                root = Some(value);
            }
            Some(Open::Seq(v)) => v.push(value),
            Some(Open::Map(m, key)) => match key.take() {
                None => {
                    // A key: only plain text keys are meaningful in the standard.
                    let Value::String(k) = value else {
                        return Err("model.yaml keys must be text.".into());
                    };
                    *key = Some(k);
                }
                Some(k) => {
                    m.insert(k, value);
                }
            },
        }
    }
    Err("model.yaml is too large to read.".into())
}

/// Converts one scalar: quoted text stays text; plain `true`/`false`, `null`/`~`, integers and decimals are typed.
fn scalar(v: String, style: TScalarStyle) -> Value {
    if style != TScalarStyle::Plain {
        return Value::String(v);
    }
    match v.as_str() {
        "true" | "True" | "TRUE" => return Value::Bool(true),
        "false" | "False" | "FALSE" => return Value::Bool(false),
        "null" | "Null" | "NULL" | "~" | "" => return Value::Null,
        _ => {}
    }
    if let Ok(i) = v.parse::<i64>() {
        return json!(i);
    }
    if v.bytes().any(|b| b.is_ascii_digit()) && !v.contains(['_', 'x', 'o']) {
        if let Ok(f) = v.parse::<f64>() {
            if f.is_finite() {
                return json!(f);
            }
        }
    }
    Value::String(v)
}

/// Cuts display text and drops control and bidi characters (CWE-451).
fn clean(v: Option<&Value>) -> String {
    v.and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control() && !matches!(*c as u32, 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069))
        .take(MAX_TEXT)
        .collect()
}

/// A list of short strings from a YAML list (at most 16 entries).
fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .take(16)
                .map(|x| clean(Some(x)))
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Sampling settings from `config.operation.fields` that NEXUS has an equivalent for.
fn settings(cfg: Option<&Value>) -> Value {
    let mut out = Map::new();
    let fields = cfg
        .and_then(|c| c.get("operation"))
        .and_then(|o| o.get("fields"))
        .and_then(Value::as_array);
    for f in fields.into_iter().flatten().take(64) {
        let key = f.get("key").and_then(Value::as_str).unwrap_or("");
        // `{checked, value}` wrappers carry the number in `value`; unchecked ones are off.
        let raw = f.get("value");
        let num = match raw {
            Some(Value::Object(o)) if o.get("checked").and_then(Value::as_bool) == Some(false) => None,
            Some(Value::Object(o)) => o.get("value").and_then(Value::as_f64),
            Some(v) => v.as_f64(),
            None => None,
        };
        let Some(n) = num.filter(|n| n.is_finite()) else {
            continue;
        };
        // SECURITY: ranges match model_prefs.rs, so a hostile file cannot suggest an out-of-range value (CWE-20).
        let (name, lo, hi) = match key {
            "llm.prediction.temperature" => ("temperature", 0.0, 2.0),
            "llm.prediction.topPSampling" => ("topP", 0.0, 1.0),
            "llm.prediction.topKSampling" => ("topK", 0.0, 1000.0),
            "llm.prediction.minPSampling" => ("minP", 0.0, 1.0),
            "llm.prediction.repeatPenalty" => ("repeatPenalty", 0.0, 4.0),
            _ => continue,
        };
        if (lo..=hi).contains(&n) {
            out.insert(name.into(), json!(n));
        }
    }
    Value::Object(out)
}

/// Reads a model.yaml and summarises what NEXUS can use.
///
/// @param text the file's text (untrusted).
/// @returns `{ok:true, model, sources:[{key, repo}], indirectBase, metadata, settings, ignored:[..]}` or
/// `{ok:false, error}`.
pub fn summarize(text: &str) -> Value {
    let doc = match yaml_to_json(text) {
        Ok(d) => d,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    let Some(obj) = doc.as_object() else {
        return json!({ "ok": false, "error": "model.yaml must be a mapping of fields." });
    };
    let model = clean(obj.get("model"));
    if RepoId::parse(&model).is_none() {
        return json!({ "ok": false, "error": "model.yaml needs `model: organization/name`." });
    }
    let mut sources = Vec::new();
    let mut ignored = Vec::new();
    let mut indirect = Value::Null;
    match obj.get("base") {
        // A chain to another virtual model: it is defined in LM Studio's Hub, which NEXUS does not read.
        Some(Value::String(s)) => indirect = json!(clean(Some(&Value::String(s.clone())))),
        Some(Value::Array(list)) => {
            for b in list.iter().take(MAX_SOURCES) {
                let key = clean(b.get("key"));
                for src in b
                    .get("sources")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .take(MAX_SOURCES)
                {
                    let kind = clean(src.get("type"));
                    let repo = format!("{}/{}", clean(src.get("user")), clean(src.get("repo")));
                    match (kind.as_str(), RepoId::parse(&repo)) {
                        // SECURITY: only Hugging Face sources, through the validated id (CWE-918, CWE-22).
                        ("huggingface", Some(r)) if sources.len() < MAX_SOURCES => {
                            sources.push(json!({ "key": key, "repo": r.id(), "url": crate::hub::page_url(&r) }))
                        }
                        ("huggingface", None) => ignored.push(format!("source with an invalid repository: {repo}")),
                        (other, _) => ignored.push(format!("source type \"{other}\" (only huggingface is read)")),
                    }
                }
            }
        }
        _ => return json!({ "ok": false, "error": "model.yaml needs a `base` list of sources." }),
    }
    let md = obj.get("metadataOverrides");
    let get = |k: &str| md.and_then(|m| m.get(k));
    let metadata = json!({
        "domain": clean(get("domain")),
        "architectures": strings(get("architectures")),
        "formats": strings(get("compatibilityTypes")),
        "params": strings(get("paramsStrings")),
        "minMemoryBytes": get("minMemoryUsageBytes").and_then(Value::as_u64),
        "contextLengths": get("contextLengths").and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_u64).take(16).collect::<Vec<_>>()).unwrap_or_default(),
        "toolUse": get("trainedForToolUse").map(|v| match v { Value::Bool(b) => json!(b), other => json!(clean(Some(other))) }),
        "vision": get("vision").map(|v| match v { Value::Bool(b) => json!(b), other => json!(clean(Some(other))) }),
    });
    for k in ["customFields", "suggestions"] {
        if obj.get(k).is_some() {
            ignored.push(format!("{k} (LM Studio prompt-template options; not applied)"));
        }
    }
    json!({
        "ok": true,
        "model": model,
        "description": clean(obj.get("description")),
        "sources": sources,
        "indirectBase": indirect,
        "metadata": metadata,
        "settings": settings(obj.get("config")),
        "ignored": ignored,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_EXAMPLE: &str = r#"
# The model.yaml standard's own example (modelyaml/modelyaml README, Draft 1.0).
model: qwen/qwen3-8b
base:
  - key: lmstudio-community/qwen3-8b-gguf
    sources:
      - type: huggingface
        user: lmstudio-community
        repo: Qwen3-8B-GGUF
  - key: lmstudio-community/qwen3-8b-mlx-4bit
    sources:
      - type: huggingface
        user: lmstudio-community
        repo: Qwen3-8B-MLX-4bit
metadataOverrides:
  domain: llm
  architectures:
    - qwen3
  compatibilityTypes:
    - gguf
    - safetensors
  paramsStrings:
    - 8B
  minMemoryUsageBytes: 4600000000
  contextLengths:
    - 40960
  trainedForToolUse: true
  vision: false
config:
  operation:
    fields:
      - key: llm.prediction.topKSampling
        value: 20
      - key: llm.prediction.minPSampling
        value:
          checked: true
          value: 0
      - key: llm.prediction.temperature
        value: 0.6
      - key: llm.prediction.topPSampling
        value: 9.5
customFields:
  - key: enableThinking
    displayName: Enable Thinking
    type: boolean
    defaultValue: true
"#;

    #[test]
    fn nti117_reads_the_standard_example() {
        let s = summarize(SPEC_EXAMPLE);
        assert_eq!(s["ok"], true, "{s}");
        assert_eq!(s["model"], "qwen/qwen3-8b");
        let srcs = s["sources"].as_array().unwrap();
        assert_eq!(srcs.len(), 2);
        assert_eq!(srcs[0]["repo"], "lmstudio-community/Qwen3-8B-GGUF");
        assert_eq!(
            srcs[0]["url"],
            "https://huggingface.co/lmstudio-community/Qwen3-8B-GGUF"
        );
        assert_eq!(s["metadata"]["params"][0], "8B");
        assert_eq!(s["metadata"]["minMemoryBytes"], 4_600_000_000u64);
        assert_eq!(s["metadata"]["toolUse"], true);
        assert_eq!(s["settings"]["topK"], 20.0);
        assert_eq!(s["settings"]["minP"], 0.0);
        assert_eq!(s["settings"]["temperature"], 0.6);
        // Out of range (top-p 9.5) is dropped, not clamped.
        assert!(s["settings"].get("topP").is_none());
        assert!(s["ignored"][0].as_str().unwrap().starts_with("customFields"));
    }

    #[test]
    fn nti117_refuses_aliases_anchors_tags_and_bombs() {
        let bomb = "a: &a [x, x, x, x, x, x, x, x, x]\nb: &b [*a, *a, *a, *a, *a, *a, *a, *a, *a]\nc: [*b, *b, *b]\n";
        for bad in [bomb, "model: !!python/object x\n", "x: *nothing\n", "a: &k v\n"] {
            let s = summarize(bad);
            assert_eq!(s["ok"], false, "{bad}");
        }
        let deep = format!("model: a/b\nbase: {}{}", "[".repeat(40), "]".repeat(40));
        assert!(summarize(&deep)["error"].as_str().unwrap().contains("deeply"));
        let big = format!("model: a/b\ndescription: \"{}\"\n", "x".repeat(MAX_YAML_BYTES));
        assert!(summarize(&big)["error"].as_str().unwrap().contains("KiB"));
        assert_eq!(summarize("a: 1\n---\nb: 2\n")["ok"], false);
    }

    #[test]
    fn nti117_only_valid_hugging_face_sources_are_kept() {
        let text = r#"
model: me/test
base:
  - key: k
    sources:
      - type: huggingface
        user: ".."
        repo: etc
      - type: url
        user: evil.example
        repo: x
      - type: huggingface
        user: ok-user
        repo: ok.repo
"#;
        let s = summarize(text);
        assert_eq!(s["ok"], true);
        assert_eq!(s["sources"].as_array().unwrap().len(), 1);
        assert_eq!(s["sources"][0]["repo"], "ok-user/ok.repo");
        assert_eq!(s["ignored"].as_array().unwrap().len(), 2);
        // A chain to another virtual model is reported, never fetched.
        let chain = summarize("model: me/x\nbase: qwen/qwen3-8b\n");
        assert_eq!(chain["indirectBase"], "qwen/qwen3-8b");
        assert_eq!(chain["sources"].as_array().unwrap().len(), 0);
        assert_eq!(summarize("model: not a repo\nbase: []\n")["ok"], false);
    }
}
