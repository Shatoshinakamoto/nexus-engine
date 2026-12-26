// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_assurance.rs
// @security NIST SP 800-53 SI-10 / AU-10 / SC-4 / SC-28 / MP-6 / CM-3 / SA-11, NIST SSDF PW.5,
//           OWASP ASVS L2 V5.1 / V8.3, CWE-20 / CWE-200 / CWE-226 / CWE-345 / CWE-400 / CWE-459
// Purpose: Fourth mode assurance features (2026-12-08, opt-in unless noted):
//   CAP-355  `DiagramFenceGate`: watches streamed Markdown, and when a ```mermaid / ```dot /
//            ```vega-lite fence closes, runs the diagram verifier (auto-quoting Mermaid labels)
//            before the block is released.
//   CAP-370  `PremiseChecker`: checks "X uses Y" premises in a prompt against the crates'
//            Cargo.toml manifests (the project twin) before an answer is planned; a false
//            premise is refuted with the manifest path and the real storage / HTTP / crypto
//            dependencies.
//   CAP-383  zero-retention ephemeral mode: `NEXUS_EPHEMERAL_ZERO_RETENTION=1` (or
//            `nexus-runtime serve --ephemeral-zero-retention`) makes the server refuse every
//            route outside an inference allow-list (fail closed) and keeps every cache that would
//            hold a prompt or answer off: the prompt cache in memory and on disk, hot sessions, the
//            picture reuse caches and the local log. Buffers of a finished request are freed, not
//            zeroed or locked in memory. `EphemeralSession` is a separate library type that the
//            server does not use: it holds bytes in mlock'd buffers that are zeroed on close,
//            checks that the model file did not change, and signs a receipt that the watched data
//            directory did not change.
//   CAP-388  `doc_sync_gate`: a code change cannot be marked complete unless docs/CHANGELOG.md
//            and docs/SECURITY-LOG.md changed with it and every previously sealed entry of
//            both logs is byte-identical (only new entries on top), per the hash-chain seal.
//   CAP-395  identity headers on EVERY runtime HTTP response: X-Nexus-Mode,
//            X-Nexus-Active-Slices, X-Nexus-Model-Merkle-Root and X-Nexus-Verified-Proof (an
//            ECDSA P-256 signature over the other three plus the minute). On by default; set
//            NEXUS_IDENTITY_HEADERS=0 to turn off.
// Inputs:  streamed model output and prompts (UNTRUSTED); local manifests / logs (trusted).
// Outputs: verified diagram blocks, premise verdicts, refusals, receipts, headers.
// Security controls are tagged SECURITY: inline.
// Dependencies: std, sha2/hex (via sibling modules), ring signer (fourth_mode_typed_output),
//          libc (mlock on Unix, already a dependency).
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_provenance::seal_markdown_log;
use crate::fourth_mode_traps::{verify_diagram, DiagramKind};
use crate::fourth_mode_typed_output::{sha256_hex, NxSigner};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

// =============================================================================
// CAP-355: diagram fence gate
// =============================================================================

/// What the gate did with one closed diagram block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagramGateEvent {
    pub kind: String,
    /// `verified`, `fixed`, `invalid` or `unsupported` (Mermaid diagram types other than
    /// flowcharts pass through unchecked and are labelled as such).
    pub verdict: String,
    pub error: Option<String>,
}

/// Streaming gate over Markdown. Text outside diagram fences is released immediately (up to the
/// last newline); a diagram block is held until its closing fence, verified, and released
/// (fixed when auto-quoting repairs it; an invalid block is released with a trailing
/// `<!-- DIAGRAM_TRAP: ... -->` comment so the reader sees why it may not render).
#[derive(Debug, Default, Clone)]
pub struct DiagramFenceGate {
    pending: String,
    in_block: Option<(String, String)>, // (kind tag, opening fence line)
    block: String,
    pub events: Vec<DiagramGateEvent>,
}

/// Largest held diagram block (256 KiB, same as the verifier). SECURITY: CWE-400.
const MAX_HELD: usize = 256 * 1024;

impl DiagramFenceGate {
    pub fn new() -> Self {
        Self::default()
    }

    fn close_block(&mut self, out: &mut String, closing: &str) {
        let (tag, open) = self.in_block.take().unwrap_or_default();
        let body = std::mem::take(&mut self.block);
        let kind = match tag.as_str() {
            "mermaid" => Some(DiagramKind::Mermaid),
            "dot" | "graphviz" => Some(DiagramKind::Dot),
            "vega-lite" | "vegalite" => Some(DiagramKind::VegaLite),
            _ => None,
        };
        let first = body
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim()
            .to_string();
        let mermaid_flow = first.starts_with("graph") || first.starts_with("flowchart");
        let (verdict, text, error) = match kind {
            Some(DiagramKind::Mermaid) if !mermaid_flow => {
                ("unsupported".to_string(), body.clone(), None)
            }
            Some(k) => match verify_diagram(k, body.trim_end_matches('\n'), true) {
                Ok(fixed) if fixed == body.trim_end_matches('\n') => {
                    ("verified".into(), body.clone(), None)
                }
                Ok(fixed) => ("fixed".into(), format!("{fixed}\n"), None),
                Err(e) => ("invalid".into(), body.clone(), Some(e)),
            },
            None => ("unsupported".into(), body.clone(), None),
        };
        out.push_str(&open);
        out.push_str(&text);
        out.push_str(closing);
        if let Some(e) = &error {
            // SECURITY: the error text comes from our own verifier; `--` is removed so the
            // comment cannot be closed early by crafted input (HTML comment injection).
            out.push_str(&format!(
                "<!-- DIAGRAM_TRAP: {} -->\n",
                e.replace("--", "- -")
            ));
        }
        self.events.push(DiagramGateEvent {
            kind: tag,
            verdict,
            error,
        });
    }

    /// Feeds streamed text; returns text that is safe to release now.
    pub fn push(&mut self, chunk: &str) -> Result<String> {
        self.pending.push_str(chunk);
        let mut out = String::new();
        while let Some(nl) = self.pending.find('\n') {
            let line: String = self.pending.drain(..=nl).collect();
            let t = line.trim();
            if self.in_block.is_some() {
                if t == "```" {
                    self.close_block(&mut out, &line);
                } else {
                    if self.block.len() + line.len() > MAX_HELD {
                        return Err(bad("diagram block above 256 KiB"));
                    }
                    self.block.push_str(&line);
                }
            } else if let Some(tag) = t.strip_prefix("```") {
                let tag = tag.trim().to_lowercase();
                if matches!(
                    tag.as_str(),
                    "mermaid" | "dot" | "graphviz" | "vega-lite" | "vegalite"
                ) {
                    self.in_block = Some((tag, line));
                } else {
                    out.push_str(&line);
                }
            } else {
                out.push_str(&line);
            }
        }
        Ok(out)
    }

    /// End of stream: an unclosed block is released as-is with a trap note.
    pub fn finish(&mut self) -> String {
        let mut out = std::mem::take(&mut self.pending);
        if let Some((tag, open)) = self.in_block.take() {
            out = format!(
                "{open}{}{out}<!-- DIAGRAM_TRAP: unclosed {tag} block -->\n",
                std::mem::take(&mut self.block)
            );
            self.events.push(DiagramGateEvent {
                kind: tag,
                verdict: "invalid".into(),
                error: Some("unclosed block".into()),
            });
        }
        out
    }
}

// =============================================================================
// CAP-370: premise checker over the crates' manifests
// =============================================================================

/// One crate in the twin: its manifest path and dependency names.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CrateFacts {
    pub manifest: String,
    pub deps: BTreeSet<String>,
}

/// Dependency facts for every crate under a workspace (`crates/*/Cargo.toml`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ManifestTwin {
    pub crates: BTreeMap<String, CrateFacts>,
}

/// Technology names a premise may mention, mapped to the crate names that implement them.
/// Lower-case keys; matching is whole-word, case-insensitive.
const TECH: &[(&str, &[&str])] = &[
    ("mongodb", &["mongodb", "bson"]),
    (
        "postgres",
        &["postgres", "tokio-postgres", "sqlx", "diesel"],
    ),
    (
        "postgresql",
        &["postgres", "tokio-postgres", "sqlx", "diesel"],
    ),
    ("mysql", &["mysql", "mysql_async", "sqlx"]),
    ("redis", &["redis", "fred"]),
    ("sqlite", &["rusqlite", "sqlx", "libsqlite3-sys"]),
    ("rocksdb", &["rocksdb"]),
    ("sled", &["sled"]),
    ("kafka", &["rdkafka", "kafka"]),
    ("grpc", &["tonic", "grpcio"]),
    ("axum", &["axum"]),
    ("actix", &["actix-web"]),
    ("tokio", &["tokio"]),
    ("openssl", &["openssl", "openssl-sys"]),
    ("ring", &["ring"]),
    ("rustls", &["rustls"]),
    ("pytorch", &["tch", "torch-sys"]),
    (
        "candle",
        &["candle-core", "candle-transformers", "candle-nn"],
    ),
    ("onnx", &["ort", "tract-onnx"]),
];

impl ManifestTwin {
    /// Reads `<root>/crates/*/Cargo.toml` (and workspace-inherited dependency names).
    pub fn from_workspace(root: &Path) -> Result<Self> {
        let mut twin = Self::default();
        let dir = root.join("crates");
        let rd = std::fs::read_dir(&dir).map_err(|e| bad(format!("read crates/: {e}")))?;
        for ent in rd.flatten().take(1000) {
            let m = ent.path().join("Cargo.toml");
            let Ok(text) = std::fs::read_to_string(&m) else {
                continue;
            };
            if text.len() > 1 << 20 {
                continue;
            }
            let rel = m
                .strip_prefix(root)
                .unwrap_or(&m)
                .to_string_lossy()
                .replace('\\', "/");
            twin.add_manifest(&rel, &text);
        }
        Ok(twin)
    }

    /// Adds one manifest's `[package] name` and dependency keys from every `*dependencies*`
    /// table (`name = ...`, `name.workspace = true`, `[dependencies.name]`).
    pub fn add_manifest(&mut self, rel_path: &str, toml: &str) {
        let mut name = None;
        let mut deps = BTreeSet::new();
        let mut section = String::new();
        for raw in toml.lines() {
            let l = raw.split('#').next().unwrap_or("").trim();
            if l.starts_with('[') {
                section = l.trim_matches(|c| c == '[' || c == ']').trim().to_string();
                if let Some(d) = section
                    .strip_prefix("dependencies.")
                    .or_else(|| section.strip_prefix("dev-dependencies."))
                {
                    deps.insert(d.trim_matches('"').to_string());
                }
                continue;
            }
            let Some((k, v)) = l.split_once('=') else {
                continue;
            };
            let k = k.trim().trim_matches('"');
            if section == "package" && k == "name" {
                name = Some(v.trim().trim_matches('"').to_string());
            } else if section.ends_with("dependencies") {
                let key = k.split('.').next().unwrap_or(k).to_string();
                if !key.is_empty() {
                    deps.insert(key);
                }
            }
        }
        if let Some(n) = name {
            self.crates.insert(
                n,
                CrateFacts {
                    manifest: rel_path.into(),
                    deps,
                },
            );
        }
    }
}

/// Verdict on one premise.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PremiseVerdict {
    pub subject: String,
    pub technology: String,
    /// `true` when the manifests confirm the premise.
    pub holds: bool,
    /// Manifest that was checked (citation).
    pub manifest: String,
    /// The dependencies that do implement that kind of thing (for the refutation).
    pub evidence: Vec<String>,
    /// Text to show before any answer is planned.
    pub message: String,
}

fn words(s: &str) -> Vec<String> {
    s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-' || c == '_'))
        .filter(|w| !w.is_empty())
        .map(|w| w.to_lowercase())
        .collect()
}

/// Finds premises of the form "<crate> uses / is built on / runs on / stores in <tech>" (also
/// "does <crate> use <tech>" and "why does <crate> use <tech>") and checks them.
pub fn check_premises(twin: &ManifestTwin, prompt: &str) -> Vec<PremiseVerdict> {
    if prompt.len() > 64 * 1024 {
        return vec![];
    }
    let w = words(prompt);
    let mut out = Vec::new();
    let verbs = ["use", "uses", "using", "used", "on", "with", "in", "via"];
    for (i, word) in w.iter().enumerate() {
        let Some(facts) = twin.crates.get(word.as_str()) else {
            continue;
        };
        // Look ahead a short window for a verb followed by a known technology.
        let window = &w[i + 1..(i + 9).min(w.len())];
        let has_verb = window.iter().any(|x| verbs.contains(&x.as_str()));
        if !has_verb {
            continue;
        }
        for t in window {
            let Some((tech, impls)) = TECH.iter().find(|(k, _)| k == t) else {
                continue;
            };
            let found: Vec<String> = impls
                .iter()
                .filter(|d| facts.deps.contains(**d))
                .map(|d| d.to_string())
                .collect();
            let holds = !found.is_empty();
            // Evidence for a refutation: dependencies of the same kind the crate does use.
            let kind_peers: Vec<String> = TECH
                .iter()
                .filter(|(k, _)| same_kind(k, tech))
                .flat_map(|(_, v)| v.iter())
                .filter(|d| facts.deps.contains(**d))
                .map(|d| d.to_string())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let message = if holds {
                format!(
                    "Confirmed: {word} depends on {} ({}).",
                    found.join(", "),
                    facts.manifest
                )
            } else if kind_peers.is_empty() {
                format!(
                    "That premise looks false: {} lists no {tech} dependency.",
                    facts.manifest
                )
            } else {
                format!(
                    "That premise looks false: {word} does not use {tech}; {} uses {}.",
                    facts.manifest,
                    kind_peers.join(", ")
                )
            };
            out.push(PremiseVerdict {
                subject: word.clone(),
                technology: tech.to_string(),
                holds,
                manifest: facts.manifest.clone(),
                evidence: if holds { found } else { kind_peers },
                message,
            });
        }
    }
    out
}

fn same_kind(a: &str, b: &str) -> bool {
    const DB: &[&str] = &[
        "mongodb",
        "postgres",
        "postgresql",
        "mysql",
        "redis",
        "sqlite",
        "rocksdb",
        "sled",
    ];
    const HTTP: &[&str] = &["axum", "actix", "grpc"];
    const TLS: &[&str] = &["openssl", "ring", "rustls"];
    const ML: &[&str] = &["pytorch", "candle", "onnx"];
    [DB, HTTP, TLS, ML]
        .iter()
        .any(|g| g.contains(&a) && g.contains(&b))
}

// =============================================================================
// CAP-383: zero-retention ephemeral mode
// =============================================================================

/// Routes allowed while ephemeral mode is on (inference and read-only status). Everything else
/// is refused with 403, so no state-changing route can write to disk.
pub const EPHEMERAL_ALLOW: &[(&str, &str)] = &[
    ("GET", "/"),
    ("GET", "/health"),
    ("GET", "/api/version"),
    ("GET", "/api/tags"),
    ("GET", "/v1/models"),
    ("POST", "/api/generate"),
    ("POST", "/api/chat"),
    ("POST", "/api/embed"),
    ("POST", "/api/embeddings"),
    ("POST", "/v1/chat/completions"),
    ("POST", "/v1/completions"),
    ("POST", "/v1/embeddings"),
];

static EPHEMERAL_FLAG: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Turns ephemeral mode on for the life of the process (`serve --ephemeral-zero-retention`).
pub fn enable_ephemeral_mode() {
    EPHEMERAL_FLAG.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// True after `enable_ephemeral_mode()` or when `NEXUS_EPHEMERAL_ZERO_RETENTION` is `1` / `true` / `on` / `yes`.
///
/// SECURITY: every place that could keep a prompt or answer after its request asks this function itself and then
/// keeps nothing (CWE-524, NIST SC-4): the prompt cache (`engine`), its disk copy (`prefix_disk`), hot sessions
/// (`linger`), the reuse caches (`reuse_cache`, `neuro_frame_reuse`, `neuro_token_reuse`) and the local log
/// (`diagnostics_store`). A new cache of that kind must ask it too.
pub fn ephemeral_mode_enabled() -> bool {
    EPHEMERAL_FLAG.load(std::sync::atomic::Ordering::SeqCst)
        || std::env::var("NEXUS_EPHEMERAL_ZERO_RETENTION")
            .map(|v| {
                matches!(
                    v.trim().to_lowercase().as_str(),
                    "1" | "true" | "on" | "yes"
                )
            })
            .unwrap_or(false)
}

/// Axum middleware: in ephemeral mode, anything outside `EPHEMERAL_ALLOW` gets 403 and the
/// response carries `X-Nexus-Ephemeral: zero-retention`.
pub async fn ephemeral_guard_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    if !ephemeral_mode_enabled() {
        return next.run(req).await;
    }
    let m = req.method().as_str().to_string();
    let p = req.uri().path().to_string();
    // SECURITY: deny by default (NIST AC-3); only listed inference / status routes run.
    let allowed = EPHEMERAL_ALLOW.iter().any(|(am, ap)| *am == m && *ap == p);
    let mut resp = if allowed {
        next.run(req).await
    } else {
        (
            axum::http::StatusCode::FORBIDDEN,
            axum::Json(serde_json::json!({"error": "route disabled in zero-retention ephemeral mode", "code": "ephemeral_mode"})),
        )
            .into_response()
    };
    resp.headers_mut().insert(
        "x-nexus-ephemeral",
        axum::http::HeaderValue::from_static("zero-retention"),
    );
    resp
}

/// A heap buffer locked in RAM (mlock on Unix, best effort) and zeroed with volatile writes
/// before it is freed. SECURITY: CWE-226 / CWE-244 (no secrets left in freed memory, no swap).
pub struct LockedBuf {
    buf: Vec<u8>,
    pub locked: bool,
}

impl LockedBuf {
    /// Allocates `cap` bytes (at most 256 MiB) and tries to lock them.
    pub fn with_capacity(cap: usize) -> Result<Self> {
        if cap == 0 || cap > 256 << 20 {
            return Err(bad("locked buffer must be 1 byte .. 256 MiB"));
        }
        let buf = vec![0u8; cap];
        #[cfg(unix)]
        // SAFETY: the pointer and length describe a live allocation owned by `buf`.
        let locked = unsafe { libc::mlock(buf.as_ptr() as *const libc::c_void, buf.len()) } == 0;
        #[cfg(not(unix))]
        let locked = false;
        Ok(Self { buf, locked })
    }

    #[allow(clippy::should_implement_trait)] // inherent accessor; AsMut would add nothing for callers
    pub fn as_mut(&mut self) -> &mut [u8] {
        &mut self.buf
    }
    #[allow(clippy::should_implement_trait)] // inherent accessor; AsRef would add nothing for callers
    pub fn as_ref(&self) -> &[u8] {
        &self.buf
    }

    /// Overwrites every byte with zero using volatile writes (not optimised away).
    pub fn zeroize(&mut self) {
        for b in self.buf.iter_mut() {
            // SAFETY: `b` is a valid, aligned, exclusive reference into `buf`.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl Drop for LockedBuf {
    fn drop(&mut self) {
        self.zeroize();
        #[cfg(unix)]
        if self.locked {
            // SAFETY: same allocation that was locked in `with_capacity`.
            unsafe { libc::munlock(self.buf.as_ptr() as *const libc::c_void, self.buf.len()) };
        }
    }
}

/// SHA-256 over every file (path + bytes) under `dir`, sorted; missing dir hashes as empty.
/// Used to prove a data directory did not change during an ephemeral session.
pub fn tree_digest(dir: &Path) -> Result<String> {
    let mut files: Vec<PathBuf> = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            // SECURITY: symlinks are not followed (CWE-59).
            let Ok(md) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if md.is_dir() {
                stack.push(p);
            } else if md.is_file() {
                files.push(p);
            }
            if files.len() > 100_000 {
                return Err(bad("data directory has more than 100000 files"));
            }
        }
    }
    files.sort();
    let mut acc = String::new();
    for f in files {
        let rel = f
            .strip_prefix(dir)
            .unwrap_or(&f)
            .to_string_lossy()
            .replace('\\', "/");
        let bytes = std::fs::read(&f).map_err(|e| bad(format!("read {rel}: {e}")))?;
        acc.push_str(&format!("{rel}\0{}\n", sha256_hex(&bytes)));
    }
    Ok(sha256_hex(acc.as_bytes()))
}

/// Signed statement produced when an ephemeral session closes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralReceipt {
    pub data_dir_digest_before: String,
    pub data_dir_digest_after: String,
    pub model_sha256_before: String,
    pub model_sha256_after: String,
    pub buffers_locked: bool,
    pub buffers_zeroed: bool,
    pub retained_nothing: bool,
    pub public_key: String,
    pub signature: String,
}

/// One incognito pass: the model file is opened read-only and hashed, inputs and outputs live
/// only in locked buffers, and closing zeroes them and checks nothing changed on disk.
/// Library type for callers that hold their own bytes; the server's ephemeral mode does not use it.
pub struct EphemeralSession {
    data_dir: PathBuf,
    model: PathBuf,
    data_before: String,
    model_before: String,
    bufs: Vec<LockedBuf>,
}

fn file_sha256_readonly(p: &Path) -> Result<String> {
    use std::io::Read;
    // SECURITY: read-only open; the model is never opened for writing (NIST SC-28).
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .open(p)
        .map_err(|e| bad(format!("open model: {e}")))?;
    let mut h = <sha2::Sha256 as sha2::Digest>::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| bad(format!("read model: {e}")))?;
        if n == 0 {
            break;
        }
        sha2::Digest::update(&mut h, &buf[..n]);
    }
    Ok(hex::encode(sha2::Digest::finalize(h)))
}

impl EphemeralSession {
    pub fn open(data_dir: &Path, model: &Path) -> Result<Self> {
        Ok(Self {
            data_dir: data_dir.into(),
            model: model.into(),
            data_before: tree_digest(data_dir)?,
            model_before: file_sha256_readonly(model)?,
            bufs: Vec::new(),
        })
    }

    /// Copies `bytes` into a new locked buffer and returns its index.
    pub fn hold(&mut self, bytes: &[u8]) -> Result<usize> {
        let mut b = LockedBuf::with_capacity(bytes.len().max(1))?;
        b.as_mut()[..bytes.len()].copy_from_slice(bytes);
        self.bufs.push(b);
        Ok(self.bufs.len() - 1)
    }

    pub fn get(&self, i: usize) -> Option<&[u8]> {
        self.bufs.get(i).map(|b| b.as_ref())
    }

    /// Zeroes every buffer, re-hashes the data directory and model, and signs the outcome.
    pub fn close(mut self, signer: &NxSigner) -> Result<EphemeralReceipt> {
        let locked = !self.bufs.is_empty() && self.bufs.iter().all(|b| b.locked);
        for b in &mut self.bufs {
            b.zeroize();
        }
        let zeroed = self.bufs.iter().all(|b| b.as_ref().iter().all(|&x| x == 0));
        let after = tree_digest(&self.data_dir)?;
        let model_after = file_sha256_readonly(&self.model)?;
        let retained_nothing =
            after == self.data_before && model_after == self.model_before && zeroed;
        let msg = format!(
            "NEXUS_EPHEMERAL_V1|{}|{}|{}|{}|{}|{}|{}",
            self.data_before,
            after,
            self.model_before,
            model_after,
            locked,
            zeroed,
            retained_nothing
        );
        Ok(EphemeralReceipt {
            data_dir_digest_before: self.data_before.clone(),
            data_dir_digest_after: after,
            model_sha256_before: self.model_before.clone(),
            model_sha256_after: model_after,
            buffers_locked: locked,
            buffers_zeroed: zeroed,
            retained_nothing,
            public_key: signer.public_key_hex(),
            signature: signer.sign_hex(msg.as_bytes())?,
        })
    }
}

impl EphemeralReceipt {
    /// Checks the signature against a trusted key.
    pub fn verify(&self, trusted_key: &str) -> bool {
        let msg = format!(
            "NEXUS_EPHEMERAL_V1|{}|{}|{}|{}|{}|{}|{}",
            self.data_dir_digest_before,
            self.data_dir_digest_after,
            self.model_sha256_before,
            self.model_sha256_after,
            self.buffers_locked,
            self.buffers_zeroed,
            self.retained_nothing
        );
        self.public_key == trusted_key
            && crate::fourth_mode_typed_output::verify_p256_hex(
                &self.public_key,
                msg.as_bytes(),
                &self.signature,
            )
    }
}

// =============================================================================
// CAP-388: documentation sync gate with the log seal
// =============================================================================

/// Gate outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocGateVerdict {
    pub complete_allowed: bool,
    pub reasons: Vec<String>,
    /// Entries newly added on top of each log.
    pub new_changelog_entries: usize,
    pub new_security_entries: usize,
}

fn sealed_prefix_ok(base: &str, head: &str, name: &str, reasons: &mut Vec<String>) -> usize {
    let a = seal_markdown_log(base);
    let b = seal_markdown_log(head);
    if b.len() < a.len() {
        reasons.push(format!("{name}: sealed entries were deleted"));
        return 0;
    }
    // Seals are oldest-first; every old link must be unchanged.
    for (k, (x, y)) in a.iter().zip(&b).enumerate() {
        if x.chain != y.chain {
            reasons.push(format!(
                "{name}: sealed entry {} ({}) was edited or reordered",
                k + 1,
                x.heading
            ));
            return 0;
        }
    }
    b.len() - a.len()
}

/// Decides whether a change may be marked complete. `changed` is the list of changed paths
/// (repository-relative); `*_base` / `*_head` are the two logs before and after the change.
/// Rules: any change under `crates/`, `scripts/` or `site/` needs at least one new CHANGELOG
/// entry; a change that touches security-relevant code (paths or names containing auth,
/// crypto, secret, security, airlock, sandbox, token, tls, guard, policy) also needs a new
/// SECURITY-LOG entry; and both logs keep every sealed entry byte-identical.
pub fn doc_sync_gate(
    changed: &[&str],
    changelog_base: &str,
    changelog_head: &str,
    seclog_base: &str,
    seclog_head: &str,
) -> DocGateVerdict {
    let mut reasons = Vec::new();
    let code = changed
        .iter()
        .any(|p| p.starts_with("crates/") || p.starts_with("scripts/") || p.starts_with("site/"));
    const SEC: &[&str] = &[
        "auth", "crypto", "secret", "security", "airlock", "sandbox", "token", "tls", "guard",
        "policy",
    ];
    let sec = changed.iter().any(|p| {
        let l = p.to_lowercase();
        (l.starts_with("crates/") || l.starts_with("scripts/")) && SEC.iter().any(|k| l.contains(k))
    });
    let new_cl = sealed_prefix_ok(changelog_base, changelog_head, "CHANGELOG", &mut reasons);
    let new_sl = sealed_prefix_ok(seclog_base, seclog_head, "SECURITY-LOG", &mut reasons);
    if code && new_cl == 0 && !reasons.iter().any(|r| r.starts_with("CHANGELOG")) {
        reasons.push("code changed without a new CHANGELOG entry".into());
    }
    if sec && new_sl == 0 && !reasons.iter().any(|r| r.starts_with("SECURITY-LOG")) {
        reasons.push("security-relevant code changed without a new SECURITY-LOG entry".into());
    }
    DocGateVerdict {
        complete_allowed: reasons.is_empty(),
        reasons,
        new_changelog_entries: new_cl,
        new_security_entries: new_sl,
    }
}

// =============================================================================
// CAP-395: identity headers on every response
// =============================================================================

/// Leaf size for model Merkle roots (4 MiB).
pub const MERKLE_LEAF: usize = 4 << 20;

/// Binary SHA-256 Merkle root of a file in 4 MiB leaves (odd node promoted), hex. Empty file
/// hashes to SHA-256 of nothing.
pub fn file_merkle_root(p: &Path) -> Result<String> {
    use sha2::Digest;
    use std::io::Read;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .open(p)
        .map_err(|e| bad(format!("open: {e}")))?;
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    let mut buf = vec![0u8; MERKLE_LEAF];
    loop {
        let mut filled = 0;
        while filled < buf.len() {
            let n = f
                .read(&mut buf[filled..])
                .map_err(|e| bad(format!("read: {e}")))?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        let mut h = sha2::Sha256::new();
        h.update([0u8]); // leaf domain separation
        h.update(&buf[..filled]);
        leaves.push(h.finalize().into());
        if filled < buf.len() {
            break;
        }
    }
    Ok(hex::encode(merkle_of(leaves)))
}

/// Merkle root of 32-byte leaves with 0x01 node domain separation.
pub fn merkle_of(mut level: Vec<[u8; 32]>) -> [u8; 32] {
    use sha2::Digest;
    if level.is_empty() {
        return sha2::Sha256::digest([]).into();
    }
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            if pair.len() == 2 {
                let mut h = sha2::Sha256::new();
                h.update([1u8]);
                h.update(pair[0]);
                h.update(pair[1]);
                next.push(h.finalize().into());
            } else {
                next.push(pair[0]);
            }
        }
        level = next;
    }
    level[0]
}

/// Cache of model Merkle roots keyed by (path, length, mtime); computed on a background thread
/// the first time a model is seen, `pending` until then.
fn root_cache() -> &'static std::sync::Mutex<BTreeMap<(PathBuf, u64, u128), Option<String>>> {
    static C: std::sync::OnceLock<
        std::sync::Mutex<BTreeMap<(PathBuf, u64, u128), Option<String>>>,
    > = std::sync::OnceLock::new();
    C.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
}

/// Returns the cached root for `p`, starting a background computation when absent.
pub fn model_root_cached(p: &Path) -> String {
    let Ok(md) = std::fs::metadata(p) else {
        return "unavailable".into();
    };
    let mtime = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let key = (p.to_path_buf(), md.len(), mtime);
    let mut c = match root_cache().lock() {
        Ok(c) => c,
        Err(poisoned) => poisoned.into_inner(),
    };
    match c.get(&key) {
        Some(Some(r)) => r.clone(),
        Some(None) => "pending".into(),
        None => {
            c.insert(key.clone(), None);
            if c.len() > 1024 {
                // SECURITY: bounded cache (CWE-400); drop the oldest-keyed entry.
                let first = c.keys().next().cloned();
                if let Some(k) = first {
                    c.remove(&k);
                }
            }
            std::thread::spawn(move || {
                let r = file_merkle_root(&key.0).unwrap_or_else(|_| "unavailable".into());
                if let Ok(mut c) = root_cache().lock() {
                    c.insert(key, Some(r));
                }
            });
            "pending".into()
        }
    }
}

/// Combined root over several models: Merkle of SHA-256("name\0root") leaves sorted by name.
pub fn combined_root(models: &[(String, String)]) -> String {
    use sha2::Digest;
    if models.is_empty() {
        return "none".into();
    }
    if models.iter().any(|(_, r)| r == "pending") {
        return "pending".into();
    }
    let mut v: Vec<&(String, String)> = models.iter().collect();
    v.sort();
    hex::encode(merkle_of(
        v.iter()
            .map(|(n, r)| sha2::Sha256::digest(format!("{n}\0{r}").as_bytes()).into())
            .collect(),
    ))
}

/// The signed message behind `X-Nexus-Verified-Proof`.
pub fn identity_message(mode: &str, slices: &str, root: &str, minute: u64) -> String {
    format!("NEXUS_IDENTITY_V1|{mode}|{slices}|{root}|{minute}")
}

/// Header value `t=<minute>;sig=<hex>;key=<hex>`; signatures are cached per message.
pub fn identity_proof(
    signer: &NxSigner,
    mode: &str,
    slices: &str,
    root: &str,
    minute: u64,
) -> Result<String> {
    static CACHE: std::sync::OnceLock<std::sync::Mutex<(String, String)>> =
        std::sync::OnceLock::new();
    let msg = identity_message(mode, slices, root, minute);
    let c = CACHE.get_or_init(|| std::sync::Mutex::new((String::new(), String::new())));
    if let Ok(g) = c.lock() {
        if g.0 == msg {
            return Ok(g.1.clone());
        }
    }
    let v = format!(
        "t={minute};sig={};key={}",
        signer.sign_hex(msg.as_bytes())?,
        signer.public_key_hex()
    );
    if let Ok(mut g) = c.lock() {
        *g = (msg, v.clone());
    }
    Ok(v)
}

/// Verifies an `X-Nexus-Verified-Proof` value against the other three headers and a trusted key.
pub fn verify_identity_proof(
    mode: &str,
    slices: &str,
    root: &str,
    proof: &str,
    trusted_key: &str,
) -> bool {
    let mut t = None;
    let mut sig = None;
    let mut key = None;
    for part in proof.split(';') {
        if let Some(v) = part.strip_prefix("t=") {
            t = v.parse::<u64>().ok();
        } else if let Some(v) = part.strip_prefix("sig=") {
            sig = Some(v);
        } else if let Some(v) = part.strip_prefix("key=") {
            key = Some(v);
        }
    }
    let (Some(t), Some(sig), Some(key)) = (t, sig, key) else {
        return false;
    };
    key == trusted_key
        && crate::fourth_mode_typed_output::verify_p256_hex(
            key,
            identity_message(mode, slices, root, t).as_bytes(),
            sig,
        )
}

/// True unless `NEXUS_IDENTITY_HEADERS` is `0` / `false` / `off`.
pub fn identity_headers_enabled() -> bool {
    !std::env::var("NEXUS_IDENTITY_HEADERS")
        .map(|v| {
            matches!(
                v.trim().to_lowercase().as_str(),
                "0" | "false" | "off" | "no"
            )
        })
        .unwrap_or(false)
}
