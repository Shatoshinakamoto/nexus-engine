//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// Security references in this file: NIST SI-7, CWE-345, CWE-400, CWE-89, CWE-1333, CWE-117 (cited in the comments below).
//
// File: crates/nexus-runtime/src/context_fold.rs
// Purpose: Context folding pyramid (fourth mode CAP-415) and adaptive context elasticity
//          (CAP-437), Domain XI, 2026-12-08.
//          CAP-415: a conversation is folded into a logarithmic temporal pyramid: the last 3 turns
//          stay exact, turns 4..20 keep only their verified facts / decisions, turns older than 20
//          keep only milestone anchors. EVERY folded turn is archived first as an Airlock artifact,
//          so each fact and anchor carries an exact pointer (`artifact_id`) and `recover` returns
//          the original turn byte for byte (hash checked).
//          CAP-437: `ElasticContext` takes an input of any size (multi-megabyte, 2M+ tokens):
//          the text is archived once in the Airlock, cut into line-range chunks with a 64-D key
//          each, and folded into a fixed-size recurrent memory (the CAP-088 preconditioned
//          DeltaNet state, O(1) in input length). A question is routed with Native Sparse
//          Attention (CAP-091) over the chunk keys; only the selected line ranges are read back
//          with `artifact.query lines:a-b` and packed into a <= 500-word active prompt. RAM held
//          per input is the chunk index (132 floats per chunk) and the word document-frequency
//          table (bounded by vocabulary), never the text itself. Keys are IDF-weighted hashed bags
//          of words, so rare facts stand out.
//
// Inputs:  conversation turns and documents (untrusted text), questions (untrusted), the store.
// Outputs: `Pyramid` / rendered folded context, `ElasticAnswer` (packed prompt + pointers).
// Security controls:
//   - Integrity (NIST SI-7, CWE-345): pointers are SHA-256 artifact ids; `recover` re-derives the
//     id from the returned bytes and refuses a mismatch.
//   - CWE-400: <= 4,096 turns, <= 256 KiB per turn, <= 128 MiB per elastic document, <= 65,536
//     chunks, packed prompt <= the word budget (default 500); NSA never forms an n x n matrix.
//   - CWE-89: the store uses parameterized statements; CWE-1333: line-range queries only (no regex
//     built from user text).
//   - CWE-117: fact lines are stripped of control characters before they enter a prompt.
// Dependencies: nexus-store, nexus-airlock (workspace), crate::fourth_mode_backbones.
// =============================================================================

use nexus_airlock::{compute_args_hash, compute_artifact_id, Airlock};
use nexus_store::{Artifact, NexusStore};

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_backbones::{native_sparse_attention, NsaConfig, PreconditionedDeltaNet};

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("context fold: {m}"))
}

const MAX_TURNS: usize = 4096;
const MAX_TURN_BYTES: usize = 256 * 1024;
const MAX_DOC_BYTES: usize = 128 * 1024 * 1024;
const MAX_CHUNKS: usize = 1 << 16;
/// Exact tail (CAP-415).
pub const EXACT_TURNS: usize = 3;
/// Turns 4..=FACT_HORIZON keep facts; older turns keep anchors.
pub const FACT_HORIZON: usize = 20;
/// Default active prompt budget in words (CAP-437: ~500 words).
pub const ACTIVE_WORDS: usize = 500;
const KEY_DIM: usize = 128;
/// Most distinct words whose document frequency is tracked (bounded by vocabulary, not input size).
const MAX_VOCAB: usize = 1 << 20;

/// One conversation turn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Turn {
    pub role: String,
    pub text: String,
}

/// A fact or anchor with its exact-recovery pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pointed {
    /// Turn number counted from the start (0-based).
    pub turn: usize,
    pub text: String,
    pub artifact_id: String,
}

/// The folded pyramid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pyramid {
    pub exact: Vec<(usize, Turn)>,
    pub facts: Vec<Pointed>,
    pub anchors: Vec<Pointed>,
}

fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() || *c == '\n')
        .collect()
}

/// Facts kept for turns 4..20: lines tagged FACT / VERIFIED / DECISION / MILESTONE.
pub fn facts_of(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| {
            ["FACT:", "VERIFIED:", "DECISION:", "MILESTONE:"]
                .iter()
                .any(|p| l.starts_with(p))
        })
        .map(|l| clean(l).chars().take(400).collect())
        .collect()
}

/// Anchors kept for turns older than 20: architectural decisions and milestones only.
pub fn anchors_of(text: &str) -> Vec<String> {
    facts_of(text)
        .into_iter()
        .filter(|l| l.starts_with("DECISION:") || l.starts_with("MILESTONE:"))
        .collect()
}

fn archive_text(
    store: &NexusStore,
    tool: &str,
    key: &str,
    text: &str,
    now_ms: i64,
) -> Result<String> {
    let args = compute_args_hash(key);
    let id = compute_artifact_id(tool, &args, text.as_bytes());
    if !store
        .artifact_exists(&id, now_ms)
        .map_err(|e| bad(&format!("store: {e}")))?
    {
        let lines = text.lines().count();
        store
            .insert_artifact(&Artifact {
                id: id.clone(),
                tool_name: tool.into(),
                args_hash: args,
                raw_payload: text.as_bytes().to_vec(),
                byte_size: text.len(),
                structure_map: serde_json::json!({ "lines": lines }).to_string(),
                created_at: now_ms,
                ttl: None,
            })
            .map_err(|e| bad(&format!("store: {e}")))?;
    }
    Ok(id)
}

/// Folds `turns` (oldest first). Every turn older than the exact tail is archived first.
pub fn fold(store: &NexusStore, session: &str, turns: &[Turn], now_ms: i64) -> Result<Pyramid> {
    if turns.len() > MAX_TURNS
        || turns
            .iter()
            .any(|t| t.text.len() > MAX_TURN_BYTES || t.role.len() > 32)
    {
        return Err(bad("too many turns or a turn larger than 256 KiB"));
    }
    let n = turns.len();
    let mut p = Pyramid {
        exact: Vec::new(),
        facts: Vec::new(),
        anchors: Vec::new(),
    };
    for (i, t) in turns.iter().enumerate() {
        let age = n - i; // 1 = newest
        if age <= EXACT_TURNS {
            p.exact.push((i, t.clone()));
            continue;
        }
        let id = archive_text(
            store,
            "context_fold.turn",
            &format!("{session}/{i}/{}", t.role),
            &t.text,
            now_ms,
        )?;
        let kept = if age <= FACT_HORIZON {
            facts_of(&t.text)
        } else {
            anchors_of(&t.text)
        };
        for k in kept {
            let item = Pointed {
                turn: i,
                text: k,
                artifact_id: id.clone(),
            };
            if age <= FACT_HORIZON {
                p.facts.push(item);
            } else {
                p.anchors.push(item);
            }
        }
    }
    crate::telemetry_bus::publish(
        "context_fold.fold",
        &crate::telemetry_bus::id_of(session),
        crate::telemetry_bus::TelemetryKind::Coverage,
        (p.facts.len() + p.anchors.len()) as f64,
        Some(n as f64),
        true,
    );
    Ok(p)
}

impl Pyramid {
    /// Renders anchors, then facts, then the exact tail, within `budget_words`; the exact tail is
    /// never dropped, the oldest anchors are dropped first.
    pub fn render(&self, budget_words: usize) -> String {
        let words = |s: &str| s.split_whitespace().count();
        let exact: Vec<String> = self
            .exact
            .iter()
            .map(|(i, t)| format!("[turn {i} {}] {}", t.role, t.text))
            .collect();
        let mut used: usize = exact.iter().map(|s| words(s)).sum();
        let mut mid: Vec<String> = Vec::new();
        for f in self.facts.iter().rev() {
            let s = format!(
                "[turn {} fact ptr={}] {}",
                f.turn,
                &f.artifact_id[..16],
                f.text
            );
            if used + words(&s) > budget_words {
                break;
            }
            used += words(&s);
            mid.push(s);
        }
        let mut old: Vec<String> = Vec::new();
        for a in self.anchors.iter().rev() {
            let s = format!(
                "[turn {} anchor ptr={}] {}",
                a.turn,
                &a.artifact_id[..16],
                a.text
            );
            if used + words(&s) > budget_words {
                break;
            }
            used += words(&s);
            old.push(s);
        }
        old.reverse();
        mid.reverse();
        old.into_iter()
            .chain(mid)
            .chain(exact)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// Exact recovery of a folded turn (hash checked).
pub fn recover(store: &NexusStore, artifact_id: &str, now_ms: i64) -> Result<String> {
    if artifact_id.len() != 64 || !artifact_id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad("pointer must be a 64-hex artifact id"));
    }
    let a = store
        .get_artifact(artifact_id, now_ms)
        .map_err(|e| bad(&format!("store: {e}")))?
        .ok_or_else(|| bad("unknown pointer"))?;
    // SECURITY: the id is a hash of (tool, args, payload): recompute and compare (SI-7).
    if compute_artifact_id(&a.tool_name, &a.args_hash, &a.raw_payload) != artifact_id {
        return Err(bad("archived turn does not match its pointer"));
    }
    String::from_utf8(a.raw_payload).map_err(|_| bad("archived turn is not text"))
}

/// One chunk of an elastic document: a line range and its key.
#[derive(Debug, Clone)]
struct Chunk {
    first_line: usize,
    last_line: usize,
    key: Vec<f32>,
}

/// Answer of an elastic query.
#[derive(Debug, Clone, PartialEq)]
pub struct ElasticAnswer {
    /// Packed active prompt (<= budget words).
    pub prompt: String,
    /// `lines:a-b` queries that produced it.
    pub ranges: Vec<String>,
    /// Number of key dot products NSA performed (sub-quadratic routing evidence).
    pub key_dots: usize,
}

/// A document of arbitrary size behind a flat-RAM interface.
pub struct ElasticContext {
    artifact_id: String,
    chunks: Vec<Chunk>,
    memory: PreconditionedDeltaNet,
    /// Document frequency per word bucket (vocabulary-bounded).
    df: std::collections::HashMap<u64, u32>,
    pub total_tokens: usize,
    pub budget_words: usize,
}

fn words_of(text: &str) -> impl Iterator<Item = u64> + '_ {
    // Pure numbers are left out of routing keys: line numbers, ids and counters are unique noise
    // that would drown the words a question is about (exact numbers are still matched by `query`'s
    // line filter on the slices it reads back).
    text.split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() >= 2 && !w.bytes().all(|b| b.is_ascii_digit()))
        .take(4096)
        .map(|w| {
            // FNV-1a over the lower-cased word (a bucket id, not a security hash).
            let mut h: u64 = 0xcbf2_9ce4_8422_2325;
            for b in w.bytes() {
                h ^= b.to_ascii_lowercase() as u64;
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            h
        })
}

/// IDF-weighted signed hashed bag of words, L2-normalised (`KEY_DIM` wide). Words that occur in
/// few chunks dominate, so a rare fact stands out against a repetitive document.
fn weighted_key(text: &str, idf: &dyn Fn(u64) -> f32) -> Vec<f32> {
    let mut v = vec![0f32; KEY_DIM];
    let mut seen = std::collections::HashSet::new();
    for h in words_of(text) {
        if !seen.insert(h) {
            continue;
        }
        let sign = if (h >> 63) == 0 { 1.0 } else { -1.0 };
        v[(h % KEY_DIM as u64) as usize] += sign * idf(h);
    }
    let n = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if n > 0.0 {
        v.iter_mut().for_each(|x| *x /= n);
    } else {
        v[0] = 1.0;
    }
    v
}

impl ElasticContext {
    /// Archives `text` once and indexes it in chunks of `lines_per_chunk` lines.
    pub fn ingest(
        store: &NexusStore,
        name: &str,
        text: &str,
        lines_per_chunk: usize,
        now_ms: i64,
    ) -> Result<Self> {
        if text.is_empty() || text.len() > MAX_DOC_BYTES {
            return Err(bad("document must be 1 byte ..= 128 MiB"));
        }
        if !(1..=4096).contains(&lines_per_chunk) {
            return Err(bad("lines per chunk must be 1..=4096"));
        }
        let artifact_id = archive_text(store, "context_fold.elastic", name, text, now_ms)?;
        let mut memory = PreconditionedDeltaNet::new(KEY_DIM, KEY_DIM, true)?;
        let lines: Vec<&str> = text.lines().collect();
        let groups: Vec<&[&str]> = lines.chunks(lines_per_chunk).collect();
        if groups.len() > MAX_CHUNKS {
            return Err(bad(
                "document has more than 65,536 chunks: raise lines per chunk",
            ));
        }
        // Pass 1: document frequency of every word (bounded vocabulary, CWE-400).
        let mut df: std::collections::HashMap<u64, u32> = std::collections::HashMap::new();
        for g in &groups {
            let mut seen = std::collections::HashSet::new();
            for l in g.iter() {
                for h in words_of(l) {
                    if seen.insert(h) && (df.len() < MAX_VOCAB || df.contains_key(&h)) {
                        *df.entry(h).or_insert(0) += 1;
                    }
                }
            }
        }
        let n_chunks = groups.len() as f32;
        let idf =
            |h: u64| -> f32 { (1.0 + n_chunks / (1.0 + *df.get(&h).unwrap_or(&0) as f32)).ln() };
        // Pass 2: chunk keys + O(1) recurrent memory of the whole document (delta rule, beta 0.5).
        let mut chunks = Vec::with_capacity(groups.len());
        for (ci, group) in groups.iter().enumerate() {
            let body = group.join("\n");
            let key = weighted_key(&body, &idf);
            memory.step(&key, &key, 0.5)?;
            let first_line = ci * lines_per_chunk + 1;
            chunks.push(Chunk {
                first_line,
                last_line: first_line + group.len() - 1,
                key,
            });
        }
        let total_tokens = nexus_airlock::estimate_tokens(text);
        Ok(Self {
            artifact_id,
            chunks,
            memory,
            df,
            total_tokens,
            budget_words: ACTIVE_WORDS,
        })
    }

    fn key(&self, text: &str) -> Vec<f32> {
        let n = self.chunks.len() as f32;
        // A word that occurs nowhere in the document carries no routing signal: weight 0.
        weighted_key(text, &|h| match self.df.get(&h) {
            Some(&d) => (1.0 + n / (1.0 + d as f32)).ln(),
            None => 0.0,
        })
    }

    pub fn artifact_id(&self) -> &str {
        &self.artifact_id
    }
    pub fn chunks(&self) -> usize {
        self.chunks.len()
    }
    /// Bytes this context holds in RAM: chunk index + the fixed recurrent state (no text).
    pub fn resident_bytes(&self) -> usize {
        self.chunks.len() * (KEY_DIM * 4 + 16)
            + self.memory.s.len() * 4
            + self.memory.key_sq_ema.len() * 4
            + self.df.len() * 12
    }
    /// The recurrent memory's read-out for a query (document-level gist, fixed size).
    pub fn gist(&self, question: &str) -> Result<Vec<f32>> {
        self.memory.read(&self.key(question))
    }

    /// Routes `question` with NSA over chunk keys, reads the selected ranges from the archive and
    /// packs the most relevant lines into the active prompt.
    pub fn query(&self, store: &NexusStore, question: &str, now_ms: i64) -> Result<ElasticAnswer> {
        if question.trim().is_empty() || question.len() > 4096 {
            return Err(bad("question must be 1..=4096 bytes"));
        }
        let q = self.key(question);
        let keys: Vec<Vec<f32>> = self.chunks.iter().map(|c| c.key.clone()).collect();
        let cfg = NsaConfig {
            block: 16,
            top_blocks: 8,
            window: 1,
            gates: [0.0, 1.0, 0.0],
        };
        let nsa = native_sparse_attention(&q, &keys, &keys, &cfg)?;
        // Inside the selected blocks pick the 3 best chunks by key score.
        let mut cand: Vec<(f32, usize)> = Vec::new();
        for &b in &nsa.selected_blocks {
            for i in b * cfg.block..((b + 1) * cfg.block).min(self.chunks.len()) {
                let s: f32 = self.chunks[i].key.iter().zip(&q).map(|(a, b)| a * b).sum();
                cand.push((s, i));
            }
        }
        cand.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        let qwords: std::collections::HashSet<String> = question
            .to_lowercase()
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.len() > 2)
            .map(String::from)
            .collect();
        let mut ranges = Vec::new();
        let mut lines_scored: Vec<(usize, usize, String)> = Vec::new();
        for &(_, i) in cand.iter().take(3) {
            let c = &self.chunks[i];
            let range = format!("lines:{}-{}", c.first_line, c.last_line);
            let r = Airlock::query_artifact(store, &self.artifact_id, &range, now_ms)
                .map_err(|e| bad(&format!("airlock: {e}")))?;
            for (off, l) in r.matched_content.lines().enumerate() {
                let lw = l.to_lowercase();
                let hits = qwords.iter().filter(|w| lw.contains(w.as_str())).count();
                lines_scored.push((hits, c.first_line + off, clean(l)));
            }
            ranges.push(range);
        }
        lines_scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let mut used = 0;
        let mut picked: Vec<(usize, String)> = Vec::new();
        for (_, ln, l) in lines_scored {
            let w = l.split_whitespace().count() + 1;
            if used + w > self.budget_words {
                break;
            }
            used += w;
            picked.push((ln, l));
        }
        picked.sort_by_key(|p| p.0);
        let prompt = picked
            .into_iter()
            .map(|(ln, l)| format!("L{ln} {l}"))
            .collect::<Vec<_>>()
            .join("\n");
        Ok(ElasticAnswer {
            prompt,
            ranges,
            key_dots: nsa.key_dots,
        })
    }
}
