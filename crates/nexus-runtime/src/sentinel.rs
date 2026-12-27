// =============================================================================
// File: crates/nexus-runtime/src/sentinel.rs
// Purpose: Background sentinel slice (fourth mode CAP-412) and predictive prefetch while the user
//          types (CAP-422), Domain XI, 2026-12-08.
//          CAP-412: a small always-on watcher. It polls a project folder (file saves by mtime,
//          build logs, `.git/HEAD` / ref changes), scores each event with a cheap scorer (rules, or
//          a resident 0.5B slice behind the `SentinelScorer` trait) and wakes a bigger slice ONLY
//          when the score crosses the escalation threshold. Its resident budget is checked against
//          the 156 MB target (`SENTINEL_RAM_MB`).
//          CAP-422: `IntentPrefetcher` scores the text the user has typed so far (an `@path`
//          mention, a pasted stack trace) against 64-D concept centroids of registered micro-cells
//          and reads the best 4 KiB cells into an in-RAM cache BEFORE the user presses Enter.
//
// Inputs:  a project root (trusted, chosen by the user), file names and contents under it
//          (untrusted), typed text (untrusted).
// Outputs: `Escalation`s, prefetched cell bytes, telemetry events `sentinel.*`.
// Security controls:
//   - CWE-22 / CWE-59: only paths under the canonical root are read; symlinks are not followed
//     out of it; `@path` mentions are resolved against the root and refused if they escape.
//   - CWE-400: at most 4,096 files per scan, 64 KiB read from the tail of a log, 256 cached cells,
//     4 KiB per cell, typed text capped at 16 KiB; escalations rate-limited (cool-down).
//   - CWE-117: event names and snippets are stripped of control characters before they are
//     reported.
//   - Read-only: the sentinel never writes into the project.
// Dependencies: std only (polling instead of a file-watch crate), crate::telemetry_bus.
// =============================================================================

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::error::{Result, RuntimeError};

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("sentinel: {m}"))
}

/// Resident RAM target of the sentinel slice (CAP-412 title: ~156 MB for a 0.5B ternary slice).
pub const SENTINEL_RAM_MB: u64 = 156;
const MAX_FILES: usize = 4096;
const LOG_TAIL: u64 = 64 * 1024;
/// Micro-cell size (CAP-422).
pub const CELL_BYTES: usize = 4096;
const MAX_CACHE: usize = 256;
const MAX_TYPED: usize = 16 * 1024;

/// What changed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventKind {
    FileSaved,
    BuildLog,
    GitRef,
}

/// One observed event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Event {
    pub kind: EventKind,
    /// Path relative to the root, control characters removed.
    pub path: String,
    /// Up to 512 bytes of evidence (log tail line or file name).
    pub snippet: String,
}

/// Scores an event in [0, 1]; the resident small slice implements this in production.
pub trait SentinelScorer {
    fn score(&mut self, ev: &Event) -> f32;
    /// Declared resident memory of this scorer in MB.
    fn resident_mb(&self) -> u64;
}

/// Rule scorer: compiler errors, panics, failing tests and conflict markers score high.
pub struct RuleScorer;

impl SentinelScorer for RuleScorer {
    fn score(&mut self, ev: &Event) -> f32 {
        let s = ev.snippet.to_ascii_lowercase();
        let hot = [
            "error[e",
            "error:",
            "panicked at",
            "test result: failed",
            "<<<<<<<",
            "segmentation fault",
            "fatal:",
        ];
        let warm = ["warning:", "deprecated", "todo(security)"];
        if hot.iter().any(|h| s.contains(h)) {
            0.95
        } else if warm.iter().any(|w| s.contains(w)) {
            0.4
        } else if ev.kind == EventKind::GitRef {
            0.2
        } else {
            0.05
        }
    }
    fn resident_mb(&self) -> u64 {
        1
    }
}

/// A request to wake a bigger slice.
#[derive(Debug, Clone, PartialEq)]
pub struct Escalation {
    pub event: Event,
    pub score: f32,
    /// Suggested slice size in billions of parameters (2 .. 600).
    pub wake_slice_b: u32,
}

fn clean(s: &str, cap: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(cap).collect()
}

fn under_root(root: &Path, rel: &Path) -> bool {
    rel.components().all(|c| matches!(c, Component::Normal(_)))
        && !rel.as_os_str().is_empty()
        && root.join(rel).starts_with(root)
}

/// The always-on watcher.
pub struct Sentinel<S: SentinelScorer> {
    root: PathBuf,
    scorer: S,
    seen: HashMap<PathBuf, SystemTime>,
    threshold: f32,
    cooldown: Duration,
    last_escalation: Option<std::time::Instant>,
    primed: bool,
}

impl<S: SentinelScorer> Sentinel<S> {
    /// Refuses a scorer whose resident size exceeds the sentinel budget.
    pub fn new(root: &Path, scorer: S, threshold: f32, cooldown: Duration) -> Result<Self> {
        let root = root
            .canonicalize()
            .map_err(|_| bad("project root does not exist"))?;
        if !(0.0..=1.0).contains(&threshold) {
            return Err(bad("threshold must be in 0..=1"));
        }
        // SECURITY/availability: the always-on part must stay small (CWE-400).
        if scorer.resident_mb() > SENTINEL_RAM_MB {
            return Err(bad("scorer is larger than the sentinel RAM budget"));
        }
        Ok(Self {
            root,
            scorer,
            seen: HashMap::new(),
            threshold,
            cooldown,
            last_escalation: None,
            primed: false,
        })
    }

    fn walk(&self) -> Vec<(PathBuf, SystemTime)> {
        let mut out = Vec::new();
        let mut stack = vec![self.root.clone()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else {
                continue;
            };
            for e in rd.flatten() {
                if out.len() >= MAX_FILES {
                    return out;
                }
                // SECURITY: symlink_metadata, so links are never followed (CWE-59).
                let Ok(md) = e.path().symlink_metadata() else {
                    continue;
                };
                let name = e.file_name();
                if md.is_dir() {
                    let n = name.to_string_lossy();
                    if n == "target" || n == "node_modules" || (n.starts_with('.') && n != ".git") {
                        continue;
                    }
                    if n == ".git" {
                        for f in ["HEAD", "ORIG_HEAD", "FETCH_HEAD"] {
                            let p = e.path().join(f);
                            if let Ok(m) = p.symlink_metadata() {
                                if m.is_file() {
                                    out.push((p, m.modified().unwrap_or(SystemTime::UNIX_EPOCH)));
                                }
                            }
                        }
                        continue;
                    }
                    stack.push(e.path());
                } else if md.is_file() {
                    out.push((e.path(), md.modified().unwrap_or(SystemTime::UNIX_EPOCH)));
                }
            }
        }
        out
    }

    fn event_for(&self, path: &Path) -> Option<Event> {
        let rel = path.strip_prefix(&self.root).ok()?;
        // SECURITY/portability: report event paths with "/" on every OS so consumers (and the
        // CAP-412 contract) see one canonical form; Windows would otherwise give "src\\lib.rs".
        let rels = clean(&rel.to_string_lossy().replace('\\', "/"), 512);
        if rel.starts_with(".git") {
            return Some(Event {
                kind: EventKind::GitRef,
                path: rels.clone(),
                snippet: rels,
            });
        }
        let is_log = path.extension().is_some_and(|x| x == "log");
        if is_log {
            use std::io::{Read, Seek, SeekFrom};
            let mut f = std::fs::File::open(path).ok()?;
            let len = f.metadata().ok()?.len();
            f.seek(SeekFrom::Start(len.saturating_sub(LOG_TAIL))).ok()?;
            let mut buf = Vec::new();
            f.take(LOG_TAIL).read_to_end(&mut buf).ok()?;
            let text = String::from_utf8_lossy(&buf);
            // Most severe line wins; fall back to the last line.
            let mut best = text.lines().last().unwrap_or("").to_string();
            let mut best_score = -1.0f32;
            let mut probe = RuleScorer;
            for l in text.lines() {
                let s = probe.score(&Event {
                    kind: EventKind::BuildLog,
                    path: String::new(),
                    snippet: l.to_string(),
                });
                if s > best_score {
                    best_score = s;
                    best = l.to_string();
                }
            }
            return Some(Event {
                kind: EventKind::BuildLog,
                path: rels,
                snippet: clean(&best, 512),
            });
        }
        Some(Event {
            kind: EventKind::FileSaved,
            path: rels.clone(),
            snippet: rels,
        })
    }

    /// One poll: returns new/changed events (the first poll only records the baseline).
    pub fn poll(&mut self) -> Vec<Event> {
        let files = self.walk();
        let mut events = Vec::new();
        for (p, m) in files {
            let changed = self.seen.get(&p).is_none_or(|old| *old != m);
            self.seen.insert(p.clone(), m);
            if changed && self.primed {
                if let Some(e) = self.event_for(&p) {
                    events.push(e);
                }
            }
        }
        self.primed = true;
        events
    }

    /// Scores events and returns at most one escalation per cool-down window.
    pub fn triage(&mut self, events: Vec<Event>) -> Option<Escalation> {
        let mut best: Option<(f32, Event)> = None;
        for e in events {
            let s = self.scorer.score(&e).clamp(0.0, 1.0);
            crate::telemetry_bus::publish(
                "sentinel.event",
                "watch",
                crate::telemetry_bus::TelemetryKind::Progress,
                s as f64,
                None,
                false,
            );
            if best.as_ref().is_none_or(|(b, _)| s > *b) {
                best = Some((s, e));
            }
        }
        let (score, event) = best?;
        if score < self.threshold {
            return None;
        }
        let now = std::time::Instant::now();
        if self
            .last_escalation
            .is_some_and(|t| now.duration_since(t) < self.cooldown)
        {
            return None;
        }
        self.last_escalation = Some(now);
        let wake_slice_b = if score >= 0.9 { 7 } else { 2 };
        crate::telemetry_bus::publish(
            "sentinel.escalate",
            "watch",
            crate::telemetry_bus::TelemetryKind::Progress,
            score as f64,
            None,
            true,
        );
        Some(Escalation {
            event,
            score,
            wake_slice_b,
        })
    }

    /// poll + triage.
    pub fn tick(&mut self) -> Option<Escalation> {
        let ev = self.poll();
        self.triage(ev)
    }
}

/// 64-D concept embedding: hashed character trigrams of lower-cased words, L2-normalised.
pub fn concept_embed(text: &str) -> [f32; 64] {
    let mut v = [0f32; 64];
    let t = text.to_ascii_lowercase();
    for w in t
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| w.len() >= 2)
    {
        let b = format!("#{w}#");
        let bytes = b.as_bytes();
        for g in bytes.windows(3) {
            let mut h: u64 = 0xcbf2_9ce4_8422_2325;
            for &x in g {
                h ^= x as u64;
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            v[(h % 64) as usize] += if (h >> 32) & 1 == 0 { 1.0 } else { -1.0 };
        }
    }
    let n = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if n > 0.0 {
        v.iter_mut().for_each(|x| *x /= n);
    }
    v
}

fn cos(a: &[f32; 64], b: &[f32; 64]) -> f32 {
    a.iter().zip(b).map(|(x, y)| x * y).sum()
}

/// One registered micro-cell: a 4 KiB slice of a file plus its centroid.
#[derive(Debug, Clone)]
pub struct Cell {
    pub rel_path: String,
    pub index: usize,
    pub centroid: [f32; 64],
}

/// Typing-time prefetcher (CAP-422).
pub struct IntentPrefetcher {
    root: PathBuf,
    cells: Vec<Cell>,
    cache: BTreeMap<(String, usize), Vec<u8>>,
    order: VecDeque<(String, usize)>,
    pub hits: u64,
    pub misses: u64,
}

impl IntentPrefetcher {
    pub fn new(root: &Path) -> Result<Self> {
        let root = root
            .canonicalize()
            .map_err(|_| bad("project root does not exist"))?;
        Ok(Self {
            root,
            cells: Vec::new(),
            cache: BTreeMap::new(),
            order: VecDeque::new(),
            hits: 0,
            misses: 0,
        })
    }

    fn safe(&self, rel: &str) -> Result<PathBuf> {
        let p = Path::new(rel);
        // SECURITY: relative, no `..`, stays under the root (CWE-22).
        if !under_root(&self.root, p) {
            return Err(bad("path escapes the project root"));
        }
        Ok(self.root.join(p))
    }

    /// Splits a file into 4 KiB cells and registers their centroids (path words + content).
    pub fn register_file(&mut self, rel: &str) -> Result<usize> {
        let p = self.safe(rel)?;
        let md = p.symlink_metadata().map_err(|_| bad("file not found"))?;
        if !md.is_file() {
            return Err(bad("not a regular file"));
        }
        let data = std::fs::read(&p).map_err(|_| bad("cannot read file"))?;
        let mut n = 0;
        for (i, chunk) in data.chunks(CELL_BYTES).enumerate().take(1024) {
            let text = format!(
                "{} {}",
                rel.replace(['/', '\\', '.', '-'], " "),
                String::from_utf8_lossy(chunk)
            );
            self.cells.push(Cell {
                rel_path: rel.to_string(),
                index: i,
                centroid: concept_embed(&text),
            });
            n += 1;
        }
        Ok(n)
    }

    /// Drops what is known and cached about one file (it changed on disk since it was registered).
    pub fn forget(&mut self, rel: &str) {
        self.cells.retain(|c| c.rel_path != rel);
        self.cache.retain(|k, _| k.0 != rel);
        self.order.retain(|k| k.0 != rel);
    }

    /// Extracts `@path` mentions and `file.rs:LINE` stack frames from typed text.
    pub fn mentions(typed: &str) -> Vec<String> {
        let mut out = Vec::new();
        for tok in typed.split_whitespace() {
            let tok = tok.trim_matches(|c: char| {
                c == '(' || c == ')' || c == ',' || c == '`' || c == '\'' || c == '"'
            });
            if let Some(p) = tok.strip_prefix('@') {
                if !p.is_empty() {
                    out.push(p.trim_end_matches('/').to_string());
                }
            } else if let Some((file, rest)) = tok.split_once(':') {
                let line = rest.split(':').next().unwrap_or("");
                if file.contains('.')
                    && !file.contains("//")
                    && !line.is_empty()
                    && line.bytes().all(|b| b.is_ascii_digit())
                {
                    out.push(file.to_string());
                }
            }
        }
        out
    }

    /// Called on each keystroke batch: scores cells and loads up to `top` of them. Returns the cells loaded.
    pub fn on_typing(&mut self, typed: &str, top: usize) -> Result<Vec<(String, usize)>> {
        if typed.len() > MAX_TYPED {
            return Err(bad("typed text is longer than 16 KiB"));
        }
        let q = concept_embed(typed);
        let mentions = Self::mentions(typed);
        let mut scored: Vec<(f32, usize)> = self
            .cells
            .iter()
            .enumerate()
            .map(|(i, c)| {
                // A direct mention of the path (or a parent folder) dominates the semantic score.
                let direct = mentions.iter().any(|m| {
                    c.rel_path == *m
                        || c.rel_path.starts_with(&format!("{m}/"))
                        || c.rel_path.ends_with(&format!("/{m}"))
                });
                (cos(&q, &c.centroid) + if direct { 2.0 } else { 0.0 }, i)
            })
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0));
        let mut loaded = Vec::new();
        for &(s, i) in scored.iter().take(top.min(32)) {
            if s <= 0.05 {
                break;
            }
            let c = self.cells[i].clone();
            let key = (c.rel_path.clone(), c.index);
            if self.cache.contains_key(&key) {
                continue;
            }
            let p = self.safe(&c.rel_path)?;
            use std::io::{Read, Seek, SeekFrom};
            let mut f = std::fs::File::open(&p).map_err(|_| bad("cannot open cell file"))?;
            f.seek(SeekFrom::Start((c.index * CELL_BYTES) as u64))
                .map_err(|_| bad("seek failed"))?;
            let mut buf = Vec::with_capacity(CELL_BYTES);
            f.take(CELL_BYTES as u64)
                .read_to_end(&mut buf)
                .map_err(|_| bad("read failed"))?;
            self.cache.insert(key.clone(), buf);
            self.order.push_back(key.clone());
            while self.order.len() > MAX_CACHE {
                if let Some(old) = self.order.pop_front() {
                    self.cache.remove(&old);
                }
            }
            loaded.push(key);
        }
        crate::telemetry_bus::publish(
            "sentinel.prefetch",
            "typing",
            crate::telemetry_bus::TelemetryKind::Progress,
            loaded.len() as f64,
            None,
            false,
        );
        Ok(loaded)
    }

    /// On Enter: fetches a cell, from the prefetch cache when it is there.
    pub fn fetch(&mut self, rel: &str, index: usize) -> Result<Vec<u8>> {
        if let Some(b) = self.cache.get(&(rel.to_string(), index)) {
            self.hits += 1;
            return Ok(b.clone());
        }
        self.misses += 1;
        let p = self.safe(rel)?;
        let data = std::fs::read(&p).map_err(|_| bad("cannot read file"))?;
        Ok(data
            .chunks(CELL_BYTES)
            .nth(index)
            .map(|c| c.to_vec())
            .unwrap_or_default())
    }

    pub fn cached(&self) -> usize {
        self.cache.len()
    }
}
