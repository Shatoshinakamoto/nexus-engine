//! File: crates/nexus-embodb/src/atlas.rs
//!
//! Purpose: EMB-1 screen atlas (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md sec 5.1). A computer-use
//! agent's sense of place: each screen of an app becomes a remembered *state*, each action taken there
//! becomes an *edge* to the next state with success and failure counts, and a route to a goal screen is
//! planned (most reliable path) before the agent acts. The agent then only needs a cheap look to confirm
//! where it is, instead of a screenshot-and-guess loop on every step.
//!
//! States come from either
//! - an accessibility tree ([`UiNode`], e.g. Windows UI Automation, macOS AX, AT-SPI, DOM): SHA-256 over a
//!   canonical walk of roles and *hashed, number-masked* names; or
//! - a grayscale frame for apps with no tree (games, canvases, remote desktops): a 64-bit difference hash
//!   (dHash). A frame within `hamming_radius` bits of a known state of the same app *is* that state.
//!
//! Inputs and trust boundaries: trees, frames, actions and labels come from an agent or a model
//! (untrusted). The atlas never acts on the computer; it only remembers and plans.
//!
//! Security controls:
//! - Privacy (CWE-200, CWE-359, NIST SC-28): no screen text is stored. Names are reduced to the first
//!   8 bytes of SHA-256 of their lower-cased, digit-masked form; names of password/secure fields are
//!   dropped; typed text is never stored (only that the target was typed into); no pixels are stored.
//! - Bounded input (CWE-400, CWE-770): tree depth <= 64, nodes <= 20,000, frame <= 16 MiB, selector <= 256
//!   bytes, label <= 128 bytes, app id allow-listed characters <= 64.
//! - Allow-listed action kinds (CWE-20). Every SQL value bound (CWE-89).
//!
//! Dependencies: rusqlite, serde, sha2/hex (via crate::store).

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::store::{now_ms, open_db, open_memory, printable, sha256_hex, sq, EmbError};

/// `meta.kind` of an atlas file.
pub const KIND: &str = "nexus-embodb-atlas-v1";
/// Deepest accessibility tree accepted.
pub const MAX_DEPTH: usize = 64;
/// Most nodes accepted in one tree.
pub const MAX_NODES: usize = 20_000;
/// Largest grayscale frame accepted (bytes).
pub const MAX_FRAME_BYTES: usize = 16 << 20;
/// Default Hamming radius for "same screen" between picture hashes.
pub const DEFAULT_RADIUS: u32 = 6;
/// Default reliability floor: edges below it are never planned through.
pub const DEFAULT_MIN_RELIABILITY: f64 = 0.2;

/// Allowed action kinds (CWE-20 allow-list).
pub const ACTION_KINDS: &[&str] = &[
    "click",
    "double_click",
    "right_click",
    "type",
    "key",
    "scroll",
    "open",
    "wait",
];

/// Roles whose names are never hashed into the state (they may echo secrets).
const SECRET_ROLES: &[&str] = &["password", "passwordtext", "secure_text", "securetextfield"];

const SCHEMA: &str = "
CREATE TABLE states(
  id TEXT PRIMARY KEY, app TEXT NOT NULL, source TEXT NOT NULL, dhash INTEGER,
  nodes INTEGER NOT NULL, label TEXT, seen INTEGER NOT NULL, first_ms INTEGER NOT NULL, last_ms INTEGER NOT NULL);
CREATE INDEX states_app ON states(app);
CREATE UNIQUE INDEX states_label ON states(app, label) WHERE label IS NOT NULL;
CREATE TABLE edges(
  from_id TEXT NOT NULL REFERENCES states(id), action TEXT NOT NULL, to_id TEXT NOT NULL REFERENCES states(id),
  ok INTEGER NOT NULL, fail INTEGER NOT NULL, last_ms INTEGER NOT NULL,
  PRIMARY KEY(from_id, action, to_id));
";

/// One node of an accessibility tree, as an agent sends it.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct UiNode {
    /// Control role, e.g. `button`, `edit`, `menuitem`, `window`.
    pub role: String,
    /// Visible name or label (hashed, never stored).
    #[serde(default)]
    pub name: Option<String>,
    /// Child nodes in screen order.
    #[serde(default)]
    pub children: Vec<UiNode>,
}

/// An action an agent took or plans to take on a screen.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Action {
    /// One of [`ACTION_KINDS`].
    pub kind: String,
    /// Target selector, e.g. `menuitem:File/menuitem:Export`, or a key chord for `key`.
    #[serde(default)]
    pub target: String,
}

impl Action {
    /// The stored key of the action: `kind|target`. Typed text is not part of an action (privacy).
    ///
    /// Errors: `bad_action` for an unknown kind or a target that is too long / has control characters.
    pub fn key(&self) -> Result<String, EmbError> {
        if !ACTION_KINDS.contains(&self.kind.as_str()) {
            return Err(EmbError("bad_action"));
        }
        if self.target.len() > 256
            || self.target.chars().any(|c| c.is_control())
            || self.target.contains('|')
        {
            return Err(EmbError("bad_action"));
        }
        Ok(format!("{}|{}", self.kind, self.target))
    }

    /// Parses a stored key back into an action.
    pub fn from_key(k: &str) -> Action {
        let (kind, target) = k.split_once('|').unwrap_or((k, ""));
        Action {
            kind: kind.to_string(),
            target: target.to_string(),
        }
    }
}

/// A state as returned to callers.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct StateInfo {
    pub id: String,
    pub app: String,
    /// `tree` or `pixels`.
    pub source: String,
    pub label: Option<String>,
    pub seen: i64,
    /// True when this observation created the state.
    pub new: bool,
}

/// One step of a planned route.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Step {
    pub from: String,
    pub action: Action,
    pub to: String,
    /// Laplace reliability (ok+1)/(ok+fail+2) of this edge.
    pub reliability: f64,
}

/// A planned route.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Route {
    pub steps: Vec<Step>,
    /// Product of the step reliabilities: the estimated chance the whole route works.
    pub probability: f64,
}

/// Counts for a status display.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AtlasStats {
    pub apps: i64,
    pub states: i64,
    pub edges: i64,
    pub labelled: i64,
}

/// The screen atlas.
pub struct Atlas {
    con: Connection,
    /// Hamming radius for picture-hash matches.
    pub radius: u32,
}

fn check_app(app: &str) -> Result<(), EmbError> {
    // SECURITY: allow-listed app ids (CWE-20); they appear in ids and outputs.
    let ok = !app.is_empty()
        && app.len() <= 64
        && app
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "._-:".contains(c));
    if ok {
        Ok(())
    } else {
        Err(EmbError("bad_app"))
    }
}

/// Reduces a visible name to 16 hex chars of SHA-256 of its lower-cased, digit-masked form.
///
/// Security: the stored value cannot be read back as text (CWE-359); masking digits keeps counters and
/// times ("Inbox (12)") from creating a new state on every change.
pub fn name_token(name: &str) -> String {
    let masked: String = name
        .trim()
        .to_lowercase()
        .chars()
        .map(|c| if c.is_ascii_digit() { '#' } else { c })
        .collect();
    let mut s = masked.clone();
    // Collapse runs of '#' so "9" and "10" mask the same.
    while s.contains("##") {
        s = s.replace("##", "#");
    }
    sha256_hex(s.as_bytes())[..16].to_string()
}

/// Canonical text of a tree: `role[name-token](children...)`. Bounded by depth and node count.
///
/// Errors: `tree_too_deep`, `tree_too_big`, `bad_tree`.
pub fn canonical_tree(root: &UiNode) -> Result<(String, usize), EmbError> {
    let mut out = String::new();
    let mut count = 0usize;
    walk(root, 0, &mut out, &mut count)?;
    Ok((out, count))
}

fn walk(n: &UiNode, depth: usize, out: &mut String, count: &mut usize) -> Result<(), EmbError> {
    if depth >= MAX_DEPTH {
        return Err(EmbError("tree_too_deep"));
    }
    *count += 1;
    if *count > MAX_NODES {
        return Err(EmbError("tree_too_big"));
    }
    let role = n.role.trim().to_lowercase();
    if !printable(&role, 64) {
        return Err(EmbError("bad_tree"));
    }
    out.push_str(&role);
    // SECURITY: secret fields contribute their role only, never their name (CWE-359).
    if let Some(name) = &n.name {
        if !SECRET_ROLES.contains(&role.as_str()) && !name.trim().is_empty() {
            if name.len() > 4096 {
                return Err(EmbError("bad_tree"));
            }
            out.push('[');
            out.push_str(&name_token(name));
            out.push(']');
        }
    }
    if !n.children.is_empty() {
        out.push('(');
        for (i, c) in n.children.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            walk(c, depth + 1, out, count)?;
        }
        out.push(')');
    }
    Ok(())
}

/// 64-bit difference hash of a grayscale frame (`width*height` bytes, row major).
///
/// The frame is box-sampled to 9x8; bit (y*8+x) is set when cell (x,y) is brighter than cell (x+1,y).
/// Errors: `bad_frame` for sizes that do not match or are too small/large.
pub fn dhash(gray: &[u8], width: usize, height: usize) -> Result<u64, EmbError> {
    let n = width.checked_mul(height).ok_or(EmbError("bad_frame"))?;
    if width < 9 || height < 8 || n != gray.len() || n > MAX_FRAME_BYTES {
        return Err(EmbError("bad_frame"));
    }
    let mut cells = [[0u64; 9]; 8];
    for (cy, row) in cells.iter_mut().enumerate() {
        let y0 = cy * height / 8;
        let y1 = ((cy + 1) * height / 8).max(y0 + 1);
        for (cx, cell) in row.iter_mut().enumerate() {
            let x0 = cx * width / 9;
            let x1 = ((cx + 1) * width / 9).max(x0 + 1);
            let mut sum = 0u64;
            for y in y0..y1 {
                let base = y * width;
                for x in x0..x1 {
                    sum += gray[base + x] as u64;
                }
            }
            // Average so cell size differences do not bias the comparison.
            *cell = sum / ((y1 - y0) * (x1 - x0)) as u64;
        }
    }
    let mut h = 0u64;
    for (y, row) in cells.iter().enumerate() {
        for x in 0..8 {
            if row[x] > row[x + 1] {
                h |= 1 << (y * 8 + x);
            }
        }
    }
    Ok(h)
}

#[derive(PartialEq)]
struct Node {
    cost: f64,
    id: String,
}
impl Eq for Node {}
impl Ord for Node {
    fn cmp(&self, o: &Self) -> Ordering {
        // Min-heap on cost; ties broken by id for determinism.
        o.cost
            .partial_cmp(&self.cost)
            .unwrap_or(Ordering::Equal)
            .then_with(|| o.id.cmp(&self.id))
    }
}
impl PartialOrd for Node {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

impl Atlas {
    /// Opens or creates an atlas file (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Atlas {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
            radius: DEFAULT_RADIUS,
        })
    }

    /// An in-memory atlas.
    pub fn memory() -> Result<Self, EmbError> {
        Ok(Atlas {
            con: open_memory(KIND, SCHEMA)?,
            radius: DEFAULT_RADIUS,
        })
    }

    fn upsert(
        &self,
        id: &str,
        app: &str,
        source: &str,
        dh: Option<u64>,
        nodes: usize,
    ) -> Result<StateInfo, EmbError> {
        let now = now_ms();
        let n = self
            .con
            .execute(
                "INSERT INTO states(id, app, source, dhash, nodes, seen, first_ms, last_ms) VALUES(?1,?2,?3,?4,?5,1,?6,?6)
                 ON CONFLICT(id) DO UPDATE SET seen=seen+1, last_ms=excluded.last_ms",
                params![id, app, source, dh.map(|v| v as i64), nodes as i64, now],
            )
            .map_err(sq)?;
        let _ = n;
        let (seen, label): (i64, Option<String>) = self
            .con
            .query_row("SELECT seen, label FROM states WHERE id=?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .map_err(sq)?;
        Ok(StateInfo {
            id: id.to_string(),
            app: app.to_string(),
            source: source.to_string(),
            label,
            seen,
            new: seen == 1,
        })
    }

    /// Records that the agent sees the screen described by `tree` in `app`. Returns the state.
    pub fn observe_tree(&self, app: &str, tree: &UiNode) -> Result<StateInfo, EmbError> {
        check_app(app)?;
        let (canon, nodes) = canonical_tree(tree)?;
        // Domain-separated id: app + canonical structure.
        let id =
            sha256_hex(format!("NEXUS-ATLAS-TREE-V1\0{app}\0{canon}").as_bytes())[..32].to_string();
        self.upsert(&id, app, "tree", None, nodes)
    }

    /// Records that the agent sees a frame (grayscale) in `app`; near-identical frames map to one state.
    pub fn observe_pixels(
        &self,
        app: &str,
        gray: &[u8],
        width: usize,
        height: usize,
    ) -> Result<StateInfo, EmbError> {
        check_app(app)?;
        let h = dhash(gray, width, height)?;
        // Find the nearest known picture state of this app within the radius.
        let mut best: Option<(u32, String)> = None;
        {
            let mut st = self
                .con
                .prepare("SELECT id, dhash FROM states WHERE app=?1 AND source='pixels'")
                .map_err(sq)?;
            let rows = st
                .query_map([app], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .map_err(sq)?;
            for row in rows {
                let (id, d) = row.map_err(sq)?;
                let dist = ((d as u64) ^ h).count_ones();
                if dist <= self.radius
                    && best
                        .as_ref()
                        .is_none_or(|(b, bid)| dist < *b || (dist == *b && id < *bid))
                {
                    best = Some((dist, id));
                }
            }
        }
        let id = match best {
            Some((_, id)) => id,
            None => sha256_hex(format!("NEXUS-ATLAS-PIX-V1\0{app}\0{h:016x}").as_bytes())[..32]
                .to_string(),
        };
        self.upsert(&id, app, "pixels", Some(h), 0)
    }

    fn state_app(&self, id: &str) -> Result<Option<String>, EmbError> {
        self.con
            .query_row("SELECT app FROM states WHERE id=?1", [id], |r| r.get(0))
            .optional()
            .map_err(sq)
    }

    /// Records the outcome of doing `action` in state `from`: it led to `to` (`ok=true`), or it did not
    /// lead where expected (`ok=false`, counted against the edge `from -action-> to`).
    ///
    /// Errors: `unknown_state` when either state is not in the atlas; `cross_app` when they belong to
    /// different apps; `bad_action`.
    pub fn record(&self, from: &str, action: &Action, to: &str, ok: bool) -> Result<(), EmbError> {
        let key = action.key()?;
        let a = self.state_app(from)?.ok_or(EmbError("unknown_state"))?;
        let b = self.state_app(to)?.ok_or(EmbError("unknown_state"))?;
        if a != b && action.kind != "open" {
            return Err(EmbError("cross_app"));
        }
        let (okv, failv) = if ok { (1, 0) } else { (0, 1) };
        self.con
            .execute(
                "INSERT INTO edges(from_id, action, to_id, ok, fail, last_ms) VALUES(?1,?2,?3,?4,?5,?6)
                 ON CONFLICT(from_id, action, to_id) DO UPDATE SET ok=ok+excluded.ok, fail=fail+excluded.fail, last_ms=excluded.last_ms",
                params![from, key, to, okv, failv, now_ms()],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Names a state, e.g. "export dialog". Labels are unique per app.
    ///
    /// Errors: `bad_label`, `unknown_state`, `label_taken`.
    pub fn label(&self, id: &str, label: &str) -> Result<(), EmbError> {
        if !printable(label, 128) {
            return Err(EmbError("bad_label"));
        }
        let app = self.state_app(id)?.ok_or(EmbError("unknown_state"))?;
        let other: Option<String> = self
            .con
            .query_row(
                "SELECT id FROM states WHERE app=?1 AND label=?2",
                params![app, label],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?;
        if other.as_deref().is_some_and(|o| o != id) {
            return Err(EmbError("label_taken"));
        }
        self.con
            .execute("UPDATE states SET label=?2 WHERE id=?1", params![id, label])
            .map_err(sq)?;
        Ok(())
    }

    /// Finds the state labelled `label` in `app`.
    pub fn find_label(&self, app: &str, label: &str) -> Result<Option<String>, EmbError> {
        self.con
            .query_row(
                "SELECT id FROM states WHERE app=?1 AND label=?2",
                params![app, label],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)
    }

    /// Actions known from state `id`, with their reliability, most reliable first.
    pub fn affordances(&self, id: &str) -> Result<Vec<Step>, EmbError> {
        let mut st = self
            .con
            .prepare("SELECT action, to_id, ok, fail FROM edges WHERE from_id=?1")
            .map_err(sq)?;
        let rows = st
            .query_map([id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            })
            .map_err(sq)?;
        let mut v = Vec::new();
        for row in rows {
            let (a, to, ok, fail) = row.map_err(sq)?;
            v.push(Step {
                from: id.to_string(),
                action: Action::from_key(&a),
                to,
                reliability: (ok as f64 + 1.0) / ((ok + fail) as f64 + 2.0),
            });
        }
        v.sort_by(|x, y| {
            y.reliability
                .partial_cmp(&x.reliability)
                .unwrap_or(Ordering::Equal)
        });
        Ok(v)
    }

    /// Plans the most reliable route from `from` to `goal` (Dijkstra on -ln(reliability)), ignoring
    /// edges below `min_reliability`. `None` when no route is known. An empty route means already there.
    pub fn plan(
        &self,
        from: &str,
        goal: &str,
        min_reliability: f64,
    ) -> Result<Option<Route>, EmbError> {
        if self.state_app(from)?.is_none() || self.state_app(goal)?.is_none() {
            return Err(EmbError("unknown_state"));
        }
        let mut dist: HashMap<String, f64> = HashMap::new();
        let mut prev: HashMap<String, Step> = HashMap::new();
        let mut heap = BinaryHeap::new();
        dist.insert(from.to_string(), 0.0);
        heap.push(Node {
            cost: 0.0,
            id: from.to_string(),
        });
        // Bound the search (CWE-400): an atlas can be large, a route is short.
        let mut pops = 0usize;
        while let Some(Node { cost, id }) = heap.pop() {
            pops += 1;
            if pops > 200_000 {
                break;
            }
            if id == goal {
                break;
            }
            if cost > *dist.get(&id).unwrap_or(&f64::INFINITY) {
                continue;
            }
            for s in self.affordances(&id)? {
                if s.reliability < min_reliability || s.to == id {
                    continue;
                }
                let c = cost - s.reliability.ln();
                if c < *dist.get(&s.to).unwrap_or(&f64::INFINITY) {
                    dist.insert(s.to.clone(), c);
                    heap.push(Node {
                        cost: c,
                        id: s.to.clone(),
                    });
                    prev.insert(s.to.clone(), s);
                }
            }
        }
        if !dist.contains_key(goal) {
            return Ok(None);
        }
        let mut steps = Vec::new();
        let mut cur = goal.to_string();
        while cur != from {
            let s = prev.get(&cur).ok_or(EmbError("store"))?.clone();
            cur = s.from.clone();
            steps.push(s);
            if steps.len() > 10_000 {
                return Err(EmbError("store"));
            }
        }
        steps.reverse();
        let probability = steps.iter().map(|s| s.reliability).product();
        Ok(Some(Route { steps, probability }))
    }

    /// Success and failure counts of one edge, `(0, 0)` when unknown (used by EMB-5 skills).
    pub fn edge_counts(
        &self,
        from: &str,
        action: &Action,
        to: &str,
    ) -> Result<(i64, i64), EmbError> {
        let key = action.key()?;
        Ok(self
            .con
            .query_row(
                "SELECT ok, fail FROM edges WHERE from_id=?1 AND action=?2 AND to_id=?3",
                params![from, key, to],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sq)?
            .unwrap_or((0, 0)))
    }

    /// The app of a state, `None` when unknown.
    pub fn app_of(&self, id: &str) -> Result<Option<String>, EmbError> {
        self.state_app(id)
    }

    /// Labelled states of an app as `(id, label)`, sorted by label.
    pub fn labels(&self, app: &str) -> Result<Vec<(String, String)>, EmbError> {
        let mut st = self
            .con
            .prepare(
                "SELECT id, label FROM states WHERE app=?1 AND label IS NOT NULL ORDER BY label",
            )
            .map_err(sq)?;
        let v = st
            .query_map([app], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// Counts for a status display.
    pub fn stats(&self) -> Result<AtlasStats, EmbError> {
        self.con
            .query_row(
                "SELECT (SELECT COUNT(DISTINCT app) FROM states), (SELECT COUNT(*) FROM states),
                        (SELECT COUNT(*) FROM edges), (SELECT COUNT(*) FROM states WHERE label IS NOT NULL)",
                [],
                |r| Ok(AtlasStats { apps: r.get(0)?, states: r.get(1)?, edges: r.get(2)?, labelled: r.get(3)? }),
            )
            .map_err(sq)
    }
}
