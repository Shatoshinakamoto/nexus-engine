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
//!   (dHash). A frame within `hamming_radius` bits of a known state of the same app *is* that state. Status: this
//!   second way ([`Atlas::observe_pixels`]) is a library function; the commands and MCP tools take trees only.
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
//! - A step that sends, pays, publishes, deletes or touches credentials (ENW-12, [`crate::irreversible`]) and that only a
//!   peer has shown is not imported, planned or listed, and own ones are not shared (OWASP LLM06, CWE-345).
//! - Allow-listed action kinds (CWE-20). Every SQL value bound (CWE-89).
//!
//! Dependencies: rusqlite, serde, sha2/hex (via crate::store).

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::irreversible::key_irreversible;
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

/// Edges whose counts came from a peer pack (EMB-14/15). They are never re-shared, and the first local try of
/// one replaces the peer's counts with this machine's own outcome.
const PEER_SCHEMA: &str =
    "CREATE TABLE IF NOT EXISTS peer_edges(from_id TEXT NOT NULL, action TEXT NOT NULL,
  to_id TEXT NOT NULL, PRIMARY KEY(from_id, action, to_id));";

/// Screens whose name came from a peer pack. Such a name is another person's word and is never shared under this machine's
/// key (CWE-359). In a file of an older version that holds traces of an import, nobody can say who gave a name, so every
/// name there counts as a peer's until the person gives it again; nothing is deleted. One transaction, so a program that is
/// stopped here leaves either the old file or the marked one.
const PEER_LABELS_SCHEMA: &str = "BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS peer_labels(id TEXT PRIMARY KEY);
INSERT OR IGNORE INTO peer_labels(id) SELECT id FROM states WHERE label IS NOT NULL
  AND (EXISTS(SELECT 1 FROM peer_edges) OR EXISTS(SELECT 1 FROM states WHERE seen=0));
COMMIT;";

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
#[serde(deny_unknown_fields)]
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

/// Text that was typed on a screen and opened another one, from which steps led back ([`Atlas::local_typing_detours`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TypingDetour {
    /// The `type` step.
    pub action: Action,
    /// The screen that it opened.
    pub to: String,
    /// One step led back from there; otherwise the way back has more steps.
    pub straight_back: bool,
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

pub(crate) fn check_app(app: &str) -> Result<(), EmbError> {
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

/// One state in a peer pack's atlas segment (EMB-14). Ids and hashes only; never screen text.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PackState {
    pub id: String,
    pub app: String,
    /// `tree` or `pixels`.
    pub source: String,
    pub dhash: Option<i64>,
    pub nodes: i64,
    /// Present only when the publisher chose to share labels.
    pub label: Option<String>,
}

/// One edge in a peer pack's atlas segment.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PackEdge {
    pub from: String,
    pub action: String,
    pub to: String,
    pub ok: i64,
    pub fail: i64,
}

/// The atlas part of a pack.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct AtlasSegment {
    pub states: Vec<PackState>,
    pub edges: Vec<PackEdge>,
}

/// What a peer import changed.
#[derive(Debug, Clone, Serialize, PartialEq, Default)]
pub struct AtlasImport {
    pub states_added: usize,
    pub edges_added: usize,
    /// Edges this machine already knew: local evidence wins, the peer's counts are ignored.
    pub edges_kept_local: usize,
    /// Edges that name a step which sends, pays, publishes, deletes or touches credentials (ENW-12): not taken over.
    pub edges_refused: usize,
    pub labels_added: usize,
}

/// Most states and edges one pack may carry (CWE-400).
pub const MAX_PACK_STATES: usize = 100_000;
/// See [`MAX_PACK_STATES`].
pub const MAX_PACK_EDGES: usize = 500_000;

fn is_state_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Atlas {
    /// Opens or creates an atlas file (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Self::with_peer_table(Atlas {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
            radius: DEFAULT_RADIUS,
        })
    }

    /// Adds the EMB-15 tables `peer_edges` and `peer_labels` (what came from a peer pack) to new and older files alike.
    fn with_peer_table(a: Atlas) -> Result<Self, EmbError> {
        a.con.execute_batch(PEER_SCHEMA).map_err(sq)?;
        let marked = a
            .con
            .prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name='peer_labels'")
            .and_then(|mut st| st.exists([]))
            .map_err(sq)?;
        if !marked {
            a.con.execute_batch(PEER_LABELS_SCHEMA).map_err(sq)?;
        }
        Ok(a)
    }

    /// An in-memory atlas.
    pub fn memory() -> Result<Self, EmbError> {
        Self::with_peer_table(Atlas {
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
        // Local evidence wins: the first local try of a peer edge drops the peer's counts.
        let was_peer = self
            .con
            .execute(
                "DELETE FROM peer_edges WHERE from_id=?1 AND action=?2 AND to_id=?3",
                params![from, key, to],
            )
            .map_err(sq)?;
        if was_peer == 1 {
            self.con
                .execute(
                    "UPDATE edges SET ok=0, fail=0 WHERE from_id=?1 AND action=?2 AND to_id=?3",
                    params![from, key, to],
                )
                .map_err(sq)?;
        }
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
        // Given here, so it is this person's own name. Last on purpose: stopped before it, the name is not shared.
        self.con
            .execute("DELETE FROM peer_labels WHERE id=?1", [id])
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
    ///
    /// # Security
    /// A step that sends, pays, publishes, deletes or touches credentials is listed only when this machine has tried it
    /// itself: a peer's word is not enough for it (ENW-12, OWASP LLM06, CWE-345). [`Atlas::plan`] walks this list, so no
    /// route passes such a step either. This also covers files in which an older version stored one; nothing is deleted.
    pub fn affordances(&self, id: &str) -> Result<Vec<Step>, EmbError> {
        let mut st = self
            .con
            .prepare(
                "SELECT e.action, e.to_id, e.ok, e.fail,
                        EXISTS(SELECT 1 FROM peer_edges p
                               WHERE p.from_id=e.from_id AND p.action=e.action AND p.to_id=e.to_id)
                 FROM edges e WHERE e.from_id=?1",
            )
            .map_err(sq)?;
        let rows = st
            .query_map([id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, bool>(4)?,
                ))
            })
            .map_err(sq)?;
        let mut v = Vec::new();
        for row in rows {
            let (a, to, ok, fail, peer) = row.map_err(sq)?;
            // SECURITY: see above. The words are read only for a peer's edge, so own maps cost nothing more.
            if peer && key_irreversible(&a) {
                continue;
            }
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

    /// Success and failure counts observed locally on this machine, `(0, 0)` for peer-imported edges (NXDB-101).
    pub fn local_edge_counts(
        &self,
        from: &str,
        action: &Action,
        to: &str,
    ) -> Result<(i64, i64), EmbError> {
        let key = action.key()?;
        Ok(self
            .con
            .query_row(
                "SELECT e.ok, e.fail FROM edges e
                 WHERE e.from_id=?1 AND e.action=?2 AND e.to_id=?3
                   AND NOT EXISTS(SELECT 1 FROM peer_edges p
                                  WHERE p.from_id=e.from_id AND p.action=e.action AND p.to_id=e.to_id)",
                params![from, key, to],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(sq)?
            .unwrap_or((0, 0)))
    }

    /// True when the atlas knows the step `from` --action--> `to` only from a peer and the step cannot be taken back
    /// (ENW-12, [`crate::irreversible`]). False for a step it does not know.
    ///
    /// Errors: `bad_action`, `store`.
    pub fn step_blocked(&self, from: &str, action: &Action, to: &str) -> Result<bool, EmbError> {
        let key = action.key()?;
        if !key_irreversible(&key) {
            return Ok(false);
        }
        self.con
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM peer_edges WHERE from_id=?1 AND action=?2 AND to_id=?3)",
                params![from, key, to],
                |r| r.get(0),
            )
            .map_err(sq)
    }

    /// Steps that THIS machine has carried out on screen `from` with success and that left the screen as it was (text
    /// typed into a field, a box that was ticked), each with its success and failure counts, in the order in which they
    /// were first recorded; a step that a pack brought first keeps the place it got there. A route never holds such a
    /// step ([`Atlas::plan`] looks for the shortest way between two screens), so whoever makes a skill of a route must
    /// ask for them. Empty for an unknown screen.
    ///
    /// Security: what only a peer has shown is not listed (EMB-15, CWE-345).
    pub fn local_loops(&self, from: &str) -> Result<Vec<(Action, i64, i64)>, EmbError> {
        let mut st = self
            .con
            .prepare(
                "SELECT e.action, e.ok, e.fail FROM edges e
                 WHERE e.from_id=?1 AND e.to_id=?1 AND e.ok>0
                   AND NOT EXISTS(SELECT 1 FROM peer_edges p
                                  WHERE p.from_id=e.from_id AND p.action=e.action AND p.to_id=e.to_id)
                 ORDER BY e.rowid",
            )
            .map_err(sq)?;
        let rows = st
            .query_map([from], |r| {
                Ok((
                    Action::from_key(&r.get::<_, String>(0)?),
                    r.get(1)?,
                    r.get(2)?,
                ))
            })
            .map_err(sq)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sq)
    }

    /// Texts that THIS machine typed on screen `from` with success and that opened another screen, from which steps of
    /// this machine led back (a list of suggestions under a field), each action once, in the order of
    /// [`Atlas::local_loops`]. A route passes over them in the same way, because it reaches its goal without them. Text
    /// that nothing led back from is not listed: it is another way, not a part of one that goes on from `from`.
    ///
    /// Security: what only a peer has shown is not listed, neither the text nor the way back (EMB-15, CWE-345).
    pub fn local_typing_detours(&self, from: &str) -> Result<Vec<TypingDetour>, EmbError> {
        let mut st = self
            .con
            .prepare(
                "SELECT e.action, e.to_id,
                        EXISTS(SELECT 1 FROM edges b WHERE b.from_id=e.to_id AND b.to_id=?1 AND b.ok>0
                               AND NOT EXISTS(SELECT 1 FROM peer_edges q
                                              WHERE q.from_id=b.from_id AND q.action=b.action AND q.to_id=b.to_id))
                 FROM edges e
                 WHERE e.from_id=?1 AND e.to_id<>?1 AND e.ok>0 AND e.action LIKE 'type|%'
                   AND NOT EXISTS(SELECT 1 FROM peer_edges p
                                  WHERE p.from_id=e.from_id AND p.action=e.action AND p.to_id=e.to_id)
                 ORDER BY e.rowid",
            )
            .map_err(sq)?;
        let rows = st
            .query_map([from], |r| {
                Ok(TypingDetour {
                    action: Action::from_key(&r.get::<_, String>(0)?),
                    to: r.get(1)?,
                    straight_back: r.get(2)?,
                })
            })
            .map_err(sq)?;
        let mut found: Vec<TypingDetour> = Vec::new();
        // The screens that have a way back of any length: looked up once, and only when a text needs it.
        let mut with_way_back: Option<HashSet<String>> = None;
        for row in rows {
            let one = row.map_err(sq)?;
            if !one.straight_back {
                if with_way_back.is_none() {
                    with_way_back = Some(self.local_ways_to(from)?);
                }
                if !with_way_back.as_ref().is_some_and(|w| w.contains(&one.to)) {
                    continue;
                }
            }
            // The same field can open several screens: the one with the short way back says the most.
            match found.iter_mut().find(|d| d.action == one.action) {
                None => found.push(one),
                Some(d) if one.straight_back && !d.straight_back => *d = one,
                Some(_) => {}
            }
        }
        Ok(found)
    }

    /// The screens from which steps of this machine that worked lead to screen `goal`, over any number of steps. Every
    /// edge is read once and every screen is entered once, so a circle ends.
    ///
    /// Security: a peer's claim is no way back (EMB-15, CWE-345).
    fn local_ways_to(&self, goal: &str) -> Result<HashSet<String>, EmbError> {
        let mut st = self
            .con
            .prepare(
                "SELECT DISTINCT e.to_id, e.from_id FROM edges e WHERE e.ok>0
                   AND NOT EXISTS(SELECT 1 FROM peer_edges p
                                  WHERE p.from_id=e.from_id AND p.action=e.action AND p.to_id=e.to_id)",
            )
            .map_err(sq)?;
        let rows = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
            .map_err(sq)?;
        let mut into: HashMap<String, Vec<String>> = HashMap::new();
        for row in rows {
            let (to, from) = row.map_err(sq)?;
            into.entry(to).or_default().push(from);
        }
        let (mut seen, mut next) = (HashSet::new(), vec![goal.to_string()]);
        while let Some(at) = next.pop() {
            for from in into.remove(&at).unwrap_or_default() {
                if seen.insert(from.clone()) {
                    next.push(from);
                }
            }
        }
        Ok(seen)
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

    /// Exports the states and edges of `apps` that THIS machine observed for a peer pack (EMB-14). States that
    /// arrived from a peer and were never seen here, and edges whose counts came from a peer, are left out, so a
    /// node never re-publishes a peer's knowledge under its own key. This machine's own steps that send, pay, publish,
    /// delete or touch credentials are left out too (ENW-12): an importer refuses them, but one of another version or
    /// program may not (OWASP LLM06). A step into a screen of an app that is not in `apps` is left out as well: a pack
    /// holds both ends of every step, or every import refuses it as a whole.
    ///
    /// Security: ids, picture hashes, node counts and action selectors only (screen text is never stored, CWE-359).
    /// Labels are the person's own words, so they go only when `include_labels` is set, and never one that came from a
    /// peer or whose origin an older file does not say ([`Atlas::labels_not_own`]). Typed text is never in
    /// the atlas (a `type` action names only the field), so none can leave (CWE-200).
    ///
    /// Errors: `bad_app`, `too_large`, `store`.
    pub fn export_peer(
        &self,
        apps: &[String],
        include_labels: bool,
    ) -> Result<AtlasSegment, EmbError> {
        let mut seg = AtlasSegment::default();
        for app in apps {
            check_app(app)?;
            let mut st = self
                .con
                .prepare(
                    // SECURITY: another person's word is left out here, whatever the caller asks for (CWE-359).
                    "SELECT id, source, dhash, nodes,
                            CASE WHEN id IN (SELECT id FROM peer_labels) THEN NULL ELSE label END
                     FROM states WHERE app=?1 AND seen>0 ORDER BY id",
                )
                .map_err(sq)?;
            let rows = st
                .query_map([app], |r| {
                    Ok(PackState {
                        id: r.get(0)?,
                        app: app.clone(),
                        source: r.get(1)?,
                        dhash: r.get(2)?,
                        nodes: r.get(3)?,
                        label: r.get(4)?,
                    })
                })
                .map_err(sq)?;
            for row in rows {
                let mut ps = row.map_err(sq)?;
                if !include_labels {
                    ps.label = None;
                }
                seg.states.push(ps);
            }
            let mut st = self
                .con
                .prepare(
                    "SELECT e.from_id, e.action, e.to_id, e.ok, e.fail FROM edges e JOIN states s ON s.id=e.from_id
                     JOIN states t ON t.id=e.to_id
                     WHERE s.app=?1 AND s.seen>0 AND t.seen>0
                       AND NOT EXISTS(SELECT 1 FROM peer_edges p
                                      WHERE p.from_id=e.from_id AND p.action=e.action AND p.to_id=e.to_id)
                     ORDER BY e.from_id, e.action, e.to_id",
                )
                .map_err(sq)?;
            let rows = st
                .query_map([app], |r| {
                    Ok(PackEdge {
                        from: r.get(0)?,
                        action: r.get(1)?,
                        to: r.get(2)?,
                        ok: r.get(3)?,
                        fail: r.get(4)?,
                    })
                })
                .map_err(sq)?;
            for row in rows {
                let e: PackEdge = row.map_err(sq)?;
                // SECURITY: a step that cannot be taken back is not handed to other machines (OWASP LLM06).
                if !key_irreversible(&e.action) {
                    seg.edges.push(e);
                }
            }
        }
        let packed: HashSet<&str> = seg.states.iter().map(|s| s.id.as_str()).collect();
        seg.edges.retain(|e| packed.contains(e.to.as_str()));
        if seg.states.len() > MAX_PACK_STATES || seg.edges.len() > MAX_PACK_EDGES {
            return Err(EmbError("too_large"));
        }
        Ok(seg)
    }

    /// How many names of screens [`Atlas::export_peer`] leaves out for `apps` although labels are shared, because they came
    /// from other machines or the file does not say who gave them. Naming a screen again makes the name this person's own.
    ///
    /// Errors: `store`.
    pub fn labels_not_own(&self, apps: &[String]) -> Result<usize, EmbError> {
        let mut st = self
            .con
            .prepare(
                "SELECT COUNT(*) FROM states WHERE app=?1 AND seen>0 AND label IS NOT NULL
                   AND id IN (SELECT id FROM peer_labels)",
            )
            .map_err(sq)?;
        let apps: HashSet<&String> = apps.iter().collect();
        let mut n = 0i64;
        for app in apps {
            n += st.query_row([app], |r| r.get::<_, i64>(0)).map_err(sq)?;
        }
        Ok(usize::try_from(n).unwrap_or(0))
    }

    /// Merges a verified peer atlas segment (EMB-14/15). Everything is checked before anything is written, and
    /// the write is one transaction.
    ///
    /// Trust rules: a peer's edge counts are capped at `peer_cap` each, so peer evidence alone can never look as
    /// reliable as this machine's own experience; an edge this machine already knows keeps its local counts; a
    /// label is added only where the state has none and the name is free in that app. An edge that sends, pays,
    /// publishes, deletes or touches credentials is not taken over (ENW-12, OWASP LLM06) and is counted in
    /// [`AtlasImport::edges_refused`]; the rest of the map stays useful.
    ///
    /// Errors: `bad_pack` (any malformed row, a state outside `apps`, an edge to an unknown state or across apps),
    /// `too_large`, `store`.
    pub fn import_peer(
        &self,
        seg: &AtlasSegment,
        apps: &[String],
        peer_cap: i64,
    ) -> Result<AtlasImport, EmbError> {
        const BAD: EmbError = EmbError("bad_pack");
        if seg.states.len() > MAX_PACK_STATES || seg.edges.len() > MAX_PACK_EDGES {
            return Err(EmbError("too_large"));
        }
        let mut app_of: HashMap<&str, &str> = HashMap::new();
        for s in &seg.states {
            // SECURITY: every field allow-listed before use (CWE-20).
            check_app(&s.app).map_err(|_| BAD)?;
            let src_ok = match s.source.as_str() {
                "tree" => s.dhash.is_none(),
                "pixels" => s.dhash.is_some(),
                _ => false,
            };
            if !is_state_id(&s.id)
                || !apps.contains(&s.app)
                || !src_ok
                || !(0..=20_000).contains(&s.nodes)
                || s.label.as_deref().is_some_and(|l| !printable(l, 128))
                || app_of.insert(&s.id, &s.app).is_some()
            {
                return Err(BAD);
            }
        }
        for e in &seg.edges {
            let a = Action::from_key(&e.action);
            if a.key().ok().as_deref() != Some(e.action.as_str()) || e.ok < 0 || e.fail < 0 {
                return Err(BAD);
            }
            let (Some(fa), Some(ta)) = (app_of.get(e.from.as_str()), app_of.get(e.to.as_str()))
            else {
                return Err(BAD);
            };
            if fa != ta && a.kind != "open" {
                return Err(BAD);
            }
        }
        let cap = peer_cap.max(0);
        let now = now_ms();
        let mut out = AtlasImport::default();
        let tx = self.con.unchecked_transaction().map_err(sq)?;
        for s in &seg.states {
            // A state another app already owns locally (same id) is a collision: refuse the whole pack.
            if let Some(local_app) = tx
                .query_row("SELECT app FROM states WHERE id=?1", [&s.id], |r| {
                    r.get::<_, String>(0)
                })
                .optional()
                .map_err(sq)?
            {
                if local_app != s.app {
                    return Err(BAD);
                }
                continue;
            }
            tx.execute(
                "INSERT INTO states(id, app, source, dhash, nodes, seen, first_ms, last_ms) VALUES(?1,?2,?3,?4,?5,0,?6,?6)",
                params![s.id, s.app, s.source, s.dhash, s.nodes, now],
            )
            .map_err(sq)?;
            out.states_added += 1;
        }
        for s in &seg.states {
            if let Some(l) = &s.label {
                let n = tx
                    .execute(
                        "UPDATE states SET label=?2 WHERE id=?1 AND label IS NULL
                         AND NOT EXISTS(SELECT 1 FROM states WHERE app=?3 AND label=?2)",
                        params![s.id, l, s.app],
                    )
                    .map_err(sq)?;
                if n == 1 {
                    // SECURITY: never shared again under this machine's key (CWE-359).
                    tx.execute("INSERT OR IGNORE INTO peer_labels(id) VALUES(?1)", [&s.id])
                        .map_err(sq)?;
                }
                out.labels_added += n;
            }
        }
        for e in &seg.edges {
            // SECURITY: a peer's word is never enough for a step that cannot be taken back (OWASP LLM06, CWE-345).
            if key_irreversible(&e.action) {
                out.edges_refused += 1;
                continue;
            }
            let n = tx
                .execute(
                    "INSERT OR IGNORE INTO edges(from_id, action, to_id, ok, fail, last_ms) VALUES(?1,?2,?3,?4,?5,?6)",
                    params![e.from, e.action, e.to, e.ok.min(cap), e.fail.min(cap), now],
                )
                .map_err(sq)?;
            if n == 1 {
                tx.execute(
                    "INSERT OR IGNORE INTO peer_edges(from_id, action, to_id) VALUES(?1,?2,?3)",
                    params![e.from, e.action, e.to],
                )
                .map_err(sq)?;
                out.edges_added += 1;
            } else {
                out.edges_kept_local += 1;
            }
        }
        tx.commit().map_err(sq)?;
        Ok(out)
    }
}
