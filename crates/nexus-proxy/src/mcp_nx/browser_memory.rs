// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/browser_memory.rs
// Purpose: NTI-77 route memory for the NTI-10 browser agent, kept in the EMB-1 screen atlas
//          (nexus-embodb `Atlas`). Each page the agent sees becomes an atlas *state* (keyed by the exact URL
//          plus a hash of the page's interactive layout), each action that worked becomes an *edge*, and a
//          finished task remembers the page where the model gave its answer. On a later run of the same task,
//          the agent walks the most reliable known route to that page WITHOUT asking the model, checking after
//          every step that it landed where the atlas said; the model is asked again at the answer page, when
//          the route is unknown, after any surprise, and for every typed text.
// Inputs:  page states read by the agent (untrusted page content), the agent's own actions, the task text.
// Outputs: replayable actions for the agent; an atlas file and a task file in a folder the person chose.
// Security controls:
//   - Privacy (CWE-200, CWE-359, NIST SC-28): nothing readable from the page is stored. Element names go
//     through the atlas's `name_token` (16 hex of SHA-256, digits masked); URLs and links are stored only as
//     SHA-256 prefixes; password fields keep their role only; typed text is never stored (a `type` edge is
//     never replayed); the task text is stored only as a SHA-256 key. No screenshots or pixels are kept: the
//     plan row asked for a JPEG per step, the atlas's stricter rule (no pixels) wins and the tree hash is
//     enough to recognise a page.
//   - No new agency (OWASP LLM06, NIST AC-6): a replayed action goes through the same `Run::act` path as a
//     model action: the same element re-check (TOCTOU), risk classes, person approvals (never remembered),
//     write gate and egress allow-list. Memory can only save model calls, never skip a check.
//   - Poisoning (OWASP LLM04/LLM08): only actions that worked are learnt; a route that leads somewhere else
//     lowers that edge's reliability and stops replay for the rest of the run; the atlas never plans through
//     edges below its reliability floor; `forget` drops a task's goal.
//   - Files (CWE-732, CWE-59, CWE-22): the folder is created 0700 and must not be a symlink; the atlas file is
//     0600 (nexus-embodb `open_db`); the task file is written 0600 via a temporary file and rename, read with
//     a 1 MiB cap, and every entry is validated (hex keys only).
//   - Bounded (CWE-400): at most MAX_TASKS remembered tasks (oldest dropped), MAX_REPLAYS replayed steps per
//     run, atlas caps on tree size.
// Dependencies: nexus-embodb (workspace path crate, already built for nexus-runtime; no new third-party
//          code), serde_json, sha256 helper of mcp_nx (FIPS 180-4).
// =============================================================================

use super::browser_agent::{
    click_risk, normalize_url, origin_of, same_site_target, Action, Element, PageState,
};
use super::{sha256_hex, McpNxError, Result};
use nexus_embodb::atlas::{self, Atlas, UiNode};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Most remembered tasks (goal pages); the oldest is dropped first.
pub const MAX_TASKS: usize = 1024;
/// Most replayed steps in one run.
pub const MAX_REPLAYS: usize = 24;
/// Largest task file read.
const MAX_TASK_FILE: u64 = 1 << 20;
/// `kind` of the task file.
const TASK_FILE_KIND: &str = "nexus-browse-routes-v1";
/// File names inside the memory folder.
const ATLAS_FILE: &str = "browse-atlas.sqlite";
const TASK_FILE: &str = "browse-routes.json";

/// A step the agent can replay without the model.
#[derive(Debug, Clone, PartialEq)]
pub struct ReplayStep {
    /// The action, with element numbers of the CURRENT page.
    pub action: Action,
    /// The atlas action (kind and hashed target) the step came from.
    pub key: atlas::Action,
    /// State the step starts from.
    pub from: String,
    /// State the atlas expects after it.
    pub to: String,
}

/// Most pages remembered for a question that was answered from several pages (`NTI-133`).
pub const MAX_TOUR: usize = 6;

/// Route memory: the screen atlas plus the goal page of each finished task.
pub struct RouteMemory {
    atlas: Atlas,
    /// (task key, hashed addresses in the order they were opened), oldest first: questions whose run did not finish
    /// but was answered from the pages it had opened (`NTI-133`).
    tours: Vec<(String, Vec<String>)>,
    /// (task key, goal state id), oldest first.
    tasks: Vec<(String, String)>,
    /// Where the task list is saved (`None`: in memory only).
    task_path: Option<PathBuf>,
}

impl std::fmt::Debug for RouteMemory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RouteMemory")
            .field("tasks", &self.tasks.len())
            .field("saved", &self.task_path.is_some())
            .finish()
    }
}

fn io(e: impl std::fmt::Display) -> McpNxError {
    McpNxError::Io(format!("route memory: {e}"))
}

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The atlas app id of a page: `web-` plus 24 hex of SHA-256 of its lower-case host (and port), so the atlas
/// stores no readable host name. `None` for anything that is not a plain `http(s)` URL with an allow-listed host,
/// so such pages are simply not remembered.
pub fn app_of(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let host = rest.split(['/', '?', '#']).next()?.to_ascii_lowercase();
    // SECURITY: user info ("user@host") and odd characters are refused (CWE-20); the host is stored only as a hash
    // (CWE-359).
    let ok = !host.is_empty()
        && host.len() <= 260
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-:".contains(c));
    ok.then(|| {
        format!(
            "web-{}",
            &sha256_hex(format!("NEXUS-BROWSE-HOST-V1\0{host}").as_bytes())[..24]
        )
    })
}

/// URL without its fragment (the part after `#` never reaches the server).
fn page_url(url: &str) -> &str {
    url.split('#').next().unwrap_or(url)
}

/// The role an element gets in the atlas tree: its tag (and input type), and for a link a hash of its target,
/// so two "Details" links to different pages are different elements.
fn role_of(e: &Element) -> String {
    if e.password {
        // SECURITY: the atlas keeps only the role of a secret field, never its name (CWE-359).
        return "password".into();
    }
    let mut r: String = e
        .tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(16)
        .collect();
    let kind: String = e
        .kind
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(16)
        .collect();
    if !kind.is_empty() {
        r.push('-');
        r.push_str(&kind);
    }
    if !e.href.is_empty() {
        r.push('-');
        r.push_str(&sha256_hex(page_url(&e.href).as_bytes())[..12]);
    }
    if r.is_empty() {
        r.push('x');
    }
    r
}

/// The hashed target of an element: role plus the name token of its caption.
fn element_token(e: &Element) -> String {
    let name = if e.password {
        String::new()
    } else {
        e.caption()
    };
    format!("{}:{}", role_of(e), atlas::name_token(&name))
}

/// The atlas tree of a page: the exact URL (hashed) and every indexed element (role + hashed caption).
pub fn tree_of(state: &PageState) -> UiNode {
    let mut children = Vec::with_capacity(state.elements.len() + 1);
    // SECURITY: the URL is reduced to a SHA-256 prefix inside the role; the atlas stores no readable URL.
    children.push(UiNode {
        role: format!("url-{}", &sha256_hex(page_url(&state.url).as_bytes())[..16]),
        name: None,
        children: Vec::new(),
    });
    for e in &state.elements {
        children.push(UiNode {
            role: role_of(e),
            name: (!e.password).then(|| e.caption()),
            children: Vec::new(),
        });
    }
    UiNode {
        role: "page".into(),
        name: None,
        children,
    }
}

/// The hashed target of an `open` step. SECURITY: only 24 hex of a SHA-256 are stored, never the address (CWE-359).
fn address_token(address: &str) -> String {
    format!("url:{}", &sha256_hex(address.as_bytes())[..24])
}

/// A page hash of the route file (`url:` and 24 hex), or `None` for anything else.
fn page_hash(v: &serde_json::Value) -> Option<String> {
    let s = v.as_str()?;
    s.strip_prefix("url:")
        .is_some_and(|h| is_hex(h, 24))
        .then(|| s.to_string())
}

/// The address of the remembered page `hash`, when this run has seen it on the site of `here`.
///
/// # Security
/// Only hashes are stored, so memory can never name an address by itself: it must be a link this run saw, on the same
/// site, and it then passes the broker's allow-list like any other `navigate` (CWE-918).
pub fn seen_address(hash: &str, here: &str, seen: &BTreeSet<String>) -> Option<String> {
    let here = normalize_url(here)?;
    seen.iter()
        .find(|u| origin_of(u) == origin_of(&here) && address_token(u) == hash)
        .cloned()
}

/// The atlas action for an agent action on `state`, or `None` for actions that do not move (extract, done)
/// or that point at no element.
pub fn key_of(action: &Action, state: &PageState) -> Option<atlas::Action> {
    let el = |i: u32| state.element(i).map(element_token);
    let (kind, target) = match action {
        Action::Click(i) => ("click", format!("el:{}", el(*i)?)),
        Action::OpenTab(i) => ("click", format!("newtab:{}", el(*i)?)),
        Action::Select { index, option } => (
            "click",
            format!("select:{}:{}", el(*index)?, atlas::name_token(option)),
        ),
        // SECURITY: typed text is never part of the key (privacy); a type edge is never replayed.
        Action::Type { index, enter, .. } => (
            "type",
            format!("{}:{}", if *enter { "enter" } else { "keep" }, el(*index)?),
        ),
        Action::Scroll(down) => ("scroll", if *down { "down" } else { "up" }.to_string()),
        Action::Back => ("key", "back".to_string()),
        Action::SwitchTab(t) => ("key", format!("tab:{t}")),
        // NTI-133: the whole address in one spelling, so that "/careers" and "http://shop.test/careers" are one step.
        Action::Navigate(u) => (
            "open",
            address_token(
                &same_site_target(&state.url, u)
                    .or_else(|| normalize_url(u))
                    .unwrap_or_else(|| page_url(u).to_string()),
            ),
        ),
        Action::Extract => ("key", "extract".to_string()),
        Action::Done(_) => return None,
    };
    let a = atlas::Action {
        kind: kind.into(),
        target,
    };
    a.key().ok().map(|_| a)
}

/// True when clicking `e` may be replayed: no risk class (download, purchase, login, form submit) and not a
/// form's submit button. Form steps stay with the model, because the text typed before them is never stored and a
/// replayed submit would send the form without it.
fn plain_click(e: &Element) -> bool {
    click_risk(e).is_none() && !e.submit
}

/// Turns a remembered atlas action back into an agent action on the current page. `None` when the step cannot
/// be replayed safely: a typed text (never stored), a form submit or risky click (left to the model and, where
/// needed, the person), or an element that is missing or not unique.
///
/// - `seen`: normalized addresses this run has seen (links of opened and scouted pages, `NTI-133`).
pub fn replay_action(
    key: &atlas::Action,
    state: &PageState,
    seen: &BTreeSet<String>,
) -> Option<Action> {
    let unique = |tok: &str| {
        let mut hits = state.elements.iter().filter(|e| element_token(e) == tok);
        let first = hits.next()?;
        hits.next().is_none().then_some(first.i)
    };
    let click = |tok: &str| unique(tok).filter(|i| state.element(*i).is_some_and(plain_click));
    match (key.kind.as_str(), key.target.as_str()) {
        ("click", t) if t.starts_with("el:") => click(&t[3..]).map(Action::Click),
        ("click", t) if t.starts_with("newtab:") => click(&t[7..]).map(Action::OpenTab),
        ("click", t) if t.starts_with("select:") => {
            let rest = &t[7..];
            let (tok, opt) = rest.rsplit_once(':')?;
            let index = unique(tok)?;
            let el = state.element(index)?;
            let mut hits = el.options.iter().filter(|o| atlas::name_token(o) == opt);
            let option = hits.next()?.clone();
            hits.next()
                .is_none()
                .then_some(Action::Select { index, option })
        }
        ("scroll", "down") => Some(Action::Scroll(true)),
        ("scroll", "up") => Some(Action::Scroll(false)),
        ("key", "back") => Some(Action::Back),
        ("key", "extract") => Some(Action::Extract),
        ("key", t) if t.starts_with("tab:") => t[4..].parse().ok().map(Action::SwitchTab),
        ("open", t) if t.starts_with("url:") => {
            // SECURITY: the address is only stored as a hash. It is replayed only when the current page links to exactly
            // that address, or this run has seen it on the same site; it then passes the broker's allow-list like
            // any other `navigate` (CWE-918).
            let here = normalize_url(&state.url)?;
            state
                .elements
                .iter()
                .filter_map(|e| normalize_url(&e.href))
                .chain(seen.iter().cloned())
                .find(|u| origin_of(u) == origin_of(&here) && address_token(u) == t)
                .map(Action::Navigate)
        }
        _ => None,
    }
}

/// The stored key of a task: SHA-256 of the whitespace-collapsed task text and the start URL (the text itself
/// is not stored).
pub fn task_key(task: &str, start_url: Option<&str>) -> String {
    let norm = task.split_whitespace().collect::<Vec<_>>().join(" ");
    sha256_hex(format!("NEXUS-BROWSE-TASK-V1\0{norm}\0{}", start_url.unwrap_or("")).as_bytes())
}

impl RouteMemory {
    /// An in-memory route memory (tests, one-off runs).
    pub fn memory() -> Result<Self> {
        Ok(Self {
            atlas: Atlas::memory().map_err(io)?,
            tours: Vec::new(),
            tasks: Vec::new(),
            task_path: None,
        })
    }

    /// Opens (or creates) the route memory in folder `dir`.
    ///
    /// # Errors
    /// `Io` when the folder is a symlink or not a folder, or a file cannot be created or read; `Integrity` when
    /// the task file is not a route-memory file.
    ///
    /// # Security
    /// The folder is created 0700 and refused when it is a symlink (CWE-59); the atlas file is created 0600 by
    /// nexus-embodb; the task file is read with a 1 MiB cap and validated entry by entry (CWE-20, CWE-400).
    pub fn open(dir: &Path) -> Result<Self> {
        match std::fs::symlink_metadata(dir) {
            Ok(m) if !m.file_type().is_dir() => {
                return Err(io("the memory folder is not a folder"))
            }
            #[cfg(unix)]
            Ok(m) if std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o077 != 0 => {
                // SECURITY: a folder other accounts can read or write could leak or poison the routes (CWE-732).
                return Err(io("the memory folder is open to other users (chmod 700)"));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut b = std::fs::DirBuilder::new();
                b.recursive(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    // SECURITY: owner-only folder (CWE-732).
                    b.mode(0o700);
                }
                b.create(dir).map_err(io)?;
            }
            Err(e) => return Err(io(e)),
        }
        let atlas = Atlas::open(dir.join(ATLAS_FILE)).map_err(io)?;
        let task_path = dir.join(TASK_FILE);
        let (tasks, tours) = match std::fs::symlink_metadata(&task_path) {
            Ok(m) if !m.file_type().is_file() => return Err(io("the route file is not a file")),
            Ok(m) if m.len() > MAX_TASK_FILE => {
                return Err(McpNxError::Limit("route file over 1 MiB".into()))
            }
            Ok(_) => Self::parse_tasks(&std::fs::read(&task_path).map_err(io)?)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Vec::new(), Vec::new()),
            Err(e) => return Err(io(e)),
        };
        Ok(Self {
            atlas,
            tours,
            tasks,
            task_path: Some(task_path),
        })
    }

    #[allow(clippy::type_complexity)]
    fn parse_tasks(bytes: &[u8]) -> Result<(Vec<(String, String)>, Vec<(String, Vec<String>)>)> {
        let bad = || McpNxError::Integrity("not a route-memory file".into());
        let v: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| bad())?;
        if v["kind"] != TASK_FILE_KIND {
            return Err(bad());
        }
        let mut out = Vec::new();
        for t in v["tasks"].as_array().ok_or_else(bad)? {
            let (Some(k), Some(g)) = (t["task"].as_str(), t["goal"].as_str()) else {
                return Err(bad());
            };
            // SECURITY: only hex ids of the expected length are accepted (CWE-20).
            if !is_hex(k, 64) || !is_hex(g, 32) {
                return Err(bad());
            }
            out.push((k.to_string(), g.to_string()));
        }
        out.truncate(MAX_TASKS);
        // Files written before NTI-133 have no "tours"; an older program reads a file that has them and ignores them.
        let mut tours = Vec::new();
        for t in v["tours"].as_array().into_iter().flatten().take(MAX_TASKS) {
            let key = t["task"]
                .as_str()
                .filter(|k| is_hex(k, 64))
                .ok_or_else(bad)?;
            let pages = t["pages"].as_array().filter(|p| p.len() <= MAX_TOUR);
            // SECURITY: hashes of the expected length only, and few of them (CWE-20, CWE-400).
            let pages: Option<Vec<String>> = pages.ok_or_else(bad)?.iter().map(page_hash).collect();
            tours.push((key.to_string(), pages.ok_or_else(bad)?));
        }
        Ok((out, tours))
    }

    fn save(&self) -> Result<()> {
        let Some(path) = &self.task_path else {
            return Ok(());
        };
        let body = serde_json::json!({
            "kind": TASK_FILE_KIND,
            "tasks": self.tasks.iter().map(|(k, g)| serde_json::json!({"task": k, "goal": g})).collect::<Vec<_>>(),
            "tours": self.tours.iter().map(|(k, p)| serde_json::json!({"task": k, "pages": p})).collect::<Vec<_>>(),
        });
        let tmp = path.with_extension("json.tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // SECURITY: owner-only from the first byte (CWE-732).
            o.mode(0o600);
        }
        {
            use std::io::Write;
            let mut f = o.open(&tmp).map_err(io)?;
            f.write_all(body.to_string().as_bytes()).map_err(io)?;
            f.sync_all().map_err(io)?;
        }
        std::fs::rename(&tmp, path).map_err(io)
    }

    /// The atlas state of a page (recorded as seen), or `None` when the page cannot be remembered.
    pub fn state_id(&self, state: &PageState) -> Option<String> {
        let app = app_of(&state.url)?;
        self.atlas
            .observe_tree(&app, &tree_of(state))
            .ok()
            .map(|s| s.id)
    }

    /// The remembered answer page of a task, if any.
    pub fn goal(&self, task: &str, start_url: Option<&str>) -> Option<String> {
        let key = task_key(task, start_url);
        self.tasks
            .iter()
            .find(|(k, _)| *k == key)
            .map(|(_, g)| g.clone())
    }

    /// The next step to replay from state `from` toward `goal` on `state`, or `None` (at the goal, no reliable
    /// route, or a first step that cannot be replayed).
    /// `seen` holds the addresses this run has seen ([`replay_action`]).
    pub fn next_step(
        &self,
        from: &str,
        goal: &str,
        state: &PageState,
        seen: &BTreeSet<String>,
    ) -> Option<ReplayStep> {
        if from == goal {
            let affordances = self.atlas.affordances(from).ok()?;
            let extract_action = atlas::Action {
                kind: "key".into(),
                target: "extract".into(),
            };
            let extract = affordances.into_iter().find(|s| {
                s.to == goal
                    && s.action == extract_action
                    && s.reliability >= atlas::DEFAULT_MIN_RELIABILITY
            })?;
            return Some(ReplayStep {
                action: Action::Extract,
                key: extract_action,
                from: extract.from,
                to: extract.to,
            });
        }
        let route = self
            .atlas
            .plan(from, goal, atlas::DEFAULT_MIN_RELIABILITY)
            .ok()??;
        let first = route.steps.first()?;
        let action = replay_action(&first.action, state, seen)?;
        Some(ReplayStep {
            action,
            key: first.action.clone(),
            from: first.from.clone(),
            to: first.to.clone(),
        })
    }

    /// Records that `key` on state `from` led to `to` (`ok`), or that an expected edge failed (`!ok`).
    pub fn record(&self, from: &str, key: &atlas::Action, to: &str, ok: bool) {
        // A cross-site step (the atlas refuses it unless the kind is "open") is simply not learnt.
        let _ = self.atlas.record(from, key, to, ok);
    }

    /// Remembers `goal` as the answer page of `task`.
    ///
    /// # Errors
    /// `Io` when the task file cannot be written.
    pub fn remember(&mut self, task: &str, start_url: Option<&str>, goal: &str) -> Result<()> {
        if !is_hex(goal, 32) {
            return Err(McpNxError::Invalid("goal state".into()));
        }
        let key = task_key(task, start_url);
        // A finished run knows better than the pages of an unfinished one.
        self.tours.retain(|(k, _)| *k != key);
        self.tasks.retain(|(k, _)| *k != key);
        self.tasks.push((key, goal.to_string()));
        if self.tasks.len() > MAX_TASKS {
            let drop = self.tasks.len() - MAX_TASKS;
            self.tasks.drain(..drop);
        }
        self.save()
    }

    /// NTI-133: remembers the pages a question was answered from, when the run itself did not finish. `opened` holds
    /// normalized addresses in the order they were opened; the first [`MAX_TOUR`] are kept, as hashes only.
    ///
    /// # Errors
    /// `Io` when the task file cannot be written.
    pub fn remember_pages(
        &mut self,
        task: &str,
        start_url: Option<&str>,
        opened: &[String],
    ) -> Result<()> {
        let key = task_key(task, start_url);
        self.tours.retain(|(k, _)| *k != key);
        // SECURITY: no readable address is stored (CWE-359).
        let pages: Vec<String> = opened
            .iter()
            .take(MAX_TOUR)
            .map(|u| address_token(u))
            .collect();
        if !pages.is_empty() {
            self.tours.push((key, pages));
        }
        if self.tours.len() > MAX_TASKS {
            self.tours.drain(..self.tours.len() - MAX_TASKS);
        }
        self.save()
    }

    /// The hashed pages remembered by [`Self::remember_pages`]; empty when there are none.
    pub fn pages(&self, task: &str, start_url: Option<&str>) -> Vec<String> {
        let key = task_key(task, start_url);
        let hit = self.tours.iter().find(|(k, _)| *k == key);
        hit.map(|(_, p)| p.clone()).unwrap_or_default()
    }

    /// Forgets the answer page of `task` (for example after a wrong answer). Returns whether one was stored.
    ///
    /// # Errors
    /// `Io` when the task file cannot be written.
    pub fn forget(&mut self, task: &str, start_url: Option<&str>) -> Result<bool> {
        let key = task_key(task, start_url);
        let before = self.tasks.len() + self.tours.len();
        self.tasks.retain(|(k, _)| *k != key);
        self.tours.retain(|(k, _)| *k != key);
        if self.tasks.len() + self.tours.len() == before {
            return Ok(false);
        }
        self.save()?;
        Ok(true)
    }

    /// Number of remembered tasks.
    pub fn task_count(&self) -> usize {
        self.tasks.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`super::replay_action`] on a page alone, with no address seen elsewhere.
    fn replay_action(key: &atlas::Action, state: &PageState) -> Option<Action> {
        super::replay_action(key, state, &BTreeSet::new())
    }

    fn el(i: u32, tag: &str, text: &str, href: &str) -> Element {
        Element {
            i,
            tag: tag.into(),
            text: text.into(),
            href: href.into(),
            ..Default::default()
        }
    }

    fn page(url: &str, els: Vec<Element>) -> PageState {
        PageState {
            url: url.into(),
            title: "t".into(),
            elements: els,
            ..Default::default()
        }
    }

    #[test]
    fn app_ids_are_hashed_hosts_and_allow_listed() {
        let a = app_of("http://shop.test:8080/a?b#c").unwrap();
        assert!(
            a.starts_with("web-") && a.len() == 28 && !a.contains("shop"),
            "{a}"
        );
        assert_eq!(app_of("http://shop.test:8080/other"), Some(a.clone()));
        assert_eq!(
            app_of("https://Shop.Test:8080/").as_deref(),
            Some(a.as_str())
        );
        assert_ne!(app_of("http://shop.test/").as_deref(), Some(a.as_str()));
        assert_eq!(app_of("https://user@shop.test/"), None);
        assert_eq!(app_of("file:///etc/passwd"), None);
        assert_eq!(app_of("javascript:alert(1)"), None);
        assert_eq!(app_of(&format!("https://{}.test/", "a".repeat(300))), None);
    }

    #[test]
    fn nothing_readable_is_stored_in_the_tree_or_keys() {
        let mut pw = el(2, "input", "", "");
        pw.kind = "password".into();
        pw.password = true;
        pw.label = "Secret label".into();
        let s = page(
            "http://shop.test/login?token=abc",
            vec![el(1, "a", "Contact us", "http://shop.test/contact"), pw],
        );
        let (canon, _) = atlas::canonical_tree(&tree_of(&s)).unwrap();
        for leak in ["Contact", "contact", "token", "abc", "Secret", "shop.test"] {
            assert!(!canon.contains(leak), "{leak} leaked into {canon}");
        }
        let k = key_of(&Action::Click(1), &s).unwrap();
        assert!(!k.target.contains("Contact") && !k.target.contains("contact"));
        let t = key_of(
            &Action::Type {
                index: 2,
                text: "hunter2".into(),
                enter: true,
            },
            &s,
        )
        .unwrap();
        assert_eq!(t.kind, "type");
        assert!(!t.target.contains("hunter2"));
        // SECURITY: a typed step is never replayed (its text was never stored).
        assert_eq!(replay_action(&t, &s), None);
        let n = key_of(&Action::Navigate("http://shop.test/contact".into()), &s).unwrap();
        assert!(!n.target.contains("contact"));
        assert_eq!(
            key_of(&Action::Extract, &s),
            Some(atlas::Action {
                kind: "key".into(),
                target: "extract".into()
            })
        );
        assert_eq!(key_of(&Action::Done("x".into()), &s), None);
    }

    #[test]
    fn replay_finds_the_same_element_by_hash_and_refuses_ambiguity() {
        let a = page(
            "http://shop.test/",
            vec![
                el(1, "a", "Home", "http://shop.test/"),
                el(2, "a", "Contact", "http://shop.test/contact"),
            ],
        );
        let k = key_of(&Action::Click(2), &a).unwrap();
        // Same element at another position on the next visit.
        let b = page(
            "http://shop.test/",
            vec![
                el(1, "a", "Sale", "http://shop.test/sale"),
                el(2, "a", "Home", "http://shop.test/"),
                el(3, "a", "Contact", "http://shop.test/contact"),
            ],
        );
        assert_eq!(replay_action(&k, &b), Some(Action::Click(3)));
        // Two identical links: not replayed (the model decides).
        let c = page(
            "http://shop.test/",
            vec![
                el(1, "a", "Contact", "http://shop.test/contact"),
                el(2, "a", "Contact", "http://shop.test/contact"),
            ],
        );
        assert_eq!(replay_action(&k, &c), None);
        // Same caption, different target: a different element.
        let d = page(
            "http://shop.test/",
            vec![el(1, "a", "Contact", "http://evil.test/contact")],
        );
        assert_eq!(replay_action(&k, &d), None);
        // SECURITY: a form submit, a purchase or a download link is never replayed (left to the model and person).
        let mut send = el(1, "button", "Send message", "");
        send.submit = true;
        send.form_method = "post".into();
        let form = page("http://shop.test/contact", vec![send]);
        assert_eq!(
            replay_action(&key_of(&Action::Click(1), &form).unwrap(), &form),
            None
        );
        let buy = page("http://shop.test/p", vec![el(1, "button", "Buy now", "")]);
        assert_eq!(
            replay_action(&key_of(&Action::Click(1), &buy).unwrap(), &buy),
            None
        );
        let dl = page(
            "http://shop.test/f",
            vec![el(1, "a", "Report", "http://shop.test/files/report.zip")],
        );
        assert_eq!(
            replay_action(&key_of(&Action::Click(1), &dl).unwrap(), &dl),
            None
        );
        let nav = key_of(&Action::Navigate("http://shop.test/contact".into()), &a).unwrap();
        assert_eq!(
            replay_action(&nav, &b),
            Some(Action::Navigate("http://shop.test/contact".into()))
        );
        assert_eq!(replay_action(&nav, &d), None);
        // NTI-133: a relative link is the same step, and an address the scout saw can be replayed, on its own site only.
        assert_eq!(
            key_of(&Action::Navigate("/contact".into()), &a).unwrap(),
            nav
        );
        let far = page("http://shop.test/", vec![]);
        let seen = |u: &str| BTreeSet::from([u.to_string()]);
        assert_eq!(super::replay_action(&nav, &far, &BTreeSet::new()), None);
        assert_eq!(
            super::replay_action(&nav, &far, &seen("http://shop.test/contact")),
            Some(Action::Navigate("http://shop.test/contact".into()))
        );
        let evil = key_of(&Action::Navigate("http://evil.test/contact".into()), &a).unwrap();
        assert_eq!(
            super::replay_action(&evil, &far, &seen("http://evil.test/contact")),
            None
        );
    }

    #[test]
    fn a_learnt_route_is_planned_and_a_task_goal_survives_reopen() {
        let dir = std::env::temp_dir().join(format!("nti77-mem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let home = page(
            "http://shop.test/",
            vec![el(1, "a", "Contact", "http://shop.test/contact")],
        );
        let contact = page(
            "http://shop.test/contact",
            vec![el(1, "a", "Home", "http://shop.test/")],
        );
        {
            let mut m = RouteMemory::open(&dir).unwrap();
            let a = m.state_id(&home).unwrap();
            let b = m.state_id(&contact).unwrap();
            assert_ne!(a, b);
            m.record(&a, &key_of(&Action::Click(1), &home).unwrap(), &b, true);
            m.remember("What are the opening hours?", Some("http://shop.test/"), &b)
                .unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir), 0o700);
            assert_eq!(mode(&dir.join(TASK_FILE)), 0o600);
            assert_eq!(mode(&dir.join(ATLAS_FILE)), 0o600);
        }
        let saved = std::fs::read_to_string(dir.join(TASK_FILE)).unwrap();
        assert!(!saved.contains("opening"), "task text must not be stored");
        let mut m = RouteMemory::open(&dir).unwrap();
        // Whitespace differences do not matter; the start URL does.
        let goal = m
            .goal("What are the  opening hours?", Some("http://shop.test/"))
            .unwrap();
        assert_eq!(m.goal("What are the opening hours?", None), None);
        let a = m.state_id(&home).unwrap();
        let step = m.next_step(&a, &goal, &home, &BTreeSet::new()).unwrap();
        assert_eq!(step.action, Action::Click(1));
        assert_eq!(step.to, goal);
        assert_eq!(m.next_step(&goal, &goal, &contact, &BTreeSet::new()), None);
        assert!(m
            .forget("What are the opening hours?", Some("http://shop.test/"))
            .unwrap());
        assert_eq!(m.task_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// NTI-133: the pages behind an answer survive a restart as hashes, are found again only among addresses this run
    /// has seen on the same site, and give way to a finished run.
    #[test]
    fn nti133_answer_pages_are_kept_as_hashes() {
        let dir = std::env::temp_dir().join(format!("nti133-tour-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let task = "How many lamps are there?";
        let opened: Vec<String> = (0..9)
            .map(|n| format!("http://shop.test/list?page={n}"))
            .collect();
        RouteMemory::open(&dir)
            .unwrap()
            .remember_pages(task, None, &opened)
            .unwrap();
        let saved = std::fs::read_to_string(dir.join(TASK_FILE)).unwrap();
        assert!(
            !saved.contains("shop") && !saved.contains("lamps"),
            "{saved}"
        );
        let mut m = RouteMemory::open(&dir).unwrap();
        let pages = m.pages(task, None);
        assert_eq!(pages.len(), MAX_TOUR);
        let here = "http://shop.test/";
        let seen: BTreeSet<String> = opened.iter().cloned().collect();
        assert_eq!(
            seen_address(&pages[1], here, &seen),
            Some(opened[1].clone())
        );
        assert_eq!(seen_address(&pages[1], "http://other.test/", &seen), None);
        assert_eq!(seen_address(&pages[1], here, &BTreeSet::new()), None);
        m.remember(task, None, &"0".repeat(32)).unwrap();
        assert!(m.pages(task, None).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hostile_files_and_folders_are_refused() {
        let base = std::env::temp_dir().join(format!("nti77-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        // A folder open to other users.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let open_dir = base.join("open");
            std::fs::create_dir_all(&open_dir).unwrap();
            std::fs::set_permissions(&open_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(RouteMemory::open(&open_dir).is_err());
        }
        // A plain file where the folder should be.
        let f = base.join("file");
        std::fs::write(&f, b"x").unwrap();
        assert!(RouteMemory::open(&f).is_err());
        // A tampered task file.
        let d = base.join("mem");
        std::fs::create_dir_all(&d).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        // A good file opens (so the failures below are about the content).
        std::fs::write(
            d.join(TASK_FILE),
            r#"{"kind":"nexus-browse-routes-v1","tasks":[]}"#,
        )
        .unwrap();
        assert!(RouteMemory::open(&d).is_ok());
        let tour = |pages: &str| {
            let task = "a".repeat(64);
            format!(
                r#"{{"kind":"nexus-browse-routes-v1","tasks":[],"tours":[{{"task":"{task}","pages":{pages}}}]}}"#
            )
        };
        for body in [
            r#"{"kind":"other","tasks":[]}"#,
            r#"{"kind":"nexus-browse-routes-v1","tasks":[{"task":"../../x","goal":"0123456789abcdef0123456789abcdef"}]}"#,
            "not json",
            // NTI-133: a remembered page must be a hash, and there are few of them.
            r#"{"kind":"nexus-browse-routes-v1","tasks":[],"tours":[{"task":"x","pages":[]}]}"#,
            &tour(r#"["http://evil.test/"]"#),
            &tour(&format!(
                "[{}]",
                vec![format!("\"url:{}\"", "a".repeat(24)); MAX_TOUR + 1].join(",")
            )),
        ] {
            std::fs::write(d.join(TASK_FILE), body).unwrap();
            assert!(RouteMemory::open(&d).is_err(), "{body}");
        }
        #[cfg(unix)]
        {
            let link = base.join("link");
            std::os::unix::fs::symlink(&d, &link).unwrap();
            assert!(RouteMemory::open(&link).is_err());
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn nti133_route_memory_replays_same_page_extract() {
        let mut mem = RouteMemory::memory().unwrap();
        let st = page("https://example.org/pricing", vec![]);
        let id = mem.state_id(&st).unwrap();
        let key = key_of(&Action::Extract, &st).expect("extract key should be recorded");
        mem.record(&id, &key, &id, true);
        mem.remember("what is Plan A price?", Some(&st.url), &id)
            .unwrap();
        let goal = mem.goal("what is Plan A price?", Some(&st.url)).unwrap();
        let step = mem
            .next_step(&id, &goal, &st, &BTreeSet::new())
            .expect("same-page extract should replay");
        assert!(matches!(step.action, Action::Extract));
    }
}
