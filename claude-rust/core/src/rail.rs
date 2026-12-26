//! File: claude-rust/core/src/rail.rs
//!
//! Purpose: SHP-8 (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md), the test rail. `nexus rail run -- COMMAND ARGS...` runs any
//! test command unchanged, passes its output through byte for byte, reads the test results out of that output while it
//! runs, and keeps a small state file that the desktop shows in the "Test rail" side panel of a Develop chat. The exit
//! code is the command's own. Read today: `cargo test`, `go test -json`, `go test` with and without `-v`, pytest,
//! `node --test` (TAP and spec), vitest and jest. Any other command still runs; its last lines are shown as text.
//!
//! Inputs: a command line the person typed; the command's output (untrusted: tests print whatever they like).
//! Outputs: the same bytes on stdout and stderr, a summary on stderr, `<data dir>/rail/<run id>.json`.
//! Trust boundaries: person -> process; process output -> parser -> state file -> desktop window.
//!
//! Security controls:
//! - Only the person starts a rail. There is no question, because the person typed the command; so an agent may not
//!   start one, or it would be a way around the agent's approvals and its shell refusal (CWE-78, CWE-862, NIST AC-6,
//!   OWASP LLM06): [`agent_refusal`] refuses the argv in crate::develop::program_refusal, and [`run`] refuses when
//!   [`AGENT_ENV`] is set, which work_loop sets for every program it starts.
//! - No shell: argv goes to the program as a list (CWE-78). Environment and folder are the person's own, unchanged.
//! - Everything shown on a rail line or saved is stripped of escape sequences, control and bidi characters (CWE-150,
//!   CWE-117, CWE-1007) and secrets are redacted before they are saved (crate::redact, CWE-532). Redaction is best
//!   effort: do not print secrets in tests.
//! - Bounded (CWE-400, CWE-770): line length, tests kept, text sizes, state file size and the number of runs kept. The
//!   patterns run in linear time (regex crate, CWE-1333).
//! - State files are owner-only, written atomically, never through a link (crate::fsutil; CWE-276, CWE-59, CWE-367). Each
//!   run writes only its own file, named by an id with random hex, so two runs at once share nothing.
//! - The command does not outlive the rail: signals are handed on, and when the rail itself is killed the system ends
//!   the command (PR_SET_PDEATHSIG on Linux, a kill-on-close Job Object on Windows; CWE-404).
//!
//! Dependencies: regex, serde_json, tokio (signals only), libc; crate::{fsutil, redact, rng, spawn}. No new crates.
//! Attribution: the idea of a test rail beside a command is Sheprd's (Apache-2.0, CREDITS.md). No code was copied, from
//! there or from nexus-p2p-ide, which has its own rail with the same behaviour.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use regex::Regex;
use serde_json::{json, Value};

use crate::redact::redact;

/// Set (to `1`) for every program an agent or an approved check starts; a rail refuses to run when it is there.
pub const AGENT_ENV: &str = "NEXUS_AGENT_RUN";
/// Runs kept; older ones are removed when a new one starts.
pub const MAX_RUNS: usize = 20;
/// Tests kept with their names; later ones are only counted.
pub const MAX_TESTS: usize = 5_000;
/// Longest line the parser looks at (the command's own output is passed through whole).
const MAX_LINE: usize = 64 * 1024;
/// Longest test or suite name, and longest detail text of one test, in characters.
const MAX_NAME: usize = 300;
const MAX_DETAIL: usize = 2_000;
/// Raw output kept for the "last lines" view.
const TAIL_BYTES: usize = 32 * 1024;
/// Largest state file. Above it passed tests are left out first.
pub const MAX_STATE_BYTES: usize = 512 * 1024;
/// The state file is written at most this often, and at least every [`HEARTBEAT`] while the command runs.
const WRITE_EVERY: Duration = Duration::from_millis(250);
const HEARTBEAT: Duration = Duration::from_secs(2);
/// A "running" file not touched for this long belongs to a rail that is gone.
const STALE_MS: u64 = 15_000;
/// How long to wait for output that a left-over background process still holds open after the command ended.
const DRAIN: Duration = Duration::from_secs(2);
/// How long the command gets to stop after a signal before it is killed.
const GRACE: Duration = Duration::from_secs(5);

/// Which runner's output to read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Cargo,
    GoJson,
    Go,
    Pytest,
    /// `node --test`: TAP or spec.
    Node,
    /// vitest and jest.
    Js,
    /// Read no tests; only pass the output through.
    Plain,
}

impl Format {
    pub const NAMES: [&'static str; 8] = [
        "auto", "cargo", "go-json", "go", "pytest", "node", "js", "plain",
    ];

    /// Parses a `--format` value; `auto` is `Ok(None)`.
    pub fn parse(s: &str) -> Result<Option<Format>, String> {
        Ok(Some(match s {
            "auto" => return Ok(None),
            "cargo" => Format::Cargo,
            "go-json" => Format::GoJson,
            "go" => Format::Go,
            "pytest" => Format::Pytest,
            "node" => Format::Node,
            "js" => Format::Js,
            "plain" => Format::Plain,
            _ => return Err(format!("--format is one of {}", Self::NAMES.join(", "))),
        }))
    }

    pub fn name(self) -> &'static str {
        match self {
            Format::Cargo => "cargo",
            Format::GoJson => "go-json",
            Format::Go => "go",
            Format::Pytest => "pytest",
            Format::Node => "node",
            Format::Js => "js",
            Format::Plain => "plain",
        }
    }

    /// Guesses the format from the command line; `None` means "look at the output" (`make test`, `npm test`).
    pub fn from_argv(argv: &[String]) -> Option<Format> {
        let base = |s: &str| {
            let b = s
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or(s)
                .to_ascii_lowercase();
            b.trim_end_matches(".exe")
                .trim_end_matches(".cmd")
                .to_string()
        };
        let has = |w: &str| argv.iter().skip(1).any(|a| a == w);
        let first = base(argv.first()?);
        if first == "cargo" && (has("test") || has("t")) {
            return Some(Format::Cargo);
        }
        if first == "go" && has("test") {
            return Some(if has("-json") || has("--json") {
                Format::GoJson
            } else {
                Format::Go
            });
        }
        if first == "node" && has("--test") {
            return Some(Format::Node);
        }
        // Also behind a starter: `python -m pytest`, `uv run pytest`, `npx vitest run`, `pnpm exec jest`.
        argv.iter().take(5).find_map(|a| match base(a).as_str() {
            "pytest" | "py.test" => Some(Format::Pytest),
            "vitest" | "jest" => Some(Format::Js),
            _ => None,
        })
    }
}

/// The state of one test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestState {
    Running,
    Passed,
    Failed,
    Skipped,
    /// Started, but the command ended without a result for it.
    Unfinished,
}

impl TestState {
    pub fn name(self) -> &'static str {
        match self {
            TestState::Running => "running",
            TestState::Passed => "passed",
            TestState::Failed => "failed",
            TestState::Skipped => "skipped",
            TestState::Unfinished => "unfinished",
        }
    }
}

/// One line of the rail. `count` is above 1 when the output only gives a number ("3 passed" of a file).
#[derive(Clone, Debug, PartialEq)]
pub struct Test {
    pub suite: String,
    pub name: String,
    pub state: TestState,
    pub ms: Option<f64>,
    pub detail: String,
    pub count: u64,
}

/// Removes terminal escape sequences and every control and bidi character from one line, and cuts it to `max`
/// characters.
///
/// SECURITY: test output is untrusted; a name must not move the cursor, change the window title or hide text (CWE-150,
/// CWE-1007). Bounded output (CWE-400).
pub fn clean(s: &str, max: usize) -> String {
    let mut out = String::new();
    let mut n = 0;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            match it.next() {
                // CSI: parameters up to a final byte @..~
                Some('[') => {
                    for d in it.by_ref() {
                        if ('@'..='~').contains(&d) {
                            break;
                        }
                    }
                }
                // OSC, DCS, APC, PM: text up to BEL or ESC \
                Some(']' | 'P' | '_' | '^') => {
                    while let Some(d) = it.next() {
                        if d == '\u{7}' {
                            break;
                        }
                        if d == '\u{1b}' {
                            it.next();
                            break;
                        }
                    }
                }
                _ => {}
            }
            continue;
        }
        let c = if c == '\t' { ' ' } else { c };
        let bidi = matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if c.is_control() || bidi || matches!(c, '\u{2028}' | '\u{2029}' | '\u{feff}') {
            continue;
        }
        if n == max {
            out.push('…');
            break;
        }
        out.push(c);
        n += 1;
    }
    out
}

/// Splits a byte stream into lines for the parser. A line longer than [`MAX_LINE`] is cut there; the rest of it is
/// skipped, so one endless line cannot fill the memory (CWE-400).
#[derive(Default)]
struct Lines {
    buf: Vec<u8>,
}

impl Lines {
    fn push(&mut self, bytes: &[u8], line: &mut dyn FnMut(&str)) {
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            let ends = part.last() == Some(&b'\n');
            let room = MAX_LINE.saturating_sub(self.buf.len());
            self.buf.extend_from_slice(&part[..part.len().min(room)]);
            if ends {
                self.flush(line);
            }
        }
    }

    fn flush(&mut self, line: &mut dyn FnMut(&str)) {
        if self.buf.is_empty() {
            return;
        }
        let text = String::from_utf8_lossy(&self.buf).into_owned();
        self.buf.clear();
        // A progress line that rewrites itself with \r counts as its last version.
        let text = text.trim_end_matches(['\n', '\r']);
        line(text.rsplit('\r').next().unwrap_or(text));
    }
}

macro_rules! re {
    ($name:ident, $pat:expr) => {
        static $name: LazyLock<Regex> = LazyLock::new(|| Regex::new($pat).expect("fixed pattern"));
    };
}

// cargo test
re!(
    CARGO_SUITE,
    r"^\s+(?:Running (unittests )?(\S+) \((?:.*[/\\])?([^/\\]+?)-[0-9a-f]{16}(?:\.exe)?\)|Doc-tests (\S+))$"
);
re!(CARGO_TEST, r"^test (.+?) \.\.\. ?(.*)$");
re!(
    CARGO_END,
    r"^(ok|FAILED|ignored)(?:, .*)?(?: <([0-9.]+)s>)?$"
);
re!(CARGO_DETAIL, r"^---- (.+) stdout ----$");
// go test
re!(GO_RUN, r"^=== (?:RUN|CONT)\s+(\S+)$");
re!(GO_TEST, r"^\s*--- (PASS|FAIL|SKIP): (\S+) \(([0-9.]+)s\)$");
re!(
    GO_PKG,
    r"^(ok|FAIL)\s+(\S+)\s+(?:([0-9.]+)s|\(cached\)|\[(.+)\])"
);
// pytest
re!(
    PY_VERBOSE,
    r"^(?:\[gw\d+\] \[ *\d+%\] )?(\S+\.py)::(.+?) (PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS)(?: \(.*\))?(?:\s+\[ *\d+%\])?$"
);
re!(
    PY_XDIST,
    r"^\[gw\d+\] \[ *\d+%\] (PASSED|FAILED|SKIPPED|ERROR|XFAIL|XPASS) (\S+\.py)::(.+?)\s*$"
);
re!(PY_FILE, r"^(\S+\.py) ([.FEsxX]+)(?:\s+\[ *\d+%\])?$");
re!(PY_MORE, r"^([.FEsxX]+)\s+\[ *\d+%\]$");
re!(
    PY_SUMMARY,
    r"^(FAILED|ERROR) (\S+\.py)(?:::(.+?))?(?: - (.*))?$"
);
// node --test
re!(TAP_SUBTEST, r"^( *)# Subtest: (.+)$");
re!(TAP_POINT, r"^( *)(not )?ok \d+(?: -)? (.*)$");
re!(
    TAP_FIELD,
    r#"^ +(duration_ms|type|error): ['"]?(.*?)['"]?$"#
);
re!(SPEC_SUITE, r"^( *)▶ (.+?)(?: \([0-9.]+ms\))?$");
re!(
    SPEC_TEST,
    r"^( *)([✔✖﹣]) (.+?)(?: \(([0-9.]+)ms\))?(?: # (?:SKIP|TODO).*)?$"
);
// vitest and jest
re!(
    JS_FILE_RESULT,
    r"^(PASS|FAIL) +(\S+\.[cm]?[jt]sx?)(?: \([0-9.]+ m?s\))?$"
);
re!(
    JS_VITEST_FILE,
    r"^ *([✓❯↓×]) (?:\|[^|]+\| )?(\S+\.[cm]?[jt]sx?) \((\d+) tests?((?: \| \d+ (?:failed|skipped|todo))*)\)(?: ([0-9.]+) ?ms)?"
);
re!(JS_COUNT, r"(\d+) (passed|failed|skipped|todo)");
re!(
    JS_TOTALS,
    r"^ *Tests:? +\d+ (?:passed|failed|skipped|todo).*(?:\(\d+\)|total)$"
);
re!(JS_FAIL, r"^ FAIL +(\S+) > (.+)$");
re!(
    JS_TEST,
    r"^ *([✓√✕×○↓]) (.+?)(?: \(?([0-9.]+) ?(ms|s)\)?)?$"
);
re!(JS_ARROW, r"^ +→ (.+)$");
re!(JS_BULLET, r"^ +● (.+)$");

/// Reads results out of a command's output, line by line.
pub struct Rail {
    format: Option<Format>,
    /// The runner whose lines were recognised last (what `auto` found).
    seen: Option<Format>,
    pub tests: Vec<Test>,
    index: HashMap<(String, String), usize>,
    /// passed, failed, skipped, running: all tests, also those not kept in `tests`.
    pub counts: [u64; 4],
    /// Results left out of `tests` because of the cap.
    pub cut: u64,
    suite: String,
    /// Cargo: a test whose result was not on its own line yet; TAP and vitest: the test that details belong to.
    last: Option<usize>,
    pending: Option<String>,
    detail_for: Option<usize>,
    /// Open TAP or spec suites by depth.
    stack: Vec<String>,
    /// A summary that repeats earlier results has started.
    repeats: bool,
    /// Jest: a file line whose tests may still follow.
    file: Option<(bool, String, u64)>,
    done: u64,
    /// Rail lines not printed yet.
    fresh: VecDeque<String>,
}

impl Rail {
    pub fn new(format: Option<Format>) -> Self {
        Rail {
            format,
            seen: None,
            tests: Vec::new(),
            index: HashMap::new(),
            counts: [0; 4],
            cut: 0,
            suite: String::new(),
            last: None,
            pending: None,
            detail_for: None,
            stack: Vec::new(),
            repeats: false,
            file: None,
            done: 0,
            fresh: VecDeque::new(),
        }
    }

    /// The runner whose output is being read, or `None` while nothing was recognised.
    pub fn format(&self) -> Option<Format> {
        self.format.or(self.seen)
    }

    fn slot(state: TestState) -> Option<usize> {
        match state {
            TestState::Passed => Some(0),
            TestState::Failed => Some(1),
            TestState::Skipped => Some(2),
            TestState::Running => Some(3),
            TestState::Unfinished => None,
        }
    }

    /// Sets a test's state and returns its place, or `None` when it is only counted (cap reached).
    fn set(
        &mut self,
        suite: &str,
        name: &str,
        state: TestState,
        ms: Option<f64>,
        count: u64,
    ) -> Option<usize> {
        let suite = clean(suite.trim(), MAX_NAME);
        let mut name = clean(name.trim(), MAX_NAME);
        let ms = ms.filter(|m| m.is_finite() && *m >= 0.0);
        if state != TestState::Running {
            self.done += count;
        }
        let mut key = (suite, name.clone());
        let mut n = 1;
        // The same test again (`go test -count=2`, a table with equal names): a line of its own.
        while let Some(i) = self.index.get(&key).copied() {
            if self.tests[i].state == TestState::Running {
                self.counts[3] -= 1;
                if let Some(s) = Self::slot(state) {
                    self.counts[s] += count;
                }
                let t = &mut self.tests[i];
                (t.state, t.ms, t.count) = (state, ms.or(t.ms), count);
                self.announce(i);
                return Some(i);
            }
            if state == TestState::Running || n > 50 {
                return Some(i);
            }
            n += 1;
            name = format!("{} ({n})", key.1.trim_end_matches(&format!(" ({})", n - 1)));
            key.1.clone_from(&name);
        }
        if let Some(s) = Self::slot(state) {
            // A running test past the cap could never be found again, so it is not counted as running.
            if s != 3 || self.tests.len() < MAX_TESTS {
                self.counts[s] += count;
            }
        }
        if self.tests.len() >= MAX_TESTS {
            if state != TestState::Running {
                self.cut += count;
            }
            return None;
        }
        let i = self.tests.len();
        self.tests.push(Test {
            suite: key.0.clone(),
            name,
            state,
            ms,
            detail: String::new(),
            count,
        });
        self.index.insert(key, i);
        self.announce(i);
        Some(i)
    }

    /// Queues the rail line of a finished test.
    fn announce(&mut self, i: usize) {
        let t = &self.tests[i];
        if t.state == TestState::Running {
            return;
        }
        let mut s = format!("rail {:<7} ", t.state.name());
        if !t.suite.is_empty() {
            s.push_str(&t.suite);
            s.push_str(" › ");
        }
        s.push_str(&t.name);
        if t.count > 1 {
            s.push_str(&format!(" x{}", t.count));
        }
        if let Some(ms) = t.ms {
            s.push_str(&format!(" ({})", took(ms)));
        }
        self.fresh.push_back(s);
        if self.fresh.len() > MAX_TESTS {
            self.fresh.pop_front();
        }
    }

    /// Adds text to a test's detail (why it failed), bounded.
    fn detail(&mut self, i: usize, line: &str) {
        let line = clean(line, MAX_NAME);
        if let Some(t) = self.tests.get_mut(i) {
            if t.detail.len() + line.len() < MAX_DETAIL
                && !(t.detail.is_empty() && line.trim().is_empty())
            {
                if !t.detail.is_empty() {
                    t.detail.push('\n');
                }
                t.detail.push_str(&line);
            }
        }
    }

    /// Reads one line of output (already without its line end).
    pub fn line(&mut self, raw: &str) {
        let s = clean(raw, MAX_LINE);
        let try_one = |r: &mut Rail, f: Format| match f {
            Format::Cargo => r.cargo(&s),
            Format::GoJson => r.go_json(&s),
            Format::Go => r.go(&s),
            Format::Pytest => r.pytest(&s),
            Format::Node => r.node(&s),
            Format::Js => r.js(&s),
            Format::Plain => false,
        };
        match self.format {
            // `node --test` and vitest can be told to print TAP; nothing else mixes.
            Some(f) => {
                try_one(self, f);
            }
            None => {
                // The runner recognised last goes first: its follow-up lines (details) belong to it.
                let order = [
                    Format::Cargo,
                    Format::GoJson,
                    Format::Go,
                    Format::Pytest,
                    Format::Node,
                    Format::Js,
                ];
                for f in self.seen.into_iter().chain(order) {
                    // What follows a result (its details) is read only by the runner that printed the result.
                    let other = self.seen.is_some_and(|x| x != f);
                    let kept = other.then(|| {
                        (
                            self.detail_for.take(),
                            self.last.take(),
                            std::mem::take(&mut self.repeats),
                        )
                    });
                    if try_one(self, f) {
                        self.seen = Some(f);
                        break;
                    }
                    if let Some(k) = kept {
                        (self.detail_for, self.last, self.repeats) = k;
                    }
                }
            }
        }
    }

    fn cargo(&mut self, s: &str) -> bool {
        let result = |w: &str| match w {
            "ok" => TestState::Passed,
            "FAILED" => TestState::Failed,
            _ => TestState::Skipped,
        };
        let secs = |c: &regex::Captures| {
            c.get(2)
                .and_then(|m| m.as_str().parse::<f64>().ok())
                .map(|x| x * 1000.0)
        };
        if let Some(c) = CARGO_SUITE.captures(s) {
            // Unit tests of every crate are "src/lib.rs", so the crate's name goes in front.
            self.suite = match (c.get(4), c.get(1)) {
                (Some(doc), _) => format!("doc-tests {}", doc.as_str()),
                (None, Some(_)) => format!("{} {}", &c[3], &c[2]),
                (None, None) => c[2].to_string(),
            };
            self.detail_for = None;
            return true;
        }
        if let Some(c) = CARGO_TEST.captures(s) {
            let (suite, name) = (
                self.suite.clone(),
                c[1].trim_end_matches(" - should panic").to_string(),
            );
            match CARGO_END.captures(&c[2]) {
                Some(e) => {
                    self.set(&suite, &name, result(&e[1]), secs(&e), 1);
                    self.pending = None;
                }
                // With --nocapture the test's own output comes between the name and the result.
                None => {
                    self.set(&suite, &name, TestState::Running, None, 1);
                    self.pending = Some(name);
                }
            }
            return true;
        }
        if let (Some(c), Some(name)) = (CARGO_END.captures(s), self.pending.clone()) {
            let suite = self.suite.clone();
            self.set(&suite, &name, result(&c[1]), secs(&c), 1);
            self.pending = None;
            return true;
        }
        if let Some(c) = CARGO_DETAIL.captures(s) {
            let key = (self.suite.clone(), clean(&c[1], MAX_NAME));
            self.detail_for = self.index.get(&key).copied();
            return true;
        }
        if s == "failures:" || s.starts_with("test result:") {
            self.detail_for = None;
        }
        if let Some(i) = self.detail_for {
            self.detail(i, s);
            return true;
        }
        false
    }

    fn go(&mut self, s: &str) -> bool {
        if let Some(c) = GO_RUN.captures(s) {
            // go prints a test's own lines before its result.
            self.detail_for = self.set("", &c[1], TestState::Running, None, 1);
            return true;
        }
        if let Some(c) = GO_TEST.captures(s) {
            let state = match &c[1] {
                "PASS" => TestState::Passed,
                "FAIL" => TestState::Failed,
                _ => TestState::Skipped,
            };
            let i = self.set(
                "",
                &c[2],
                state,
                c[3].parse::<f64>().ok().map(|x| x * 1000.0),
                1,
            );
            self.detail_for = i.filter(|_| state == TestState::Failed);
            return true;
        }
        if let Some(c) = GO_PKG.captures(s) {
            // The package is named after its tests: they get it now, and equal names in the next package do not clash.
            let pkg = clean(&c[2], MAX_NAME);
            let mut any = false;
            for i in 0..self.tests.len() {
                if self.tests[i].suite.is_empty() {
                    any = true;
                    self.index
                        .remove(&(String::new(), self.tests[i].name.clone()));
                    self.index
                        .insert((pkg.clone(), self.tests[i].name.clone()), i);
                    self.tests[i].suite.clone_from(&pkg);
                }
            }
            let failed = &c[1] == "FAIL";
            let name = c
                .get(4)
                .map_or("(package)".to_string(), |m| format!("({})", m.as_str()));
            if !any && name != "(no tests to run)" {
                let ms = c
                    .get(3)
                    .and_then(|m| m.as_str().parse::<f64>().ok())
                    .map(|x| x * 1000.0);
                let state = if failed {
                    TestState::Failed
                } else {
                    TestState::Passed
                };
                self.set(&pkg, &name, state, ms, 1);
            }
            self.detail_for = None;
            return true;
        }
        if let Some(i) = self
            .detail_for
            .filter(|_| s.starts_with("    ") || s.starts_with('\t'))
        {
            self.detail(i, s);
            return true;
        }
        false
    }

    fn go_json(&mut self, s: &str) -> bool {
        if !s.starts_with('{') {
            return false;
        }
        let Ok(v) = serde_json::from_str::<Value>(s) else {
            return false;
        };
        let get = |k: &str| v.get(k).and_then(Value::as_str).unwrap_or("");
        let (action, pkg, test) = (get("Action"), get("Package"), get("Test"));
        if action.is_empty() || (pkg.is_empty() && v.get("ImportPath").is_none()) {
            return false;
        }
        let ms = v.get("Elapsed").and_then(Value::as_f64).map(|x| x * 1000.0);
        let state = match action {
            "run" => Some(TestState::Running),
            "pass" => Some(TestState::Passed),
            "fail" => Some(TestState::Failed),
            "skip" => Some(TestState::Skipped),
            _ => None,
        };
        match state {
            Some(state) if !test.is_empty() => {
                self.set(pkg, test, state, ms, 1);
            }
            // A package that failed without a failing test: it did not build, or it stopped early.
            Some(TestState::Failed) => {
                let p = clean(pkg, MAX_NAME);
                if !self
                    .tests
                    .iter()
                    .any(|t| t.suite == p && t.state == TestState::Failed)
                {
                    self.set(pkg, "(package)", TestState::Failed, ms, 1);
                }
            }
            _ => {
                let out = get("Output").trim_end();
                // Kept for running tests too (go says why before it says "fail"); dropped again when they pass.
                if action == "output"
                    && !out.starts_with("=== ")
                    && !out.trim_start().starts_with("--- ")
                {
                    let key = (clean(pkg, MAX_NAME), clean(test, MAX_NAME));
                    if let Some(i) = self.index.get(&key).copied() {
                        self.detail(i, out);
                    }
                }
            }
        }
        true
    }

    fn pytest(&mut self, s: &str) -> bool {
        let state = |w: &str| match w {
            "PASSED" | "XPASS" => TestState::Passed,
            "SKIPPED" | "XFAIL" => TestState::Skipped,
            _ => TestState::Failed,
        };
        if let Some(c) = PY_VERBOSE.captures(s) {
            self.set(&c[1], &c[2], state(&c[3]), None, 1);
            return true;
        }
        if let Some(c) = PY_XDIST.captures(s) {
            self.set(&c[2], &c[3], state(&c[1]), None, 1);
            return true;
        }
        let letters = |r: &mut Rail, file: &str, dots: &str| {
            for (set, st) in [
                (".X", TestState::Passed),
                ("FE", TestState::Failed),
                ("sx", TestState::Skipped),
            ] {
                let n = dots.chars().filter(|c| set.contains(*c)).count() as u64;
                if n > 0 {
                    r.group(file, st, n);
                }
            }
        };
        if let Some(c) = PY_FILE.captures(s) {
            self.suite = c[1].to_string();
            letters(self, &c[1], &c[2]);
            return true;
        }
        if let Some(c) = PY_MORE.captures(s).filter(|_| self.suite.ends_with(".py")) {
            let file = self.suite.clone();
            letters(self, &file, &c[1]);
            return true;
        }
        if let Some(c) = PY_SUMMARY.captures(s) {
            // The summary names what the letters only counted, and says why.
            let name = c.get(3).map_or("(file)", |m| m.as_str());
            let key = (clean(&c[2], MAX_NAME), clean(name, MAX_NAME));
            let i = match self.index.get(&key).copied() {
                Some(i) => Some(i),
                None => {
                    self.ungroup(&key.0, TestState::Failed);
                    self.set(&c[2], name, TestState::Failed, None, 1)
                }
            };
            if let (Some(i), Some(why)) = (i, c.get(4)) {
                self.detail(i, why.as_str());
            }
            return true;
        }
        false
    }

    /// Adds `n` results that have no names to the file's "n passed" line.
    fn group(&mut self, file: &str, state: TestState, n: u64) {
        let key = (clean(file, MAX_NAME), format!("({})", state.name()));
        match self
            .index
            .get(&key)
            .copied()
            .filter(|i| self.tests[*i].count > 0)
        {
            Some(i) => {
                self.tests[i].count += n;
                self.done += n;
                if let Some(s) = Self::slot(state) {
                    self.counts[s] += n;
                }
            }
            None => {
                self.set(file, &key.1, state, None, n);
            }
        }
    }

    /// Takes one unnamed result of a file away again, because its name follows.
    fn ungroup(&mut self, file: &str, state: TestState) {
        let key = (clean(file, MAX_NAME), format!("({})", state.name()));
        if let Some(i) = self
            .index
            .get(&key)
            .copied()
            .filter(|i| self.tests[*i].count > 0)
        {
            self.tests[i].count -= 1;
            self.done -= 1;
            if let Some(s) = Self::slot(state) {
                self.counts[s] -= 1;
            }
        }
    }

    fn node(&mut self, s: &str) -> bool {
        if let Some(c) = TAP_SUBTEST.captures(s) {
            self.stack.truncate(c[1].len() / 4);
            self.stack.push(clean(&c[2], MAX_NAME));
            self.last = None;
            return true;
        }
        if let Some(c) = TAP_POINT.captures(s) {
            let depth = c[1].len() / 4;
            self.stack.truncate(depth);
            let (name, directive) = match c[3].rsplit_once(" # ") {
                Some((n, d)) => (n.to_string(), d.to_ascii_uppercase()),
                None => (c[3].to_string(), String::new()),
            };
            let state = if directive.starts_with("SKIP") || directive.starts_with("TODO") {
                TestState::Skipped
            } else if c.get(2).is_some() {
                TestState::Failed
            } else {
                TestState::Passed
            };
            let suite = self.stack.join(" › ");
            self.last = self.set(&suite, &name, state, None, 1);
            return true;
        }
        if s.trim() == "..." && self.last.take().is_some() {
            return true;
        }
        if let (Some(c), Some(i)) = (TAP_FIELD.captures(s), self.last) {
            match &c[1] {
                "duration_ms" => {
                    self.tests[i].ms = c[2]
                        .parse::<f64>()
                        .ok()
                        .filter(|m| m.is_finite() && *m >= 0.0)
                }
                "error" if self.tests[i].state == TestState::Failed => self.detail(i, &c[2]),
                // A suite is not a test: only what is in it counts.
                "type" if &c[2] == "suite" && i + 1 == self.tests.len() => {
                    if let Some(t) = self.tests.pop() {
                        self.fresh.pop_back();
                        self.done -= 1;
                        if let Some(k) = Self::slot(t.state) {
                            self.counts[k] -= 1;
                        }
                        self.index.remove(&(t.suite, t.name));
                    }
                    self.last = None;
                }
                _ => {}
            }
            return true;
        }
        if s.starts_with("✖ failing tests:") {
            self.repeats = true; // everything after this line was reported already
            return true;
        }
        if self.repeats {
            return s.starts_with('✖') || s.starts_with("test at ");
        }
        if let Some(c) = SPEC_SUITE.captures(s) {
            let depth = c[1].len() / 2;
            let name = clean(&c[2], MAX_NAME);
            // Older Node repeats the suite's line at its end.
            let closes = self.stack.get(depth) == Some(&name);
            self.stack.truncate(depth);
            if !closes {
                self.stack.push(name);
            }
            return true;
        }
        if let Some(c) = SPEC_TEST.captures(s) {
            let depth = c[1].len() / 2;
            let name = clean(&c[3], MAX_NAME);
            let closes = self.stack.get(depth) == Some(&name);
            self.stack.truncate(depth);
            if !closes {
                let state = match &c[2] {
                    "✔" => TestState::Passed,
                    "✖" => TestState::Failed,
                    _ => TestState::Skipped,
                };
                let suite = self.stack.join(" › ");
                self.set(
                    &suite,
                    &name,
                    state,
                    c.get(4).and_then(|m| m.as_str().parse().ok()),
                    1,
                );
            }
            return true;
        }
        false
    }

    /// Jest names a file before its tests; a file without test lines (not verbose) counts as one result.
    fn close_file(&mut self) {
        if let Some((passed, file, before)) = self.file.take() {
            if self.done == before {
                let state = if passed {
                    TestState::Passed
                } else {
                    TestState::Failed
                };
                self.set(&file, "(file)", state, None, 1);
            }
        }
    }

    /// The totals line of vitest and jest: what they did not list (passing files) is added as a number.
    fn js_totals(&mut self, s: &str) {
        self.close_file();
        self.detail_for = None;
        for m in JS_COUNT.captures_iter(s) {
            let state = match &m[2] {
                "passed" => TestState::Passed,
                "failed" => TestState::Failed,
                _ => TestState::Skipped,
            };
            let n = m[1].parse::<u64>().unwrap_or(0).min(1_000_000);
            let have = Self::slot(state).map_or(0, |k| self.counts[k]);
            if n > have {
                self.set(
                    "",
                    &format!("({}, not listed)", state.name()),
                    state,
                    None,
                    n - have,
                );
            }
        }
    }

    fn js(&mut self, s: &str) -> bool {
        if JS_TOTALS.is_match(s) {
            self.js_totals(s);
            return true;
        }
        if s.starts_with("Summary of all failing tests")
            || s.contains("⎯ Failed Tests")
            || s.contains("⎯ Failed Suites")
        {
            self.close_file();
            self.repeats = true;
            return true;
        }
        if self.repeats {
            // vitest explains the failures here; jest has done so already.
            if let Some(c) = JS_FAIL.captures(s) {
                let full = clean(&c[2], MAX_NAME);
                let short = full.rsplit(" > ").next().unwrap_or(&full).to_string();
                let file = clean(&c[1], MAX_NAME);
                let find = |n: String| self.index.get(&(file.clone(), n)).copied();
                self.detail_for = find(full.clone())
                    .or_else(|| find(short))
                    .filter(|i| self.tests[*i].detail.is_empty());
                return true;
            }
            if let Some(i) = self.detail_for {
                self.detail(i, s);
                return true;
            }
            return false;
        }
        if let Some(c) = JS_FILE_RESULT.captures(s) {
            self.close_file();
            self.detail_for = None;
            self.suite = c[2].to_string();
            self.file = Some((&c[1] == "PASS", c[2].to_string(), self.done));
            return true;
        }
        if let Some(c) = JS_VITEST_FILE.captures(s) {
            self.suite = c[2].to_string();
            let total: u64 = c[3].parse().unwrap_or(0).min(1_000_000);
            let (mut failed, mut skipped) = (0, 0);
            for m in JS_COUNT.captures_iter(&c[4]) {
                let n: u64 = m[1].parse().unwrap_or(0).min(1_000_000);
                if &m[2] == "failed" {
                    failed += n
                } else {
                    skipped += n
                }
            }
            // The failed ones follow by name.
            let file = self.suite.clone();
            for (st, n) in [
                (TestState::Passed, total.saturating_sub(failed + skipped)),
                (TestState::Skipped, skipped),
            ] {
                if n > 0 {
                    self.set(&file, &format!("({})", st.name()), st, None, n);
                }
            }
            return true;
        }
        if let Some(c) = JS_BULLET.captures(s).filter(|_| self.file.is_some()) {
            // "● suite › name" with the reason below; in verbose mode the test was listed already.
            let full = clean(&c[1], MAX_NAME);
            let short = full.rsplit(" › ").next().unwrap_or(&full).to_string();
            let key = (clean(&self.suite, MAX_NAME), short);
            self.detail_for = match self.index.get(&key).copied() {
                Some(i) => Some(i),
                None if full.starts_with("Console") => None,
                None => {
                    let suite = self.suite.clone();
                    self.set(&suite, &full, TestState::Failed, None, 1)
                }
            };
            return true;
        }
        if let Some(c) = JS_TEST.captures(s) {
            let state = match &c[1] {
                "✓" | "√" => TestState::Passed,
                "✕" | "×" => TestState::Failed,
                _ => TestState::Skipped,
            };
            let ms = c.get(3).and_then(|m| m.as_str().parse::<f64>().ok());
            let ms = ms.map(|x| {
                if c.get(4).is_some_and(|u| u.as_str() == "s") {
                    x * 1000.0
                } else {
                    x
                }
            });
            // vitest --reporter=verbose: "file > suite > name"
            let (suite, name) = match c[2].split_once(" > ") {
                Some((f, rest)) if f.contains('.') => (f.to_string(), rest.to_string()),
                _ => (
                    self.suite.clone(),
                    c[2].trim_start_matches("skipped ").to_string(),
                ),
            };
            // vitest lists a failing file's other tests too, after it has counted them.
            self.ungroup(&suite, state);
            self.last = self.set(&suite, &name, state, ms, 1);
            self.detail_for = None;
            return true;
        }
        if let (Some(c), Some(i)) = (JS_ARROW.captures(s), self.last) {
            self.detail(i, &c[1]);
            return true;
        }
        if s.starts_with("Test Suites:") {
            self.close_file();
            self.detail_for = None;
            return true;
        }
        if let Some(i) = self.detail_for {
            self.detail(i, s);
            return true;
        }
        false
    }

    /// The command has ended: tests without a result are marked, and details of passed tests are dropped.
    pub fn finish(&mut self) {
        self.close_file();
        for t in &mut self.tests {
            if t.state == TestState::Running {
                t.state = TestState::Unfinished;
            }
            if t.state == TestState::Passed {
                t.detail.clear();
            }
        }
        self.counts[3] = 0;
    }
}

/// "12 ms" or "3.4 s".
fn took(ms: f64) -> String {
    if ms < 1000.0 {
        format!("{ms:.0} ms")
    } else {
        format!("{:.1} s", ms / 1000.0)
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// True for a run id: `r_`, 12 hex of the start time, 8 random hex. It becomes a file name, so nothing else passes
/// (CWE-22).
pub fn is_run_id(s: &str) -> bool {
    s.len() == 22
        && s.starts_with("r_")
        && s[2..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// The saved runs, one owner-only JSON file each in `<data dir>/rail/`.
pub struct RailStore {
    dir: PathBuf,
}

impl RailStore {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            dir: data_dir.join("rail"),
        }
    }

    fn path(&self, id: &str) -> Result<PathBuf, String> {
        if !is_run_id(id) {
            return Err(
                "A run id looks like r_ and 20 hex characters (see `nexus rail list`).".into(),
            );
        }
        Ok(self.dir.join(format!("{id}.json")))
    }

    /// Ids of the saved runs, newest first.
    fn ids(&self) -> Vec<String> {
        let mut out: Vec<String> = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .take(10_000)
            .filter_map(|e| {
                e.file_name()
                    .to_string_lossy()
                    .strip_suffix(".json")
                    .map(str::to_string)
            })
            .filter(|id| is_run_id(id))
            .collect();
        out.sort_by(|a, b| b.cmp(a));
        out
    }

    /// Makes room for a new run: the newest [`MAX_RUNS`] - 1 stay. A file another program holds open (Windows) stays
    /// until the next time.
    fn prune(&self) {
        for id in self.ids().into_iter().skip(MAX_RUNS - 1) {
            let _ = std::fs::remove_file(self.dir.join(format!("{id}.json")));
        }
    }

    fn save(&self, id: &str, v: &Value) -> Result<(), String> {
        crate::fsutil::ensure_private_dir(&self.dir)
            .map_err(|_| "Could not make the rail folder.".to_string())?;
        crate::fsutil::write_file_atomic(&self.path(id)?, v.to_string().as_bytes())
            .map_err(|_| "Could not save the rail state.".to_string())
    }

    /// One run. A run whose rail is gone (killed, power cut) is shown as `lost`, not as running for ever.
    pub fn load(&self, id: &str) -> Result<Value, String> {
        let t = crate::fsutil::read_text_capped(&self.path(id)?, MAX_STATE_BYTES + 1024)
            .map_err(|_| "Could not read that run.".to_string())?
            .ok_or("No such run.")?;
        let mut v: Value =
            serde_json::from_str(&t).map_err(|_| "That run's file is damaged.".to_string())?;
        if v["id"] != id || !v["tests"].is_array() {
            return Err("That run's file is damaged.".into());
        }
        if v["state"] == "running"
            && now_ms().saturating_sub(v["updatedAt"].as_u64().unwrap_or(0)) > STALE_MS
        {
            v["state"] = json!("lost");
        }
        Ok(v)
    }

    /// The saved runs, newest first, without their tests and text. Damaged files are left out.
    pub fn list(&self) -> Vec<Value> {
        self.ids()
            .into_iter()
            .take(MAX_RUNS)
            .filter_map(|id| self.load(&id).ok())
            .map(|mut v| {
                if let Some(o) = v.as_object_mut() {
                    o.remove("tests");
                    o.remove("tail");
                }
                v
            })
            .collect()
    }
}

/// What a finished rail is about to report, or a running one now.
struct Status {
    state: &'static str,
    exit: Option<i32>,
    ended: Option<u64>,
}

/// Builds the state file, at most [`MAX_STATE_BYTES`]: failures and the last lines matter most, so passed tests go
/// first, then other tests from the end.
fn state_json(id: &str, command: &str, started: u64, rail: &Rail, tail: &str, s: &Status) -> Value {
    let row = |t: &Test| {
        json!({"suite": redact(&t.suite), "name": redact(&t.name), "state": t.state.name(), "ms": t.ms, "count": t.count,
            "detail": if t.state == TestState::Passed { String::new() } else { redact(&t.detail) }})
    };
    let mut tests: Vec<Value> = Vec::new();
    let mut size = 0;
    let mut cut = rail.cut;
    let budget = MAX_STATE_BYTES - 2 * TAIL_BYTES - 8 * 1024;
    // Two passes keep the order: first find out what fits (not passed first), then list it.
    let mut keep = vec![false; rail.tests.len()];
    for passed in [false, true] {
        for (i, t) in rail.tests.iter().enumerate() {
            if (t.state == TestState::Passed) == passed && t.count > 0 {
                // Six bytes per character is the most JSON escaping can make of cleaned text.
                size += 120
                    + 6 * (t.suite.len() + t.name.len())
                    + if passed { 0 } else { 6 * t.detail.len() };
                keep[i] = size <= budget;
                if !keep[i] {
                    cut += t.count;
                }
            }
        }
    }
    for (t, k) in rail.tests.iter().zip(&keep) {
        if *k {
            tests.push(row(t));
        }
    }
    json!({
        "v": 1, "id": id, "command": redact(command), "format": rail.format().map(Format::name), "state": s.state,
        "exitCode": s.exit, "startedAt": started, "updatedAt": now_ms(), "endedAt": s.ended,
        "counts": {"passed": rail.counts[0], "failed": rail.counts[1], "skipped": rail.counts[2], "running": rail.counts[3]},
        "tests": tests, "testsLeftOut": cut, "tail": redact(tail),
    })
}

/// The last lines of raw output as plain text, cut at a line start so that no half secret slips past the redaction.
fn tail_lines(raw: &VecDeque<u8>, truncated: bool) -> String {
    let (a, b) = raw.as_slices();
    let bytes = [a, b].concat();
    let start = if truncated {
        bytes
            .iter()
            .position(|b| *b == b'\n')
            .map_or(bytes.len(), |i| i + 1)
    } else {
        0
    };
    let mut out = String::new();
    for l in String::from_utf8_lossy(&bytes[start..]).lines() {
        out.push_str(&clean(
            l.trim_end_matches('\r').rsplit('\r').next().unwrap_or(""),
            2_000,
        ));
        out.push('\n');
    }
    out
}

/// Refuses `nexus rail ...` as a command of an agent or of a check a model approves.
///
/// SECURITY: a rail runs whatever follows `--` without a question. As an agent's command it would hide a shell or a
/// destructive program from the rules that look at the program name (CWE-78, OWASP LLM06, NIST AC-6).
pub fn agent_refusal(argv: &[String]) -> Option<&'static str> {
    let base = argv
        .first()?
        .rsplit(['/', '\\'])
        .next()?
        .to_ascii_lowercase();
    (base.trim_end_matches(".exe") == "nexus" && argv.iter().skip(1).any(|a| a == "rail"))
        .then_some("Only the person starts a test rail; run the test command itself.")
}

/// Which rail lines to print.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Show {
    /// A line per test when the command does not print readable ones itself (`go test -json`), else only the summary.
    Auto,
    All,
    /// Failed tests only.
    Failures,
}

/// What to run.
pub struct RunSpec {
    pub argv: Vec<String>,
    pub format: Option<Format>,
    pub show: Show,
}

/// What a reader thread and the waiting thread share.
struct Shared {
    rail: Rail,
    raw: VecDeque<u8>,
    truncated: bool,
    active: Instant,
    dirty: bool,
}

/// Copies one stream of the command to ours and lets the parser read along.
fn pump(
    mut from: impl Read,
    mut to: impl Write,
    notes: &Mutex<()>,
    shared: &Mutex<Shared>,
    show: Show,
) {
    let mut lines = Lines::default();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        // The command's own output goes first and whole. When our reader is gone (`| head`), this pipe is closed
        // too, so the command learns it the way it would without a rail.
        if to.write_all(&buf[..n]).and_then(|()| to.flush()).is_err() {
            break;
        }
        let fresh = {
            let mut s = shared.lock().unwrap_or_else(|e| e.into_inner());
            lines.push(&buf[..n], &mut |l| s.rail.line(l));
            // One test at a time, cargo prints "test NAME ... " first and the result later: that test runs now.
            if lines.buf.starts_with(b"test ") && lines.buf.ends_with(b" ... ") {
                let begun = String::from_utf8_lossy(&lines.buf).into_owned();
                s.rail.line(&begun);
            }
            s.raw.extend(&buf[..n]);
            let extra = s.raw.len().saturating_sub(TAIL_BYTES);
            s.truncated |= extra > 0;
            s.raw.drain(..extra);
            s.active = Instant::now();
            s.dirty = true;
            fresh_lines(&mut s.rail, show)
        };
        print_notes(&fresh, notes);
    }
    let fresh = {
        let mut s = shared.lock().unwrap_or_else(|e| e.into_inner());
        lines.flush(&mut |l| s.rail.line(l));
        fresh_lines(&mut s.rail, show)
    };
    print_notes(&fresh, notes);
}

fn fresh_lines(rail: &mut Rail, show: Show) -> Vec<String> {
    let all = show == Show::All || (show == Show::Auto && rail.format() == Some(Format::GoJson));
    let lines: Vec<String> = rail.fresh.drain(..).collect();
    lines
        .into_iter()
        .filter(|l| all || (show == Show::Failures && l.starts_with("rail failed")))
        .collect()
}

fn print_notes(lines: &[String], notes: &Mutex<()>) {
    if !lines.is_empty() {
        let _one = notes.lock().unwrap_or_else(|e| e.into_inner());
        // `let _`: a closed stderr must not end the command.
        let _ = std::io::stderr().write_all((lines.join("\n") + "\n").as_bytes());
    }
}

/// Starts the command so that it cannot outlive this process.
fn start(argv: &[String]) -> Result<Child, String> {
    let (program, args) = argv.split_first().ok_or("Give a command after `--`.")?;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::io::IsTerminal;
        use std::os::unix::process::CommandExt;
        // With a terminal the command stays in our group, so it can read the keyboard and gets Ctrl+C itself. Without
        // one it leads its own group, so a stop reaches the helpers it started too.
        if !std::io::stdin().is_terminal() {
            cmd.process_group(0);
        }
        #[cfg(target_os = "linux")]
        {
            let parent = std::process::id() as libc::pid_t;
            // SAFETY: only async-signal-safe calls between fork and exec (prctl, getppid, _exit).
            unsafe {
                cmd.pre_exec(move || {
                    // SECURITY: the kernel ends the command when the rail dies, however it dies (CWE-404).
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                    if libc::getppid() != parent {
                        libc::_exit(1); // the rail died before the line above
                    }
                    Ok(())
                });
            }
        }
    }
    let child = cmd.spawn().map_err(|e| {
        let why = match e.kind() {
            std::io::ErrorKind::NotFound => "the program was not found",
            std::io::ErrorKind::PermissionDenied => "the program may not be run",
            _ => "it did not start",
        };
        format!("could not run {}: {why}", clean(program, 200))
    })?;
    #[cfg(windows)]
    let _ = crate::spawn::assign_to_job(child.id());
    Ok(child)
}

/// The interrupt signal's number (Ctrl+C), also used as its name on Windows.
const SIGINT: i32 = 2;

/// Hands a stop signal on to the command (`hard`: ends it at once).
fn stop(child: &mut Child, sig: i32, hard: bool) {
    #[cfg(unix)]
    {
        use std::io::IsTerminal;
        let pid = child.id() as libc::pid_t;
        let sig = if hard { libc::SIGKILL } else { sig };
        // SAFETY: kill only sends a signal; the child is ours and not reaped yet, so the id cannot be another
        // program's. A negative id means the group it leads (see start).
        unsafe {
            libc::kill(
                if std::io::stdin().is_terminal() {
                    pid
                } else {
                    -pid
                },
                sig,
            );
        }
    }
    #[cfg(not(unix))]
    if hard {
        let _ = (child.kill(), sig);
    }
}

/// Reports the number of every stop signal this process gets (Ctrl+C, SIGTERM, a closed terminal) on `tx`.
fn listen(tx: Sender<i32>) {
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        rt.block_on(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};
                let (Ok(mut a), Ok(mut b), Ok(mut c)) =
                    (signal(SignalKind::interrupt()), signal(SignalKind::terminate()), signal(SignalKind::hangup()))
                else {
                    return;
                };
                loop {
                    let sig = tokio::select! {
                        _ = a.recv() => libc::SIGINT, _ = b.recv() => libc::SIGTERM, _ = c.recv() => libc::SIGHUP
                    };
                    if tx.send(sig).is_err() {
                        return;
                    }
                }
            }
            #[cfg(not(unix))]
            while tokio::signal::ctrl_c().await.is_ok() {
                if tx.send(SIGINT).is_err() {
                    return;
                }
            }
        });
    });
}

/// The exit code to end with: the command's own; `128 + signal` when a signal ended it, as shells report it.
fn exit_code(st: ExitStatus) -> i32 {
    #[cfg(unix)]
    if let Some(sig) = std::os::unix::process::ExitStatusExt::signal(&st) {
        return 128 + sig;
    }
    st.code().unwrap_or(1)
}

/// Runs a command with the rail beside it and returns the command's own exit code. `data_dir` is the NEXUS data folder;
/// without one, or when it cannot be written, the command still runs and only the desktop view is missing.
///
/// # Errors
/// A text for the person when an agent started it, or when the command could not be started.
pub fn run(spec: &RunSpec, data_dir: Option<&Path>) -> Result<i32, String> {
    // SECURITY: a rail asks nothing, so it is the person's tool only (NIST AC-6; see agent_refusal).
    if std::env::var_os(AGENT_ENV).is_some() {
        return Err(
            "only the person starts a test rail; an agent runs the test command itself".into(),
        );
    }
    let started = now_ms();
    let id = format!(
        "r_{:012x}{}",
        started & 0xffff_ffff_ffff,
        crate::rng::random_hex(4).map_err(|_| "no random numbers from the system".to_string())?
    );
    let command = clean(&spec.argv.join(" "), 500);
    let format = spec.format.or_else(|| Format::from_argv(&spec.argv));
    let (tx, signals) = channel();
    listen(tx);
    let mut child = start(&spec.argv)?;
    let shared = Arc::new(Mutex::new(Shared {
        rail: Rail::new(format),
        raw: VecDeque::new(),
        truncated: false,
        active: Instant::now(),
        dirty: true,
    }));
    let notes = Arc::new(Mutex::new(()));
    let show = spec.show;
    let mut readers = Vec::new();
    if let Some(o) = child.stdout.take() {
        let (n, s) = (notes.clone(), shared.clone());
        readers.push(std::thread::spawn(move || {
            pump(o, std::io::stdout(), &n, &s, show)
        }));
    }
    if let Some(e) = child.stderr.take() {
        let (n, s) = (notes.clone(), shared.clone());
        readers.push(std::thread::spawn(move || {
            pump(e, std::io::stderr(), &n, &s, show)
        }));
    }
    let store = data_dir.map(RailStore::new);
    if let Some(s) = &store {
        s.prune();
    }
    let mut save_failed = false;
    let mut save = |status: &Status| {
        let Some(st) = &store else { return };
        let v = {
            let mut s = shared.lock().unwrap_or_else(|e| e.into_inner());
            s.dirty = false;
            state_json(
                &id,
                &command,
                started,
                &s.rail,
                &tail_lines(&s.raw, s.truncated),
                status,
            )
        };
        if let Err(e) = st.save(&id, &v) {
            if !std::mem::replace(&mut save_failed, true) {
                eprintln!("nexus rail: {e} The command goes on; the desktop does not show it.");
            }
        }
    };
    let running = Status {
        state: "running",
        exit: None,
        ended: None,
    };
    save(&running);
    let terminal = std::io::IsTerminal::is_terminal(&std::io::stdin());
    let (mut saved, mut asked, mut signalled) = (Instant::now(), None::<Instant>, 0);
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {}
            Err(_) => return Err("lost the command".into()),
        }
        match signals.recv_timeout(Duration::from_millis(25)) {
            Ok(sig) => {
                signalled += 1;
                // Ctrl+C at a terminal reaches the command directly, and a runner may take its time to clean up and
                // print what it has; only the third one ends it. Any other signal came to the rail alone.
                if sig == SIGINT && (terminal || cfg!(windows)) {
                    if signalled > 2 {
                        stop(&mut child, sig, true);
                    }
                } else {
                    stop(&mut child, sig, signalled > 1);
                    asked.get_or_insert_with(Instant::now);
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => std::thread::sleep(Duration::from_millis(25)),
        }
        if asked.is_some_and(|t| t.elapsed() > GRACE) {
            stop(&mut child, SIGINT, true);
        }
        let dirty = shared.lock().unwrap_or_else(|e| e.into_inner()).dirty;
        if (dirty && saved.elapsed() > WRITE_EVERY) || saved.elapsed() > HEARTBEAT {
            save(&running);
            saved = Instant::now();
        }
    };
    // The rest of the output: until both streams end, or are silent for a while because a background process that the
    // command left behind still holds them open.
    let ended = Instant::now();
    while readers.iter().any(|r| !r.is_finished()) {
        let active = shared.lock().unwrap_or_else(|e| e.into_inner()).active;
        if ended.elapsed() > DRAIN && active.elapsed() > DRAIN {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let (code, stopped) = (exit_code(status), signalled > 0);
    let summary = {
        let mut s = shared.lock().unwrap_or_else(|e| e.into_inner());
        s.rail.finish();
        summary(&s.rail, code, stopped, now_ms().saturating_sub(started))
    };
    let state = if stopped {
        "stopped"
    } else if code == 0 {
        "passed"
    } else {
        "failed"
    };
    save(&Status {
        state,
        exit: Some(code),
        ended: Some(now_ms()),
    });
    print_notes(&summary, &notes);
    Ok(code)
}

/// The lines at the end: counts, failed tests by name, and the verdict, which is the exit code alone.
fn summary(rail: &Rail, code: i32, stopped: bool, ms: u64) -> Vec<String> {
    let [passed, failed, skipped, _] = rail.counts;
    let mut out = Vec::new();
    for t in rail
        .tests
        .iter()
        .filter(|t| t.state == TestState::Failed && t.count > 0)
        .take(20)
    {
        let suite = if t.suite.is_empty() {
            String::new()
        } else {
            format!("{} › ", t.suite)
        };
        out.push(format!("rail: failed {suite}{}", t.name));
    }
    let open = rail
        .tests
        .iter()
        .filter(|t| t.state == TestState::Unfinished)
        .count();
    let tests = if passed + failed + skipped == 0 && open == 0 {
        "no test results recognised in the output".to_string()
    } else {
        let more = if open > 0 {
            format!(", {open} without a result")
        } else {
            String::new()
        };
        format!("{passed} passed, {failed} failed, {skipped} skipped{more}")
    };
    let verdict = if stopped {
        "stopped"
    } else if code == 0 {
        "the command passed"
    } else {
        "the command failed"
    };
    out.push(format!(
        "rail: {tests}; {verdict} (exit code {code}) in {}",
        took(ms as f64)
    ));
    if passed + failed > 0 && (code == 0) != (failed == 0) && !stopped {
        out.push("rail: the exit code decides; the test results above say something else (retries, or a failure outside the tests)".into());
    }
    out
}

fn usage() -> &'static str {
    "nexus rail: run a test command unchanged and see its tests while it runs\n\
     \n\
     usage:\n\
     \x20 nexus rail run [--format NAME] [--lines auto|all|failures] [--nexus-data-dir=PATH] -- COMMAND ARGS...\n\
     \x20 nexus rail list [--json]        the last 20 runs, newest first\n\
     \x20 nexus rail show [ID] [--json]   one run (default: the newest)\n\
     \n\
     options of run:\n\
     \x20 --format NAME    auto (default: from the command, else from the output), cargo, go-json, go, pytest,\n\
     \x20                  node (node --test), js (vitest, jest), plain (read no tests)\n\
     \x20 --lines WHAT     rail lines on stderr: auto (default: one per test only where the command prints none that\n\
     \x20                  people can read, as go test -json), all, failures; the summary always comes\n\
     \n\
     The command gets your keyboard, folder and environment; its output passes through unchanged and the exit code is its\n\
     own. It sees a pipe, not a terminal, so some runners drop their colours. Only a person starts a rail: an agent's\n\
     command and an approved check are refused.\n"
}

/// `nexus rail ...`. Returns the exit code: the command's own for `run`; else 0, 1 (failed) or 2 (wrong usage).
pub fn cli_main(args: &[String], default_dir: Option<PathBuf>) -> i32 {
    let split = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let (own, command) = (&args[..split], args.get(split + 1..).unwrap_or(&[]));
    let bad = |m: &str| {
        eprintln!("nexus rail: {m} (nexus rail --help)");
        2
    };
    if own.is_empty() || own.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage());
        return if own.is_empty() { 2 } else { 0 };
    }
    let mut dir = default_dir;
    let (mut format, mut show, mut as_json, mut id) = (None, Show::Auto, false, None);
    let sub = own[0].as_str();
    let mut it = own[1..].iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--json" if sub != "run" => as_json = true,
            "--format" if sub == "run" => match it
                .next()
                .ok_or("--format needs a name".to_string())
                .and_then(|v| Format::parse(v))
            {
                Ok(f) => format = f,
                Err(e) => return bad(&e),
            },
            "--lines" if sub == "run" => match it.next().map(String::as_str) {
                Some("auto") => show = Show::Auto,
                Some("all") => show = Show::All,
                Some("failures") => show = Show::Failures,
                _ => return bad("--lines is one of auto, all, failures"),
            },
            x if x.starts_with("--nexus-data-dir=") => {
                dir = Some(PathBuf::from(&x["--nexus-data-dir=".len()..]))
            }
            x if sub == "show" && id.is_none() && !x.starts_with('-') => id = Some(x.to_string()),
            _ => return bad("unknown option; the test command goes after `--`"),
        }
    }
    if dir.as_ref().is_some_and(|d| !d.is_absolute()) {
        return bad("--nexus-data-dir must be an absolute folder");
    }
    if sub == "run" {
        if command.is_empty() {
            return bad("give the test command after `--`");
        }
        let spec = RunSpec {
            argv: command.to_vec(),
            format,
            show,
        };
        return run(&spec, dir.as_deref()).unwrap_or_else(|e| {
            eprintln!("nexus rail: {e}");
            // What a shell answers for a program it cannot start.
            127
        });
    }
    let Some(store) = dir.as_deref().map(RailStore::new) else {
        return bad("cannot tell where the NEXUS data folder is; pass --nexus-data-dir=PATH");
    };
    match sub {
        "list" => {
            let l = store.list();
            if as_json {
                println!("{}", json!({"runs": l}));
            } else if l.is_empty() {
                println!("no runs yet; start one with: nexus rail run -- COMMAND");
            } else {
                l.iter().for_each(|v| println!("{}", one_line(v)));
            }
            0
        }
        "show" => {
            let Some(id) = id.or_else(|| store.ids().into_iter().next()) else {
                eprintln!("nexus rail: no runs yet");
                return 1;
            };
            match store.load(&id) {
                Ok(v) if as_json => println!("{v}"),
                Ok(v) => {
                    println!("{}", one_line(&v));
                    for t in v["tests"].as_array().into_iter().flatten() {
                        let s = |k: &str| clean(t[k].as_str().unwrap_or(""), MAX_DETAIL);
                        let suite = if s("suite").is_empty() {
                            String::new()
                        } else {
                            format!("{} › ", s("suite"))
                        };
                        println!("  {:<10} {suite}{}", s("state"), s("name"));
                    }
                }
                Err(e) => {
                    eprintln!("nexus rail: {e}");
                    return 1;
                }
            }
            0
        }
        _ => bad("rail takes run, list or show"),
    }
}

fn one_line(v: &Value) -> String {
    let n = |k: &str| v["counts"][k].as_u64().unwrap_or(0);
    format!(
        "{}  {:<7}  {} passed, {} failed, {} skipped  {}",
        v["id"].as_str().unwrap_or(""),
        clean(v["state"].as_str().unwrap_or(""), 20),
        n("passed"),
        n("failed"),
        n("skipped"),
        clean(v["command"].as_str().unwrap_or(""), 200)
    )
}

#[cfg(test)]
#[path = "rail_tests.rs"]
mod tests;
