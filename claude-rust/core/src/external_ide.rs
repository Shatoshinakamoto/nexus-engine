//! File: claude-rust/core/src/external_ide.rs
//!
//! Purpose: the part of the external IDE contract (docs/files/external-ide-contract.md, `nexus-external-ide`
//!          version 1, plan row FQK-43) that needs no Windows call: the table of registered IDEs, the fixed command
//!          lines, how an exit code becomes the text on the tile, and how the one text line is read. It also holds
//!          the two switches of the optional Kairos tile (plan row FQK-4).
//!          Nothing here starts a program. The part that starts the control program on Windows is not built yet, and
//!          [`REGISTERED`] is empty, because the names in section 2 of the contract are not decided.
//! Inputs:  the untrusted first line of a control program, its exit code.
//! Outputs: fixed words for the tile, and the few checked fields of the line.
//! Security controls:
//!  - The line is untrusted text: at most 4,096 bytes, ASCII, one flat object, every field checked, unknown fields
//!    ignored (CWE-20, CWE-400). It only chooses fixed words; it never becomes a command, a link or a prompt.
//!  - Command lines hold constants only (CWE-88).
//!  - The optional tile is left out of normal builds (NIST SP 800-53 CM-7).
//! Dependencies: serde_json (already used here).
//! Origin: written from the contract page of this repository. No Kairos code was used.

use serde_json::{Map, Value};

/// The version of the contract page that this file follows.
pub const CONTRACT: u32 = 1;
/// Longest text line, with its line break (section 6).
pub const MAX_LINE: usize = 4_096;
/// How long `health` and `open` may take, in milliseconds (section 4).
pub const HEALTH_WAIT_MS: u32 = 3_000;
pub const OPEN_WAIT_MS: u32 = 30_000;

/// True when this build may show the switch "Show other IDEs (experimental)".
/// Off in every public release: the build setting `experimental-external-ide` is not a default feature, and plan 4.2
/// lists the four conditions for it. It is on in this crate's own tests, so that the rules behind it are tested.
pub const fn tile_allowed() -> bool {
    cfg!(any(test, feature = "experimental-external-ide"))
}

/// Where the original Kairos puts its Windows command file, below the person's profile folder. The path is a fact from
/// its public install guide (docs/install.md, section "Uninstall", read by the fork's thread on 2026-12-26). A person
/// can choose another folder there, so a missing file does not prove that Kairos is missing.
pub const KAIROS_WINDOWS_COMMAND: [&str; 3] = [".local", "bin", "kairos.cmd"];

/// One row of the table in section 2 of the contract page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registered {
    pub id: &'static str,
    /// File name of the control program.
    pub program: &'static str,
    /// `product` and `licence` must be answered exactly like this.
    pub product: &'static str,
    pub licence: &'static str,
}

/// The registered IDEs. Empty until the owner has approved the names in section 2 of the contract page.
pub const REGISTERED: &[Registered] = &[];

/// The three commands of the control program (section 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Version,
    Health,
    Open,
}

impl Command {
    pub fn name(self) -> &'static str {
        match self {
            Command::Version => "version",
            Command::Health => "health",
            Command::Open => "open",
        }
    }

    /// The complete list of arguments. Constants only (CWE-88).
    pub fn arguments(self) -> [String; 3] {
        let (option, value) = match self {
            Command::Version => ("--contract", CONTRACT),
            Command::Health => ("--wait-ms", HEALTH_WAIT_MS),
            Command::Open => ("--wait-ms", OPEN_WAIT_MS),
        };
        [self.name().into(), option.into(), value.to_string()]
    }

    /// How long NEXUS waits, in milliseconds, counted from the moment the start call has returned (section 7).
    pub fn patience_ms(self) -> u32 {
        match self {
            Command::Version => 5_000,
            Command::Health => HEALTH_WAIT_MS + 2_000,
            Command::Open => OPEN_WAIT_MS + 2_000,
        }
    }

    /// The exit code as the contract counts it: a code that this command must not use, any unknown code and a crash
    /// (None) are 1. A call that NEXUS ended because the time was over is passed in as 30.
    pub fn counted(self, code: Option<i32>) -> i32 {
        let known: &[i32] = match self {
            Command::Version => &[0, 1, 10, 11],
            Command::Health => &[0, 1, 10, 20, 21, 22, 23, 30, 40],
            Command::Open => &[0, 1, 10, 12, 20, 21, 22, 23, 30, 40, 41],
        };
        code.filter(|c| known.contains(c)).unwrap_or(1)
    }
}

/// What the tile says after `health`, and whether Open is on (section 5, third and fourth column).
/// @param code a code from [`Command::counted`].
pub fn after_health(code: i32) -> (&'static str, bool) {
    match code {
        0 => ("Running", true),
        20 => ("Not running", true),
        21 => ("Starting", true),
        22 => ("Waiting for you in its window", true),
        23 => ("Needs attention", true),
        30 => ("Unknown: it did not answer", true),
        40 => ("Cannot be opened. Repair or reinstall it", false),
        _ => ("Unknown: the check failed", false),
    }
}

/// What stays next to the state after `open` (section 5, last column), and whether the button stays off until
/// Check again succeeds. None after code 0.
pub fn after_open(code: i32) -> Option<(&'static str, bool)> {
    match code {
        0 => None,
        12 => Some(("Start NEXUS without administrator rights to use this IDE", true)),
        20 => Some(("Could not be opened", false)),
        21 | 30 => Some(("Still starting. The window may still appear", false)),
        22 => Some(("Waiting for you in the IDE's own window", false)),
        23 => Some(("Opened, but it needs attention", false)),
        40 => Some(("Cannot be opened. Repair or reinstall it", false)),
        41 => Some(("Cannot be opened from here. Start the IDE from the Start menu", false)),
        _ => Some(("Could not be opened", true)),
    }
}

/// NEXUS's own sentence for a `reason` word, or "no details" (section 6). The word itself is never shown.
/// @param code the exit code the word came with; each code has its own words.
pub fn reason_text(code: i32, word: &str) -> &'static str {
    match (code, word) {
        (1, "damaged") => "A part of the IDE is damaged.",
        (1, "internal_error") => "The IDE reported an error of its own.",
        (21, "updating") => "The IDE is installing an update.",
        (23, "version_mismatch") => "Its parts have different versions.",
        (23, "part_failed") => "One of its parts has stopped.",
        (40, "sign_in_failed") => "Its background parts refuse this program.",
        (40, "other_account") => "Its background parts belong to another Windows account.",
        _ => "no details",
    }
}

/// The checked answer of `version`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionAnswer {
    pub product: String,
    pub version: String,
    pub licence: String,
    pub official: Option<bool>,
    pub commit: Option<String>,
    pub source_url: Option<String>,
}

/// Takes the first line of the output and reads it as one flat JSON object (section 6).
/// @returns None when there is no line break within [`MAX_LINE`] bytes, for text that is not ASCII, for anything but
/// one object, and for a value that is an object, a list, null or not a whole number.
fn read_line(output: &[u8]) -> Option<Map<String, Value>> {
    let end = output.iter().take(MAX_LINE).position(|&b| b == b'\n')?;
    let line = &output[..end];
    if !line.is_ascii() {
        return None;
    }
    let Value::Object(fields) = serde_json::from_slice(line).ok()? else { return None };
    let flat = |v: &Value| v.is_string() || v.is_boolean() || v.is_i64() || v.is_u64();
    fields.values().all(flat).then_some(fields)
}

/// Text of at most `max` characters without control characters and without characters that change the reading order.
fn text(fields: &Map<String, Value>, name: &str, max: usize) -> Option<String> {
    let s = fields.get(name)?.as_str()?;
    let bad = |c: char| c.is_control() || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}');
    (!s.is_empty() && s.chars().count() <= max && !s.chars().any(bad)).then(|| s.to_string())
}

/// `contract` and `command` must fit; without them the whole line is not valid.
fn addressed(fields: &Map<String, Value>, command: Command) -> bool {
    fields.get("contract").and_then(Value::as_u64) == Some(u64::from(CONTRACT))
        && fields.get("command").and_then(Value::as_str) == Some(command.name())
}

/// Reads the answer of `version`. A missing required field makes the line invalid (None); a broken optional field is
/// dropped; unknown fields are ignored.
pub fn read_version(output: &[u8]) -> Option<VersionAnswer> {
    let fields = read_line(output)?;
    if !addressed(&fields, Command::Version) {
        return None;
    }
    let version = text(&fields, "version", 64)?;
    if !version.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '+' | '-')) {
        return None;
    }
    let commit = text(&fields, "commit", 40)
        .filter(|c| c.len() == 40 && c.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    let source_url = text(&fields, "source_url", 200).filter(|u| u.starts_with("https://") && !u.contains(' '));
    Some(VersionAnswer {
        product: text(&fields, "product", 64)?,
        version,
        licence: text(&fields, "licence", 64)?,
        official: fields.get("official").and_then(Value::as_bool),
        commit,
        source_url,
    })
}

/// The sentence behind the state for `health` and `open`: the exit code decides, the line is only for display.
/// @returns None when the code has no words, or the line is missing, invalid or without a `reason`.
pub fn read_reason(output: &[u8], command: Command, code: i32) -> Option<&'static str> {
    if !matches!(code, 1 | 21 | 23 | 40) {
        return None;
    }
    let fields = read_line(output).filter(|f| addressed(f, command))?;
    Some(reason_text(code, fields.get("reason")?.as_str()?))
}

/// What the tile says after `version` when `health` must not run, or None when the answer fits the registered IDE
/// (section 5, "Check again", and section 6, "When the tile may offer Open").
/// Security: the comparison catches mistakes only. A hostile program can print the same words.
pub fn version_problem(ide: &Registered, code: i32, answer: Option<&VersionAnswer>) -> Option<&'static str> {
    match (code, answer) {
        (11, _) => Some("This IDE needs another version of NEXUS"),
        (0, Some(a)) if a.product == ide.product && a.licence == ide.licence => None,
        _ => Some("Unknown version"),
    }
}

/// A limit of a few actions in any 60 seconds. It counts what the person did and never repeats by itself (section 7
/// here, plan 4.2 and 4.3 rule 11 for our own IDE; CWE-400).
#[derive(Clone, Debug, Default)]
pub struct PerMinute(Vec<f64>);

impl PerMinute {
    /// Actions in any 60 seconds.
    pub const MAX: usize = 3;

    /// True when one more action fits at `now` (milliseconds). Counts nothing.
    pub fn free(&self, now: f64) -> bool {
        self.0.iter().filter(|&&t| now - t < 60_000.0).count() < Self::MAX
    }

    /// Counts one action if it fits. A clock that was set back counts as "just now", so it never opens the limit.
    pub fn take(&mut self, now: f64) -> bool {
        self.0.retain(|&t| now - t < 60_000.0);
        let fits = self.0.len() < Self::MAX;
        if fits {
            self.0.push(now);
        }
        fits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The contract page itself. The tables below are compared with it, so page and code cannot drift apart.
    const PAGE: &str = include_str!("../../../docs/files/external-ide-contract.md");

    /// The cells of every table row of the page that starts with `| <code> |`.
    fn code_rows() -> Vec<(i32, Vec<String>)> {
        PAGE.lines()
            .filter_map(|l| {
                let cells: Vec<String> = l.strip_prefix("| ")?.trim_end_matches(" |").split(" | ").map(str::to_string).collect();
                (cells.len() == 5).then_some(())?;
                Some((cells[0].parse().ok()?, cells))
            })
            .collect()
    }

    #[test]
    fn exit_code_texts_are_the_table_of_the_contract_page() {
        let rows = code_rows();
        let codes: Vec<i32> = rows.iter().map(|r| r.0).collect();
        assert_eq!(codes, [0, 1, 10, 11, 12, 20, 21, 22, 23, 30, 40, 41]);
        for (code, cells) in rows {
            let health = Command::Health.counted(Some(code));
            if cells[2] == "-" {
                assert_eq!(health, 1, "health must not use {code}");
            } else {
                assert_eq!(health, code);
                let (says, open) = after_health(code);
                assert_eq!(says, cells[2], "after health {code}");
                assert_eq!(if open { "On" } else { "Off" }, cells[3], "Open after health {code}");
            }
            let open = Command::Open.counted(Some(code));
            if cells[4] == "-" {
                assert_eq!(open, 1, "open must not use {code}");
            } else {
                assert_eq!(open, code);
                let says = after_open(code).map_or("(nothing more)", |x| x.0);
                assert_eq!(says, cells[4], "after open {code}");
                // "After `open` ended with 1, 10 or 12, the button stays off until Check again succeeds."
                assert_eq!(after_open(code).is_some_and(|x| x.1), [1, 10, 12].contains(&code));
            }
        }
        for c in [Command::Version, Command::Health, Command::Open] {
            for odd in [Some(9), Some(-1), Some(42), Some(259), None] {
                assert_eq!(c.counted(odd), 1);
            }
        }
        assert_eq!(Command::Version.counted(Some(11)), 11);
        assert_eq!(Command::Version.counted(Some(20)), 1);
    }

    #[test]
    fn command_lines_and_times_are_the_ones_of_the_page() {
        assert_eq!(Command::Version.arguments(), ["version", "--contract", "1"]);
        assert_eq!(Command::Health.arguments(), ["health", "--wait-ms", "3000"]);
        assert_eq!(Command::Open.arguments(), ["open", "--wait-ms", "30000"]);
        assert_eq!([5_000, 5_000, 32_000], [Command::Version, Command::Health, Command::Open].map(Command::patience_ms));
        // Words only: a Windows checkout may give the page CR LF line ends.
        let words = PAGE.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(words.contains("NEXUS uses 3000 for `health` and 30000 for `open`"));
    }

    #[test]
    fn no_ide_is_registered_before_the_names_are_decided() {
        assert!(PAGE.contains("| not decided yet | not decided yet | not decided yet |"));
        assert!(REGISTERED.is_empty());
    }

    #[test]
    fn the_examples_of_the_page_are_read() {
        let block = PAGE.split("Examples:").nth(1).unwrap().split("```").nth(1).unwrap();
        let lines: Vec<&str> = block.trim().lines().collect();
        assert_eq!(lines.len(), 4);
        for end in ["\n", "\r\n", "\nsecond line is thrown away {"] {
            let v = read_version(format!("{}{end}", lines[0]).as_bytes()).unwrap();
            assert_eq!((v.product.as_str(), v.version.as_str(), v.licence.as_str()), ("Example IDE", "0.1.0", "AGPL-3.0-only"));
            assert_eq!((v.official, v.commit.as_deref()), (Some(false), Some("0".repeat(40).as_str())));
            assert_eq!(v.source_url.as_deref(), Some("https://example.org/source"));
        }
        let line = |i: usize| format!("{}\n", lines[i]).into_bytes();
        assert_eq!(read_reason(&line(1), Command::Health, 1), None);
        assert_eq!(read_reason(&line(2), Command::Health, 23), Some("Its parts have different versions."));
        assert_eq!(read_reason(&line(2), Command::Health, 40), Some("no details"), "a word of another code");
        assert_eq!(read_reason(&line(2), Command::Open, 23), None, "an answer to another command");
        assert_eq!(read_reason(&line(2), Command::Health, 0), None, "code 0 has no reason");
        // The page lists the same words for the same codes.
        for (code, word) in [
            (1, "damaged"),
            (1, "internal_error"),
            (21, "updating"),
            (23, "version_mismatch"),
            (23, "part_failed"),
            (40, "sign_in_failed"),
            (40, "other_account"),
        ] {
            assert_ne!(reason_text(code, word), "no details", "{word}");
            let row = PAGE.lines().find(|l| l.starts_with(&format!("| {code} | `"))).unwrap();
            assert!(row.contains(&format!("`{word}`")));
        }
    }

    #[test]
    fn a_broken_line_is_not_an_answer() {
        let good = r#"{"contract":1,"command":"version","product":"P","version":"1.0","licence":"MIT"}"#;
        let v = |s: &str| read_version(s.as_bytes());
        assert!(v(&format!("{good}\n")).is_some());
        assert!(v(good).is_none(), "no line break");
        assert!(v("").is_none());
        assert!(v("\n").is_none());
        for (from, to) in [
            (r#""contract":1"#, r#""contract":2"#),
            (r#""contract":1"#, r#""contract":"1""#),
            (r#""contract":1"#, r#""contract":1.0"#),
            (r#""contract":1,"#, ""),
            (r#""command":"version""#, r#""command":"health""#),
            (r#""product":"P""#, r#""product":"""#),
            (r#""product":"P""#, r#""product":["P"]"#),
            (r#""product":"P""#, "\"product\":\"P\\u202e\""),
            (r#""product":"P""#, "\"product\":\"P\\n\""),
            (r#""product":"P","#, ""),
            (r#""version":"1.0""#, r#""version":"1 0""#),
            (r#""version":"1.0""#, r#""version":"<b>""#),
            (r#""licence":"MIT""#, r#""licence":null"#),
            (r#"{"contract""#, r#"[{"contract""#),
        ] {
            let bad = good.replacen(from, to, 1);
            assert_ne!(bad, good);
            assert!(v(&format!("{bad}\n")).is_none(), "{bad}");
        }
        let long = format!(r#""product":"{}""#, "P".repeat(65));
        assert!(v(&format!("{}\n", good.replacen(r#""product":"P""#, &long, 1))).is_none());
        assert!(v("{\"contract\":1,\"command\":\"version\",\"product\":\"\u{e9}\",\"version\":\"1\",\"licence\":\"MIT\"}\n").is_none());
        // Optional fields that break their rule are dropped; unknown fields are ignored.
        let extra = good.replacen('}', r#","commit":"ABC","source_url":"http://x","official":"yes","path":"x"}"#, 1);
        let a = v(&format!("{extra}\n")).unwrap();
        assert_eq!((a.official, a.commit, a.source_url), (None, None, None));
        // The line break has to come within the first 4,096 bytes.
        let pad = |n: usize| format!("{good}{}\n", " ".repeat(n - good.len() - 1));
        assert_eq!(pad(MAX_LINE).len(), MAX_LINE);
        assert!(v(&pad(MAX_LINE)).is_some());
        assert!(v(&pad(MAX_LINE + 1)).is_none());
    }

    #[test]
    fn open_needs_the_registered_product_and_licence() {
        let ide = Registered { id: "x", program: "x.exe", product: "P", licence: "MIT" };
        let answer = |product: &str, licence: &str| VersionAnswer {
            product: product.into(),
            version: "1".into(),
            licence: licence.into(),
            official: None,
            commit: None,
            source_url: None,
        };
        assert_eq!(version_problem(&ide, 0, Some(&answer("P", "MIT"))), None);
        for (p, l) in [("p", "MIT"), ("P ", "MIT"), ("P", "MIT OR Apache-2.0")] {
            assert_eq!(version_problem(&ide, 0, Some(&answer(p, l))), Some("Unknown version"));
        }
        assert_eq!(version_problem(&ide, 0, None), Some("Unknown version"));
        assert_eq!(version_problem(&ide, 1, Some(&answer("P", "MIT"))), Some("Unknown version"));
        assert_eq!(version_problem(&ide, 11, None), Some("This IDE needs another version of NEXUS"));
    }

    #[test]
    fn three_actions_fit_into_any_minute() {
        let mut p = PerMinute::default();
        assert!(p.take(0.0) && p.take(1.0) && p.take(59_999.0));
        assert!(!p.free(59_999.5) && !p.take(59_999.5), "a refused action is not counted");
        assert!(p.free(60_000.0) && p.take(60_000.0));
        assert!(!p.take(60_000.5));
        assert!(!p.take(10.0), "a clock that was set back does not open the limit");
    }
}
