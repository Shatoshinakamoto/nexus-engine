// =============================================================================
// File: crates/nexus-share/src/collection.rs
// Purpose: a collection (community sharing hub plan row CSH-53): a signed list of community items, for example a starter
//          kit for a small laptop. The package holds one `collection.json`; the items themselves are not in it.
// Inputs / trust boundaries: `collection.json` of a package (UNTRUSTED), or the lines a person typed.
// Outputs: checked members; the canonical file.
// Security controls:
//   - CWE-20: unknown fields refused, 1 to `MAX_ITEMS` members, every address is a manifest CID, no address twice, notes
//     are short plain text without control or direction characters (CWE-117, CWE-451).
//   - CWE-400: `MAX_BYTES` before parsing.
//   - CWE-345: an address is the hash of one signed manifest, so a member cannot be exchanged after the collection was
//     signed. A collection vouches for nothing: each member keeps its own publisher, licence, review and checks.
// Dependencies: crate::cid; serde, serde_json. No new package.
// =============================================================================

//! Signed lists of community items.

use serde::{Deserialize, Serialize};

use crate::cid::{Cid, CODEC_RAW};

/// The format id inside `collection.json`.
pub const FORMAT: &str = "nexus-collection-v1";
/// The one file of a collection besides documents.
pub const FILE: &str = "collection.json";
/// Most members.
pub const MAX_ITEMS: usize = 50;
/// Longest note, in characters.
pub const MAX_NOTE: usize = 200;
/// Largest file read.
pub const MAX_BYTES: u64 = 64 * 1024;

/// One item of a collection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    /// The item's address (manifest CID).
    pub cid: String,
    /// Why it is in the collection; may be empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    format: String,
    items: Vec<Member>,
}

/// True for a character that a note may hold.
fn plain(c: char) -> bool {
    // SECURITY: direction marks can make a line read differently from what it says (CWE-451).
    !c.is_control()
        && !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// Checks a list of members.
///
/// # Errors
/// `bad_collection`.
pub fn check(items: &[Member]) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    let ok = (1..=MAX_ITEMS).contains(&items.len())
        && items.iter().all(|m| {
            Cid::parse(&m.cid).is_ok_and(|c| c.codec == CODEC_RAW && c.to_string() == m.cid)
                && m.note.chars().count() <= MAX_NOTE
                && m.note.chars().all(plain)
                && seen.insert(m.cid.as_str())
        });
    ok.then_some(()).ok_or_else(|| "bad_collection".into())
}

/// Reads `collection.json`.
///
/// # Errors
/// `bad_collection`.
pub fn read(bytes: &[u8]) -> Result<Vec<Member>, String> {
    if bytes.len() as u64 > MAX_BYTES {
        return Err("bad_collection".into());
    }
    let f: File = serde_json::from_slice(bytes).map_err(|_| "bad_collection")?;
    if f.format != FORMAT {
        return Err("bad_collection".into());
    }
    check(&f.items)?;
    Ok(f.items)
}

/// Writes `collection.json`.
///
/// # Errors
/// `bad_collection`.
pub fn write(items: Vec<Member>) -> Result<Vec<u8>, String> {
    check(&items)?;
    let f = File {
        format: FORMAT.into(),
        items,
    };
    serde_json::to_vec_pretty(&f).map_err(|_| "encode_failed".into())
}

/// Reads one typed line: the address, then an optional note after a space.
#[must_use]
pub fn parse_line(line: &str) -> Member {
    let (cid, note) = line.trim().split_once(' ').unwrap_or((line.trim(), ""));
    Member {
        cid: cid.into(),
        note: note.trim().into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cid(n: u8) -> String {
        Cid::of(CODEC_RAW, &[n]).to_string()
    }

    #[test]
    fn a_collection_is_written_and_read_again() {
        let items = vec![
            parse_line(&format!("  {}  Start with this one. ", cid(1))),
            parse_line(&cid(2)),
        ];
        assert_eq!(items[0].note, "Start with this one.");
        let b = write(items.clone()).unwrap();
        assert_eq!(read(&b).unwrap(), items);
    }

    #[test]
    fn hostile_lists_are_refused() {
        let m = |cid: String, note: &str| Member {
            cid,
            note: note.into(),
        };
        let long = "x".repeat(MAX_NOTE + 1);
        for bad in [
            vec![],
            vec![m("../x".into(), "")],
            vec![m(cid(1).to_uppercase(), "")],
            vec![m(cid(1), ""), m(cid(1), "again")],
            vec![m(cid(1), "a\nb")],
            vec![m(cid(1), "a\u{202e}b")],
            vec![m(cid(1), &long)],
            (0..=MAX_ITEMS as u8).map(|n| m(cid(n), "")).collect(),
        ] {
            assert!(write(bad).is_err());
        }
        let c = cid(1);
        for bad in [
            format!(r#"{{"format":"nexus-collection-v2","items":[{{"cid":"{c}"}}]}}"#),
            format!(r#"{{"format":"{FORMAT}","items":[{{"cid":"{c}","run":"x"}}]}}"#),
            format!(r#"{{"format":"{FORMAT}","items":[{{"cid":"{c}"}}],"more":1}}"#),
            "[]".into(),
            " ".repeat(MAX_BYTES as usize + 1),
        ] {
            assert_eq!(read(bad.as_bytes()).unwrap_err(), "bad_collection");
        }
    }
}
