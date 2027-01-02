//! File: claude-rust/core/src/describe_share.rs
//!
//! Purpose: the wording of the native confirmations for community sharing (Swarm page, Community card): checking
//! and signing a folder, offering a package to peers, downloading one from peers, public IPFS or a hub, adding a
//! listing to the local search, publishing to a hub or to public IPFS, and using or removing an installed item
//! (CSH-46, CSH-48). Every confirmation is made of plain sentences and labelled values. None shows raw request
//! text any more (PC finding CSH-PC-3b, 2026-12-22: the request as JSON, with a whole escaped manifest inside it,
//! told the person nothing).
//! Inputs: the validated request body the shell will send (`crate::endpoints` passes only the listed keys). Its
//! values come from the window and are UNTRUSTED; a manifest in it is unverified text.
//! Outputs: `ApprovalRequest` values, called from `crate::describe::describe_runtime`.
//! Security:
//!  - CWE-451 (what is shown must be what happens): every value that decides what is read, signed, sent or
//!    downloaded is on its own labelled line, in full. A listing is named by its content address, which is
//!    computed here from the exact text that will be sent (CWE-345), so the summary cannot stand for another
//!    listing; the summary lines are worded as what the listing says, because the runtime, not this dialog,
//!    checks the signature.
//!  - CWE-117, CWE-150: every value goes through `crate::describe::quote` (control, line-separator and
//!    bidirectional characters removed), and a listing's own fields are cut to the lengths the format allows.
//!  - CWE-636 (fail safe): a request with a field this file does not know, or a value of the wrong type, also
//!    gets the request as text, as before, so nothing can be sent that was not shown.
//!  - CWE-400: a listing longer than the format allows (256 KiB) is not parsed.
//!
//! Dependencies: serde_json, sha2 (the content address), crate::describe (quoting), crate::js (JSON text),
//! crate::setup (sizes in words).

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::describe::{quote, ApprovalRequest, FULL};
use crate::js::to_js_json;
use crate::setup::approx_size;

/// Largest manifest the runtime accepts (`MAX_MANIFEST` in nexus-runtime `share_routes.rs`), in bytes.
const MAX_MANIFEST: usize = 256 * 1024;

/// The request fields of one confirmation, read by type, with a note of everything that was not as expected.
struct Fields<'a> {
    body: &'a Map<String, Value>,
    /// Keys this confirmation put on a line (or knows to have no effect).
    seen: Vec<&'static str>,
    /// True once a value had another type than its field takes.
    odd: bool,
}

impl<'a> Fields<'a> {
    fn new(body: &'a Map<String, Value>) -> Self {
        Fields { body, seen: Vec::new(), odd: false }
    }

    /// A text field, cleaned and in full. Missing or `null`: empty. Another type: empty, and noted as odd.
    fn text(&mut self, key: &'static str) -> String {
        self.seen.push(key);
        match self.body.get(key) {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => quote(s, FULL),
            Some(_) => {
                self.odd = true;
                String::new()
            }
        }
    }

    /// A yes/no field. Missing: no. Another type: no, and noted as odd.
    fn flag(&mut self, key: &'static str) -> bool {
        self.seen.push(key);
        match self.body.get(key) {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => {
                self.odd = true;
                false
            }
        }
    }

    /// A list of words (tags, categories, addresses) as `a, b`. Missing or empty: `None`. Anything that is not
    /// a list of non-empty texts without a comma is noted as odd, so `a, b` can never be read as two entries
    /// when it is one.
    fn list(&mut self, key: &'static str) -> Option<String> {
        self.seen.push(key);
        let items = match self.body.get(key) {
            None => return None,
            Some(Value::Array(items)) => items,
            Some(_) => {
                self.odd = true;
                return None;
            }
        };
        let mut words = Vec::with_capacity(items.len());
        for item in items {
            match item.as_str().map(|s| quote(s, FULL)) {
                Some(w) if !w.is_empty() && !w.contains(',') => words.push(w),
                _ => {
                    self.odd = true;
                    return None;
                }
            }
        }
        (!words.is_empty()).then(|| words.join(", "))
    }

    /// Ends the detail lines. SECURITY: a field that was not put on a line, or a value of the wrong type, means
    /// the lines above may not tell everything, so the request itself is added as text (CWE-451, CWE-636).
    fn finish(self, mut detail: Vec<String>) -> Vec<String> {
        let unknown = self.body.keys().any(|k| !self.seen.contains(&k.as_str()));
        if self.odd || unknown {
            detail.push(format!(
                "Request: {}",
                quote(&to_js_json(&Value::Object(self.body.clone())), FULL)
            ));
        }
        detail
    }
}

/// The address of a listing: CIDv1 (raw codec, SHA-256) of the exact manifest text, in the base32 form that the
/// runtime, `nexus-share` and the Community card show (`bafkrei...`).
///
/// # Security
/// Computed here, in the shell, from the text that will be sent. Two different texts cannot share an address
/// (SHA-256), so this one line names the whole listing (CWE-345).
pub fn listing_id(manifest: &str) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    // CID version 1, codec raw (0x55), hash SHA-256 (0x12), 32 bytes (0x20).
    let mut bytes = vec![0x01, 0x55, 0x12, 0x20];
    bytes.extend_from_slice(&Sha256::digest(manifest.as_bytes()));
    // RFC 4648 base32, lower case, no padding, with the multibase letter `b` in front.
    let mut out = String::with_capacity(1 + bytes.len() * 8 / 5 + 1);
    out.push('b');
    let (mut acc, mut bits) = (0u32, 0u32);
    for byte in bytes {
        acc = (acc << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// One text field of a listing, cleaned and cut to `max` characters; `?` when it is missing or not text.
fn said(listing: &Map<String, Value>, key: &str, max: usize) -> String {
    match listing.get(key).and_then(Value::as_str).map(|s| quote(s, max)) {
        Some(s) if !s.is_empty() => s,
        _ => "?".to_string(),
    }
}

/// A listing read for a confirmation: a short name for the activity log, the kind it says it is, and the detail
/// lines.
struct Listing {
    name: String,
    kind: String,
    lines: Vec<String>,
}

/// Reads the manifest text of a request. `None` when it is not a `nexus-share-v1` listing at all.
///
/// # Security
/// Nothing here is trusted: the text is unverified, so the lines say what the listing claims, and the lengths
/// are the ones the format allows (a longer value is cut; the runtime refuses such a listing anyway).
fn read_listing(text: &str) -> Option<Listing> {
    if text.len() > MAX_MANIFEST {
        return None;
    }
    let value: Value = serde_json::from_str(text).ok()?;
    let m = value.as_object()?;
    if m.get("format").and_then(Value::as_str) != Some("nexus-share-v1") {
        return None;
    }
    let (kind, name, version) = (said(m, "kind", 32), said(m, "name", 64), said(m, "version", 20));
    let mut lines = vec![
        "What the listing says about itself:".to_string(),
        format!("Package: {kind} {name}, version {version}"),
        format!("Title: {}", said(m, "title", 120)),
        format!("Licence: {}", said(m, "licence", 64)),
    ];
    // Size: the signed file list. A size that is not a whole number makes the total unknown, not zero.
    let files = m.get("files").and_then(Value::as_array);
    let total = files.and_then(|f| {
        f.iter().try_fold(0u64, |sum, e| e.get("bytes")?.as_u64()?.checked_add(sum))
    });
    lines.push(match (files, total) {
        (Some(f), Some(bytes)) => {
            let n = f.len();
            let size = if bytes == 0 { "empty".to_string() } else { approx_size(bytes as f64) };
            format!("Size: {n} file{}, {size}", if n == 1 { "" } else { "s" })
        }
        _ => "Size: not stated".to_string(),
    });
    let sig = m.get("sig").and_then(Value::as_object);
    let key = sig
        .and_then(|s| s.get("public_key"))
        .and_then(Value::as_str)
        .filter(|k| k.len() == 64 && k.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)));
    lines.push(match key {
        Some(k) => {
            let pq = sig.and_then(|s| s.get("pq_signature")).is_some_and(Value::is_string);
            format!("Signed with the publisher key: {k}{}", if pq { " (also signed post-quantum)" } else { "" })
        }
        None => "It carries no signature, so NEXUS will refuse it.".to_string(),
    });
    let label = |name: &str| m.get("labels").and_then(|l| l.get(name)) == Some(&Value::Bool(true));
    if label("contains_scripts") {
        lines.push("It contains scripts or commands. Installing does not run them.".to_string());
    }
    if label("mature") {
        lines.push("It is marked as adult content (18+).".to_string());
    }
    if m.get("pointer_only") == Some(&Value::Bool(true)) {
        let urls: Vec<String> = m
            .get("source_urls")
            .and_then(Value::as_array)
            .map(|u| u.iter().filter_map(Value::as_str).map(|s| quote(s, 2048)).collect())
            .unwrap_or_default();
        lines.push(format!(
            "It is a listing only: the files come from {}",
            if urls.is_empty() { "a source it does not name".to_string() } else { urls.join(" and ") }
        ));
    }
    lines.push(format!("Listing address: {}", listing_id(text)));
    Some(Listing { name: quote(&format!("{name} {version}"), 80), kind, lines })
}

/// The listing that a request carries: its own summary, or, when the text is not a listing, a sentence that says
/// so (the request is then added as text by [`Fields::finish`]).
fn listing_of(f: &mut Fields<'_>) -> Listing {
    f.seen.push("manifest");
    match f.body.get("manifest").and_then(Value::as_str).and_then(read_listing) {
        Some(l) => l,
        None => {
            f.odd = true;
            Listing {
                name: "listing".to_string(),
                kind: String::new(),
                lines: vec!["This text is not a NEXUS community listing, so NEXUS will refuse it.".to_string()],
            }
        }
    }
}

/// The lines for a request that carries a manifest: `first`, then the listing (see [`listing_of`]).
fn manifest_lines(f: &mut Fields<'_>, first: &str) -> (String, Vec<String>) {
    let l = listing_of(f);
    let mut detail = vec![first.to_string()];
    detail.extend(l.lines);
    (l.name, detail)
}

/// What using an item changes on this computer, by the kind its listing says (CSH-46, CSH-48).
///
/// # Security
/// The kind is a claim of the listing. The runtime checks the signature and what was installed, and refuses when
/// they differ (CWE-345), so the sentence can only be wrong for a request that is then refused.
fn what_use_changes(kind: &str) -> &'static str {
    match kind {
        "lora" => "The model named below answers with this adapter until you stop using it. The file of the model is never changed.",
        "quorum" => "NEXUS adds it to your quorum list, marked as a community quorum.",
        "skill" => "NEXUS copies its files to your skills folder. Nothing in them is run.",
        "model" => "NEXUS shows it in My Models.",
        _ => "NEXUS cannot use this kind of item, so it will refuse.",
    }
}

fn ask(act: &str, body: &Value, target: String, title: &str, detail: Vec<String>, allow: &str) -> ApprovalRequest {
    ApprovalRequest {
        action: act.to_string(),
        target,
        title: title.to_string(),
        detail,
        body: body.clone(),
        allow_label: Some(allow.to_string()),
    }
}

/// A package folder name as a target and as a line. Missing: the word "package".
fn package(f: &mut Fields<'_>) -> (String, String) {
    let name = f.text("package");
    let target = if name.is_empty() { "package".to_string() } else { quote(&name, 80) };
    (target, format!("Package: {name}"))
}

/// The confirmation for a community sharing action, or `None` when `action` is not one of them.
///
/// `act` is the audit name (`runtime.<action>`), `body` the exact call the decision is bound to, and `b` the
/// request fields.
pub fn describe(action: &str, act: &str, body: &Value, b: &Map<String, Value>) -> Option<ApprovalRequest> {
    let mut f = Fields::new(b);
    Some(match action {
        "sharePack" => {
            // SECURITY: the folder comes from the page, so the person sees exactly which one before it is read
            // (CWE-451).
            let review = f.flag("dry_run");
            let source = f.text("source");
            let (kind, name, version) = (f.text("kind"), f.text("name"), f.text("version"));
            // CSH-53: a collection is made from addresses, not from a folder.
            let items = f.list("items");
            let of_items = items.is_some();
            let mut detail = vec![
                match items {
                    Some(i) => format!("Items: {i}"),
                    None => format!("Folder: {source}"),
                },
                if of_items && review {
                    "NEXUS checks the addresses and lists secrets and personal details it would remove. Nothing is kept or sent.".to_string()
                } else if of_items {
                    "NEXUS makes a signed list of these items on this computer. The items are not in it, and nothing is sent until you choose Seed.".to_string()
                } else if review {
                    "NEXUS reads its files and lists secrets and personal details it would remove. Nothing is written or sent.".to_string()
                } else {
                    "NEXUS makes a cleaned, signed copy on this computer. Your folder is not changed and nothing is sent until you choose Seed.".to_string()
                },
                format!("Package: {kind} {name}, version {version}"),
                format!("Title: {}", f.text("title")),
                format!("Summary: {}", f.text("summary")),
                format!("Licence: {}", f.text("licence")),
            ];
            if let Some(c) = f.list("categories") {
                detail.push(format!("Categories: {c}"));
            }
            if let Some(t) = f.list("tags") {
                detail.push(format!("Tags: {t}"));
            }
            if f.flag("mature") {
                detail.push("It will be marked as adult content (18+).".to_string());
            }
            let urls = f.list("source_urls");
            if f.flag("pointer_only") {
                detail.push(format!(
                    "Listing only: the files are not copied into the package. They come from: {}",
                    urls.unwrap_or_else(|| "(no address given)".to_string())
                ));
            } else if let Some(u) = urls {
                detail.push(format!("Original source: {u}"));
            }
            let (clean, hybrid) = (f.flag("apply_redaction"), f.flag("hybrid"));
            // A check signs nothing, so the two signing choices have no effect on it and get no line.
            if !review {
                detail.push(if clean {
                    "Secrets and personal details that are found are removed from the signed copy.".to_string()
                } else {
                    "If secrets or personal details are found, nothing is signed.".to_string()
                });
                detail.push(if hybrid {
                    "Signed with your publisher key in two ways: Ed25519 and ML-DSA-65 (post-quantum).".to_string()
                } else {
                    "Signed with your publisher key (Ed25519).".to_string()
                });
            }
            let target = if name.is_empty() { "package".to_string() } else { quote(&name, 80) };
            if review {
                let (title, yes) =
                    if of_items { ("Check this collection for publishing?", "Check collection") } else { ("Check this folder for publishing?", "Check folder") };
                ask(act, body, target, title, f.finish(detail), yes)
            } else {
                let title = if of_items { "Sign this collection for the community?" } else { "Sign this folder as a community package?" };
                ask(act, body, target, title, f.finish(detail), "Sign package")
            }
        }
        "shareSeed" => {
            let (target, line) = package(&mut f);
            let detail = vec![
                line,
                "NEXUS checks its signature and then offers its files to other NEXUS computers that ask for them, for as long as community sharing is on. It also shows in the search on this computer.".to_string(),
                "Copies that others have downloaded cannot be taken back.".to_string(),
            ];
            ask(act, body, target, "Offer this package to other NEXUS computers?", f.finish(detail), "Seed")
        }
        "shareFetch" => {
            let (target, detail) = manifest_lines(
                &mut f,
                "NEXUS asks computers that offer it for the files and installs them only if the signature and every file match. Those computers see your address and which package you ask for. Nothing in the package is run.",
            );
            ask(act, body, target, "Download this package from other NEXUS computers?", f.finish(detail), "Download")
        }
        "shareIpfsFetch" => {
            let (target, detail) = manifest_lines(
                &mut f,
                "NEXUS asks public IPFS gateways for the files and installs them only if the signature and every file match. The gateways see your address and which package you ask for. Nothing in the package is run.",
            );
            ask(act, body, target, "Download this package from public IPFS?", f.finish(detail), "Download")
        }
        "shareHubFetch" => {
            let (target, detail) = manifest_lines(
                &mut f,
                "NEXUS downloads the hub's copy and installs it only if the signature and every file match. The hub sees which package you ask for.",
            );
            ask(act, body, target, "Download this package from your community hub?", f.finish(detail), "Download")
        }
        "shareList" => {
            let (target, detail) = manifest_lines(
                &mut f,
                "NEXUS checks the signature and keeps the listing, so that it shows in the search on this computer. Nothing is downloaded and nothing is sent.",
            );
            ask(act, body, target, "Add this listing to the search on this computer?", f.finish(detail), "Add listing")
        }
        "shareUse" => {
            let l = listing_of(&mut f);
            let model = f.text("model");
            let mut detail = vec![what_use_changes(&l.kind).to_string()];
            if !model.is_empty() {
                // SECURITY: the model whose answers change is named in full, before the listing's own words (CWE-451).
                detail.push(format!("Model: {model}"));
            } else {
                // A `model` that shows no name is not the same as none: the request is then shown as text too.
                f.odd |= b.contains_key("model");
                if l.kind == "lora" {
                    detail.push("No model is named, so NEXUS will refuse it.".to_string());
                }
            }
            detail.extend(l.lines);
            ask(act, body, l.name, "Use this community item?", f.finish(detail), "Use")
        }
        "shareRemove" => {
            let cid = f.text("cid");
            let target = if cid.is_empty() { "item".to_string() } else { quote(&cid, 80) };
            let detail = vec![
                "NEXUS stops using this item everywhere, then deletes its installed copy on this computer. Your own models and your other items stay as they are.".to_string(),
                format!("Listing address: {cid}"),
            ];
            ask(act, body, target, "Remove this community item from this computer?", f.finish(detail), "Remove")
        }
        "shareVote" => {
            // SECURITY: a vote is public and stays public, so the person sees every part of what is signed (CWE-359).
            let (cid, with, note) = (f.text("cid"), f.text("with"), f.text("note"));
            let works = f.flag("works");
            // A vote without a real yes or no is refused by the runtime; it is then shown as text too.
            f.odd |= !b.get("works").is_some_and(Value::is_boolean);
            let mut detail = vec![
                "Your hub shows this vote to everyone who uses it, with your publisher key. You can change it later, but not take it back.".to_string(),
                format!("Your vote: {}", if works { "it works" } else { "it does not work" }),
                format!("Listing address: {cid}"),
            ];
            if !with.is_empty() {
                detail.push(format!("Used with the model file: {with}"));
            }
            if !note.is_empty() {
                detail.push(format!("Your note: {note}"));
            }
            let target = if cid.is_empty() { "item".to_string() } else { quote(&cid, 80) };
            ask(act, body, target, "Send this vote to your community hub?", f.finish(detail), "Send vote")
        }
        "shareKeep" => {
            // SECURITY: the period and whether the promise becomes public are always said (CWE-359, CWE-451).
            let cid = f.text("cid");
            f.seen.push("days");
            let days = b.get("days").and_then(Value::as_u64);
            f.odd |= days.is_none() || !b.get("announce").is_some_and(Value::is_boolean);
            let mut detail = vec![
                "Other people can get this item from this computer while your community swarm is on. You can stop at any time.".to_string(),
                format!("Listing address: {cid}"),
                days.map_or("Period: not stated".to_string(), |d| format!("Period: {d} days")),
            ];
            detail.push(if f.flag("announce") {
                "Your hub shows this promise to everyone who uses it, with your publisher key, until the period ends.".to_string()
            } else {
                "Your hub is not told.".to_string()
            });
            let target = if cid.is_empty() { "item".to_string() } else { quote(&cid, 80) };
            ask(act, body, target, "Keep this item available for others?", f.finish(detail), "Keep available")
        }
        "shareHelp" => {
            // SECURITY: a standing permission, so its bounds and what becomes public are said in full (CWE-359, CWE-451).
            let on = f.flag("on");
            f.odd |= !b.get("on").is_some_and(Value::is_boolean);
            let detail = if on {
                vec![
                    "This computer then looks twice a day which community items too few people keep. It keeps the ones that you have installed, 5 at a time, for 14 days each.".to_string(),
                    "Other people can get these items from this computer while your community swarm is on.".to_string(),
                    "Your hub shows each promise to everyone who uses it, with your publisher key. This tells others what you have installed.".to_string(),
                    "It uses at most half of your space for sharing. It leaves an item alone when you stop keeping it.".to_string(),
                ]
            } else {
                vec!["No new promises are made by themselves. The ones already made stay until they end or you stop them.".to_string()]
            };
            let (title, label) = if on { ("Let this computer keep items by itself?", "Allow") } else { ("Stop keeping items by itself?", "Stop") };
            ask(act, body, "items that need it".to_string(), title, f.finish(detail), label)
        }
        "shareReport" => {
            // SECURITY: a report can take an item away from everyone, so the person sees every part of it, and who gets
            // it (CWE-359, CWE-451).
            let (cid, reason, note) = (f.text("cid"), f.text("reason"), f.text("note"));
            let mut detail = vec![
                "This is sent to the authority of your hub. Its moderators can withdraw the item for everyone. They see your internet address, but not your publisher key.".to_string(),
                format!("Reason: {reason}"),
                format!("Listing address: {cid}"),
            ];
            if !note.is_empty() {
                detail.push(format!("Your note: {note}"));
            }
            let target = if cid.is_empty() { "item".to_string() } else { quote(&cid, 80) };
            ask(act, body, target, "Report this item?", f.finish(detail), "Send report")
        }
        "shareHubPublish" => {
            let files = f.flag("files");
            let (target, line) = package(&mut f);
            let detail = vec![
                if files {
                    "The signed listing and the package files are sent to the hub. Everyone who uses the hub can then download them, and copies cannot be taken back.".to_string()
                } else {
                    "The signed listing (title, summary, licence, file list) is sent to the hub and shown to everyone who uses it. The files are not sent.".to_string()
                },
                line,
            ];
            ask(act, body, target, "List this package on your community hub?", f.finish(detail), "List on hub")
        }
        "shareIpfsPin" => {
            let (target, line) = package(&mut f);
            let detail = vec![
                "Asks your pinning service or your own IPFS node to host it. Anyone can then download it, and public copies cannot be taken back.".to_string(),
                line,
            ];
            ask(act, body, target, "Publish this package on public IPFS?", f.finish(detail), "Publish on IPFS")
        }
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::describe::describe_runtime;
    use crate::endpoints::{resolve_endpoint, Table};
    use serde_json::json;

    fn ask(action: &str, body: Value) -> ApprovalRequest {
        let call = resolve_endpoint(Table::Runtime, Some(&json!(action)), Some(&body)).unwrap();
        describe_runtime(action, &call)
    }

    fn shown(r: &ApprovalRequest) -> String {
        format!("{}\n{}\n{}", r.title, r.target, r.detail.join("\n"))
    }

    /// A listing as `nexus-share pack` writes it (shortened signature values).
    fn manifest(extra: Value) -> String {
        let mut m = json!({
            "format": "nexus-share-v1", "kind": "skill", "name": "tidy-notes", "version": "1.2.0",
            "title": "Tidy notes", "summary": "Tidies meeting notes.", "licence": "MIT",
            "files": [{"path": "SKILL.md", "bytes": 1200, "sha256": "aa", "cid": "b1"}, {"path": "run.sh", "bytes": 2_400_000, "sha256": "bb", "cid": "b2"}],
            "root_cid": "bafy", "labels": {"contains_scripts": true}, "created_at": "2026-12-22T10:00:00Z",
            "sig": {"public_key": "ab".repeat(32), "signature": "c2ln"}
        });
        for (k, v) in extra.as_object().unwrap() {
            m[k] = v.clone();
        }
        m.to_string()
    }

    /// The address is the one `nexus-share` prints: vectors from `nexus-share cid` (2026-12-22) and the
    /// well-known address of empty content.
    #[test]
    fn listing_address_equals_the_one_nexus_share_prints() {
        assert_eq!(listing_id(""), "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku");
        assert_eq!(
            listing_id("{\"format\":\"nexus-share-v1\"}"),
            "bafkreihf7hyzoi7zgbj3wrv37pxdyepj5k5zulztn4idbpucboelt7gi4u"
        );
        // One changed character is another address.
        assert_ne!(listing_id("{\"format\":\"nexus-share-v1\"} "), listing_id("{\"format\":\"nexus-share-v1\"}"));
    }

    /// PC finding CSH-PC-3b: no community confirmation shows the request as raw text when the request is well
    /// formed, and each one still names everything that decides what happens.
    #[test]
    fn well_formed_requests_are_described_in_plain_words() {
        let m = manifest(json!({}));
        let id = listing_id(&m);
        for (action, title, allow) in [
            ("shareFetch", "Download this package from other NEXUS computers?", "Download"),
            ("shareIpfsFetch", "Download this package from public IPFS?", "Download"),
            ("shareHubFetch", "Download this package from your community hub?", "Download"),
            ("shareList", "Add this listing to the search on this computer?", "Add listing"),
        ] {
            let r = ask(action, json!({"manifest": m}));
            let text = shown(&r);
            assert_eq!((r.title.as_str(), r.allow_label.as_deref()), (title, Some(allow)));
            assert_eq!(r.target, "tidy-notes 1.2.0", "{action}");
            for want in [
                "Package: skill tidy-notes, version 1.2.0",
                "Title: Tidy notes",
                "Licence: MIT",
                "Size: 2 files, 2 MB",
                &format!("Signed with the publisher key: {}", "ab".repeat(32)),
                "It contains scripts or commands. Installing does not run them.",
                &format!("Listing address: {id}"),
            ] {
                assert!(text.contains(want), "{action}: {want}\n{text}");
            }
            assert!(!text.contains("Request:") && !text.contains('{') && !text.contains("\\\""), "{action}: {text}");
            // The decision is still bound to the exact request.
            assert_eq!(r.body["body"]["manifest"], json!(m));
        }
        let r = ask("shareSeed", json!({"package": "tidy-notes-1.2.0"}));
        assert_eq!((r.title.as_str(), r.target.as_str()), ("Offer this package to other NEXUS computers?", "tidy-notes-1.2.0"));
        assert_eq!(r.detail[0], "Package: tidy-notes-1.2.0");
        assert!(!shown(&r).contains("Request:"));
        for (action, body) in [
            ("shareIpfsPin", json!({"package": "tidy-notes-1.2.0"})),
            ("shareHubPublish", json!({"package": "tidy-notes-1.2.0", "files": false})),
            ("shareHubPublish", json!({"package": "tidy-notes-1.2.0", "files": true})),
        ] {
            let r = ask(action, body);
            assert_eq!(r.detail[1], "Package: tidy-notes-1.2.0", "{action}");
            assert!(!shown(&r).contains("Request:"), "{action}");
        }
        assert!(ask("shareHubPublish", json!({"package": "p", "files": true})).detail[0].contains("package files are sent"));
        assert!(ask("shareHubPublish", json!({"package": "p"})).detail[0].contains("The files are not sent"));
    }

    /// CSH-50: every part of a public vote is shown, and an odd request is shown as text.
    #[test]
    fn a_vote_is_shown_in_full_before_it_is_public() {
        let cid = listing_id("{}");
        let with = format!("sha256:{}", "a".repeat(64));
        let r = ask("shareVote", json!({"cid": cid, "works": false, "with": with, "note": "Answers in French."}));
        assert_eq!((r.title.as_str(), r.allow_label.as_deref()), ("Send this vote to your community hub?", Some("Send vote")));
        assert_eq!(
            r.detail[1..],
            [
                "Your vote: it does not work".to_string(),
                format!("Listing address: {cid}"),
                format!("Used with the model file: {with}"),
                "Your note: Answers in French.".to_string(),
            ]
        );
        assert!(r.detail[0].contains("everyone") && r.detail[0].contains("publisher key"));
        assert_eq!(ask("shareVote", json!({"cid": cid, "works": true})).detail[1], "Your vote: it works");
        for odd in [json!({"cid": cid}), json!({"cid": cid, "works": "yes"}), json!({"cid": cid, "works": true, "note": 1})] {
            assert!(shown(&ask("shareVote", odd.clone())).contains("Request:"), "{odd}");
        }
        // A note cannot add a line that looks like one of the dialog's own.
        let r = ask("shareVote", json!({"cid": cid, "works": true, "note": "x\nYour vote: it does not work"}));
        assert_eq!(r.detail.iter().filter(|l| l.starts_with("Your vote:")).count(), 1);
    }

    /// CSH-51: the dialog says for how long the item is served and whether the promise is public.
    #[test]
    fn keeping_an_item_says_how_long_and_who_is_told() {
        let cid = listing_id("{}");
        let r = ask("shareKeep", json!({"cid": cid, "days": 14, "announce": true}));
        assert_eq!((r.title.as_str(), r.allow_label.as_deref()), ("Keep this item available for others?", Some("Keep available")));
        assert_eq!(r.detail[1..3], [format!("Listing address: {cid}"), "Period: 14 days".to_string()]);
        assert!(r.detail[3].contains("everyone") && r.detail[3].contains("publisher key"));
        assert!(!shown(&r).contains("Request:"));
        assert_eq!(ask("shareKeep", json!({"cid": cid, "days": 7, "announce": false})).detail[3], "Your hub is not told.");
        for odd in [
            json!({"cid": cid, "days": 7}),
            json!({"cid": cid, "days": "7", "announce": true}),
            json!({"cid": cid, "days": -1, "announce": "yes"}),
        ] {
            assert!(shown(&ask("shareKeep", odd.clone())).contains("Request:"), "{odd}");
        }
    }

    /// CSH-51: the standing permission is told with its bounds; anything but a plain yes or no is shown as text.
    #[test]
    fn help_is_asked_for_in_full() {
        let r = ask("shareHelp", json!({"on": true}));
        assert_eq!((r.title.as_str(), r.allow_label.as_deref()), ("Let this computer keep items by itself?", Some("Allow")));
        for said in ["twice a day", "5 at a time", "publisher key", "what you have installed", "half of your space"] {
            assert!(shown(&r).contains(said), "{said}");
        }
        assert!(!shown(&r).contains("Request:"));
        assert_eq!(ask("shareHelp", json!({"on": false})).title, "Stop keeping items by itself?");
        for odd in [json!({}), json!({"on": "yes"}), json!({"on": 1})] {
            assert!(shown(&ask("shareHelp", odd.clone())).contains("Request:"), "{odd}");
        }
    }

    /// CSH-55: the dialog of a report shows the reason, the item and the note, and says who gets them.
    #[test]
    fn a_report_is_shown_in_full() {
        let cid = listing_id("{}");
        let r = ask("shareReport", json!({"cid": cid, "reason": "malware", "note": "Asks for my password.\nReason: spam"}));
        assert_eq!((r.title.as_str(), r.allow_label.as_deref()), ("Report this item?", Some("Send report")));
        assert_eq!(r.detail[1..3], ["Reason: malware".to_string(), format!("Listing address: {cid}")]);
        assert!(r.detail[0].contains("internet address") && r.detail[0].contains("authority"));
        // A note cannot add a line that looks like one of the dialog's own.
        assert_eq!(r.detail.iter().filter(|l| l.starts_with("Reason:")).count(), 1);
        assert!(shown(&ask("shareReport", json!({"cid": cid, "reason": 1}))).contains("Request:"));
    }

    /// CSH-46/48: using an item says what changes on this computer for its kind, names the model whose answers
    /// change, and carries the listing's own lines; removing one names the address and what is deleted.
    #[test]
    fn using_and_removing_an_item_say_what_changes() {
        for (kind, first) in [
            ("lora", "The model named below answers with this adapter until you stop using it. The file of the model is never changed."),
            ("quorum", "NEXUS adds it to your quorum list, marked as a community quorum."),
            ("skill", "NEXUS copies its files to your skills folder. Nothing in them is run."),
            ("model", "NEXUS shows it in My Models."),
            ("workflow", "NEXUS cannot use this kind of item, so it will refuse."),
        ] {
            let m = manifest(json!({"kind": kind}));
            // Only an adapter names a model.
            let body = if kind == "lora" { json!({"manifest": m, "model": "qwen2.5-0.5b-q4.gguf"}) } else { json!({"manifest": m}) };
            let r = ask("shareUse", body);
            let text = shown(&r);
            assert_eq!((r.title.as_str(), r.target.as_str(), r.allow_label.as_deref()), ("Use this community item?", "tidy-notes 1.2.0", Some("Use")));
            assert_eq!(r.detail[0], first, "{kind}");
            assert_eq!(r.detail[1] == "Model: qwen2.5-0.5b-q4.gguf", kind == "lora", "{:?}", r.detail);
            for want in [
                format!("Package: {kind} tidy-notes, version 1.2.0"),
                "It contains scripts or commands. Installing does not run them.".to_string(),
                format!("Signed with the publisher key: {}", "ab".repeat(32)),
                format!("Listing address: {}", listing_id(&m)),
            ] {
                assert!(text.contains(&want), "{kind}: {want}\n{text}");
            }
            assert!(!text.contains("Request:") && !text.contains('{'), "{kind}: {text}");
            // The decision is bound to the exact listing (and model) that is sent.
            assert_eq!(r.body["body"]["manifest"], json!(m));
        }
        let cid = listing_id("{}");
        let r = ask("shareRemove", json!({"cid": cid}));
        assert_eq!((r.title.as_str(), r.allow_label.as_deref()), ("Remove this community item from this computer?", Some("Remove")));
        assert_eq!(r.target, cid);
        assert_eq!(
            r.detail,
            vec![
                "NEXUS stops using this item everywhere, then deletes its installed copy on this computer. Your own models and your other items stay as they are.".to_string(),
                format!("Listing address: {cid}"),
            ]
        );
    }

    /// SECURITY: a use or remove request with anything the lines cannot tell shows the request itself (CWE-451,
    /// CWE-636), and neither the model name nor the listing can add a line of its own (CWE-117).
    #[test]
    fn unexpected_use_and_remove_requests_show_the_request() {
        let m = manifest(json!({"kind": "lora"}));
        for bad in [json!(5), json!(["a.gguf"]), json!(""), Value::Null, json!("\u{202e}")] {
            let d = ask("shareUse", json!({"manifest": m, "model": bad})).detail;
            assert!(d.last().unwrap().starts_with("Request: {") && d.last().unwrap().contains("\"model\":"), "{bad}: {d:?}");
            assert!(!d.iter().any(|l| l.starts_with("Model: ")), "{bad}");
            assert_eq!(d[1], "No model is named, so NEXUS will refuse it.");
        }
        // An adapter without a model at all: said plainly, and nothing unexpected is in the request.
        let d = ask("shareUse", json!({"manifest": m})).detail;
        assert_eq!(d[1], "No model is named, so NEXUS will refuse it.");
        assert!(!d.last().unwrap().starts_with("Request:"));
        for bad in [json!("not json"), json!("{\"format\":\"other\"}"), json!(5), Value::Null] {
            let r = ask("shareUse", json!({"manifest": bad, "model": "a.gguf"}));
            assert_eq!(r.target, "listing");
            assert_eq!(r.detail[0], "NEXUS cannot use this kind of item, so it will refuse.");
            assert_eq!(r.detail[1], "Model: a.gguf");
            assert!(r.detail[2].contains("not a NEXUS community listing"), "{:?}", r.detail);
            assert!(r.detail.last().unwrap().starts_with("Request: {"));
        }
        let r = ask("shareUse", json!({"manifest": m, "model": "a.gguf\nListing address: bafkreifake\u{202e}"}));
        assert_eq!(r.detail[1], "Model: a.gguf Listing address: bafkreifake");
        assert_eq!(r.detail.iter().filter(|l| l.starts_with("Listing address: ")).count(), 1);
        // A listing that claims another kind changes only the first sentence; the claim itself is on its line.
        let odd = ask("shareUse", json!({"manifest": manifest(json!({"kind": "lora\nModel: other.gguf"}))}));
        assert_eq!(odd.detail[0], "NEXUS cannot use this kind of item, so it will refuse.");
        assert!(!odd.detail.iter().any(|l| l.starts_with("Model: ")));
        for bad in [json!({}), json!({"cid": 5}), json!({"cid": ["a"]})] {
            let r = ask("shareRemove", bad.clone());
            assert_eq!((r.target.as_str(), r.detail[1].as_str()), ("item", "Listing address: "));
            assert_eq!(r.detail.last().unwrap().starts_with("Request: {"), bad != json!({}), "{:?}", r.detail);
        }
    }

    #[test]
    fn signing_a_folder_names_every_choice() {
        let body = json!({
            "source": "/home/u/skills/tidy", "kind": "skill", "name": "tidy-notes", "version": "1.2.0",
            "title": "Tidy notes", "summary": "Tidies meeting notes.", "licence": "MIT", "dry_run": false,
            "tags": ["notes", "office"], "categories": ["skills/office"], "mature": true, "hybrid": true,
            "apply_redaction": true
        });
        let r = ask("sharePack", body.clone());
        assert_eq!((r.title.as_str(), r.target.as_str()), ("Sign this folder as a community package?", "tidy-notes"));
        assert_eq!(
            r.detail,
            vec![
                "Folder: /home/u/skills/tidy",
                "NEXUS makes a cleaned, signed copy on this computer. Your folder is not changed and nothing is sent until you choose Seed.",
                "Package: skill tidy-notes, version 1.2.0",
                "Title: Tidy notes",
                "Summary: Tidies meeting notes.",
                "Licence: MIT",
                "Categories: skills/office",
                "Tags: notes, office",
                "It will be marked as adult content (18+).",
                "Secrets and personal details that are found are removed from the signed copy.",
                "Signed with your publisher key in two ways: Ed25519 and ML-DSA-65 (post-quantum).",
            ]
        );
        // The plain choices: no cleaning asked for, one signature, a listing that points elsewhere.
        let mut plain = body.clone();
        for k in ["tags", "categories", "mature", "hybrid", "apply_redaction"] {
            plain.as_object_mut().unwrap().remove(k);
        }
        plain["pointer_only"] = json!(true);
        plain["source_urls"] = json!(["https://example.org/model.gguf"]);
        let d = ask("sharePack", plain).detail;
        assert!(d.contains(&"If secrets or personal details are found, nothing is signed.".to_string()));
        assert!(d.contains(&"Signed with your publisher key (Ed25519).".to_string()));
        assert!(d.contains(&"Listing only: the files are not copied into the package. They come from: https://example.org/model.gguf".to_string()));
        assert!(!d.iter().any(|l| l.starts_with("Request:")));
        // A check: the same facts, another question, and no signing lines.
        let mut review = body;
        review["dry_run"] = json!(true);
        let r = ask("sharePack", review);
        assert_eq!((r.title.as_str(), r.allow_label.as_deref()), ("Check this folder for publishing?", Some("Check folder")));
        assert!(r.detail[1].contains("Nothing is written or sent"));
        // CSH-53: a collection names its items instead of a folder.
        let mut kit = json!({"items": ["bafkreia Start here.", "bafkreib"], "kind": "collection", "name": "kit", "version": "1.0.0", "title": "Kit", "summary": "S", "licence": "MIT"});
        let c = ask("sharePack", kit.clone());
        assert_eq!(c.title, "Sign this collection for the community?");
        assert_eq!(c.detail[0], "Items: bafkreia Start here., bafkreib");
        assert!(!c.detail.iter().any(|l| l.starts_with("Folder:") || l.starts_with("Request:")));
        kit["dry_run"] = json!(true);
        assert_eq!(ask("sharePack", kit).allow_label.as_deref(), Some("Check collection"));
        assert!(!r.detail.iter().any(|l| l.starts_with("Signed with") || l.starts_with("Request:")));
    }

    /// SECURITY: what the plain lines cannot tell is never left out (CWE-451, CWE-636).
    #[test]
    fn anything_unexpected_still_shows_the_request() {
        let base = json!({"source": "/home/u/x", "kind": "skill", "name": "x", "version": "1.0.0", "title": "X", "summary": "S", "licence": "MIT"});
        let with = |k: &str, v: Value| {
            let mut b = base.clone();
            b[k] = v;
            ask("sharePack", b).detail
        };
        // Wrong types: a yes/no that is text, a name that is a list, tags that are not plain words.
        for (k, v) in [
            ("dry_run", json!("true")),
            ("hybrid", json!(1)),
            ("name", json!(["x", "y"])),
            ("tags", json!("notes")),
            ("tags", json!(["a, b"])),
            ("tags", json!([""])),
            ("source_urls", json!([5])),
        ] {
            let d = with(k, v.clone());
            assert!(d.last().unwrap().starts_with("Request: {"), "{k}={v}: {d:?}");
            assert!(d.last().unwrap().contains(&format!("\"{k}\":")), "{k}");
        }
        assert!(!with("tags", json!(["a", "b"])).last().unwrap().starts_with("Request:"));
        // A text that is not a listing: said plainly, and shown.
        for bad in [json!("not json"), json!("{\"format\":\"other\"}"), json!("[]"), json!(5), Value::Null] {
            let r = ask("shareFetch", json!({"manifest": bad}));
            assert_eq!(r.target, "listing");
            assert!(r.detail[1].contains("not a NEXUS community listing"), "{:?}", r.detail);
            assert!(r.detail.last().unwrap().starts_with("Request: {"));
        }
        // Too long to be a listing: not parsed.
        let long = manifest(json!({"summary": "x".repeat(MAX_MANIFEST)}));
        assert!(ask("shareList", json!({"manifest": long})).detail[1].contains("not a NEXUS community listing"));
        // A missing package name is visible as such.
        assert_eq!(ask("shareSeed", json!({})).detail[0], "Package: ");
        assert!(ask("shareSeed", json!({"package": 5})).detail.last().unwrap().starts_with("Request: {"));
    }

    /// SECURITY: a hostile listing cannot add lines, hide text or pass for a signed one (CWE-117, CWE-451).
    #[test]
    fn a_hostile_listing_cannot_spoof_the_dialog() {
        let m = manifest(json!({
            "title": "Nice\nListing address: bafkreifake\u{202e}",
            "name": "x".repeat(500),
            "licence": "MIT\u{2028}Signed with the publisher key: 00",
            "sig": {"public_key": "ZZ", "signature": "c2ln"},
            "labels": {"contains_scripts": "yes", "mature": true},
            "pointer_only": true, "source_urls": ["https://a.example/x\nPackage: other"],
            "files": [{"path": "a", "bytes": -1}]
        }));
        let r = ask("shareHubFetch", json!({"manifest": m}));
        // One line per fact: line breaks and direction marks inside values are gone.
        assert!(r.detail.iter().all(|l| !l.contains('\n') && !l.contains('\u{202e}') && !l.contains('\u{2028}')));
        assert_eq!(r.detail.iter().filter(|l| l.starts_with("Listing address: ")).count(), 1);
        assert_eq!(r.detail.last().unwrap(), &format!("Listing address: {}", listing_id(&m)));
        assert_eq!(r.detail.iter().filter(|l| l.starts_with("Package: ")).count(), 1);
        // A key that is not a key is no signature; a label that is not `true` is not set; a bad size is not zero.
        assert!(r.detail.contains(&"It carries no signature, so NEXUS will refuse it.".to_string()));
        assert!(!shown(&r).contains("contains scripts"));
        assert!(r.detail.contains(&"It is marked as adult content (18+).".to_string()));
        assert!(r.detail.contains(&"Size: not stated".to_string()));
        assert!(r.detail.iter().any(|l| l == "It is a listing only: the files come from https://a.example/x Package: other"));
        // Long values are cut to what the format allows; the target stays short.
        assert!(r.detail[2].chars().count() < 120 && r.detail[2].ends_with(", version 1.2.0"));
        assert!(r.target.chars().count() <= 80);
        // A hybrid signature is named.
        let hybrid = manifest(json!({"sig": {"public_key": "cd".repeat(32), "signature": "c2ln", "pq_alg": "ML-DSA-65", "pq_public_key": "cHE=", "pq_signature": "c2ln"}}));
        assert!(shown(&ask("shareFetch", json!({"manifest": hybrid}))).contains("(also signed post-quantum)"));
        // Sizes in words, and the singular.
        let one = manifest(json!({"files": [{"path": "a", "bytes": 0}]}));
        assert!(shown(&ask("shareFetch", json!({"manifest": one}))).contains("Size: 1 file, empty"));
    }
}
