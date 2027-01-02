//! File: crates/nexus-share/src/hub.rs
//!
//! Security summary: CWE-20, CWE-918, CWE-522, CWE-345, CWE-347, CWE-294, CWE-400, NIST SC-13 (details below).
//!
//! Purpose: the reader side of a community hub (plan rows CSH-10 and CSH-18), without any network code: checked hub
//! settings, the URLs a client asks for, the parser of a page of signed listings (`GET /v1/hub/manifests` of a
//! P2P-AI gateway) and the master's signed revocation list (`GET /v1/hub/revocations`). The runtime
//! (`share_hub.rs`) does the transfers.
//!
//! Inputs/outputs and trust boundaries: settings typed by the owner; hub and master answers (UNTRUSTED bytes). A hub
//! page yields manifest TEXTS only: each one still has to pass `manifest::verify_bytes` (the index does that), so a
//! hub can leave listings out but cannot forge or change one.
//!
//! Security controls:
//! - CWE-918 / CWE-319: a hub or master address is an https DNS name, or http on loopback; no user info, query or
//!   fragment ([`base_ok`]); CIDs are re-parsed before they go into a URL.
//! - CWE-522 / CWE-93: the access key is 8 to 512 visible ASCII characters, so it cannot break out of its header;
//!   `Debug` never shows it.
//! - CWE-345 / CWE-347 / NIST SC-13: the revocation list is used only when its Ed25519 signature over
//!   `NEXUS-SHARE-HUB-REVOCATIONS-V1\n` + the exact list bytes verifies with the owner-pinned key, before parsing it.
//! - CWE-294: a list from more than 5 minutes in the future is refused; [`Revocations::newer_than`] keeps old lists out.
//! - CWE-20 / CWE-400: strict JSON for the signed list, allow-listed CIDs and keys, caps on bytes and entries.
//!
//! Dependencies: serde, serde_json, ring (Ed25519), hex; all already used by this crate.

use std::collections::HashSet;

use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Largest page of listings read from a hub.
pub const MAX_PAGE_BYTES: usize = 32 << 20;
/// Listings asked for per page (the gateway allows 200; hybrid-signed manifests are about 15 KB each).
pub const PAGE: usize = 100;
/// Most entries accepted in one page. A hub keeps listings of one millisecond together, so pages can run over [`PAGE`].
pub const MAX_PAGE_ENTRIES: usize = 2_000;
/// Largest revocation answer (same as the gateway's reader).
pub const MAX_REVOCATION_BYTES: usize = 8 << 20;
/// Most CIDs plus publishers in a revocation list.
pub const MAX_REVOCATIONS: usize = 100_000;
const REVOCATION_PREFIX: &[u8] = b"NEXUS-SHARE-HUB-REVOCATIONS-V1\n";
const FUTURE_MS: i64 = 5 * 60 * 1000;

/// A hub this computer reads and publishes to, and optionally the master whose revocations it obeys.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubSettings {
    /// Gateway base address, for example `https://gateway.example.org`.
    pub url: String,
    /// The gateway API key (secret). Empty when it comes from the environment.
    #[serde(default)]
    pub access_key: String,
    /// Also read listings labelled mature.
    #[serde(default)]
    pub mature: bool,
    /// Base address of the hub authority (the federation master); goes with `revocations_key`.
    #[serde(default)]
    pub revocations_url: String,
    /// The authority's Ed25519 public key, 64 lowercase hex.
    #[serde(default)]
    pub revocations_key: String,
}

impl std::fmt::Debug for HubSettings {
    /// SECURITY: the access key never reaches a log or an error (CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubSettings")
            .field("url", &self.url)
            .field("access_key_set", &!self.access_key.is_empty())
            .field("mature", &self.mature)
            .field("revocations_url", &self.revocations_url)
            .field("revocations_key", &self.revocations_key)
            .finish()
    }
}

/// True for a base address: https DNS name or loopback http, at most 512 characters, no user info, query, fragment
/// or trailing slash.
pub fn base_ok(u: &str) -> bool {
    u.len() <= 512
        && !u.contains(['?', '#', '@', '\\', '%'])
        && !u.ends_with('/')
        && !u
            .split('/')
            .skip(3)
            .any(|s| s.is_empty() || s == "." || s == "..")
        && crate::ipfs::base_url_ok(u)
}

/// True for an access key that can go into a header: 8 to 512 visible ASCII characters.
pub fn access_key_ok(k: &str) -> bool {
    (8..=512).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_graphic())
}

fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl HubSettings {
    /// Checks every field.
    ///
    /// # Errors
    /// `bad_hub_url`, `bad_access_key`, `bad_revocations_url`, `bad_revocations_key`, `revocations_need_both`.
    pub fn check(&self) -> Result<(), String> {
        if !base_ok(&self.url) {
            return Err("bad_hub_url".into());
        }
        if !self.access_key.is_empty() && !access_key_ok(&self.access_key) {
            return Err("bad_access_key".into());
        }
        // SECURITY: an address without a pinned key would mean trusting whoever answers (CWE-345), so both or none.
        if self.revocations_url.is_empty() != self.revocations_key.is_empty() {
            return Err("revocations_need_both".into());
        }
        if !self.revocations_url.is_empty() {
            if !base_ok(&self.revocations_url) {
                return Err("bad_revocations_url".into());
            }
            if !hex64(&self.revocations_key) {
                return Err("bad_revocations_key".into());
            }
        }
        Ok(())
    }

    /// Whether a revocation authority is set.
    pub fn has_authority(&self) -> bool {
        !self.revocations_url.is_empty()
    }

    /// The page of listings after listing time `after` (Unix ms).
    pub fn page_url(&self, after: i64) -> String {
        format!(
            "{}/v1/hub/manifests?after={after}&limit={PAGE}&mature={}",
            self.url, self.mature
        )
    }

    /// Where a signed manifest is listed (POST).
    pub fn listings_url(&self) -> String {
        format!("{}/v1/hub/listings", self.url)
    }

    /// One page of the listings that too few people promise to keep, from `offset` on (CSH-51).
    ///
    /// SECURITY: the request names no item, so the hub does not learn what this computer has (CWE-359).
    pub fn needed_url(&self, offset: usize) -> String {
        format!(
            "{}/v1/hub/listings?needs_keepers=true&limit={NEEDED_PAGE}&offset={offset}&mature={}",
            self.url, self.mature
        )
    }

    /// Where a signed vote is posted (CSH-50).
    pub fn votes_url(&self) -> String {
        format!("{}/v1/hub/votes", self.url)
    }

    /// The votes for one listing.
    ///
    /// # Errors
    /// `bad_cid`.
    pub fn listing_votes_url(&self, manifest_cid: &str) -> Result<String, String> {
        // SECURITY: only a re-parsed CID goes into the path (CWE-22, CWE-918).
        let c = crate::cid::Cid::parse(manifest_cid).map_err(|_| "bad_cid")?;
        Ok(format!("{}/v1/hub/listings/{c}/votes", self.url))
    }

    /// Where a signed provider lease is posted (CSH-51).
    pub fn leases_url(&self) -> String {
        format!("{}/v1/hub/leases", self.url)
    }

    /// The leases for one listing.
    ///
    /// # Errors
    /// `bad_cid`.
    pub fn listing_leases_url(&self, manifest_cid: &str) -> Result<String, String> {
        // SECURITY: only a re-parsed CID goes into the path (CWE-22, CWE-918).
        let c = crate::cid::Cid::parse(manifest_cid).map_err(|_| "bad_cid")?;
        Ok(format!("{}/v1/hub/listings/{c}/leases", self.url))
    }

    /// The mirrored CAR of one listing.
    ///
    /// # Errors
    /// `bad_cid`.
    pub fn car_url(&self, manifest_cid: &str) -> Result<String, String> {
        // SECURITY: only a re-parsed CID goes into the path (CWE-22, CWE-918).
        let c = crate::cid::Cid::parse(manifest_cid).map_err(|_| "bad_cid")?;
        Ok(format!("{}/v1/hub/listings/{c}/car", self.url))
    }

    /// The authority's revocation list.
    pub fn revocations_list_url(&self) -> String {
        format!("{}/v1/hub/revocations", self.revocations_url)
    }

    /// Where the authority takes reports about items (CSH-55); only meaningful with [`HubSettings::has_authority`].
    pub fn report_url(&self) -> String {
        format!("{}/v1/hub/reports", self.revocations_url)
    }

    /// The hub's embodied commons scores for its pack listings (gateway route of ENW-21).
    pub fn commons_url(&self) -> String {
        format!("{}/v1/embodied/hub", self.url)
    }
}

/// Most commons scores kept from one answer (the gateway sends at most 200).
pub const MAX_COMMONS: usize = 200;
/// Largest commons answer read.
pub const MAX_COMMONS_BYTES: usize = 2 << 20;

/// What a hub's embodied commons says about one pack listing: replay votes of people who ran the pack.
///
/// This is the hub's statement, not a signed record: it is shown as "says the hub" and never used for a decision.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CommonsScore {
    /// The listing's manifest CID.
    pub cid: String,
    /// Lower Wilson bound of the share of replays that worked, in thousandths (0..=1000).
    pub score: u32,
    pub ok_votes: u32,
    pub fail_votes: u32,
    /// The commons warns about this pack (enough people reported that it drifted).
    pub warning: bool,
}

/// Reads the answer of `GET /v1/embodied/hub`. Entries out of shape are dropped; only the two pack kinds are kept.
///
/// # Errors
/// `bad_commons` when the answer is not the expected list.
///
/// Security: the body is UNTRUSTED. Every field is checked by type and range, the CID by its parser, the count is
/// capped (CWE-20, CWE-400). The caller attaches a score only to a listing whose signed kind is a pack kind.
pub fn parse_commons(body: &[u8]) -> Result<Vec<CommonsScore>, String> {
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "bad_commons")?;
    let data = v
        .get("data")
        .and_then(|d| d.as_array())
        .ok_or("bad_commons")?;
    let mut out: Vec<CommonsScore> = Vec::new();
    for e in data.iter().take(MAX_PAGE_ENTRIES) {
        if out.len() >= MAX_COMMONS {
            break;
        }
        let kind = e.get("kind").and_then(|k| k.as_str()).unwrap_or("");
        if kind != "embodied-pack" && kind != "nxdb-pack" {
            continue;
        }
        let Some(cid) = e
            .get("cid")
            .and_then(|c| c.as_str())
            .filter(|c| c.len() <= 120)
            .and_then(|c| crate::cid::Cid::parse(c).ok())
        else {
            continue;
        };
        let Some(p) = e.get("pack") else { continue };
        let score = p.get("score").and_then(|s| s.as_f64());
        let votes = |k: &str| {
            p.get(k)
                .and_then(|n| n.as_u64())
                .filter(|n| *n <= 10_000_000)
        };
        let (Some(score), Some(ok), Some(fail)) = (score, votes("ok_votes"), votes("fail_votes"))
        else {
            continue;
        };
        if !(0.0..=1.0).contains(&score) {
            continue;
        }
        let cid = cid.to_string();
        if out.iter().any(|o| o.cid == cid) {
            continue;
        }
        out.push(CommonsScore {
            cid,
            score: (score * 1000.0).round() as u32,
            ok_votes: ok as u32,
            fail_votes: fail as u32,
            warning: p.get("warning").and_then(|w| w.as_bool()) == Some(true),
        });
    }
    Ok(out)
}

/// Most vote texts read from one answer (the gateway sends at most 500).
pub const MAX_VOTES: usize = 500;
/// Largest votes answer read: every text may be 16 KiB, and its quotes are escaped inside the answer.
pub const MAX_VOTES_BYTES: usize = 12 << 20;

/// Reads the answer of `GET /v1/hub/listings/{cid}/votes` and counts the votes again (CSH-50).
///
/// The hub's own tally is not used: every text is verified here, votes for another item, votes of the publisher and
/// second votes of one key do not count ([`crate::vote::tally`]).
///
/// # Errors
/// `bad_votes` when the answer is not the expected list.
///
/// # Security
/// The body is UNTRUSTED (CWE-345): a hub can leave votes out, but it cannot make one up or change one. Count and size
/// are capped (CWE-400).
pub fn parse_votes(
    body: &[u8],
    manifest_cid: &str,
    publisher_key: &str,
    policy: nexus_pq_sign::hybrid::Policy,
    now: u64,
) -> Result<Vec<crate::vote::Tally>, String> {
    if body.len() > MAX_VOTES_BYTES {
        return Err("bad_votes".into());
    }
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "bad_votes")?;
    let data = v["data"].as_array().ok_or("bad_votes")?;
    let votes: Vec<crate::vote::VerifiedVote> = data
        .iter()
        .take(MAX_VOTES)
        .filter_map(|t| t.as_str())
        .filter_map(|t| crate::vote::verify(t.as_bytes(), policy, now).ok())
        .collect();
    Ok(crate::vote::tally(&votes, manifest_cid, publisher_key))
}

/// Largest leases answer read: 64 providers with up to 16 KiB each, with escaped quotes.
pub const MAX_LEASES_BYTES: usize = 3 << 20;

/// Reads the answer of `GET /v1/hub/listings/{cid}/leases` and counts the providers again (CSH-51).
///
/// # Errors
/// `bad_leases` when the answer is not the expected list.
///
/// # Security
/// The body is UNTRUSTED (CWE-345): every lease is verified here and must name exactly this listing and content; the
/// hub's own count is not used. Count and size are capped (CWE-400).
pub fn parse_leases(
    body: &[u8],
    manifest_cid: &str,
    root_cid: &str,
    publisher_key: &str,
    policy: nexus_pq_sign::hybrid::Policy,
    now: u64,
) -> Result<crate::lease::Availability, String> {
    if body.len() > MAX_LEASES_BYTES {
        return Err("bad_leases".into());
    }
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "bad_leases")?;
    let leases: Vec<crate::lease::VerifiedLease> = v["data"]
        .as_array()
        .ok_or("bad_leases")?
        .iter()
        .take(64)
        .filter_map(|t| t.as_str())
        .filter_map(|t| crate::lease::verify(t.as_bytes(), policy, now).ok())
        .filter(|l| l.lease.manifest_cid == manifest_cid && l.lease.root_cid == root_cid)
        .collect();
    Ok(crate::lease::availability(&leases, publisher_key, now))
}

/// Rows of one page of items that need keepers (the most the gateway sends).
pub const NEEDED_PAGE: usize = 200;
/// Largest such page read.
pub const MAX_NEEDED_BYTES: usize = 4 << 20;

/// A listing that too few people promise to keep, as the hub counts.
///
/// This is a hint about what to host. It says nothing about the content, which is checked by its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Needed {
    /// The listing's manifest CID.
    pub cid: String,
    /// Keys that promise to keep it now.
    pub providers: u64,
    /// Unix seconds: the end of the longest promise; 0 without one.
    pub covered_until: u64,
}

/// Reads one page of `GET /v1/hub/listings?needs_keepers=true`: the items, and how many rows the page had.
///
/// A gateway that does not know the option sends its newest listings instead, so only rows that say `recruit` count.
///
/// # Errors
/// `bad_needed` when the answer is not the expected list.
///
/// # Security
/// The body is UNTRUSTED: the CID goes through its parser, numbers are bounded, the count is capped (CWE-20, CWE-400).
pub fn parse_needed(body: &[u8]) -> Result<(Vec<Needed>, usize), String> {
    if body.len() > MAX_NEEDED_BYTES {
        return Err("bad_needed".into());
    }
    let v: serde_json::Value = serde_json::from_slice(body).map_err(|_| "bad_needed")?;
    let data = v["data"].as_array().ok_or("bad_needed")?;
    let rows = data
        .iter()
        .take(NEEDED_PAGE)
        .filter_map(|e| {
            let a = &e["availability"];
            if a["recruit"].as_bool() != Some(true) {
                return None;
            }
            let cid = e["cid"].as_str().filter(|c| c.len() <= 120)?;
            Some(Needed {
                cid: crate::cid::Cid::parse(cid).ok()?.to_string(),
                providers: a["providers"].as_u64().filter(|n| *n <= 1_000_000)?,
                covered_until: a["covered_until"]
                    .as_u64()
                    .filter(|t| *t < 253_402_300_800)?,
            })
        })
        .collect();
    Ok((rows, data.len()))
}

/// The reasons the authority accepts (nexus-p2p-private `hub_moderation.ts`, `REPORT_REASONS`).
pub const REPORT_REASONS: [&str; 8] = [
    "malware",
    "secret_leak",
    "illegal",
    "child_safety",
    "spam",
    "licence",
    "impersonation",
    "other",
];
/// Longest note, in UTF-16 units: the authority counts like JavaScript does.
pub const MAX_REPORT_NOTE: usize = 500;
/// Largest report body the authority reads.
const MAX_REPORT_BYTES: usize = 1024;

/// Builds the body of `POST /v1/hub/reports` about `cid`, an address the caller has checked (CSH-55).
///
/// # Errors
/// `bad_reason` for a reason outside [`REPORT_REASONS`]; `bad_note` for a note that is too long (also when its letters
/// need more than the authority reads) or holds control characters.
///
/// # Security
/// Exactly the three fields the authority allows, as JSON written by serde (CWE-116); no key and no address of the
/// person is added (CWE-359).
pub fn report_body(cid: &str, reason: &str, note: &str) -> Result<Vec<u8>, String> {
    if !REPORT_REASONS.contains(&reason) {
        return Err("bad_reason".into());
    }
    let note = note.trim();
    // SECURITY: one line of plain text; a line break could forge a line in a moderator's log (CWE-117).
    if note.encode_utf16().count() > MAX_REPORT_NOTE
        || note
            .chars()
            .any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
    {
        return Err("bad_note".into());
    }
    let body = serde_json::to_vec(&serde_json::json!({"cid": cid, "reason": reason, "note": note}))
        .map_err(|_| "bad_note")?;
    if body.len() > MAX_REPORT_BYTES {
        return Err("bad_note".into());
    }
    Ok(body)
}

/// Reads the authority's answer to a report: whether it was counted, and the state of the item there.
///
/// # Errors
/// `bad_report_answer` for anything but the expected fields. The body is UNTRUSTED (CWE-20).
pub fn parse_report_answer(body: &[u8]) -> Result<(bool, &'static str), String> {
    let v: Value = serde_json::from_slice(body).map_err(|_| "bad_report_answer")?;
    let counted = v["counted"].as_bool().ok_or("bad_report_answer")?;
    // SECURITY: a fixed word is returned, never the server's own text (CWE-117).
    let status = ["open", "revoked", "dismissed"]
        .into_iter()
        .find(|w| v["status"].as_str() == Some(w))
        .ok_or("bad_report_answer")?;
    Ok((counted, status))
}

/// One page of listings: signed manifest texts (NOT yet verified) and where the next page starts.
#[derive(Debug, PartialEq, Eq)]
pub struct Page {
    pub manifests: Vec<String>,
    /// Entries without a usable manifest text.
    pub skipped: usize,
    pub next_after: i64,
}

/// Parses a `/v1/hub/manifests` answer asked for with `after`.
///
/// # Errors
/// `page_too_large`, `bad_page` (not the expected shape, or a cursor that goes backwards).
pub fn parse_page(body: &[u8], after: i64) -> Result<Page, String> {
    // SECURITY: size and count caps before anything is kept (CWE-400).
    if body.len() > MAX_PAGE_BYTES {
        return Err("page_too_large".into());
    }
    let v: Value = serde_json::from_slice(body).map_err(|_| "bad_page")?;
    let data = v["data"].as_array().ok_or("bad_page")?;
    if data.len() > MAX_PAGE_ENTRIES {
        return Err("page_too_large".into());
    }
    let next_after = v["next_after"].as_i64().ok_or("bad_page")?;
    // SECURITY: a cursor that does not move forward would make a client ask for the same page forever (CWE-835).
    if next_after < after || (!data.is_empty() && next_after == after) {
        return Err("bad_page".into());
    }
    let mut p = Page {
        manifests: Vec::with_capacity(data.len()),
        skipped: 0,
        next_after,
    };
    for e in data {
        match e["manifest"].as_str() {
            Some(m) if m.len() <= crate::manifest::MAX_MANIFEST => p.manifests.push(m.to_string()),
            _ => p.skipped += 1,
        }
    }
    Ok(p)
}

/// A verified revocation list.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Revocations {
    /// When the authority signed it (Unix ms).
    pub issued_at: i64,
    pub cids: HashSet<String>,
    pub publishers: HashSet<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedList {
    list: String,
    sig: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawList {
    cids: Vec<String>,
    issued_at: i64,
    publishers: Vec<String>,
    v: u32,
}

impl Revocations {
    /// Verifies a `{"list", "sig"}` answer with the pinned key `key_hex` and parses it.
    ///
    /// # Errors
    /// `revocations_too_large`, `bad_revocations_key`, `bad_revocations`, `revocations_signature`,
    /// `revocations_from_future`.
    ///
    /// # Security
    /// The signature is checked over the exact list bytes before the list is parsed (CWE-347).
    pub fn verify(raw: &[u8], key_hex: &str, now_ms: i64) -> Result<Self, String> {
        if raw.len() > MAX_REVOCATION_BYTES {
            return Err("revocations_too_large".into());
        }
        if !hex64(key_hex) {
            return Err("bad_revocations_key".into());
        }
        let key = hex::decode(key_hex).map_err(|_| "bad_revocations_key")?;
        let doc: SignedList = serde_json::from_slice(raw).map_err(|_| "bad_revocations")?;
        let sig = hex::decode(&doc.sig).map_err(|_| "bad_revocations")?;
        let mut msg = REVOCATION_PREFIX.to_vec();
        msg.extend_from_slice(doc.list.as_bytes());
        // SECURITY: owner-pinned key, domain-separated message (CWE-345, NIST SC-13).
        UnparsedPublicKey::new(&ED25519, &key)
            .verify(&msg, &sig)
            .map_err(|_| "revocations_signature")?;
        let l: RawList = serde_json::from_str(&doc.list).map_err(|_| "bad_revocations")?;
        if l.v != 1 || l.issued_at <= 0 || l.cids.len() + l.publishers.len() > MAX_REVOCATIONS {
            return Err("bad_revocations".into());
        }
        if l.issued_at > now_ms.saturating_add(FUTURE_MS) {
            return Err("revocations_from_future".into());
        }
        if !l.publishers.iter().all(|p| hex64(p))
            || !l.cids.iter().all(|c| crate::cid::Cid::parse(c).is_ok())
        {
            return Err("bad_revocations".into());
        }
        Ok(Revocations {
            issued_at: l.issued_at,
            cids: l.cids.into_iter().collect(),
            publishers: l.publishers.into_iter().collect(),
        })
    }

    /// Whether this list replaces `held` (CWE-294: an older list must not bring a revoked item back).
    pub fn newer_than(&self, held: Option<&Revocations>) -> bool {
        held.is_none_or(|h| self.issued_at > h.issued_at)
    }

    /// Whether an item or its publisher is revoked.
    pub fn revoked(&self, manifest_cid: &str, publisher_key: &str) -> bool {
        self.cids.contains(manifest_cid) || self.publishers.contains(publisher_key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn votes_of_a_hub_are_counted_again_here() {
        use crate::manifest::tests::key;
        use crate::vote::Vote;
        const NOW: u64 = 1_800_000_000;
        let p = nexus_pq_sign::hybrid::Policy::default();
        let (item, other) = (
            crate::cid::Cid::of(0x55, b"item"),
            crate::cid::Cid::of(0x55, b"other"),
        );
        let text = |k: &ring::signature::Ed25519KeyPair, c: &crate::cid::Cid, works: bool| {
            let b = Vote::new(c, works, None, None, NOW)
                .sign(k, None, NOW)
                .unwrap();
            String::from_utf8(b).unwrap()
        };
        let (a, b, publisher) = (key(), key(), key());
        use ring::signature::KeyPair;
        let publisher_key = hex::encode(publisher.public_key().as_ref());
        let good = text(&a, &item, true);
        let body = json!({"total": 9999, "tally": [{"with": null, "works": 9999, "broken": 0, "score": 1.0}], "data": [
            good, good,                                    // the same key twice
            text(&b, &item, false),
            text(&b, &other, true),                        // another item
            text(&publisher, &item, true),                 // the publisher itself
            good.replace("\"works\"", "\"broken\""),       // changed by the hub
            7, "{}", ""
        ]});
        let bytes = serde_json::to_vec(&body).unwrap();
        let t = parse_votes(&bytes, &item.to_string(), &publisher_key, p, NOW).unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!((t[0].works, t[0].broken), (1, 1));
        for bad in [&b"{"[..], b"[]", br#"{"data": 1}"#] {
            assert_eq!(
                parse_votes(bad, &item.to_string(), &publisher_key, p, NOW).unwrap_err(),
                "bad_votes"
            );
        }
    }

    #[test]
    fn commons_scores_are_checked_field_by_field() {
        let cid = crate::cid::Cid::of(0x55, b"pack").to_string();
        let other = crate::cid::Cid::of(0x55, b"lora").to_string();
        let body = json!({"object": "list", "data": [
            {"cid": cid, "kind": "embodied-pack", "pack": {"score": 0.8126, "ok_votes": 12, "fail_votes": 1, "warning": false}},
            {"cid": cid, "kind": "embodied-pack", "pack": {"score": 0.1, "ok_votes": 1, "fail_votes": 9}},
            {"cid": other, "kind": "lora", "pack": {"score": 1.0, "ok_votes": 9, "fail_votes": 0}},
            {"cid": "not-a-cid", "kind": "nxdb-pack", "pack": {"score": 1.0, "ok_votes": 9, "fail_votes": 0}},
            {"cid": other, "kind": "nxdb-pack", "pack": {"score": 7.0, "ok_votes": 9, "fail_votes": 0}},
            {"cid": other, "kind": "nxdb-pack", "pack": {"score": 0.5, "ok_votes": -1, "fail_votes": 0}},
            {"cid": other, "kind": "nxdb-pack", "pack": {"score": 0.0, "ok_votes": 0, "fail_votes": 6, "warning": true}},
        ]});
        let got = parse_commons(body.to_string().as_bytes()).unwrap();
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(
            (
                got[0].score,
                got[0].ok_votes,
                got[0].fail_votes,
                got[0].warning
            ),
            (813, 12, 1, false)
        );
        assert_eq!(
            (got[1].cid.as_str(), got[1].score, got[1].warning),
            (other.as_str(), 0, true)
        );
        assert_eq!(parse_commons(b"[]").unwrap_err(), "bad_commons");
        assert_eq!(parse_commons(b"{").unwrap_err(), "bad_commons");
        assert!(set("https://hub.example.org")
            .commons_url()
            .ends_with("/v1/embodied/hub"));
    }

    fn set(url: &str) -> HubSettings {
        HubSettings {
            url: url.into(),
            access_key: "sk-test-key-1".into(),
            ..Default::default()
        }
    }

    #[test]
    fn settings_accept_only_safe_addresses_and_keys() {
        for ok in [
            "https://hub.example.org",
            "https://hub.example.org/p2p",
            "http://127.0.0.1:8080",
        ] {
            assert_eq!(set(ok).check(), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "http://hub.example.org",
            "https://10.0.0.1",
            "https://169.254.169.254",
            "https://u:p@hub.example.org",
            "https://hub.example.org/",
            "https://hub.example.org/a/../b",
            "https://hub.example.org?x=1",
            "https://hub.example.org#x",
            "file:///etc/passwd",
            "http://127.0.0.1:80\r\nX: y",
        ] {
            assert_eq!(set(bad).check(), Err("bad_hub_url".into()), "{bad}");
        }
        let mut s = set("https://hub.example.org");
        s.access_key = "key with space".into();
        assert_eq!(s.check(), Err("bad_access_key".into()));
        s.access_key = "abcdefgh\r\nX-Evil: 1".into();
        assert_eq!(s.check(), Err("bad_access_key".into()));
        s.access_key = String::new();
        s.revocations_url = "https://master.example.org".into();
        assert_eq!(s.check(), Err("revocations_need_both".into()));
        s.revocations_key = "AB".repeat(32);
        assert_eq!(s.check(), Err("bad_revocations_key".into()));
        s.revocations_key = "ab".repeat(32);
        assert_eq!(s.check(), Ok(()));
        s.revocations_url = "http://master.example.org".into();
        assert_eq!(s.check(), Err("bad_revocations_url".into()));
    }

    #[test]
    fn debug_hides_the_access_key_and_urls_reparse_cids() {
        let s = set("https://hub.example.org");
        assert!(!format!("{s:?}").contains("sk-test"));
        assert!(s
            .page_url(7)
            .ends_with("/v1/hub/manifests?after=7&limit=100&mature=false"));
        assert_eq!(s.car_url("../../admin"), Err("bad_cid".into()));
        let c = crate::cid::Cid::of(0x55, b"x").to_string();
        assert!(s.car_url(&c).unwrap().ends_with(&format!("/{c}/car")));
    }

    /// CSH-51: only rows in need count, bad rows are dropped, and the page length is the hub's.
    #[test]
    fn items_in_need_are_read_strictly() {
        let c = crate::cid::Cid::of(0x55, b"x").to_string();
        let row = |cid: &str, recruit: Value, n: Value| json!({"cid": cid, "availability": {"providers": n, "covered_until": 5, "recruit": recruit}});
        let body = json!({"data": [row(&c, json!(true), json!(1)), row(&c, json!(false), json!(3)),
            row("../x", json!(true), json!(1)), row(&c, json!("true"), json!(1)), row(&c, json!(true), json!(-1)), {"cid": c}, 7]});
        let (rows, had) = parse_needed(&serde_json::to_vec(&body).unwrap()).unwrap();
        let good = Needed {
            cid: c.clone(),
            providers: 1,
            covered_until: 5,
        };
        assert_eq!((rows, had), (vec![good], 7));
        let many = json!({"data": vec![row(&c, json!(true), json!(0)); NEEDED_PAGE + 5]});
        let many = serde_json::to_vec(&many).unwrap();
        assert_eq!(parse_needed(&many).unwrap().0.len(), NEEDED_PAGE);
        for bad in [&b"{}"[..], b"<html>", br#"{"data":{}}"#] {
            assert_eq!(parse_needed(bad).unwrap_err(), "bad_needed");
        }
        assert_eq!(
            parse_needed(&vec![b' '; MAX_NEEDED_BYTES + 1]).unwrap_err(),
            "bad_needed"
        );
    }

    #[test]
    fn pages_move_forward_and_are_bounded() {
        let page = |data: Value, next: Value| {
            serde_json::to_vec(&json!({"object": "list", "data": data, "next_after": next}))
                .unwrap()
        };
        let p = parse_page(
            &page(
                json!([{"cid": "x", "manifest": "{}"}, {"cid": "y"}]),
                json!(9),
            ),
            3,
        )
        .unwrap();
        assert_eq!((p.manifests.len(), p.skipped, p.next_after), (1, 1, 9));
        assert_eq!(
            parse_page(&page(json!([]), json!(3)), 3)
                .unwrap()
                .next_after,
            3
        );
        // Backwards or stuck cursors, wrong shapes and floods are refused.
        for (d, n) in [
            (json!([]), json!(2)),
            (json!([{"manifest": "{}"}]), json!(3)),
            (json!([]), json!("9")),
            (json!({}), json!(9)),
        ] {
            assert_eq!(parse_page(&page(d, n), 3), Err("bad_page".into()));
        }
        assert_eq!(parse_page(b"<html>", 0), Err("bad_page".into()));
        let many = Value::Array(vec![json!({}); MAX_PAGE_ENTRIES + 1]);
        assert_eq!(
            parse_page(&page(many, json!(9)), 3),
            Err("page_too_large".into())
        );
        let big = json!([{"manifest": "x".repeat(crate::manifest::MAX_MANIFEST + 1)}]);
        assert_eq!(parse_page(&page(big, json!(9)), 3).unwrap().skipped, 1);
    }

    /// The master's own vector (nexus-p2p-private hub-authority-vector.json, also read by the Go gateway).
    #[test]
    fn revocation_vector_verifies_and_tampering_fails() {
        let v: Value =
            serde_json::from_str(include_str!("../tests/data/hub-authority-vector.json")).unwrap();
        let (key, now) = (
            v["public_key"].as_str().unwrap(),
            v["now_ms"].as_i64().unwrap(),
        );
        let raw = serde_json::to_vec(&v["revocations"]).unwrap();
        let r = Revocations::verify(&raw, key, now).unwrap();
        assert!(r.revoked(v["cid_revoked"].as_str().unwrap(), "x"));
        assert!(r.revoked("x", v["publisher_revoked"].as_str().unwrap()));
        assert!(!r.revoked("x", "y"));
        assert!(r.newer_than(None) && !r.newer_than(Some(&r)));
        // Another key, a changed list, another signed list of the same master, and a list from the future.
        let e = |raw: &[u8], key: &str, now| Revocations::verify(raw, key, now).unwrap_err();
        assert_eq!(e(&raw, &"ab".repeat(32), now), "revocations_signature");
        let changed = String::from_utf8(raw.clone())
            .unwrap()
            .replace("\\\"v\\\":1", "\\\"v\\\":2");
        assert_eq!(e(changed.as_bytes(), key, now), "revocations_signature");
        let other = serde_json::to_vec(&v["federations"]).unwrap();
        assert_eq!(e(&other, key, now), "revocations_signature");
        assert_eq!(e(&raw, key, now - FUTURE_MS - 1), "revocations_from_future");
        assert_eq!(e(b"{}", key, now), "bad_revocations");
    }

    /// CSH-51: only genuine leases for exactly this item count, whatever the hub says.
    #[test]
    fn leases_of_a_hub_are_checked_and_counted_here() {
        use crate::cid::{Cid, CODEC_RAW};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let now = 1_800_000_000;
        let key = || {
            let p = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
            Ed25519KeyPair::from_pkcs8(p.as_ref()).unwrap()
        };
        let c = |n: u8| Cid::of(CODEC_RAW, &[n]);
        let lease = |k: &Ed25519KeyPair, item: u8, root: u8| {
            let b = crate::lease::Lease::new(&c(item), &c(root), None, now, 14)
                .sign(k, None, now)
                .unwrap();
            String::from_utf8(b).unwrap()
        };
        let (publisher, other) = (key(), key());
        let me = hex::encode(publisher.public_key().as_ref());
        let forged = lease(&other, 1, 2).replace("1800000000", "1800000001");
        let body = serde_json::json!({"availability": {"providers": 50}, "data": [
            lease(&other, 1, 2), lease(&other, 1, 2), lease(&publisher, 1, 2), lease(&key(), 3, 2),
            lease(&key(), 1, 4), forged, 7]});
        let read = |b: &[u8]| {
            let p = nexus_pq_sign::hybrid::Policy::default();
            parse_leases(b, &c(1).to_string(), &c(2).to_string(), &me, p, now)
        };
        let a = read(body.to_string().as_bytes()).unwrap();
        assert_eq!((a.providers, a.publisher_online), (2, true));
        assert_eq!(a.covered_until, now + 14 * 86_400);
        assert_eq!(read(b"{}").unwrap_err(), "bad_leases");
    }

    /// CSH-55: what the authority would refuse is refused here, and its answer gives fixed words only.
    #[test]
    fn a_report_holds_three_checked_fields() {
        let cid = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";
        let b = report_body(cid, "malware", "  Says \"hi\" and deletes files.  ").unwrap();
        let v: Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(
            v,
            serde_json::json!({"cid": cid, "reason": "malware", "note": "Says \"hi\" and deletes files."})
        );
        for r in ["", "Malware", "other ", "rude"] {
            assert_eq!(report_body(cid, r, ""), Err("bad_reason".into()));
        }
        assert!(report_body(cid, "other", &"x".repeat(500)).is_ok());
        for n in [
            "x".repeat(501),
            "a\nb".into(),
            "a\u{2028}b".into(),
            "a\u{7f}".into(),
            // 400 letters, but 1,200 bytes: more than the authority reads.
            "\u{4e2d}".repeat(400),
        ] {
            assert_eq!(report_body(cid, "other", &n), Err("bad_note".into()));
        }
        let read = |s: &str| parse_report_answer(s.as_bytes());
        assert_eq!(
            read(r#"{"counted":true,"status":"open"}"#),
            Ok((true, "open"))
        );
        for bad in [
            "",
            "[]",
            r#"{"counted":1,"status":"open"}"#,
            r#"{"counted":true,"status":"x"}"#,
        ] {
            assert_eq!(read(bad), Err("bad_report_answer".into()), "{bad}");
        }
        let mut s = HubSettings {
            url: "https://hub.example.org".into(),
            ..Default::default()
        };
        s.revocations_url = "https://master.example.org".into();
        assert_eq!(s.report_url(), "https://master.example.org/v1/hub/reports");
    }
}
