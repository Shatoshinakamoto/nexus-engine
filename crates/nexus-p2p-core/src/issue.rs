//! issue -- write a join file (`p2p-join/1`) from a gateway's setup folder (Gateway view, phase 2;
//! docs/restructure/desktop-app.md sections 4 and 6).
//!
//! Security references in this file: CWE-20, NIST SI-10, CWE-59, CWE-522, CWE-532, NIST SC-12, CWE-400, CWE-200 (cited in the comments below).
//!
//! Purpose: a gateway operator hands each volunteer one join file instead of five values and a token. This module
//! reads what `deploy/volunteer/setup.sh --role gateway` left in the setup folder and builds the file:
//!
//! | Field | Read from |
//! |---|---|
//! | `gateway_id` | `.env`, `P2P_GATEWAY_ID` |
//! | `gateway_url` | `.env`, `P2P_PUBLIC_HOST`, as `https://<host>:8090`; without one, `P2P_REACH_NAME` (a gateway behind NAT, setup.sh `--relay`) |
//! | `reach_relays` | `.env`, `P2P_REACH_RELAY`, only with `P2P_REACH_NAME` |
//! | `reach_rendezvous` | `.env`, `P2P_REACH_RENDEZVOUS` (comma separated, setup.sh `--rendezvous`), only with `P2P_REACH_NAME`; alone for a rendezvous-only gateway |
//! | `gateway_pubkey_hex` | `gateway/gateway_public_key_hex` (copied out of the running gateway by setup.sh) |
//! | `tls_pins` | SHA-256 of the DER of the first certificate in `tls/server/tls.crt` |
//! | `ca_pem` | `gateway/ca.pem` (the local CA's public certificate) |
//! | `enroll_token` | `secrets/enroll_token` |
//! | `created`, `expires` | now, and now plus the chosen hours (1 to 720) |
//! | `role` | `.env`, `P2P_GATEWAY_ROLE` (setup.sh `--role dev-orchestrator`, ADR-039 M4); left out for a plain gateway |
//!
//! A Dev-Orchestrator issues two kinds of file ([`issue_with`]): an **owner** file with the token (the owner's own
//! nodes, outside the slots) and a **slot invitation** without it (a helper's node, public trust, measured before it
//! gets work). A slot invitation holds no secret, but it is still only handed to people the owner chose.
//!
//! Inputs and trust boundary: the setup folder is the operator's own, but its files are read as untrusted text
//! (size-capped, every value checked), and the finished file is parsed back with [`JoinFile::parse`], so this module
//! can only write what the Node view accepts (CWE-20, NIST SI-10).
//! Outputs: the join file text, which holds the enrollment token, so it is a secret: [`write_new`] creates it new
//! (never overwriting or following a link, CWE-59), owner-only on Unix (CWE-522); the token is never returned in an
//! error or debug output (CWE-532). The gateway's private signing key and the CA key are never read (NIST SC-12).
//! Dependencies: sha2 (RustCrypto, SHA-256 for the pin) and base64 (PEM body to DER); the Tauri shell already
//! locks both versions, so the app gains no new crates.

use crate::join::{JoinFile, FORMAT, MAX_BYTES};
use base64::Engine;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::Path;

/// The node port a gateway serves on all addresses (setup.sh `--serve-nodes`, compose.yml).
pub const NODE_PORT: u16 = 8090;
/// Default validity of a new join file, in hours (docs/restructure/desktop-app.md section 6).
pub const DEFAULT_HOURS: u32 = 24;
/// Longest validity, in hours (30 days, the same as [`crate::join::MAX_VALIDITY_S`]).
pub const MAX_HOURS: u32 = 720;
/// Largest setup file read here. SECURITY: bounds memory (CWE-400).
const MAX_FILE: u64 = 64 << 10;

/// Why no join file could be written. Names the missing or bad piece, never a value from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssueError {
    /// A file is missing, unreadable or too large; the text says what to do.
    Missing(&'static str),
    /// A value has the wrong shape.
    Invalid(&'static str),
    /// The hours are outside 1 to [`MAX_HOURS`].
    Hours,
    /// The finished file did not pass [`JoinFile::parse`] (a bug or a damaged folder).
    SelfCheck(String),
    /// The output file exists already or cannot be created.
    Write(&'static str),
}

impl fmt::Display for IssueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IssueError::Missing(what) => write!(f, "{what}"),
            IssueError::Invalid(what) => write!(f, "the setup folder's {what} is not valid"),
            IssueError::Hours => write!(f, "a join file is valid for 1 to {MAX_HOURS} hours"),
            IssueError::SelfCheck(e) => write!(f, "the new join file failed its own check: {e}"),
            IssueError::Write(what) => write!(f, "{what}"),
        }
    }
}

impl std::error::Error for IssueError {}

/// A finished join file. `text` holds the enrollment token, so it is never printed (see [`fmt::Debug`]).
pub struct Issued {
    pub gateway_id: String,
    pub gateway_url: String,
    pub expires: String,
    text: String,
}

impl fmt::Debug for Issued {
    // SECURITY: the text holds the token and is never printed (CWE-532).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Issued")
            .field("gateway_id", &self.gateway_id)
            .field("gateway_url", &self.gateway_url)
            .field("expires", &self.expires)
            .field("text", &"<redacted>")
            .finish()
    }
}

impl Issued {
    /// The file's content (JSON). Only for writing it with [`write_new`] or handing it to [`JoinFile::parse`].
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// Reads one small text file of the setup folder; `missing` is the message when it is absent or too large.
fn read_small(path: &Path, missing: &'static str) -> Result<String, IssueError> {
    // SECURITY: size checked before reading (CWE-400); a link or folder is not read as the file (CWE-59).
    let meta = std::fs::symlink_metadata(path).map_err(|_| IssueError::Missing(missing))?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Err(IssueError::Missing(missing));
    }
    std::fs::read_to_string(path).map_err(|_| IssueError::Missing(missing))
}

/// The value of `key` in a `.env` text (`KEY=value`, last one wins, no quotes or expansion: setup.sh writes plain
/// values). Returns None when the key is absent or empty.
fn env_value(env: &str, key: &str) -> Option<String> {
    let mut found = None;
    for line in env.lines() {
        if let Some(v) = line.strip_prefix(key).and_then(|r| r.strip_prefix('=')) {
            found = Some(v.trim().to_string());
        }
    }
    found.filter(|v| !v.is_empty())
}

/// True for a DNS name or IPv4 address in the shape setup.sh's `host_re` accepts (letters, digits, dots, hyphens).
fn host_ok(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && !h.starts_with(['-', '.'])
        && h.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// SHA-256 (lowercase hex) of the DER of the first PEM certificate in `pem`; None when there is none.
///
/// This is the same value setup.sh computes with `openssl x509 -outform DER | openssl dgst -sha256` and that nodes
/// check as `P2P_NODE_TLS_PIN_SHA256`.
pub fn leaf_pin(pem: &str) -> Option<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem.find(BEGIN)? + BEGIN.len();
    let len = pem[start..].find(END)?;
    let b64: String = pem[start..start + len]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    // A DER certificate is a SEQUENCE (0x30) and far longer than a few bytes.
    if der.len() < 64 || der[0] != 0x30 {
        return None;
    }
    Some(
        Sha256::digest(&der)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    )
}

/// Formats Unix seconds as `YYYY-MM-DDTHH:MM:SSZ` (UTC), the inverse of [`crate::join::parse_utc`].
pub fn format_utc(t: i64) -> String {
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    // Civil date from days (Howard Hinnant's algorithm), valid for every date parse_utc accepts.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}

/// Builds a join file from a gateway's setup folder.
///
/// * `dir` -- the gateway's `deploy/volunteer` folder (absolute; the shell has checked it holds setup.sh).
/// * `now_unix` -- the current time in Unix seconds.
/// * `hours` -- how long the file is valid, 1 to [`MAX_HOURS`].
///
/// Returns the finished file, already parsed back by [`JoinFile::parse`]. Errors: [`IssueError`], naming what is
/// missing (for example, a gateway that was never started has no public key yet).
/// Security: reads only public material plus the enrollment token; never the signing key or the CA key (NIST SC-12).
pub fn issue(dir: &Path, now_unix: i64, hours: u32) -> Result<Issued, IssueError> {
    issue_with(dir, now_unix, hours, false)
}

/// Like [`issue`], with `slot` choosing a Dev-Orchestrator's slot invitation (no token; ADR-039 M4).
///
/// * `slot` -- true for a slot invitation; only allowed when the setup is a Dev-Orchestrator (`P2P_GATEWAY_ROLE`).
///
/// Security: a plain gateway never writes a file without its token, and a slot invitation never reads the token file
/// at all, so it cannot leak it (CWE-200, NIST AC-6).
pub fn issue_with(dir: &Path, now_unix: i64, hours: u32, slot: bool) -> Result<Issued, IssueError> {
    if !(1..=MAX_HOURS).contains(&hours) {
        return Err(IssueError::Hours);
    }
    let env = read_small(
        &dir.join(".env"),
        "this folder has no gateway setup yet; run Set up with the Gateway role first",
    )?;
    let gateway_id = env_value(&env, "P2P_GATEWAY_ID").ok_or(IssueError::Invalid("gateway id"))?;
    // SECURITY: the role is allow-listed; anything else in the file is refused (CWE-20).
    let orch = match env_value(&env, "P2P_GATEWAY_ROLE").as_deref() {
        None | Some("gateway") => false,
        Some("dev-orchestrator") => true,
        Some(_) => return Err(IssueError::Invalid("gateway role")),
    };
    if slot && !orch {
        return Err(IssueError::Missing(
            "slot invitations come from a Dev-Orchestrator; set up again with the Dev-Orchestrator role",
        ));
    }
    // A public host name is the direct path; without one, a gateway behind NAT is named by its relay name and
    // reached through its relay (ADR-026).
    let (host, relays) = match env_value(&env, "P2P_PUBLIC_HOST") {
        Some(h) => (h, Vec::new()),
        None => match (env_value(&env, "P2P_REACH_NAME"), env_value(&env, "P2P_REACH_RELAY")) {
            (Some(n), Some(r)) if crate::join::is_reach_host(&n) => (n, vec![r]),
            // Rendezvous-only (setup.sh --rendezvous without --relay, 2026-12-07): no relay; the rendezvous list is
            // added below and is then required.
            (Some(n), None) if crate::join::is_reach_host(&n) => (n, Vec::new()),
            _ => {
                return Err(IssueError::Missing(
                    "this setup has no public host name or relay; set up again with the Gateway role and a public \
                     host name or a relay",
                ))
            }
        },
    };
    if !host_ok(&host) {
        return Err(IssueError::Invalid("public host name"));
    }
    let pubkey = read_small(
        &dir.join("gateway").join("gateway_public_key_hex"),
        "the gateway's public key is not here yet; start the gateway, then set up again or run \
         docker compose cp gateway:/pub/gateway_public_key_hex gateway/",
    )?
    .trim()
    .to_string();
    let ca = read_small(
        &dir.join("gateway").join("ca.pem"),
        "the gateway's CA certificate (gateway/ca.pem) is missing",
    )?;
    let cert = read_small(
        &dir.join("tls").join("server").join("tls.crt"),
        "the gateway's TLS certificate (tls/server/tls.crt) is missing",
    )?;
    let pin = leaf_pin(&cert).ok_or(IssueError::Invalid("TLS certificate"))?;
    let token = if slot {
        String::new()
    } else {
        read_small(
            &dir.join("secrets").join("enroll_token"),
            "the enrollment token (secrets/enroll_token) is missing",
        )?
        .trim()
        .to_string()
    };
    let gateway_url = format!("https://{host}:{NODE_PORT}");
    let expires = format_utc(now_unix + i64::from(hours) * 3600);
    let mut doc = json!({
        "format": FORMAT,
        "gateway_id": gateway_id,
        "gateway_url": gateway_url,
        "gateway_pubkey_hex": pubkey,
        "tls_pins": [pin],
        "ca_pem": ca.trim(),
        "enroll_token": token,
        "created": format_utc(now_unix),
        "expires": expires,
    });
    // ADR-039 M4: only a Dev-Orchestrator's files carry a role, so plain gateways' files stay readable by older apps.
    if orch {
        doc["role"] = json!("dev-orchestrator");
    }
    if slot {
        if let Some(o) = doc.as_object_mut() {
            o.remove("enroll_token");
        }
    }
    // Only a gateway behind NAT carries the field, so files for ordinary gateways stay readable by older apps,
    // which refuse unknown fields.
    if crate::join::is_reach_host(&host) {
        if !relays.is_empty() {
            doc["reach_relays"] = json!(relays);
        }
        // Phase 3b: the gateway's rendezvous services; the field is left out when there are none, for older apps.
        let rv: Vec<String> = env_value(&env, "P2P_REACH_RENDEZVOUS")
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        if !rv.is_empty() {
            doc["reach_rendezvous"] = json!(rv);
        } else if relays.is_empty() {
            // A relay name with neither a relay nor a rendezvous service: nothing could reach this gateway.
            return Err(IssueError::Missing(
                "this setup has a relay name but no relay or rendezvous service; set up again with --relay or --rendezvous",
            ));
        }
    }
    let text = serde_json::to_string_pretty(&doc)
        .map_err(|_| IssueError::SelfCheck("serialization".into()))?;
    // SECURITY: the file must pass the importer's own checks, so a bad key, CA or token is caught here, by the
    // operator, and not later by a volunteer (CWE-20). The error names the field, never the value (CWE-532).
    if text.len() > MAX_BYTES {
        return Err(IssueError::SelfCheck("size".into()));
    }
    JoinFile::parse(&text, now_unix).map_err(|e| IssueError::SelfCheck(e.to_string()))?;
    Ok(Issued {
        gateway_id,
        gateway_url,
        expires,
        text,
    })
}

/// Writes a finished join file to `path`, which must be absolute and must not exist yet.
///
/// Security: `create_new` never overwrites a file or follows a link someone placed there (CWE-59); mode 0600 on Unix
/// (CWE-522); on Windows the file inherits the folder's access list, so the app tells the operator to pick a private
/// folder and to send the file over a private channel.
pub fn write_new(path: &Path, issued: &Issued) -> Result<(), IssueError> {
    write_owner_only(path, &issued.text).map_err(|e| {
        IssueError::Write(match e {
            WriteError::Relative => "type the full path for the new join file",
            WriteError::Exists => "a file with that name exists already; choose a new name",
            WriteError::Create => "the join file cannot be created there",
            WriteError::Io => "writing the join file failed",
        })
    })
}

/// Why [`write_owner_only`] failed. Carries no path or content (CWE-209).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteError {
    /// The path is not absolute.
    Relative,
    /// Something (a file or a link) is already there.
    Exists,
    /// The file could not be created (no folder, no permission).
    Create,
    /// Writing or flushing failed.
    Io,
}

/// Writes `text` to a new file at `path` that only its owner may read; used for join files and API keys.
///
/// Security: `create_new` never overwrites a file or follows a link someone placed there (CWE-59, CWE-367); mode 0600
/// on Unix (CWE-522); on Windows the file inherits the folder's access list, so the app tells the operator to pick a
/// private folder. The text is flushed to disk before success is reported.
pub fn write_owner_only(path: &Path, text: &str) -> Result<(), WriteError> {
    use std::io::Write;
    if !path.is_absolute() {
        return Err(WriteError::Relative);
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            WriteError::Exists
        } else {
            WriteError::Create
        }
    })?;
    f.write_all(text.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|_| WriteError::Io)
}
