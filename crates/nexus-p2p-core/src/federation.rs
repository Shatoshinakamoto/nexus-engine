//! federation -- the gateway's federation write controls, ported from the website's admin pages into the desktop app
//! (redesign R2b, step 3; docs/restructure/desktop-visibility-and-redesign.md section 5.5).
//!
//! Purpose: a hub operator can approve, revoke and group member gateways, hand out join tokens and manage clusters
//! from the app; a member operator can leave its hub. Every call goes to a route the Go gateway already serves:
//!
//! | Call | Route | Side |
//! |---|---|---|
//! | [`hub_lists`] | `GET /v1/admin/federation/tokens`, `GET /v1/admin/federation/clusters` | hub |
//! | [`approve_member`] | `POST /v1/admin/federation/members/approve` `{member_id, trust}` | hub |
//! | [`revoke_member`] | `DELETE /v1/admin/federation/members/{id}` | hub |
//! | [`move_member`] | `POST /v1/admin/federation/members/cluster` `{member_id, cluster}` | hub |
//! | [`create_cluster`] / [`delete_cluster`] | `POST /v1/admin/federation/clusters`, `DELETE .../clusters/{name}` | hub |
//! | [`create_token`] / [`revoke_token`] | `POST /v1/admin/federation/tokens`, `DELETE .../tokens/{id}` | hub |
//! | [`leave`] | `POST /v1/admin/federation/leave` | member |
//!
//! Inputs and trust boundaries: member ids, levels, cluster names, labels and token ids come from the webview
//! (untrusted) and are checked here with the gateway's own patterns before anything is sent (CWE-20); the gateway
//! checks them again. Answers hold labels that member operators chose: cut and stripped of control characters before
//! the webview sees them (CWE-117, CWE-400).
//! Security: the admin key stays in Rust through [`Admin`] (CWE-522, NIST SC-8). A new join token is a secret: it is
//! written once to a new owner-only file the operator names and never returned to the webview or put in an error
//! (CWE-522, CWE-532); if the file cannot be written the token is revoked again, so no token exists that nobody holds.
//! The view asks before every change (NIST AC-3); the gateway audits each one (NIST AU-2). Failures return one plain
//! message (CWE-209).
//! Dependencies: serde and serde_json only (already in the crate); helpers from [`crate::observe`] and
//! [`crate::issue`] (the owner-only file writer the join files already use).

use crate::admin::{peer_id_ok, Admin, AdminError};
use crate::issue::{write_owner_only, WriteError};
use crate::observe::{list, s};
use serde::Serialize;
use serde_json::{json, Value};
use std::path::Path;

/// Most rows kept from one list answer; the gateway's own caps are 512 tokens and 64 clusters (CWE-400).
const MAX_ROWS: usize = 600;

/// True for a cluster name the gateway accepts: its `hubClusterRe`, `^[a-z0-9][a-z0-9-]{0,31}$`.
pub fn cluster_ok(c: &str) -> bool {
    let b = c.as_bytes();
    (1..=32).contains(&b.len())
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter()
            .all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || *x == b'-')
}

/// True for a label the gateway accepts: its `hubLabelRe`, `^[A-Za-z0-9 ._:@-]{0,64}$`.
pub fn label_ok(l: &str) -> bool {
    l.len() <= 64
        && l.bytes().all(|x| {
            x.is_ascii_alphanumeric() || matches!(x, b' ' | b'.' | b'_' | b':' | b'@' | b'-')
        })
}

/// True for a token id the gateway makes: its `hubTokenPathRe`, `t` and 12 lowercase hex digits.
pub fn token_id_ok(t: &str) -> bool {
    t.len() == 13
        && t.starts_with('t')
        && t[1..]
            .bytes()
            .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
}

/// True for a join token as the gateway makes it: `p2pfed_` and 64 lowercase hex digits. SECURITY: checked before
/// it is written to a file (CWE-20).
fn token_ok(t: &str) -> bool {
    t.len() == 71
        && t.starts_with("p2pfed_")
        && t[7..]
            .bytes()
            .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
}

fn bad_member() -> AdminError {
    AdminError::Invalid("that is not a member gateway's id")
}

/// The body of [`approve_member`]. The level is `trusted` or `public`, never `private` (the gateway's rule).
pub fn approve_body(member_id: &str, trust: &str) -> Result<String, AdminError> {
    if !peer_id_ok(member_id) {
        return Err(bad_member());
    }
    if !matches!(trust, "trusted" | "public") {
        return Err(AdminError::Invalid(
            "a member gateway's level must be trusted or public",
        ));
    }
    Ok(json!({ "member_id": member_id, "trust": trust }).to_string())
}

/// The body of [`move_member`]; an empty cluster takes the member out of any cluster.
pub fn move_body(member_id: &str, cluster: &str) -> Result<String, AdminError> {
    if !peer_id_ok(member_id) {
        return Err(bad_member());
    }
    if !cluster.is_empty() && !cluster_ok(cluster) {
        return Err(AdminError::Invalid(
            "a cluster name is 1 to 32 lowercase letters, digits or -, starting with a letter or digit",
        ));
    }
    Ok(json!({ "member_id": member_id, "cluster": cluster }).to_string())
}

/// The body of [`create_cluster`].
pub fn cluster_body(name: &str, label: &str) -> Result<String, AdminError> {
    if !cluster_ok(name) {
        return Err(AdminError::Invalid(
            "a cluster name is 1 to 32 lowercase letters, digits or -, starting with a letter or digit",
        ));
    }
    if !label_ok(label) {
        return Err(AdminError::Invalid(
            "a label is at most 64 letters, digits, spaces or . _ : @ -",
        ));
    }
    Ok(json!({ "name": name, "label": label }).to_string())
}

/// One join token, as the hub lists it: never the token itself or its digest.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FedToken {
    pub token_id: String,
    pub label: String,
    pub created_at: i64,
    pub created_by: String,
    /// The member that joined with it, empty while unused.
    pub member_id: String,
    pub revoked: bool,
}

/// One cluster of member gateways.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FedCluster {
    pub name: String,
    pub label: String,
    pub members: Vec<String>,
    /// The cluster new members join when the hub is open.
    pub open: bool,
}

/// The hub's tokens and clusters, for the Federation page.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct HubLists {
    pub tokens: Vec<FedToken>,
    pub clusters: Vec<FedCluster>,
}

fn int(v: &Value, k: &str) -> i64 {
    v.get(k).and_then(Value::as_i64).unwrap_or(0)
}

/// Parses the tokens and clusters answers. Fails closed when either is not the expected shape.
/// SECURITY: labels and names are other operators' text: cut and cleaned (CWE-117, CWE-400).
pub fn parse_hub_lists(tokens: &str, clusters: &str) -> Result<HubLists, AdminError> {
    let t: Value = serde_json::from_str(tokens).map_err(|_| AdminError::Answer)?;
    let c: Value = serde_json::from_str(clusters).map_err(|_| AdminError::Answer)?;
    if !t.get("tokens").is_some_and(Value::is_array)
        || !c.get("clusters").is_some_and(Value::is_array)
    {
        return Err(AdminError::Answer);
    }
    Ok(HubLists {
        tokens: list(&t, "tokens")
            .take(MAX_ROWS)
            .map(|x| FedToken {
                token_id: s(x, "token_id", 13),
                label: s(x, "label", 64),
                created_at: int(x, "created_at"),
                created_by: s(x, "created_by", 64),
                member_id: s(x, "member_id", 40),
                revoked: x.get("revoked").and_then(Value::as_bool).unwrap_or(false),
            })
            .collect(),
        clusters: list(&c, "clusters")
            .take(MAX_ROWS)
            .map(|x| FedCluster {
                name: s(x, "name", 32),
                label: s(x, "label", 64),
                members: list(x, "members")
                    .take(256)
                    .filter_map(|m| m.as_str().map(|m| m.chars().take(40).collect()))
                    .collect(),
                open: x.get("open").and_then(Value::as_bool).unwrap_or(false),
            })
            .collect(),
    })
}

/// The 404 every hub route answers when this gateway is not a hub.
fn not_hub(e: AdminError, what: &'static str) -> AdminError {
    match e {
        AdminError::Status(404) => AdminError::Invalid(what),
        AdminError::Status(400) => AdminError::Invalid("the gateway refused those values"),
        other => other,
    }
}

/// Reads the hub's join tokens and clusters.
pub fn hub_lists(a: &Admin) -> Result<HubLists, AdminError> {
    let off = "this gateway is not a federation hub";
    let t = a
        .send("GET", "/v1/admin/federation/tokens", None)
        .map_err(|e| not_hub(e, off))?;
    let c = a
        .send("GET", "/v1/admin/federation/clusters", None)
        .map_err(|e| not_hub(e, off))?;
    parse_hub_lists(&t, &c)
}

/// Approves a waiting member gateway, or changes an approved one's level.
pub fn approve_member(a: &Admin, member_id: &str, trust: &str) -> Result<(), AdminError> {
    let body = approve_body(member_id, trust)?;
    a.send("POST", "/v1/admin/federation/members/approve", Some(body))
        .map(|_| ())
        .map_err(|e| match e {
            AdminError::Status(409) => {
                AdminError::Invalid("that member was revoked; it must join again with a new token")
            }
            e => not_hub(
                e,
                "the hub does not know that member (it appears after its first contact)",
            ),
        })
}

/// Revokes a member gateway and its token; its link ends and it leaves routing at once.
pub fn revoke_member(a: &Admin, member_id: &str) -> Result<(), AdminError> {
    if !peer_id_ok(member_id) {
        return Err(bad_member());
    }
    a.send(
        "DELETE",
        &format!("/v1/admin/federation/members/{member_id}"),
        None,
    )
    .map(|_| ())
    .map_err(|e| not_hub(e, "the hub does not know that member"))
}

/// Puts a member gateway in a cluster, or in none when `cluster` is empty.
pub fn move_member(a: &Admin, member_id: &str, cluster: &str) -> Result<(), AdminError> {
    let body = move_body(member_id, cluster)?;
    a.send("POST", "/v1/admin/federation/members/cluster", Some(body))
        .map(|_| ())
        .map_err(|e| match e {
            AdminError::Status(409) => AdminError::Invalid("a revoked member cannot be moved"),
            e => not_hub(e, "the hub does not know that member or cluster"),
        })
}

/// Makes an empty cluster.
pub fn create_cluster(a: &Admin, name: &str, label: &str) -> Result<(), AdminError> {
    let body = cluster_body(name, label)?;
    a.send("POST", "/v1/admin/federation/clusters", Some(body))
        .map(|_| ())
        .map_err(|e| match e {
            AdminError::Status(409) => AdminError::Invalid(
                "a cluster with that name exists, or the hub has 64 clusters already",
            ),
            e => not_hub(e, "this gateway is not a federation hub"),
        })
}

/// Deletes a cluster; the gateway refuses one that still has members.
pub fn delete_cluster(a: &Admin, name: &str) -> Result<(), AdminError> {
    if !cluster_ok(name) {
        return Err(AdminError::Invalid("that is not a cluster name"));
    }
    a.send(
        "DELETE",
        &format!("/v1/admin/federation/clusters/{name}"),
        None,
    )
    .map(|_| ())
    .map_err(|e| match e {
        AdminError::Status(409) => {
            AdminError::Invalid("the cluster still has members; move them out first")
        }
        e => not_hub(e, "the hub does not know that cluster"),
    })
}

/// The text of a join token file. The gateway reads the whole file as the token (trimmed), so nothing else goes in.
pub fn token_file_text(token: &str) -> String {
    format!("{token}\n")
}

/// Makes a join token labelled `label` and writes it to a new owner-only file at `path`. Returns its listed row.
///
/// The member operator puts the file where `GATEWAY_FEDERATION_TOKEN_FILE` points. The path is checked before the
/// token is made; if writing fails after it exists, it is revoked again.
/// Security: the token is read from the answer, checked, written once and dropped; it is not in the returned row or
/// in any error (CWE-522, CWE-532). The file is new (never an existing file or link, CWE-59) and owner-only
/// (CWE-732), which the member gateway also requires.
pub fn create_token(a: &Admin, label: &str, path: &Path) -> Result<FedToken, AdminError> {
    if !label_ok(label) {
        return Err(AdminError::Invalid(
            "a label is at most 64 letters, digits, spaces or . _ : @ -",
        ));
    }
    if !path.is_absolute() {
        return Err(AdminError::Invalid(
            "type the full path for the new token file",
        ));
    }
    // SECURITY: refuse an existing name (or a link someone placed there) before the token exists (CWE-59).
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(AdminError::Invalid(
            "a file with that name exists already; choose a new name",
        ));
    }
    let ans = a
        .send(
            "POST",
            "/v1/admin/federation/tokens",
            Some(json!({ "label": label }).to_string()),
        )
        .map_err(|e| match e {
            AdminError::Status(409) => {
                AdminError::Invalid("the hub's token table is full; revoke unused tokens first")
            }
            e => not_hub(e, "this gateway is not a federation hub"),
        })?;
    let v: Value = serde_json::from_str(&ans).map_err(|_| AdminError::Answer)?;
    let id = v["token_id"].as_str().unwrap_or("").to_string();
    let token = v["token"].as_str().unwrap_or("");
    // SECURITY: the token must look like a hub token before it is written anywhere (CWE-20).
    if !token_id_ok(&id) || !token_ok(token) {
        return Err(AdminError::Answer);
    }
    if let Err(e) = write_owner_only(path, &token_file_text(token)) {
        // Roll back: a token nobody holds is only a risk.
        let _ = revoke_token(a, &id);
        return Err(AdminError::Invalid(match e {
            WriteError::Exists => "a file with that name exists already; choose a new name",
            WriteError::Relative => "type the full path for the new token file",
            WriteError::Create | WriteError::Io => {
                "the token file could not be written there, so the token was revoked again"
            }
        }));
    }
    Ok(FedToken {
        token_id: id,
        label: label.to_string(),
        created_at: 0,
        created_by: String::new(),
        member_id: String::new(),
        revoked: false,
    })
}

/// Revokes a join token; when a member already joined with it, that member is revoked too (the gateway's rule).
pub fn revoke_token(a: &Admin, token_id: &str) -> Result<(), AdminError> {
    if !token_id_ok(token_id) {
        return Err(AdminError::Invalid("that is not a join token's id"));
    }
    a.send(
        "DELETE",
        &format!("/v1/admin/federation/tokens/{token_id}"),
        None,
    )
    .map(|_| ())
    .map_err(|e| not_hub(e, "the hub does not know that token"))
}

/// Leaves the hub this gateway is a member of, at once; requests from the hub that are running are cancelled. The
/// gateway remembers it across restarts.
pub fn leave(a: &Admin) -> Result<(), AdminError> {
    a.send("POST", "/v1/admin/federation/leave", Some("{}".into()))
        .map(|_| ())
        .map_err(|e| match e {
            AdminError::Status(404) => {
                AdminError::Invalid("this gateway is not a member of a hub")
            }
            AdminError::Status(500) => AdminError::Invalid(
                "the gateway left, but could not record it; set GATEWAY_FEDERATION=off before its next restart",
            ),
            other => other,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MID: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn names_follow_the_gateway() {
        for ok in ["eu", "a-1", "0x", &"a".repeat(32)] {
            assert!(cluster_ok(ok), "{ok}");
        }
        // SECURITY: refused before sending (CWE-20); a path piece cannot reach the route (CWE-22).
        for bad in ["", "-a", "A", "a_b", "a/b", "../x", &"a".repeat(33), "ü"] {
            assert!(!cluster_ok(bad), "{bad:?}");
        }
        assert!(label_ok("") && label_ok("Lab gateway 2 @home"));
        for bad in ["a\nb", "<b>", &"a".repeat(65), "a/b"] {
            assert!(!label_ok(bad), "{bad:?}");
        }
        assert!(token_id_ok("t0123456789ab"));
        for bad in ["t0123456789AB", "x0123456789ab", "t0123", "t0123456789ab/"] {
            assert!(!token_id_ok(bad), "{bad:?}");
        }
        assert!(token_ok(&format!("p2pfed_{}", "a".repeat(64))));
        assert!(!token_ok(&format!("p2pfed_{}", "A".repeat(64))));
        assert!(!token_ok("p2pfed_x"));
    }

    #[test]
    fn bodies_are_allow_listed() {
        assert_eq!(
            approve_body(MID, "trusted").unwrap(),
            format!(r#"{{"member_id":"{MID}","trust":"trusted"}}"#)
        );
        assert!(approve_body(MID, "private").is_err(), "never private");
        assert!(approve_body("short", "public").is_err());
        assert!(move_body(MID, "").unwrap().contains(r#""cluster":"""#));
        assert!(move_body(MID, "eu-west").is_ok());
        assert!(move_body(MID, "EU").is_err());
        assert!(cluster_body("eu", "Europe").is_ok());
        assert!(cluster_body("eu", "<i>").is_err());
        assert!(cluster_body("", "x").is_err());
    }

    #[test]
    fn lists_are_bounded_and_cleaned() {
        let l = parse_hub_lists(
            &format!(
                r#"{{"tokens":[{{"token_id":"t0123456789ab","label":"lab\u001b[2J","created_at":1794800000,"created_by":"admin-root","member_id":"{MID}","revoked":false}}]}}"#
            ),
            &format!(r#"{{"clusters":[{{"name":"eu","label":"Europe","members":["{MID}",7],"open":true}}]}}"#),
        )
        .unwrap();
        assert_eq!(l.tokens.len(), 1);
        assert!(!l.tokens[0].label.contains('\u{1b}'));
        assert_eq!(l.tokens[0].member_id, MID);
        assert_eq!(
            l.clusters[0].members,
            vec![MID.to_string()],
            "a non-string member is dropped"
        );
        assert!(l.clusters[0].open);
        // SECURITY: fail closed on an unexpected answer.
        assert!(parse_hub_lists("{}", r#"{"clusters":[]}"#).is_err());
        assert!(parse_hub_lists(r#"{"tokens":[]}"#, "<html>").is_err());
    }

    #[test]
    fn token_file_holds_only_the_token() {
        let t = format!("p2pfed_{}", "b".repeat(64));
        assert_eq!(token_file_text(&t).trim(), t);
    }
}
