// =============================================================================
// File: crates/nexus-runtime/src/p2p_files.rs
// Purpose: Owner-local read-only folder listing for the NEXUS Desktop "P2P-AI Network" Files page (roadmap E6): the
//          person sees what is in the node's folder, in the folder where the runtime hands out new API-key and join
//          files, and in the gateway's setup folder: names, kinds, sizes and dates only, never contents.
// Route (behind --enable-p2p-control, management-guarded by the `/v1/nexus/p2p/control` prefix):
//   GET /v1/nexus/p2p/control/files?area=node|handout|gateway
//        -> {area, folder, count, truncated, entries: [{name, kind, bytes, modified_unix, owner_only}]}
// Inputs:  one query value, `area`, from a closed list. The folder is chosen by the runtime from its own settings
//          (`p2p_node_setup::node_dir`, `<models>/.nexus-p2p-handout`, `NEXUS_P2P_GATEWAY_SETUP_DIR`); the caller never
//          names a path, so there is no subfolder, no `..` and no absolute path to validate or to get wrong (CWE-22).
// Outputs: JSON; names are cleaned of control characters and cut to 120 characters; at most 500 entries.
// Security controls:
//   - Deny by default (NIST AC-3, CM-7): off unless --enable-p2p-control, never on the volunteer profile.
//   - Closed query: exactly one key `area` with one of three values; any other key, a repeat, or an empty/odd value is
//     refused with a fixed code (CWE-20, CWE-915, CWE-444 parameter pollution).
//   - Names and metadata only: the listing never opens a file, so a key, token or join file in the folder is never read
//     (CWE-200, CWE-532). Entries are not followed: a link shows as kind `link` with no size (CWE-59).
//   - Non-recursive: one directory read, so a deep or cyclic tree cannot cost time (CWE-400); at most 500 entries
//     (sorted by name, then cut) and the answer says when it was cut.
//   - The answer carries the folder's role name (`node`, `handout`, `gateway`), not its absolute path, so a user name or
//     host layout in the path is not echoed (CWE-200).
//   - The listing runs on a blocking thread, not on the async workers.
// Dependencies: axum, serde_json, tokio (all already in use).
// =============================================================================

//! Read-only, non-recursive folder listing for the P2P-AI Files page.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use serde_json::json;

use crate::server::RuntimeAppState;

/// Most entries returned for one folder.
pub const MAX_ENTRIES: usize = 500;
/// Longest name returned (longer names are cut).
const MAX_NAME: usize = 120;

fn refuse(status: StatusCode, code: &str, msg: &str) -> Response {
    (status, Json(json!({ "error": msg, "code": code }))).into_response()
}

/// The three folders the page may list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Area {
    Node,
    Handout,
    Gateway,
}

impl Area {
    fn name(self) -> &'static str {
        match self {
            Area::Node => "node",
            Area::Handout => "handout",
            Area::Gateway => "gateway",
        }
    }
}

/// Parses the raw query: exactly `area=<node|handout|gateway>`, nothing else.
///
/// # Security
/// Closed allow-list (CWE-20): an unknown key, a repeated key, a missing or unknown value, or an encoded value is
/// refused. Nothing from the query is ever used as a path.
pub fn parse_area(raw: Option<&str>) -> Result<Area, &'static str> {
    let q = raw.unwrap_or("");
    let mut parts = q.split('&');
    let (Some(first), None) = (parts.next(), parts.next()) else {
        return Err("send exactly one query value: area=node, area=handout or area=gateway");
    };
    match first {
        "area=node" => Ok(Area::Node),
        "area=handout" => Ok(Area::Handout),
        "area=gateway" => Ok(Area::Gateway),
        _ => Err("area must be node, handout or gateway, and nothing else may be sent"),
    }
}

/// One listed entry: names and metadata only.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Entry {
    pub name: String,
    /// `file`, `dir`, `link` or `other`.
    pub kind: &'static str,
    /// Size of a regular file (0 for anything else).
    pub bytes: u64,
    /// Last change, seconds since 1970 (0 when the system does not say).
    pub modified_unix: u64,
    /// Unix: no group or other permission bits. Always false where the system has no such bits.
    pub owner_only: bool,
}

fn clean_name(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME)
        .collect()
}

/// Lists `dir` one level deep, sorted by name, at most [`MAX_ENTRIES`]; returns the entries and whether it was cut.
///
/// # Security
/// Only `symlink_metadata` is used (a link is reported, never followed) and no file is opened (CWE-59, CWE-200).
pub fn list_dir(dir: &Path) -> std::io::Result<(Vec<Entry>, bool)> {
    let mut names: Vec<(String, PathBuf)> = Vec::new();
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        names.push((clean_name(&e.file_name().to_string_lossy()), e.path()));
        // SECURITY: stop reading a huge folder early (CWE-400); one extra entry tells us it was cut.
        if names.len() > 20 * MAX_ENTRIES {
            break;
        }
    }
    names.sort();
    let truncated = names.len() > MAX_ENTRIES;
    names.truncate(MAX_ENTRIES);
    let entries = names
        .into_iter()
        .map(|(name, path)| {
            let m = std::fs::symlink_metadata(&path).ok();
            let ft = m.as_ref().map(|m| m.file_type());
            let kind = match ft {
                Some(t) if t.is_symlink() => "link",
                Some(t) if t.is_dir() => "dir",
                Some(t) if t.is_file() => "file",
                _ => "other",
            };
            #[cfg(unix)]
            let owner_only = {
                use std::os::unix::fs::PermissionsExt;
                m.as_ref()
                    .map(|m| m.permissions().mode() & 0o077 == 0)
                    .unwrap_or(false)
            };
            #[cfg(not(unix))]
            let owner_only = false;
            Entry {
                name,
                kind,
                bytes: if kind == "file" {
                    m.as_ref().map(|m| m.len()).unwrap_or(0)
                } else {
                    0
                },
                modified_unix: m
                    .as_ref()
                    .and_then(|m| m.modified().ok())
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
                owner_only,
            }
        })
        .collect();
    Ok((entries, truncated))
}

/// `GET /v1/nexus/p2p/control/files?area=...`: names, kinds, sizes and dates of one runtime-chosen folder.
pub async fn handle_list(
    State(state): State<Arc<RuntimeAppState>>,
    RawQuery(raw): RawQuery,
) -> Response {
    if !crate::p2p_control::enabled() {
        return refuse(
            StatusCode::NOT_FOUND,
            "p2p_control_off",
            "P2P control is off; start the runtime with --enable-p2p-control",
        );
    }
    let area = match parse_area(raw.as_deref()) {
        Ok(a) => a,
        Err(m) => return refuse(StatusCode::BAD_REQUEST, "bad_area", m),
    };
    let dir = match area {
        Area::Node => crate::p2p_node_setup::node_dir(&state.models_dir),
        Area::Handout => state.models_dir.join(crate::p2p_gateway_admin::HANDOUT_DIR),
        Area::Gateway => match crate::p2p_gateway_admin::setup_dir() {
            Some(d) => d,
            None => {
                return refuse(
                    StatusCode::CONFLICT,
                    "gateway_not_configured",
                    "set NEXUS_P2P_GATEWAY_SETUP_DIR to the absolute deploy/volunteer folder of your gateway",
                )
            }
        },
    };
    // SECURITY: a link planted in place of the folder is refused, not followed (CWE-59).
    let is_real_dir = std::fs::symlink_metadata(&dir)
        .map(|m| m.is_dir())
        .unwrap_or(false);
    if !is_real_dir {
        // A folder that is not there yet is an empty listing, not an error: the node may not be set up.
        return Json(json!({ "area": area.name(), "folder": area.name(), "exists": false, "count": 0, "truncated": false, "entries": [] })).into_response();
    }
    match tokio::task::spawn_blocking(move || list_dir(&dir)).await {
        Ok(Ok((entries, truncated))) => {
            Json(json!({ "area": area.name(), "folder": area.name(), "exists": true, "count": entries.len(), "truncated": truncated, "entries": entries })).into_response()
        }
        // SECURITY: fixed text; the operating system's message may hold a path (CWE-209).
        _ => refuse(StatusCode::INTERNAL_SERVER_ERROR, "list_failed", "the folder could not be listed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn area_query_is_closed() {
        assert_eq!(parse_area(Some("area=node")), Ok(Area::Node));
        assert_eq!(parse_area(Some("area=handout")), Ok(Area::Handout));
        assert_eq!(parse_area(Some("area=gateway")), Ok(Area::Gateway));
        for bad in [
            None,
            Some(""),
            Some("area="),
            Some("area=Node"),
            Some("area=node&area=gateway"),
            Some("area=node&path=/etc"),
            Some("path=/etc"),
            Some("area=..%2f"),
            Some("area=node%00"),
            Some("area=../.."),
        ] {
            assert!(parse_area(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    #[test]
    #[cfg(target_os = "linux")]
    fn listing_is_sorted_cut_and_never_follows_links() {
        let d = std::env::temp_dir().join(format!("nexus-files-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("sub")).unwrap();
        std::fs::write(d.join("b.txt"), "hello").unwrap();
        std::fs::write(d.join("a\u{7}.txt"), "").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/hostname", d.join("lnk")).unwrap();
        let (e, cut) = list_dir(&d).unwrap();
        assert!(!cut);
        let names: Vec<_> = e.iter().map(|x| x.name.as_str()).collect();
        assert!(names.windows(2).all(|w| w[0] <= w[1]));
        assert!(names.contains(&"a.txt"), "control characters are removed");
        assert_eq!(e.iter().find(|x| x.name == "b.txt").unwrap().bytes, 5);
        assert_eq!(e.iter().find(|x| x.name == "sub").unwrap().kind, "dir");
        #[cfg(unix)]
        {
            let l = e.iter().find(|x| x.name == "lnk").unwrap();
            assert_eq!((l.kind, l.bytes), ("link", 0));
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
