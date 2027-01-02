//! File: crates/nexus-runtime/src/share_collection.rs
//!
//! Security summary: CWE-20, CWE-200, CWE-209, CWE-345, CWE-400, CWE-636, CWE-674, NIST SP 800-53 AC-3, SI-7, SI-10
//! (details below).
//!
//! Purpose: "What is in it" of a collection (community sharing hub plan row CSH-53): the items of a signed list, with
//! what this computer knows about each. A collection is made with the publish wizard (`share_routes::handle_pack`).
//!
//! Route (management token; refuses cross-origin calls; reads this computer only):
//! - `GET /v1/nexus/swarm/share/collection?cid=` answers `{"ok", "cid", "items": [{"cid", "note", "installed",
//!   "withdrawn", "item"}]}`. `item` holds the facts of the signed listing, or is null when the item is not listed here.
//!   `withdrawn` is null when the list of withdrawals cannot be read.
//!
//! Inputs/outputs and trust boundaries: the address (from the owner's app); the collection's files and the listings,
//! which come from strangers. Nothing leaves this computer and nothing is fetched.
//!
//! Security controls:
//! - The list is read only when its bytes are the signed ones (CWE-345, NIST SI-7), from the installed copy or the store
//!   of shared data, and checked again by its reader (CWE-20, NIST SI-10; 50 items, 64 KiB: CWE-400).
//! - A collection opens no other collection (CWE-674) and approves nothing: every item keeps its own summary, licence,
//!   fit check and confirmation (NIST AC-3).
//! - A withdrawal that cannot be read is told as unknown, never as "not withdrawn" (CWE-636).
//! - Management read route, because it shows what is installed (CWE-200); fixed error codes (CWE-209).
//!
//! Dependencies: crate modules, nexus-share, axum, serde. No new package.

use std::path::Path;

use axum::extract::Query;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use nexus_share::collection;
use nexus_share::kinds::Kind;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::share_installed::{installed_dir, item_cid, real_dir, signed_manifest, ItemFiles};
use crate::share_routes::share_root;

/// What this computer knows about the collection `cid`.
///
/// # Errors
/// `bad_cid`, `not_listed`, `not_a_collection`, `not_here` (its file is not on this computer yet), `files_changed`,
/// `bad_collection`, codes of the signature check and of the local list.
pub(crate) fn members(swarm_dir: &Path, cid: &str) -> Result<Value, String> {
    let cid = item_cid(cid).ok_or("bad_cid")?;
    let s = signed_manifest(swarm_dir, &cid)?.ok_or("not_listed")?;
    if s.v.manifest.kind != Kind::Collection {
        return Err("not_a_collection".into());
    }
    let file =
        s.v.manifest
            .files
            .iter()
            .find(|f| f.path == collection::FILE)
            .ok_or("bad_collection")?;
    if file.bytes > collection::MAX_BYTES {
        return Err("bad_collection".into());
    }
    let bytes = ItemFiles::of(swarm_dir, &cid)
        .read(file, collection::MAX_BYTES)?
        .ok_or("not_here")?;
    let held = crate::share_hub::held_list(swarm_dir);
    let share = share_root(swarm_dir);
    let rows: Vec<Value> = collection::read(&bytes)?
        .iter()
        .map(|m| {
            // A listing that cannot be read counts as not listed; the other items stay usable.
            let known = signed_manifest(swarm_dir, &m.cid).ok().flatten();
            let withdrawn = match &held {
                Ok(l) => Some(l.as_ref().is_some_and(|l| {
                    l.revoked(&m.cid, known.as_ref().map_or("", |k| &k.v.publisher_key))
                })),
                Err(_) => None,
            };
            let item = known.map(|k| {
                let x = &k.v.manifest;
                json!({
                    "kind": x.kind,
                    "name": x.name,
                    "version": x.version,
                    "title": x.title,
                    "publisher": k.v.publisher_key,
                    "licence": x.licence,
                    "bytes": x.files.iter().map(|f| f.bytes).fold(0_u64, u64::saturating_add),
                    "contains_scripts": x.labels.contains_scripts,
                    "mature": x.labels.mature,
                })
            });
            json!({
                "cid": m.cid,
                "note": m.note,
                "installed": real_dir(&installed_dir(&share, &m.cid)),
                "withdrawn": withdrawn,
                "item": item,
            })
        })
        .collect();
    Ok(json!({"ok": true, "cid": cid, "items": rows}))
}

/// Query of `GET /v1/nexus/swarm/share/collection`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CollectionParams {
    /// The collection.
    pub cid: String,
}

/// `GET /v1/nexus/swarm/share/collection?cid=` (management token): the items of a collection. Reads only.
pub async fn handle_collection(Query(p): Query<CollectionParams>) -> Response {
    let fail = |code: StatusCode, e: &str| -> Response {
        (code, Json(json!({"ok": false, "error": e}))).into_response()
    };
    let Some(swarm_dir) = crate::share_ipfs::swarm_dir() else {
        return fail(StatusCode::CONFLICT, "no settings folder");
    };
    let r = tokio::task::spawn_blocking(move || members(&swarm_dir, &p.cid))
        .await
        .unwrap_or_else(|_| Err("join_failed".into()));
    match r {
        Ok(v) => Json(v).into_response(),
        Err(e) => match e.as_str() {
            "bad_cid" | "not_a_collection" | "bad_collection" => {
                fail(StatusCode::UNPROCESSABLE_ENTITY, &e)
            }
            "not_listed" => fail(StatusCode::NOT_FOUND, &e),
            "not_here" | "files_changed" => fail(StatusCode::CONFLICT, &e),
            // SECURITY: a fixed code; index and file details stay in the runtime (CWE-209).
            _ => fail(StatusCode::INTERNAL_SERVER_ERROR, "listing_unavailable"),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::share_installed::testkit::{install, Scratch};
    use crate::share_routes::{index_add, pack_checked, PackRequest};

    /// Made with the wizard from typed lines, then read as an installed and as an only listed package.
    #[test]
    fn a_collection_is_made_from_listed_items_and_shows_what_is_here() {
        let d = Scratch::new("share-collection");
        let one = install(
            &d,
            "k",
            Kind::Prompt,
            "one",
            "1.0.0",
            &[("p.md", b"# One\n")],
        );
        index_add(&d.0, &one.bytes).unwrap();
        let (one, other) = (
            one.v.manifest_cid.to_string(),
            nexus_share::cid::Cid::of(nexus_share::cid::CODEC_RAW, b"not listed").to_string(),
        );
        let req = |items: Vec<String>| -> PackRequest {
            serde_json::from_value(
                json!({"kind": "collection", "items": items, "name": "kit", "version": "1.0.0",
                "title": "Kit", "summary": "A kit.", "licence": "CC0-1.0"}),
            )
            .unwrap()
        };
        let keys = d.0.join("keys");
        let pack = |r: &PackRequest| pack_checked(&d.0, &keys, None, r);
        assert_eq!(pack(&req(vec![other.clone()])).unwrap_err(), "not_listed");
        assert_eq!(pack(&req(vec!["x".into()])).unwrap_err(), "bad_collection");
        let mut both = req(vec![one.clone()]);
        both.source = "/tmp".into();
        assert_eq!(pack(&both).unwrap_err(), "bad_collection");
        let mut skill = req(vec![one.clone()]);
        skill.kind = "skill".into();
        assert_eq!(pack(&skill).unwrap_err(), "bad_collection");
        let r = pack(&req(vec![format!("{one} Start here.")])).unwrap();
        let kit = r["packed"]["manifest_cid"].as_str().unwrap().to_string();
        let package = share_root(&d.0).join("packages").join("kit-1.0.0");
        index_add(&d.0, &std::fs::read(package.join("manifest.json")).unwrap()).unwrap();
        // The working folder is gone, and a collection takes no collection.
        assert!(!std::fs::read_dir(share_root(&d.0)).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".use-")));
        assert_eq!(
            pack(&req(vec![kit.clone()])).unwrap_err(),
            "collection_in_collection"
        );
        // Listed, but its file is not here.
        assert_eq!(members(&d.0, &kit).unwrap_err(), "not_here");
        assert_eq!(members(&d.0, &one).unwrap_err(), "not_a_collection");
        assert_eq!(members(&d.0, &other).unwrap_err(), "not_listed");

        let text = format!(
            r#"{{"format":"nexus-collection-v1","items":[{{"cid":"{one}","note":"Start here."}},{{"cid":"{other}"}}]}}"#
        );
        let files: [(&str, &[u8]); 1] = [("collection.json", text.as_bytes())];
        let s = install(&d, "k", Kind::Collection, "kit", "1.1.0", &files);
        index_add(&d.0, &s.bytes).unwrap();
        let cid = s.v.manifest_cid.to_string();
        let v = members(&d.0, &cid).unwrap();
        let rows = v["items"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            (
                &rows[0]["note"],
                &rows[0]["installed"],
                &rows[0]["item"]["name"]
            ),
            (&json!("Start here."), &json!(true), &json!("one"))
        );
        assert_eq!(
            (&rows[1]["installed"], &rows[1]["item"]),
            (&json!(false), &Value::Null)
        );
        assert_eq!(rows[1]["withdrawn"], json!(false));
        // A changed copy is not believed.
        let file = installed_dir(&share_root(&d.0), &cid).join("collection.json");
        std::fs::write(&file, text.replace("Start here", "Trust them")).unwrap();
        assert_eq!(members(&d.0, &cid).unwrap_err(), "files_changed");
    }
}
