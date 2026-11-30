// =============================================================================
// File: crates/nexus-runtime/src/grow_nxm.rs
// Purpose: Connects model growth (`grow_native.rs`) to `.nxm` v2.1 composite
//          containers, so an existing `.nxm` can be grown in place:
//            * a grow plan may name a source as `nxm:<container>#<component>`;
//              the component's LINKED GGUF file is resolved inside an approved
//              root and its bytes are checked against the digest the
//              container records before growth reads it;
//            * the grown GGUF is then added to an existing container as a new
//              linked component (new generation; nothing is copied), or
//              replaces a named component.
// Inputs:  container paths, `alias=DIR` approved roots, the component store.
// Outputs: resolved source paths; a new container generation.
// Trust boundary: containers and linked files are untrusted. Containers are
//          parsed only by `nexus_ollama::composite_v21` (bounded, verified
//          directory); linked paths are confined to approved roots.
// Security controls:
//   - CWE-22 / CWE-59 / UNX-SEC-02: `ComponentStore::resolve_confined_link`
//     refuses absolute, `..` and symlink-escaping paths.
//   - CWE-345 / CWE-494: a resolved source must hash to the component's
//     recorded `blob_sha256` (full streamed SHA-256) before it is used.
//   - CWE-20: component ids and aliases are allow-listed.
//   - CWE-209: errors are fixed strings without host paths.
// Dependencies: `nexus_ollama::composite_v21` (container I/O), `sha2`.
// =============================================================================

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};

use nexus_ollama::composite_v21::{
    add_component, create_composite, open_composite, replace_component, ComponentAddInput,
    ComponentSource, ComponentStore,
};
use sha2::{Digest, Sha256};

use crate::grow_native::{GrowPlan, GrowReport};
use crate::native_io::NResult;

/// Prefix that marks a plan source as a component of a `.nxm` container.
pub const NXM_PREFIX: &str = "nxm:";

/// Parses `alias=DIR` approved-root arguments into a store (`UNX-SEC-02`).
pub fn store_with_roots(store_dir: &Path, roots: &[String]) -> NResult<ComponentStore> {
    let mut store = ComponentStore::open(store_dir)
        .map_err(|_| "the component store could not be opened".to_string())?;
    for r in roots {
        let (alias, dir) = r.split_once('=').ok_or("a root must be ALIAS=DIR")?;
        store
            .register_approved_root(alias, dir)
            .map_err(|_| "an approved root was refused (alias must be lower-case a-z0-9._-, DIR must be a folder)".to_string())?;
    }
    Ok(store)
}

fn sha256_file(p: &Path) -> NResult<String> {
    let mut f =
        std::fs::File::open(p).map_err(|_| "a linked source could not be opened".to_string())?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 8 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|_| "a linked source could not be read".to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("{:x}", h.finalize()))
}

/// Resolves `nxm:<container>#<component-id>` to the component's linked file.
///
/// # Security
/// The path is confined to an approved root (`CWE-22`) and the file must hash
/// to the recorded blob digest (`CWE-345`); packed components are refused
/// (growth memory-maps whole files; unpack them first).
pub fn resolve_nxm_source(spec: &str, store: &ComponentStore) -> NResult<PathBuf> {
    let rest = spec.strip_prefix(NXM_PREFIX).ok_or("not an nxm: source")?;
    let (container, id) = rest
        .rsplit_once('#')
        .ok_or("an nxm: source must be nxm:<container>#<component-id>")?;
    let opened = open_composite(Path::new(container))
        .map_err(|_| "the .nxm container could not be opened".to_string())?;
    let comp = opened
        .directory
        .identity
        .components
        .iter()
        .find(|c| c.id == id)
        .ok_or("the .nxm container has no component with that id")?;
    if comp.format != "gguf" {
        return Err("growth reads GGUF components only".into());
    }
    let loc = opened
        .directory
        .location
        .blob_locations
        .iter()
        .find(|l| l.sha256 == comp.blob_sha256)
        .ok_or("the component's blob has no location")?;
    if loc.storage_mode != "linked" {
        return Err(
            "only linked components can be grown in place; unpack packed components first".into(),
        );
    }
    let (alias, rel) = match (&loc.root_alias, &loc.rel_path_hint) {
        (Some(a), Some(r)) => (a, r),
        _ => return Err("the linked component has no root alias or path".into()),
    };
    let path = store.resolve_confined_link(alias, rel).map_err(|_| {
        "the linked component is outside the approved roots (pass --root ALIAS=DIR)".to_string()
    })?;
    // SECURITY: bind the bytes we read to the digest the container records (CWE-345).
    if !sha256_file(&path)?.eq_ignore_ascii_case(&comp.blob_sha256) {
        return Err(
            "a linked component's bytes do not match the digest recorded in the .nxm".into(),
        );
    }
    Ok(path)
}

/// Rewrites every `nxm:` source in `plan` to its verified linked path.
/// Identical specs are resolved (and hashed) once.
pub fn resolve_plan_sources(plan: &mut GrowPlan, store: &ComponentStore) -> NResult<usize> {
    let mut cache: BTreeMap<String, String> = BTreeMap::new();
    let mut fix = |s: &mut String| -> NResult<()> {
        if s.starts_with(NXM_PREFIX) {
            if let Some(p) = cache.get(s.as_str()) {
                *s = p.clone();
            } else {
                let p = resolve_nxm_source(s, store)?.to_string_lossy().into_owned();
                cache.insert(s.clone(), p.clone());
                *s = p;
            }
        }
        Ok(())
    };
    fix(&mut plan.base)?;
    for s in &mut plan.segments {
        fix(&mut s.model)?;
    }
    for s in &mut plan.ffn_sources {
        fix(&mut s.model)?;
    }
    for e in &mut plan.experts {
        fix(e)?;
    }
    Ok(cache.len())
}

/// Validates a component id (lower-case `a-z0-9._-`, 1..=64, `CWE-20`).
pub fn valid_component_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Bytes a `.nxm` composite already occupies on disk: the container file
/// (which holds any packed blobs) plus every LINKED blob's recorded length.
/// A missing container is 0. Used by the growth storage cap
/// (`growth_limits.rs`); a replaced component is still counted because
/// `--replace` does not delete its file (conservative, fail closed).
///
/// # Errors
/// Fixed strings when the container cannot be opened or a length is
/// malformed (`CWE-20`, `CWE-209`).
pub fn composite_footprint_bytes(container: &Path) -> NResult<u64> {
    let meta = match std::fs::symlink_metadata(container) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(_) => return Err("the .nxm could not be read".into()),
    };
    let opened =
        open_composite(container).map_err(|_| "the .nxm could not be opened".to_string())?;
    let mut total = meta.len();
    let locs = &opened.directory.location.blob_locations;
    for blob in &opened.directory.identity.blobs {
        let linked = locs
            .iter()
            .any(|l| l.sha256 == blob.sha256 && l.storage_mode == "linked");
        if linked {
            let n: u64 = blob
                .byte_len
                .parse()
                .map_err(|_| "the .nxm records a malformed blob length".to_string())?;
            total = total.saturating_add(n);
        }
    }
    Ok(total)
}

/// Adds (or, with `replace`, swaps in) the grown GGUF `out` as a linked
/// backbone component of `container` (created when missing). `out` must lie
/// inside one approved root.
pub fn add_grown_to_nxm(
    container: &Path,
    store: &ComponentStore,
    roots: &[String],
    out: &Path,
    component_id: &str,
    replace: Option<&str>,
    report: &GrowReport,
) -> NResult<String> {
    if !valid_component_id(component_id) {
        return Err("component id must be 1..=64 of a-z 0-9 . _ -".into());
    }
    let canon = std::fs::canonicalize(out).map_err(|_| "the grown file is missing".to_string())?;
    let mut link: Option<(String, String)> = None;
    for r in roots {
        if let Some((alias, dir)) = r.split_once('=') {
            if let Ok(d) = std::fs::canonicalize(dir) {
                if let Ok(rel) = canon.strip_prefix(&d) {
                    let rel = rel
                        .components()
                        .map(|c| c.as_os_str().to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join("/");
                    link = Some((alias.to_string(), rel));
                    break;
                }
            }
        }
    }
    let (root_alias, rel_path) =
        link.ok_or("the grown file must be inside one of the --root folders to be linked")?;
    let mut props = BTreeMap::new();
    props.insert(
        "nexus.grow.method".to_string(),
        serde_json::json!(report.method),
    );
    props.insert(
        "nexus.grow.parameters".to_string(),
        serde_json::json!(report.output_parameters),
    );
    props.insert(
        "nexus.grow.base_parameters".to_string(),
        serde_json::json!(report.base_parameters),
    );
    props.insert(
        "nexus.grow.experts".to_string(),
        serde_json::json!(report.experts),
    );
    props.insert(
        "nexus.grow.function_preserving".to_string(),
        serde_json::json!(report.function_preserving),
    );
    props.insert(
        "nexus.grow.architecture".to_string(),
        serde_json::json!(report.architecture),
    );
    let input = ComponentAddInput {
        id: component_id.to_string(),
        name: format!(
            "grown ({}) {}B",
            report.method,
            report.output_parameters / 1_000_000_000
        ),
        role: "backbone".into(),
        format: "gguf".into(),
        required: false,
        view: None,
        props,
        tag_record: None,
        license: None,
        source: ComponentSource::LinkedFile {
            root_alias,
            rel_path,
        },
    };
    // A missing container is created with the grown model as its first
    // component, so a grow can also start a new `.nxm`. The file UUID is
    // derived from the output digest (v4 layout); it identifies, it is not a
    // secret (`CWE-338` does not apply).
    let exists = std::fs::symlink_metadata(container).is_ok();
    let opened = match (replace, exists) {
        (Some(_), false) => return Err("--replace needs an existing .nxm".into()),
        (Some(old), true) => replace_component(container, old, input, None, store, None),
        (None, true) => add_component(container, input, None, store, None),
        (None, false) => {
            let h = &report.output_sha256;
            if h.len() < 32 {
                return Err("internal: output digest".into());
            }
            let uuid = format!(
                "{}-{}-4{}-8{}-{}",
                &h[0..8],
                &h[8..12],
                &h[13..16],
                &h[17..20],
                &h[20..32]
            );
            create_composite(
                container,
                &uuid,
                vec![input],
                vec![],
                vec![],
                serde_json::json!({ "schema_version": 1 }),
                store,
                None,
            )
        }
    }
    .map_err(|e| {
        // The composite errors are path-free validation messages; keep them
        // (they explain duplicate ids or refused roots) but cap the length.
        let m = e.to_string();
        format!(
            "the .nxm update was refused: {}",
            m.chars().take(200).collect::<String>()
        )
    })?;
    Ok(opened.locator.generation.to_string())
}
