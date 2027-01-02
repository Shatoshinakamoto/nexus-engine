// =============================================================================
// File: crates/nexus-runtime/src/vision_mirage_route.rs
// Purpose: `POST /v1/nexus/vision/mirage` - the HTTP API for Mirage vision (objects, text, masks) on the runtime
//          server. Engine `native` (default) runs NEXUS's own implementation (`vision_mirage.rs`) from a model
//          folder under the server's models directory. Engine `official` / `both` call Cactus Compute's own
//          operator-installed engine through `vision_mirage_official.rs`, and only when the operator opted in with
//          `NEXUS_MIRAGE_OFFICIAL=1` (it starts a child process).
// Inputs:  JSON {image: base64 or data:image/png|jpeg;base64, model?, engine?, conf?, text_conf?, read_text?,
//          masks?} from an HTTP client (untrusted).
// Outputs: JSON {ok, native?, official?} or {ok:false, refused:<fixed code>}.
// Trust boundaries: HTTP body -> image codec / allow-lists; models directory -> bounded loader; child process
//          (official) -> size/time capped JSON.
// Security controls:
//   - CWE-20: every field allow-listed (engine, masks enum; thresholds 0..=1; model name [A-Za-z0-9._-], no
//     leading dot, <= 128 chars); unknown JSON fields refused (`deny_unknown_fields`).
//   - CWE-22 / CWE-59: the model folder is a direct child of the models directory and must be a real directory
//     (no symlink); the loader refuses symlinked weight files.
//   - CWE-400: image bytes capped by `MAX_IMAGE_PART_BYTES` and the codec's pixel cap; heavy work on the blocking
//     pool; one loaded model cached (216 MB) and reused; one request runs the encoder at a time (mutex).
//   - CWE-78 / CWE-377: the official path writes the picture to a fresh private temp file (random name,
//     create-new, removed afterwards) and never builds a command line from input.
//   - CWE-209: refusals are fixed codes; no paths or internal errors are echoed.
//   - NIST AC-3 / deny by default: the external engine is off unless `NEXUS_MIRAGE_OFFICIAL=1`.
// Dependencies: axum, serde, tokio (workspace), getrandom (temp-file name).
// =============================================================================

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Deserialize;

use crate::server::RuntimeAppState;
use crate::vision_mirage::{MirageModel, MirageOptions, Precision};
use crate::vision_mirage_mask::MaskFormat;

/// Request body of `POST /v1/nexus/vision/mirage`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirageRequest {
    /// The picture: base64 or `data:image/png|jpeg;base64,...`.
    pub image: String,
    /// Model folder name under the models directory (default: the first folder whose name starts with `mirage`).
    #[serde(default)]
    pub model: Option<String>,
    /// `native` (default), `official` or `both`.
    #[serde(default)]
    pub engine: Option<String>,
    #[serde(default)]
    pub conf: Option<f32>,
    #[serde(default)]
    pub text_conf: Option<f32>,
    #[serde(default)]
    pub read_text: Option<bool>,
    /// `largest`, `polygons` or `bitmap` (default: no masks).
    #[serde(default)]
    pub masks: Option<String>,
}

/// One cached model: (folder, model). Loading takes about half a second and 216 MB, so it is done once.
type Cached = Option<(PathBuf, Arc<MirageModel>)>;
static CACHE: OnceLock<Mutex<Cached>> = OnceLock::new();

fn refuse(code: StatusCode, reason: &str) -> Response {
    (
        code,
        Json(serde_json::json!({ "ok": false, "refused": reason })),
    )
        .into_response()
}

/// True for a safe single path component.
fn ok_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 128
        && !n.starts_with('.')
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
}

/// A real (non-symlink) directory holding `config.json` and `mirage.safetensors`.
fn usable(p: &Path) -> bool {
    std::fs::symlink_metadata(p)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
        && p.join("config.json").is_file()
        && p.join("mirage.safetensors").is_file()
}

/// Finds the model folder: the named child of `models_dir`, or the first `mirage*` child.
pub fn find_mirage_dir(models_dir: &Path, name: Option<&str>) -> Result<PathBuf, String> {
    if let Some(n) = name {
        if !ok_name(n) {
            return Err("mirage-model-name-invalid".into());
        }
        let p = models_dir.join(n);
        return if usable(&p) {
            Ok(p)
        } else {
            Err("mirage-model-not-found".into())
        };
    }
    let mut names: Vec<String> = std::fs::read_dir(models_dir)
        .map_err(|_| "mirage-model-not-found".to_string())?
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.to_ascii_lowercase().starts_with("mirage") && ok_name(n))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|n| models_dir.join(n))
        .find(|p| usable(p))
        .ok_or_else(|| "mirage-model-not-found".into())
}

/// Returns the cached model for `dir`, loading it (deploy precision) on first use or when the folder changes.
/// The cache lock is held while loading, so two requests never load twice.
fn model_for(dir: &Path) -> Result<Arc<MirageModel>, String> {
    let cell = CACHE.get_or_init(|| Mutex::new(None));
    let mut g = cell
        .lock()
        .map_err(|_| "mirage-cache-poisoned".to_string())?;
    if let Some((d, m)) = g.as_ref() {
        if d == dir {
            return Ok(m.clone());
        }
    }
    // LTX-E34: the operator's licence list comes before any weight (NIST AC-3).
    crate::licence_gate::enforce_media("vision-model", dir, &[])?;
    let m = Arc::new(MirageModel::load(dir, Precision::Deploy2Bit)?);
    *g = Some((dir.to_path_buf(), m.clone()));
    Ok(m)
}

/// The operator's opt-in for the external official engine.
fn official_enabled() -> bool {
    std::env::var("NEXUS_MIRAGE_OFFICIAL")
        .map(|v| v == "1")
        .unwrap_or(false)
}

/// Writes the request picture's bytes to a new private temp file for the official engine; the caller removes it.
fn temp_picture(image: &str) -> Result<PathBuf, String> {
    let b64 = image
        .strip_prefix("data:image/png;base64,")
        .or_else(|| image.strip_prefix("data:image/jpeg;base64,"))
        .or_else(|| image.strip_prefix("data:image/jpg;base64,"))
        .unwrap_or(image);
    let bytes = crate::image_codec::base64_decode(b64, crate::embed_rerank::MAX_IMAGE_PART_BYTES)
        .map_err(|_| "image-invalid".to_string())?;
    let ext = if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        "png"
    } else if bytes.starts_with(&[0xFF, 0xD8]) {
        "jpg"
    } else {
        return Err("image-invalid".into());
    };
    let mut rnd = [0u8; 16];
    getrandom::getrandom(&mut rnd).map_err(|_| "mirage-temp-failed".to_string())?;
    let name: String = rnd.iter().map(|b| format!("{b:02x}")).collect();
    let path = std::env::temp_dir().join(format!("nexus-mirage-{name}.{ext}"));
    // SECURITY: create_new refuses an existing file or symlink at the random path (CWE-377 / CWE-59); mode 0600.
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o
        .open(&path)
        .map_err(|_| "mirage-temp-failed".to_string())?;
    std::io::Write::write_all(&mut f, &bytes).map_err(|_| "mirage-temp-failed".to_string())?;
    Ok(path)
}

/// `POST /v1/nexus/vision/mirage`.
pub async fn handle_v1_nexus_vision_mirage(
    State(state): State<Arc<RuntimeAppState>>,
    Json(req): Json<MirageRequest>,
) -> Response {
    let engine = req.engine.clone().unwrap_or_else(|| "native".into());
    if !["native", "official", "both"].contains(&engine.as_str()) {
        return refuse(StatusCode::BAD_REQUEST, "engine-invalid");
    }
    let frac = |v: Option<f32>, d: f32| match v {
        None => Some(d),
        Some(x) if (0.0..=1.0).contains(&x) => Some(x),
        _ => None,
    };
    let (Some(conf), Some(text_conf)) = (frac(req.conf, 0.3), frac(req.text_conf, 0.3)) else {
        return refuse(StatusCode::BAD_REQUEST, "threshold-invalid");
    };
    let masks = match req.masks.as_deref() {
        None => None,
        Some(m) => match MaskFormat::parse(m) {
            Some(f) => Some(f),
            None => return refuse(StatusCode::BAD_REQUEST, "masks-invalid"),
        },
    };
    if engine != "native" && !official_enabled() {
        return refuse(StatusCode::FORBIDDEN, "mirage-official-off");
    }
    let opt = MirageOptions {
        conf,
        text_conf,
        read_text: req.read_text.unwrap_or(true),
        masks,
    };
    let models_dir = state.models_dir.clone();
    let r = tokio::task::spawn_blocking(move || -> Result<serde_json::Value, String> {
        let mut out = serde_json::json!({ "ok": true });
        if engine != "official" {
            let dir = find_mirage_dir(&models_dir, req.model.as_deref())?;
            let model = model_for(&dir)?;
            let rgb = crate::vision_clip::decode_request_image(&req.image)?;
            let res = model.describe(&rgb, &opt)?;
            let mut v = serde_json::to_value(&res).map_err(|_| "mirage-serialise".to_string())?;
            v["weights_sha256"] = model.weights_sha256.clone().into();
            v["licence_note"] =
                "native NEXUS code; Mirage weights (c) Cactus Compute, Apache-2.0".into();
            out["native"] = v;
        }
        if engine != "native" {
            let path = temp_picture(&req.image)?;
            let mut o = serde_json::json!({ "conf": conf, "text_conf": text_conf });
            if let Some(m) = req.masks.as_deref() {
                o["fields"] = serde_json::json!(["bbox", "score", "mask"]);
                o["mask_format"] = m.into();
            }
            let r = crate::vision_mirage_official::describe_official(
                &path,
                &o,
                crate::vision_mirage_official::DEFAULT_TIMEOUT,
            );
            let _ = std::fs::remove_file(&path);
            match r {
                Ok(v) => out["official"] = v,
                Err(e) if engine == "both" => {
                    let hint = crate::vision_mirage_official::error_hint(&e);
                    out["official"] = serde_json::json!({ "error": e, "hint": hint })
                }
                Err(e) => return Err(e),
            }
        }
        Ok(out)
    })
    .await
    .map_err(|_| "mirage-task-failed".to_string())
    .and_then(|r| r);
    match r {
        Ok(v) => Json(v).into_response(),
        Err(reason) => refuse(StatusCode::UNPROCESSABLE_ENTITY, &reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn model_names_are_single_safe_components() {
        assert!(ok_name("mirage"));
        assert!(ok_name("mirage-3d03cee8"));
        assert!(!ok_name("../mirage"));
        assert!(!ok_name(".hidden"));
        assert!(!ok_name("a/b"));
        assert!(!ok_name(""));
    }

    #[test]
    fn missing_folder_is_refused_with_a_code() {
        let d = std::env::temp_dir().join(format!("mirage-route-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(
            find_mirage_dir(&d, None).unwrap_err(),
            "mirage-model-not-found"
        );
        assert_eq!(
            find_mirage_dir(&d, Some("../x")).unwrap_err(),
            "mirage-model-name-invalid"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn temp_picture_refuses_non_images() {
        assert!(temp_picture("aGVsbG8=").is_err()); // "hello"
    }

    #[test]
    fn unknown_fields_are_refused() {
        let r: Result<MirageRequest, _> = serde_json::from_str(r#"{"image":"x","cmd":"rm"}"#);
        assert!(r.is_err());
    }
}
