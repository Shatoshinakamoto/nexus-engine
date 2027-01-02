// =============================================================================
// Security references in this file: CWE-22, CWE-59, CWE-502, CWE-400, CWE-20, CWE-209 (cited in the comments below).
//
// File: crates/nexus-runtime/src/image_lora.rs
// Purpose: UNX-RUN-09 G4 / PAR-G4 - LoRA adapters for the native SD 2.x image backend. Adapter files are merged
//          into the base weights at load time (W' = W + weight * alpha/rank * up @ down), for the U-Net and the
//          CLIP text encoder, in the two common file layouts:
//            * kohya / A1111: `lora_unet_<module_with_underscores>.lora_down.weight` / `.lora_up.weight` / `.alpha`
//              (and `lora_te_...` for the text encoder);
//            * diffusers / PEFT: `unet.<module>.lora_A.weight` / `.lora_B.weight` (also `.lora.down/up.weight`)
//              and `text_encoder.<module>...`; no alpha means alpha = rank (scale 1), as diffusers does.
//          Linear and convolution (1x1 and kxk, LoCon) layers are supported.
//          "Fits the base" is decided from the FILE, not from what a client claims: every adapter key must map to
//          an existing base weight with matching shapes, or the whole adapter is refused by name.
// Inputs:  Adapter files from `<models>/image-adapters/<name>.safetensors` (name allow-listed), weights 0..=2.
// Outputs: The merged tensor maps, or a fixed refusal string.
// Trust boundary: adapter files are local but may be downloaded by the owner from anywhere: treated as untrusted
//          data (safetensors only, size-capped, shapes and finiteness checked).
// Security controls:
//   - CWE-22 / CWE-59: names are checked against ^[a-z0-9][a-z0-9._-]{0,63}$ and resolved inside the adapters
//     folder only; symlinks are refused (the file must be a regular file).
//   - CWE-502: safetensors only (no pickle).
//   - CWE-400 / CWE-20: file cap 1 GiB, at most 8 adapters, rank cap 256, every shape checked before any
//     arithmetic; non-finite deltas are refused.
//   - CWE-209: fixed error strings (the adapter name, which is allow-listed, is the only echoed value).
// Dependencies: candle (workspace pin).
// =============================================================================

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use candle_core::{DType, Device, Tensor};

/// Largest adapter file read.
pub const MAX_ADAPTER_BYTES: u64 = 1 << 30;
/// Most adapters merged into one pipeline.
pub const MAX_ADAPTERS: usize = 8;
/// Largest LoRA rank accepted.
pub const MAX_RANK: usize = 256;
/// Folder (under the models folder) that holds image adapters.
pub const ADAPTER_DIR: &str = "image-adapters";

/// One adapter to merge.
#[derive(Debug, Clone, PartialEq)]
pub struct Adapter {
    pub name: String,
    pub path: PathBuf,
    pub weight: f64,
}

/// True for an allow-listed adapter name.
pub fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
        && !n.contains("..")
}

/// Resolves `<models>/image-adapters/<name>.safetensors`; refuses unknown names, symlinks and missing files.
pub fn resolve(models_dir: &Path, name: &str, weight: f64) -> Result<Adapter, String> {
    if !valid_name(name) {
        return Err("adapter-name-invalid".into());
    }
    // SECURITY: NaN/inf and out-of-range weights fail here (CWE-20).
    if !(0.0..=2.0).contains(&weight) {
        return Err(format!("part-weight-out-of-range:{name}"));
    }
    let path = models_dir
        .join(ADAPTER_DIR)
        .join(format!("{name}.safetensors"));
    let md =
        std::fs::symlink_metadata(&path).map_err(|_| format!("adapter-not-installed:{name}"))?;
    // SECURITY: a symlink could point outside the models folder (CWE-59).
    if !md.file_type().is_file() {
        return Err(format!("adapter-not-a-regular-file:{name}"));
    }
    if md.len() > MAX_ADAPTER_BYTES {
        return Err(format!("adapter-too-large:{name}"));
    }
    Ok(Adapter {
        name: name.to_string(),
        path,
        weight,
    })
}

/// The adapters a person installed: names and sizes of the usable files in `<models>/image-adapters/`, in name order.
///
/// SECURITY: only names and files that [`resolve`] accepts are listed (allow-listed name, regular file, size cap), so a
/// link or an oversized file is never offered (CWE-59, CWE-400); at most 200 names, and no path leaves this function
/// (CWE-200).
pub fn list_installed(models_dir: &Path) -> Vec<(String, u64)> {
    let Ok(rd) = std::fs::read_dir(models_dir.join(ADAPTER_DIR)) else {
        return Vec::new();
    };
    let mut out: Vec<(String, u64)> = rd
        .flatten()
        .take(2000)
        .filter_map(|e| {
            let file = e.file_name().to_string_lossy().to_string();
            let name = file.strip_suffix(".safetensors")?;
            let a = resolve(models_dir, name, 1.0).ok()?;
            Some((a.name, std::fs::metadata(&a.path).ok()?.len()))
        })
        .collect();
    out.sort();
    out.truncate(200);
    out
}

/// A stable key for a list of adapters (engine cache key): names, weights and file sizes/mtimes.
pub fn cache_key(adapters: &[Adapter]) -> String {
    adapters
        .iter()
        .map(|a| {
            let m = std::fs::metadata(&a.path).ok();
            let mt = m
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            format!(
                "{}@{}:{}:{}",
                a.name,
                a.weight,
                m.map(|m| m.len()).unwrap_or(0),
                mt
            )
        })
        .collect::<Vec<_>>()
        .join("|")
}

/// Loads a safetensors file as f32 tensors (size-capped).
pub fn read_tensors(
    path: &Path,
    cap: u64,
    device: &Device,
) -> Result<HashMap<String, Tensor>, String> {
    let bytes = crate::image_diffusion_candle::read_capped(path, cap)?;
    tensors_from_bytes(&bytes, device)
}

/// Parses safetensors bytes already read under a cap into f32 tensors (shared by [`read_tensors`] and the
/// NXDB-41 partition load in `image_diffusion_sd.rs`). Errors: `weights-invalid` (no detail, CWE-209).
pub fn tensors_from_bytes(
    bytes: &[u8],
    device: &Device,
) -> Result<HashMap<String, Tensor>, String> {
    let map = candle_core::safetensors::load_buffer(bytes, device)
        .map_err(|_| "weights-invalid".to_string())?;
    map.into_iter()
        .map(|(k, v)| {
            v.to_dtype(DType::F32)
                .map(|t| (k, t))
                .map_err(|_| "weights-invalid".to_string())
        })
        .collect()
}

/// Like [`read_tensors`], also returning the SHA-256 of the file bytes (the adapter's provenance digest).
pub fn read_tensors_sha(
    path: &Path,
    cap: u64,
    device: &Device,
) -> Result<(HashMap<String, Tensor>, String), String> {
    let bytes = crate::image_diffusion_candle::read_capped(path, cap)?;
    let sha = crate::media_provenance::sha256_hex(&bytes);
    let map = candle_core::safetensors::load_buffer(&bytes, device)
        .map_err(|_| "weights-invalid".to_string())?;
    let map = map
        .into_iter()
        .map(|(k, v)| {
            v.to_dtype(DType::F32)
                .map(|t| (k, t))
                .map_err(|_| "weights-invalid".to_string())
        })
        .collect::<Result<_, _>>()?;
    Ok((map, sha))
}

/// The parts of one LoRA module found in an adapter file.
#[derive(Default)]
struct Pair {
    down: Option<Tensor>,
    up: Option<Tensor>,
    alpha: Option<f64>,
}

/// Which component an adapter key belongs to, and the base module path it names.
enum Target {
    Unet(String),
    Text(String),
}

/// Splits an adapter key into (target module key as written, part).
fn split_key(k: &str) -> Option<(Target, &'static str)> {
    const PARTS: [(&str, &str); 7] = [
        (".lora_down.weight", "down"),
        (".lora_up.weight", "up"),
        (".lora_A.weight", "down"),
        (".lora_B.weight", "up"),
        (".lora.down.weight", "down"),
        (".lora.up.weight", "up"),
        (".alpha", "alpha"),
    ];
    let (stem, part) = PARTS
        .iter()
        .find_map(|(suf, p)| k.strip_suffix(suf).map(|s| (s, *p)))?;
    if let Some(m) = stem.strip_prefix("lora_unet_") {
        Some((Target::Unet(format!("kohya:{m}")), part))
    } else if let Some(m) = stem.strip_prefix("lora_te_") {
        Some((Target::Text(format!("kohya:{m}")), part))
    } else if let Some(m) = stem.strip_prefix("unet.") {
        Some((Target::Unet(m.to_string()), part))
    } else if let Some(m) = stem.strip_prefix("text_encoder.") {
        Some((Target::Text(m.to_string()), part))
    } else {
        None
    }
}

/// True when the file has at least one LoRA layer for the U-Net or the text encoder (an adapter with none would
/// change nothing; it is refused rather than silently ignored).
pub fn has_lora_keys(t: &HashMap<String, Tensor>) -> bool {
    t.keys().any(|k| split_key(k).is_some())
}

/// What kind of adapter a tensor belongs to that this merge cannot apply (LTX-E15). Fixed words, never the key.
fn unsupported_kind(k: &str) -> &'static str {
    let has = |parts: &[&str]| parts.iter().any(|p| k.contains(p));
    if has(&[".dora_scale", ".lora_magnitude_vector"]) {
        "dora"
    } else if has(&[".hada_"]) {
        "loha"
    } else if has(&[".lokr_"]) {
        "lokr"
    } else if has(&[".lora_mid."]) {
        "tucker"
    } else if has(&["lora_te1_", "lora_te2_", "text_encoder_2."]) {
        "sdxl-text"
    } else if k.starts_with("transformer.") || k.starts_with("lora_transformer_") {
        "transformer"
    } else {
        "other"
    }
}

/// LTX-E15: names what an adapter file holds that this engine would have to leave out, or `None` when every tensor
/// is a LoRA layer it can apply. The text is `<left out>-of-<all>:<kinds>`, for example `96-of-480:dora`.
///
/// A picture painted with half an adapter looks like a bad adapter, not like an error, so the whole file is refused
/// and the person learns why.
///
/// # Security
/// CWE-20: tensor names come from an untrusted file and are only compared; the text holds two counts and fixed words
/// (CWE-117, CWE-209).
pub fn unsupported_layers(t: &HashMap<String, Tensor>) -> Option<String> {
    let kinds: Vec<&'static str> = t
        .keys()
        .filter(|k| split_key(k).is_none())
        .map(|k| unsupported_kind(k))
        .collect();
    let count = kinds.len();
    let names: std::collections::BTreeSet<_> = kinds.into_iter().collect();
    let names: Vec<_> = names.into_iter().collect();
    (count > 0).then(|| format!("{count}-of-{}:{}", t.len(), names.join("+")))
}

/// Maps a module name (diffusers dotted path, or `kohya:` underscored) to the base weight key, using the base map.
fn base_key(
    base: &HashMap<String, Tensor>,
    kohya_index: &HashMap<String, String>,
    module: &str,
) -> Option<String> {
    if let Some(k) = module.strip_prefix("kohya:") {
        return kohya_index.get(k).cloned();
    }
    let key = format!("{module}.weight");
    base.contains_key(&key).then_some(key)
}

/// Merges the U-Net or text-encoder part of each adapter into `base`. `unet` selects the component.
/// Returns the number of layers changed.
///
/// # Errors
/// `part-does-not-fit-base:<name>` when any adapter key of this component names a layer the base does not have or
/// with another shape; `adapter-layers-unsupported:<name>:<n>-of-<all>:<kinds>` when the file holds tensors this merge
/// cannot apply (LTX-E15); `adapter-invalid:<name>` for half pairs, an unreadable `alpha`, ranks over the cap or
/// non-finite results.
pub fn merge_into(
    base: &mut HashMap<String, Tensor>,
    adapters: &[(Adapter, HashMap<String, Tensor>)],
    unet: bool,
) -> Result<usize, String> {
    if adapters.len() > MAX_ADAPTERS {
        return Err("adapters-cap-hit".into());
    }
    // kohya names flatten the dotted module path with underscores; index the base once.
    let kohya_index: HashMap<String, String> = base
        .keys()
        .filter_map(|k| {
            k.strip_suffix(".weight")
                .map(|m| (m.replace('.', "_"), k.clone()))
        })
        .collect();
    let mut changed = 0usize;
    for (a, tensors) in adapters {
        let bad = || format!("adapter-invalid:{}", a.name);
        let misfit = || format!("part-does-not-fit-base:{}", a.name);
        if let Some(what) = unsupported_layers(tensors) {
            return Err(format!("adapter-layers-unsupported:{}:{what}", a.name));
        }
        let mut pairs: HashMap<String, Pair> = HashMap::new();
        for (k, t) in tensors {
            let Some((target, part)) = split_key(k) else {
                return Err(bad()); // Unreachable after the check above; never a silent skip.
            };
            let module = match (target, unet) {
                (Target::Unet(m), true) | (Target::Text(m), false) => m,
                _ => continue,
            };
            let p = pairs.entry(module).or_default();
            match part {
                "down" => p.down = Some(t.clone()),
                "up" => p.up = Some(t.clone()),
                _ => {
                    // An `alpha` that is there but cannot be read would change the strength without a word.
                    let alpha = t
                        .flatten_all()
                        .and_then(|t| t.to_vec1::<f32>())
                        .ok()
                        .and_then(|v| v.first().copied())
                        .ok_or_else(bad)?;
                    p.alpha = Some(f64::from(alpha))
                }
            }
        }
        for (module, p) in pairs {
            let (Some(down), Some(up)) = (p.down, p.up) else {
                return Err(bad());
            };
            let key = base_key(base, &kohya_index, &module).ok_or_else(misfit)?;
            let w = base.get(&key).ok_or_else(misfit)?.clone();
            let rank = down.dims().first().copied().ok_or_else(bad)?;
            if rank == 0 || rank > MAX_RANK || up.dims().get(1).copied() != Some(rank) {
                return Err(bad());
            }
            let scale = a.weight * p.alpha.unwrap_or(rank as f64) / rank as f64;
            let out = w.dims()[0];
            // delta = up(out, r) @ down(r, rest), reshaped to the base layer.
            let up2 = up.reshape((up.dims()[0], rank)).map_err(|_| bad())?;
            let rest: usize = down.dims()[1..].iter().product();
            let down2 = down.reshape((rank, rest)).map_err(|_| bad())?;
            if up2.dims()[0] != out || rest * out != w.elem_count() {
                return Err(misfit());
            }
            let delta = up2
                .matmul(&down2)
                .and_then(|d| d.reshape(w.dims()))
                .and_then(|d| d * scale)
                .map_err(|_| bad())?;
            let merged = (&w + &delta).map_err(|_| bad())?;
            // SECURITY: a hostile file could carry inf/NaN; refuse rather than run a broken model (CWE-20).
            let finite = merged
                .flatten_all()
                .and_then(|t| t.abs())
                .and_then(|t| t.max(0))
                .and_then(|t| t.to_scalar::<f32>())
                .map(|m| m.is_finite())
                .unwrap_or(false);
            if !finite {
                return Err(bad());
            }
            base.insert(key, merged);
            changed += 1;
        }
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(v: Vec<f32>, s: &[usize]) -> Tensor {
        Tensor::from_vec(v, s, &Device::Cpu).unwrap()
    }

    fn adapter(name: &str, w: f64) -> Adapter {
        Adapter {
            name: name.into(),
            path: PathBuf::new(),
            weight: w,
        }
    }

    #[test]
    fn names_are_allow_listed() {
        assert!(valid_name("style-01.v2"));
        for bad in [
            "",
            "../x",
            "A",
            ".hidden",
            "a/b",
            "a\\b",
            "x..y",
            &"a".repeat(65),
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn kohya_and_peft_merge_the_same_delta() {
        let mut base = HashMap::new();
        base.insert(
            "down_blocks.0.attn.to_q.weight".to_string(),
            t(vec![0.0; 6], &[2, 3]),
        );
        let down = t(vec![1.0, 2.0, 3.0], &[1, 3]);
        let up = t(vec![1.0, -1.0], &[2, 1]);
        let mut k = HashMap::new();
        k.insert(
            "lora_unet_down_blocks_0_attn_to_q.lora_down.weight".to_string(),
            down.clone(),
        );
        k.insert(
            "lora_unet_down_blocks_0_attn_to_q.lora_up.weight".to_string(),
            up.clone(),
        );
        k.insert(
            "lora_unet_down_blocks_0_attn_to_q.alpha".to_string(),
            t(vec![0.5], &[]),
        );
        let mut b1 = base.clone();
        assert_eq!(
            merge_into(&mut b1, &[(adapter("k", 1.0), k)], true).unwrap(),
            1
        );
        let got = b1["down_blocks.0.attn.to_q.weight"]
            .flatten_all()
            .unwrap()
            .to_vec1::<f32>()
            .unwrap();
        assert_eq!(got, vec![0.5, 1.0, 1.5, -0.5, -1.0, -1.5]);
        let mut p = HashMap::new();
        p.insert(
            "unet.down_blocks.0.attn.to_q.lora_A.weight".to_string(),
            down,
        );
        p.insert("unet.down_blocks.0.attn.to_q.lora_B.weight".to_string(), up);
        let mut b2 = base.clone();
        merge_into(&mut b2, &[(adapter("p", 0.5), p)], true).unwrap();
        assert_eq!(
            b2["down_blocks.0.attn.to_q.weight"]
                .flatten_all()
                .unwrap()
                .to_vec1::<f32>()
                .unwrap(),
            got
        );
        // The text-encoder pass ignores U-Net keys.
        let mut b3 = base.clone();
        assert_eq!(
            merge_into(&mut b3, &[(adapter("p", 1.0), HashMap::new())], false).unwrap(),
            0
        );
    }

    #[test]
    fn a_misfit_or_hostile_adapter_is_refused() {
        let mut base = HashMap::new();
        base.insert("a.weight".to_string(), t(vec![0.0; 6], &[2, 3]));
        let mut wrong = HashMap::new();
        wrong.insert(
            "unet.zzz.lora_A.weight".to_string(),
            t(vec![1.0; 3], &[1, 3]),
        );
        wrong.insert(
            "unet.zzz.lora_B.weight".to_string(),
            t(vec![1.0; 2], &[2, 1]),
        );
        assert!(
            merge_into(&mut base.clone(), &[(adapter("w", 1.0), wrong)], true)
                .unwrap_err()
                .starts_with("part-does-not-fit-base")
        );
        let mut shape = HashMap::new();
        shape.insert("unet.a.lora_A.weight".to_string(), t(vec![1.0; 4], &[1, 4]));
        shape.insert("unet.a.lora_B.weight".to_string(), t(vec![1.0; 2], &[2, 1]));
        assert!(
            merge_into(&mut base.clone(), &[(adapter("s", 1.0), shape)], true)
                .unwrap_err()
                .starts_with("part-does-not-fit-base")
        );
        // LTX-E15: an adapter that is only partly understood is refused as a whole, and says what it holds.
        let good = || {
            HashMap::from([
                ("unet.a.lora_A.weight".to_string(), t(vec![1.0; 3], &[1, 3])),
                ("unet.a.lora_B.weight".to_string(), t(vec![1.0; 2], &[2, 1])),
            ])
        };
        assert_eq!(unsupported_layers(&good()), None);
        for (key, kind) in [
            ("unet.a.dora_scale", "dora"),
            ("lora_unet_a.hada_w1_a", "loha"),
            ("lora_unet_a.lokr_w1", "lokr"),
            ("lora_unet_a.lora_mid.weight", "tucker"),
            ("lora_te2_text_model.lora_up.weight", "sdxl-text"),
            ("transformer.blocks.0.attn.lora_A.weight", "transformer"),
            ("something/../else", "other"),
        ] {
            let mut part = good();
            part.insert(key.to_string(), t(vec![1.0], &[1]));
            for unet in [true, false] {
                let e = merge_into(
                    &mut base.clone(),
                    &[(adapter("p", 1.0), part.clone())],
                    unet,
                );
                assert_eq!(
                    e.unwrap_err(),
                    format!("adapter-layers-unsupported:p:1-of-3:{kind}")
                );
            }
        }
        let mut empty_alpha = good();
        empty_alpha.insert("unet.a.alpha".to_string(), t(vec![], &[0]));
        assert_eq!(
            merge_into(&mut base.clone(), &[(adapter("e", 1.0), empty_alpha)], true).unwrap_err(),
            "adapter-invalid:e"
        );
        let mut half = HashMap::new();
        half.insert("unet.a.lora_A.weight".to_string(), t(vec![1.0; 3], &[1, 3]));
        assert!(
            merge_into(&mut base.clone(), &[(adapter("h", 1.0), half)], true)
                .unwrap_err()
                .starts_with("adapter-invalid")
        );
        let mut inf = HashMap::new();
        inf.insert(
            "unet.a.lora_A.weight".to_string(),
            t(vec![f32::INFINITY; 3], &[1, 3]),
        );
        inf.insert("unet.a.lora_B.weight".to_string(), t(vec![1.0; 2], &[2, 1]));
        assert!(merge_into(&mut base, &[(adapter("i", 1.0), inf)], true)
            .unwrap_err()
            .starts_with("adapter-invalid"));
    }

    #[test]
    fn resolve_refuses_traversal_symlinks_and_bad_weights() {
        let d = std::env::temp_dir().join(format!("nexus_lora_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join(ADAPTER_DIR)).unwrap();
        std::fs::write(d.join(ADAPTER_DIR).join("ok.safetensors"), b"x").unwrap();
        assert!(resolve(&d, "ok", 1.0).is_ok());
        assert!(resolve(&d, "../ok", 1.0).is_err());
        assert!(resolve(&d, "ok", f64::NAN).is_err());
        assert!(resolve(&d, "ok", 2.5).is_err());
        assert!(resolve(&d, "missing", 1.0)
            .unwrap_err()
            .starts_with("adapter-not-installed"));
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                "/etc/hostname",
                d.join(ADAPTER_DIR).join("link.safetensors"),
            )
            .unwrap();
            assert!(resolve(&d, "link", 1.0)
                .unwrap_err()
                .starts_with("adapter-not-a-regular-file"));
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
