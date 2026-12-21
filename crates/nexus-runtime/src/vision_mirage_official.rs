// =============================================================================
// File: crates/nexus-runtime/src/vision_mirage_official.rs
// Purpose: Opt-in adapter that runs the OFFICIAL Mirage model through Cactus Compute's own Python package and engine
//          (`pip install cactus-compute`, Apache-2.0), side by side with NEXUS's native implementation
//          (`vision_mirage.rs`). NEXUS never copies, bundles or relicenses Cactus's engine, package or weights: the
//          package is installed by the operator, downloads its own pinned engine and weights on first use, and is
//          called at arm's length through a child process. Results are tagged `engine: "cactus-official"` and carry
//          the upstream licence and attribution.
//
// Inputs:  an image path on local disk and an options object (both from the operator / API caller - untrusted).
// Outputs: the official JSON record wrapped as `{engine, licence, attribution, result}`.
// Trust boundaries: (1) caller options -> allow-listed keys only; (2) the child process output -> size-capped and
//          parsed as JSON only; (3) the Python interpreter chosen by the operator (`NEXUS_MIRAGE_PYTHON`).
// Security controls:
//   - CWE-78: no shell. The interpreter is started with a fixed argv (`-I -c <fixed script>`); the image path and
//     options travel as one JSON document on stdin, never on the command line or in the script text.
//   - CWE-20: options are allow-listed by key and type (sections, fields, conf, text_conf, max_objects,
//     max_text_lines, max_tokens, mask_format, language, form) with ranges; anything else is refused.
//   - CWE-22 / CWE-59: the image must be an existing regular file (no symlink); the path is canonicalised.
//   - CWE-400: stdout capped at `MAX_OUTPUT_BYTES`, stderr read into a capped buffer (`MAX_STDERR_BYTES`) and only
//     matched against fixed markers; wall-clock timeout kills the child.
//   - CWE-209: errors are fixed codes (with fixed hints, `error_hint`); the child's stderr is never echoed.
//   - Privacy (NIST PT-2, CWE-359): cactus-compute's default usage telemetry is turned off in every child
//     (`CACTUS_TELEMETRY=0`, `DO_NOT_TRACK=1`, `CACTUS_TELEMETRY_URL` removed), and since 2026-12-21 it runs offline
//     (`HF_HUB_OFFLINE=1`) unless the operator sets `NEXUS_MIRAGE_ALLOW_DOWNLOAD=1` for the one-time fetch; see
//     `privacy_env`.
//   - Python `-I` (isolated mode): ignores PYTHON* environment variables and the user site directory, and does not
//     put the current directory on sys.path, so a planted module next to the image cannot be imported.
// Dependencies: std::process, serde_json. Third-party at run time (operator-installed, not shipped):
//          cactus-compute (Apache-2.0) and the engine/weights it fetches from huggingface.co/Cactus-Compute.
// =============================================================================

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Largest JSON record accepted from the child process.
pub const MAX_OUTPUT_BYTES: usize = 16 << 20;
/// Bytes of the child's stderr kept for classifying a failure (never shown to callers).
pub const MAX_STDERR_BYTES: usize = 64 << 10;
/// Default wall-clock limit for one call (first use also downloads the engine and the 21.6 MB weights).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);

/// Upstream licence shown with every official result.
pub const UPSTREAM_LICENCE: &str = "Apache-2.0";
/// Upstream attribution shown with every official result.
pub const UPSTREAM_ATTRIBUTION: &str =
    "Mirage model, weights and Cactus engine (c) Cactus Compute, Apache-2.0 - https://huggingface.co/Cactus-Compute/mirage";

/// The fixed Python program. It reads {"image": str, "options": {...}, "language": str|null} from stdin and prints the
/// official record as JSON. Nothing from the request is ever interpolated into this text.
const SCRIPT: &str = r#"
import json, sys
req = json.loads(sys.stdin.read())
import cactus
opts = dict(req.get("options") or {})
lang = req.get("language")
if lang is not None:
    r = cactus.Mirage().describe(req["image"], language=lang, **opts)
else:
    r = cactus.Mirage().describe(req["image"], **opts)
sys.stdout.write(json.dumps(r, ensure_ascii=False))
"#;

/// The interpreter: `NEXUS_MIRAGE_PYTHON` when set (an absolute path to an existing file), else `python3`
/// (`python` on Windows) from PATH.
pub fn python_path() -> PathBuf {
    if let Some(p) = std::env::var_os("NEXUS_MIRAGE_PYTHON") {
        let p = PathBuf::from(p);
        if p.is_absolute() && p.is_file() {
            return p;
        }
    }
    PathBuf::from(if cfg!(windows) { "python" } else { "python3" })
}

/// Applies the privacy settings to every child that imports the `cactus` package.
///
/// # Security
/// cactus-compute sends anonymous usage telemetry to a third-party server by default (its `_telemetry.py`; found on
/// the owner's PC pass 2026-12-12). NEXUS turns it off: `CACTUS_TELEMETRY=0` and `DO_NOT_TRACK=1` (both honoured
/// upstream), and `CACTUS_TELEMETRY_URL` is removed so an inherited value cannot redirect anything
/// (NIST SP 800-53 SC-7 / PT-2, CWE-359). Python's `-I` does not cover these, since it only ignores `PYTHON*` variables.
///
/// Offline by default (owner's PC pass 2026-12-21): online, the package re-downloads a small `config.json` from
/// Hugging Face on every start, which is a per-use network contact. `HF_HUB_OFFLINE=1` stops that; the engine and
/// weights it fetched once stay in the local cache. `NEXUS_MIRAGE_ALLOW_DOWNLOAD=1` (exactly `1`) lifts it for the
/// first fetch or an upgrade (NIST SC-7, deny network by default).
fn privacy_env(cmd: &mut Command) -> &mut Command {
    cmd.env("CACTUS_TELEMETRY", "0")
        .env("DO_NOT_TRACK", "1")
        .env_remove("CACTUS_TELEMETRY_URL");
    if !download_allowed() {
        cmd.env("HF_HUB_OFFLINE", "1");
    }
    cmd
}

/// `NEXUS_MIRAGE_ALLOW_DOWNLOAD=1` lets the official package reach Hugging Face (first fetch / upgrade only).
pub fn download_allowed() -> bool {
    std::env::var("NEXUS_MIRAGE_ALLOW_DOWNLOAD").is_ok_and(|v| v == "1")
}

/// Turns a failed child's stderr into a fixed error code. Only fixed markers are matched; no stderr text is returned
/// (CWE-209).
fn classify_failure(stderr: &[u8]) -> &'static str {
    let t = String::from_utf8_lossy(stderr);
    if t.contains("No module named 'cactus'") {
        "mirage-official-package-missing"
    } else if [
        "LocalEntryNotFoundError",
        "HF_HUB_OFFLINE",
        "outgoing traffic has been disabled",
        "offline mode is enabled",
        "Cannot find the requested files in the local cache",
    ]
    .iter()
    .any(|m| t.contains(m))
    {
        "mirage-official-files-missing"
    } else if t.contains("MemoryError") {
        "mirage-official-out-of-memory"
    } else {
        "mirage-official-failed"
    }
}

/// A fixed, human-readable hint for an error code from [`describe_official`] (none for unknown codes).
pub fn error_hint(code: &str) -> Option<&'static str> {
    Some(match code {
        "mirage-official-python-missing" => "Python was not found; set NEXUS_MIRAGE_PYTHON to the venv's python.",
        "mirage-official-package-missing" => {
            "cactus-compute is not installed in that Python; run `pip install cactus-compute==4.3.1` in the venv."
        }
        "mirage-official-files-missing" => {
            "The official engine or weights are not in the local cache and downloads are off; run once with NEXUS_MIRAGE_ALLOW_DOWNLOAD=1."
        }
        "mirage-official-out-of-memory" => "The official engine ran out of memory.",
        "mirage-official-timeout" => "The official engine did not finish in time; raise --timeout.",
        "mirage-official-failed" => "The official engine failed; run the venv's python by hand to see its error.",
        _ => return None,
    })
}

/// True when the interpreter can import the `cactus` package (does not download anything).
pub fn is_available() -> bool {
    privacy_env(&mut Command::new(python_path()))
        .args([
            "-I",
            "-c",
            "import importlib.util,sys; sys.exit(0 if importlib.util.find_spec('cactus') else 3)",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Checks the caller's options against the allow-list (CWE-20). Returns the cleaned object and the language.
pub fn clean_options(
    o: &serde_json::Value,
) -> Result<(serde_json::Map<String, serde_json::Value>, Option<String>), String> {
    let mut out = serde_json::Map::new();
    let mut lang = None;
    let Some(obj) = o.as_object() else {
        return if o.is_null() {
            Ok((out, None))
        } else {
            Err("mirage-options-invalid".into())
        };
    };
    let words = |v: &serde_json::Value, allowed: &[&str]| -> bool {
        v.as_array().is_some_and(|a| {
            a.len() <= 16
                && a.iter()
                    .all(|x| x.as_str().is_some_and(|s| allowed.contains(&s)))
        })
    };
    for (k, v) in obj {
        let ok = match k.as_str() {
            "sections" => words(
                v,
                &[
                    "scene",
                    "objects",
                    "text",
                    "relations",
                    "reasoning",
                    "form",
                    "description",
                ],
            ),
            "fields" => words(
                v,
                &[
                    "bbox",
                    "score",
                    "mask",
                    "position",
                    "description",
                    "count",
                    "points",
                    "id",
                    "name",
                ],
            ),
            "conf" | "text_conf" => v.as_f64().is_some_and(|x| (0.0..=1.0).contains(&x)),
            "max_objects" => v.as_u64().is_some_and(|x| x <= 64),
            "max_text_lines" => v.as_u64().is_some_and(|x| x <= 32),
            "max_tokens" => v.as_u64().is_some_and(|x| x <= 1536),
            "mask_format" => v
                .as_str()
                .is_some_and(|s| ["polygons", "bitmap", "outline"].contains(&s)),
            "form" => {
                v.is_object()
                    && serde_json::to_vec(v)
                        .map(|b| b.len() <= 16 * 1024)
                        .unwrap_or(false)
            }
            "language" => {
                if let Some(s) = v
                    .as_str()
                    .filter(|s| ["en", "de", "fr", "es", "it", "nl", "pl"].contains(s))
                {
                    lang = Some(s.to_string());
                    continue;
                }
                false
            }
            _ => false,
        };
        if !ok {
            return Err(format!("mirage-option-refused:{k}")
                .chars()
                .filter(|c| c.is_ascii_graphic())
                .take(64)
                .collect());
        }
        out.insert(k.clone(), v.clone());
    }
    Ok((out, lang))
}

/// Runs the official engine on `image` with `options`. Blocking; call from a worker thread.
pub fn describe_official(
    image: &Path,
    options: &serde_json::Value,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    // SECURITY (CWE-22/59): an existing regular file, no symlink, canonical path handed to the child.
    let meta = std::fs::symlink_metadata(image).map_err(|_| "mirage-image-missing".to_string())?;
    if !meta.is_file() {
        return Err("mirage-image-refused".into());
    }
    let canon = std::fs::canonicalize(image).map_err(|_| "mirage-image-missing".to_string())?;
    let (opts, lang) = clean_options(options)?;
    let req =
        serde_json::json!({ "image": canon.to_string_lossy(), "options": opts, "language": lang });
    let mut child = privacy_env(&mut Command::new(python_path()))
        .args(["-I", "-c", SCRIPT])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "mirage-official-python-missing".to_string())?;
    {
        let mut stdin = child.stdin.take().ok_or("mirage-official-io")?;
        stdin
            .write_all(req.to_string().as_bytes())
            .map_err(|_| "mirage-official-io".to_string())?;
    }
    let mut stdout = child.stdout.take().ok_or("mirage-official-io")?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stdout)
            .take(MAX_OUTPUT_BYTES as u64 + 1)
            .read_to_end(&mut buf);
        buf
    });
    // SECURITY (CWE-400): stderr is drained on its own thread (so the child never blocks on a full pipe) and only the
    // first MAX_STDERR_BYTES are kept, for `classify_failure`; the rest is read and dropped.
    let mut stderr = child.stderr.take().ok_or("mirage-official-io")?;
    let err_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = (&mut stderr)
            .take(MAX_STDERR_BYTES as u64)
            .read_to_end(&mut buf);
        let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("mirage-official-timeout".into());
            }
        }
    };
    let out = reader
        .join()
        .map_err(|_| "mirage-official-io".to_string())?;
    let err = err_reader.join().unwrap_or_default();
    if !status.success() {
        return Err(classify_failure(&err).into());
    }
    if out.len() > MAX_OUTPUT_BYTES {
        return Err("mirage-official-output-too-large".into());
    }
    let result: serde_json::Value =
        serde_json::from_slice(&out).map_err(|_| "mirage-official-output-invalid".to_string())?;
    if !result.is_object() {
        return Err("mirage-official-output-invalid".into());
    }
    Ok(serde_json::json!({
        "engine": "cactus-official",
        "licence": UPSTREAM_LICENCE,
        "attribution": UPSTREAM_ATTRIBUTION,
        "result": result,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_allow_list() {
        let ok = serde_json::json!({"sections": ["objects", "text"], "conf": 0.4, "language": "de", "max_objects": 10});
        let (o, l) = clean_options(&ok).unwrap();
        assert_eq!(l.as_deref(), Some("de"));
        assert!(o.get("language").is_none() && o.get("conf").is_some());
        for badv in [
            serde_json::json!({"weights": "/etc/passwd"}),
            serde_json::json!({"conf": 7}),
            serde_json::json!({"sections": ["__import__('os')"]}),
            serde_json::json!({"language": "xx"}),
            serde_json::json!({"max_tokens": 1_000_000}),
            serde_json::json!("not an object"),
        ] {
            assert!(clean_options(&badv).is_err(), "{badv}");
        }
        assert!(clean_options(&serde_json::Value::Null)
            .unwrap()
            .0
            .is_empty());
    }

    #[test]
    fn script_has_no_request_interpolation() {
        // The request only ever reaches the child on stdin; the script is a constant.
        assert!(SCRIPT.contains("sys.stdin.read()"));
        assert!(!SCRIPT.contains("eval(") && !SCRIPT.contains("exec("));
    }

    #[test]
    fn refuses_missing_image() {
        let e = describe_official(
            Path::new("/nonexistent/x.png"),
            &serde_json::Value::Null,
            Duration::from_secs(1),
        );
        assert_eq!(e.err().as_deref(), Some("mirage-image-missing"));
    }
    #[test]
    fn children_get_telemetry_off() {
        let mut c = Command::new("true");
        std::env::set_var("CACTUS_TELEMETRY_URL", "https://example.invalid");
        privacy_env(&mut c);
        let envs: Vec<(String, Option<String>)> = c
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into(),
                    v.map(|v| v.to_string_lossy().into()),
                )
            })
            .collect();
        assert!(envs.contains(&("CACTUS_TELEMETRY".into(), Some("0".into()))));
        assert!(envs.contains(&("DO_NOT_TRACK".into(), Some("1".into()))));
        assert!(envs.contains(&("CACTUS_TELEMETRY_URL".into(), None)));
        if !download_allowed() {
            assert!(envs.contains(&("HF_HUB_OFFLINE".into(), Some("1".into()))));
        }
        std::env::remove_var("CACTUS_TELEMETRY_URL");
    }

    #[test]
    fn failures_map_to_fixed_codes_with_hints() {
        let cases = [
            (
                &b"ModuleNotFoundError: No module named 'cactus'"[..],
                "mirage-official-package-missing",
            ),
            (
                b"huggingface_hub.errors.LocalEntryNotFoundError: ...",
                "mirage-official-files-missing",
            ),
            (b"MemoryError", "mirage-official-out-of-memory"),
            (
                b"Traceback: secret path C:\\Users\\x",
                "mirage-official-failed",
            ),
        ];
        for (err, code) in cases {
            assert_eq!(classify_failure(err), code);
            let hint = error_hint(code).unwrap();
            // SECURITY: hints are fixed text; nothing from stderr leaks through (CWE-209).
            assert!(!hint.contains("Users"));
        }
        assert!(error_hint("anything-else").is_none());
    }
}
