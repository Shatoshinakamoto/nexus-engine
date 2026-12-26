// =============================================================================
// File: crates/nexus-runtime/src/speech_tts_worker.rs
// Purpose: A real text-to-speech backend: the Piper voice engine run as an
//          isolated one-shot worker process. It turns `/v1/audio/speech` from an
//          honest refusal into real synthesis (real-run finding W5-F12).
// Inputs:  The text to speak (untrusted, already through the content gate), a
//          speed factor, a Piper executable the person installed and named in
//          `NEXUS_PIPER_BIN`, and a voice folder `<models>/piper-*/` holding an
//          `.onnx` voice and its `.onnx.json`.
// Outputs: WAV bytes (mono PCM16) that the caller marks and stores.
// Trust boundary: the worker is a separate, user-installed, copyleft program
//          (`piper-tts` is GPL-3.0-or-later). It is only ever started as a
//          child process and exchanges plain text and a WAV file, so no
//          copyleft code is linked into the runtime (`UNX-LEG-02`, `UNX-D6`).
// Security controls:
//   - `UNX-SR-24` / `UNX-SEC-19`: the child starts with a cleared environment
//     (no secrets inherited, `HOME` in a private folder, telemetry off, Hub
//     offline), no shell (an argument vector), the isolation profile
//     `IsolationTarget::GpuHelper` (no network syscalls, no-new-privs,
//     die-with-parent, CPU and descriptor limits) and fails closed when the
//     profile cannot be enforced on this platform (CWE-250, CWE-636). Only
//     Linux on x86_64 can enforce it, so elsewhere the worker never starts and
//     the callers use the built-in voice ([`unused_here`] says so).
//   - CWE-770 / CWE-400: at most 8 GiB of address space ([`PIPER_RLIMITS`]); the
//     profile itself has no memory limit, because GPU mappings need none.
//   - CWE-78: the text reaches the worker on stdin, never on a command line;
//     paths come from the folder scan, never from the request.
//   - CWE-400: a wall-clock timeout kills the worker; stdin text is capped; the
//     output file is capped (`MAX_WAV_BYTES`) and must be a WAV.
//   - CWE-377 / CWE-22: the scratch folder is created fresh under the models
//     folder with an unguessable name and removed afterwards.
//   - CWE-426: the executable must be an absolute path to a regular file.
// Dependencies: `std` only (plus the crate's `isolation` module).
// =============================================================================

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Longest text one request may speak (characters), the OpenAI limit.
pub const MAX_TEXT_CHARS: usize = 4096;
/// Largest WAV the worker may produce (bytes).
pub const MAX_WAV_BYTES: u64 = 64 * 1024 * 1024;
/// Wall-clock limit for one synthesis.
pub const TIMEOUT: Duration = Duration::from_secs(120);
/// Limit of the Piper worker on top of the isolation profile: 8 GiB of address space (`resource, cur, max`; 9 is
/// RLIMIT_AS on Linux). Piper computes on the processor and its voices are files of about 60 to 120 MB, so this is
/// far above what it needs; it only stops a broken or hostile worker from taking the memory of the computer. It
/// counts reserved address space, not used memory, which is why it is not lower.
pub const PIPER_RLIMITS: &[(i32, u64, u64)] = &[(9, 8 << 30, 8 << 30)];
/// Note for an answer that was made without the external voice although one is installed. A fixed text without a
/// path (CWE-200), in ASCII because it is also sent as a response header.
pub const EXTERNAL_VOICE_NOT_USED: &str =
    "the external voice (NEXUS_PIPER_BIN) was not started: this system cannot isolate it; that needs Linux on x86_64";

/// An installed Piper worker and voice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PiperVoice {
    /// The executable (absolute path).
    pub bin: PathBuf,
    pub onnx: PathBuf,
    pub config: PathBuf,
    /// The voice name, the `.onnx` file stem, for example `en_US-ljspeech-medium`.
    pub name: String,
}

/// Finds an installed voice below the models folder: a folder whose name starts
/// with `piper`, holding `<name>.onnx` and `<name>.onnx.json`, searched to depth 5.
pub fn find_voice_files(models_dir: &Path) -> Option<(PathBuf, PathBuf, String)> {
    fn walk(dir: &Path, depth: usize, out: &mut Option<(PathBuf, PathBuf, String)>) {
        if depth == 0 || out.is_some() {
            return;
        }
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for e in &entries {
            let p = e.path();
            // Symlinks are not followed (CWE-59).
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                walk(&p, depth - 1, out);
            } else if ft.is_file() && p.extension().map(|x| x == "onnx").unwrap_or(false) {
                let json = PathBuf::from(format!("{}.json", p.display()));
                if json.is_file() {
                    let name = p
                        .file_stem()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_default();
                    if !name.is_empty()
                        && name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                    {
                        *out = Some((p, json, name));
                        return;
                    }
                }
            }
        }
    }
    let mut roots: Vec<PathBuf> = std::fs::read_dir(models_dir)
        .ok()?
        .flatten()
        .filter(|e| {
            e.file_type().map(|t| t.is_dir()).unwrap_or(false)
                && e.file_name().to_string_lossy().starts_with("piper")
        })
        .map(|e| e.path())
        .collect();
    roots.sort();
    let mut found = None;
    for r in roots {
        walk(&r, 5, &mut found);
        if found.is_some() {
            break;
        }
    }
    found
}

/// The executable from `NEXUS_PIPER_BIN`: an absolute path to a regular file.
pub fn configured_bin() -> Option<PathBuf> {
    let raw = std::env::var_os("NEXUS_PIPER_BIN")?;
    let p = PathBuf::from(raw);
    (p.is_absolute() && p.is_file()).then_some(p)
}

/// The installed worker and voice, or `None` when either is missing.
pub fn discover(models_dir: &Path) -> Option<PiperVoice> {
    let bin = configured_bin()?;
    let (onnx, config, name) = find_voice_files(models_dir)?;
    Some(PiperVoice {
        bin,
        onnx,
        config,
        name,
    })
}

/// True when this computer can start the speech workers in their sandbox (Linux on x86_64).
///
/// SECURITY: the same check stops the spawn in [`synthesize`]; asking it first lets a route answer with the
/// built-in voice instead of an error. It never leads to a worker without a sandbox (CWE-636, NIST SC-39).
pub fn isolation_available() -> bool {
    crate::isolation::require_spawn_hardening(Some(crate::isolation::IsolationTarget::GpuHelper))
        .is_ok()
}

/// [`EXTERNAL_VOICE_NOT_USED`] when a worker and a voice are installed and this computer cannot isolate the worker.
pub fn unused_here(models_dir: &Path) -> Option<&'static str> {
    if isolation_available() {
        return None;
    }
    discover(models_dir).map(|_| EXTERNAL_VOICE_NOT_USED)
}

/// The arguments for one synthesis (no text in them).
pub fn build_args(v: &PiperVoice, out: &Path, speed: f64) -> Vec<String> {
    // Piper's `length_scale` is the inverse of speed (larger is slower).
    let length_scale = (1.0 / speed.clamp(0.25, 4.0)).clamp(0.25, 4.0);
    vec![
        "-m".into(),
        v.onnx.display().to_string(),
        "-c".into(),
        v.config.display().to_string(),
        "-f".into(),
        out.display().to_string(),
        "--length-scale".into(),
        format!("{length_scale:.3}"),
    ]
}

/// The cleared environment the worker starts with.
pub fn worker_env(home: &Path) -> Vec<(String, String)> {
    vec![
        ("PATH".into(), "/usr/local/bin:/usr/bin:/bin".into()),
        ("HOME".into(), home.display().to_string()),
        ("LANG".into(), "C.UTF-8".into()),
        ("DO_NOT_TRACK".into(), "1".into()),
        ("HF_HUB_OFFLINE".into(), "1".into()),
        ("TRANSFORMERS_OFFLINE".into(), "1".into()),
        // glibc reserves up to 64 MiB of address space per malloc arena and makes up to 8 arenas per core, which a
        // computer with many cores would pay from the address-space limit without using it.
        ("MALLOC_ARENA_MAX".into(), "4".into()),
        ("HUB_TOKEN".into(), String::new()),
        ("HF_TOKEN".into(), String::new()),
    ]
}

/// Checks that bytes are a PCM WAV a person can play (RIFF/WAVE, `fmt `, `data`).
pub fn looks_like_wav(b: &[u8]) -> bool {
    b.len() > 44
        && &b[0..4] == b"RIFF"
        && &b[8..12] == b"WAVE"
        && b.windows(4).any(|w| w == b"fmt ")
        && b.windows(4).any(|w| w == b"data")
}

/// Synthesises `text` with the worker. Blocking; call from a blocking thread.
///
/// SECURITY: see the module header; every failure is a fixed string.
pub fn synthesize(
    v: &PiperVoice,
    models_dir: &Path,
    text: &str,
    speed: f64,
) -> Result<Vec<u8>, String> {
    if text.trim().is_empty() || text.chars().count() > MAX_TEXT_CHARS {
        return Err("text-length-invalid".into());
    }
    crate::isolation::require_spawn_hardening(Some(crate::isolation::IsolationTarget::GpuHelper))
        .map_err(|_| "isolation-unavailable".to_string())?;
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd).map_err(|_| "random-source-unavailable".to_string())?;
    let scratch = models_dir
        .join("production-jobs")
        .join(format!("tts-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&scratch).map_err(|_| "scratch-unavailable".to_string())?;
    let result = run_worker(v, &scratch, text, speed);
    let _ = std::fs::remove_dir_all(&scratch);
    result
}

fn run_worker(v: &PiperVoice, scratch: &Path, text: &str, speed: f64) -> Result<Vec<u8>, String> {
    let out = scratch.join("out.wav");
    let mut cmd = Command::new(&v.bin);
    cmd.args(build_args(v, &out, speed))
        .env_clear()
        .envs(worker_env(scratch))
        .current_dir(scratch)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SECURITY: the plan (seccomp program) is built before the fork; the child only makes syscalls.
        // The profile has no memory limit of its own, so the worker gets one here (CWE-770).
        let plan = crate::isolation::pre_exec_plan(crate::isolation::IsolationTarget::GpuHelper)
            .with_extra_rlimits(PIPER_RLIMITS);
        // SAFETY: the closure only calls async-signal-safe syscalls on data it owns; a failure fails the spawn.
        unsafe {
            cmd.pre_exec(move || crate::isolation::pre_exec_hardening(&plan));
        }
    }
    let mut child = cmd.spawn().map_err(|_| "worker-start-failed".to_string())?;
    if let Some(mut stdin) = child.stdin.take() {
        // One line of text; a write failure means the worker already exited, which the status check reports.
        let _ = stdin.write_all(text.replace(['\r', '\n'], " ").as_bytes());
        let _ = stdin.write_all(b"\n");
    }
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() > TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("worker-timeout".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(25)),
            Err(_) => return Err("worker-wait-failed".into()),
        }
    };
    if !status.success() {
        return Err("worker-failed".into());
    }
    let meta =
        std::fs::symlink_metadata(&out).map_err(|_| "worker-produced-no-audio".to_string())?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_WAV_BYTES {
        return Err("worker-output-invalid".into());
    }
    let bytes = std::fs::read(&out).map_err(|_| "worker-output-unreadable".to_string())?;
    if !looks_like_wav(&bytes) {
        return Err("worker-output-not-wav".into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus_tts_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_voice_is_found_only_with_both_files_and_a_safe_name() {
        let d = dir("find");
        let v = d.join("piper-x/en/medium");
        std::fs::create_dir_all(&v).unwrap();
        std::fs::write(v.join("en_US-test-medium.onnx"), b"x").unwrap();
        assert!(
            find_voice_files(&d).is_none(),
            "the .json sidecar is missing"
        );
        std::fs::write(v.join("en_US-test-medium.onnx.json"), b"{}").unwrap();
        let (onnx, json, name) = find_voice_files(&d).unwrap();
        assert_eq!(name, "en_US-test-medium");
        assert!(
            onnx.ends_with("en_US-test-medium.onnx")
                && json.ends_with("en_US-test-medium.onnx.json")
        );
        // A folder that does not start with `piper` is ignored.
        let o = dir("find_other");
        std::fs::create_dir_all(o.join("other")).unwrap();
        std::fs::write(o.join("other/a.onnx"), b"x").unwrap();
        std::fs::write(o.join("other/a.onnx.json"), b"{}").unwrap();
        assert!(find_voice_files(&o).is_none());
        let _ = std::fs::remove_dir_all(&d);
        let _ = std::fs::remove_dir_all(&o);
    }

    #[test]
    fn the_text_never_appears_in_the_arguments_and_speed_maps_to_length_scale() {
        let v = PiperVoice {
            bin: "/x/piper".into(),
            onnx: "/m/v.onnx".into(),
            config: "/m/v.onnx.json".into(),
            name: "v".into(),
        };
        let a = build_args(&v, Path::new("/s/out.wav"), 2.0);
        assert!(a
            .windows(2)
            .any(|w| w[0] == "--length-scale" && w[1] == "0.500"));
        assert!(a.iter().all(|s| !s.contains("secret text")));
        let slow = build_args(&v, Path::new("/s/out.wav"), 0.25);
        assert!(slow.contains(&"4.000".to_string()));
    }

    #[test]
    fn the_worker_environment_is_cleared_and_offline() {
        let env = worker_env(Path::new("/scratch"));
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(get("HOME"), Some("/scratch"));
        assert_eq!(get("DO_NOT_TRACK"), Some("1"));
        assert_eq!(get("HF_HUB_OFFLINE"), Some("1"));
        assert_eq!(get("HF_TOKEN"), Some(""));
        assert_eq!(get("MALLOC_ARENA_MAX"), Some("4"));
        assert!(env
            .iter()
            .all(|(k, _)| !k.contains("KEY") && !k.contains("SECRET")));
    }

    #[test]
    fn hostile_input_and_a_missing_worker_fail_with_fixed_strings() {
        let d = dir("host");
        let v = PiperVoice {
            bin: "/nonexistent/piper".into(),
            onnx: "/m/v.onnx".into(),
            config: "/m/v.onnx.json".into(),
            name: "v".into(),
        };
        assert_eq!(
            synthesize(&v, &d, "  ", 1.0).unwrap_err(),
            "text-length-invalid"
        );
        assert_eq!(
            synthesize(&v, &d, &"a".repeat(MAX_TEXT_CHARS + 1), 1.0).unwrap_err(),
            "text-length-invalid"
        );
        // SECURITY: where the isolation profile cannot be applied (Windows: no seccomp, no
        // no-new-privs) the worker is refused before any spawn, so the answer is `isolation-unavailable`.
        // The Piper worker is therefore unavailable on Windows by design (fail closed).
        let expected = if cfg!(windows) {
            "isolation-unavailable"
        } else {
            "worker-start-failed"
        };
        assert_eq!(synthesize(&v, &d, "hello", 1.0).unwrap_err(), expected);
        // The scratch folder is gone afterwards.
        assert_eq!(
            std::fs::read_dir(d.join("production-jobs"))
                .map(|r| r.count())
                .unwrap_or(0),
            0
        );
        assert!(!looks_like_wav(b"RIFF....WAVE"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The worker really runs under its memory limit: a shell takes the place of Piper, reads the voice file as its
    /// script (`sh -m <voice> -c ...`) and writes down the limit that it sees.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn the_worker_runs_with_a_memory_limit() {
        let d = dir("limit");
        let onnx = d.join("v.onnx");
        std::fs::write(&onnx, "ulimit -v > \"$0.limit\"\n").unwrap();
        let v = PiperVoice {
            bin: "/bin/sh".into(),
            onnx,
            config: d.join("v.onnx.json"),
            name: "v".into(),
        };
        // The script makes no audio, which is reported as such.
        assert_eq!(
            synthesize(&v, &d, "hello", 1.0).unwrap_err(),
            "worker-produced-no-audio"
        );
        let seen = std::fs::read_to_string(d.join("v.onnx.limit")).unwrap();
        // `ulimit -v` counts in KiB.
        assert_eq!(seen.trim(), (PIPER_RLIMITS[0].1 / 1024).to_string());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Without a sandbox for the worker the routes go on without it, and the note names no path and fits a header.
    #[test]
    fn an_external_voice_that_cannot_be_isolated_is_skipped_with_a_note() {
        assert_eq!(isolation_available(), crate::isolation::linux_enforced());
        let d = dir("skip");
        assert_eq!(unused_here(&d), None, "nothing is installed");
        let _ = std::fs::remove_dir_all(&d);
        assert!(EXTERNAL_VOICE_NOT_USED
            .bytes()
            .all(|b| b == b' ' || b.is_ascii_graphic()));
        assert!(!EXTERNAL_VOICE_NOT_USED.contains('/'));
    }

    #[test]
    fn a_relative_or_missing_executable_is_not_configured() {
        std::env::set_var("NEXUS_PIPER_BIN", "piper");
        assert!(configured_bin().is_none());
        std::env::set_var("NEXUS_PIPER_BIN", "/nonexistent/piper");
        assert!(configured_bin().is_none());
        std::env::remove_var("NEXUS_PIPER_BIN");
    }
}
