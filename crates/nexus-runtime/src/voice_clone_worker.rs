// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/src/voice_clone_worker.rs
// Purpose: A real voice-cloning backend: the kNN-VC voice converter (MIT,
//          github.com/bshall/knn-vc) run as an isolated one-shot worker
//          process (UNX-RUN-06 "voice cloning"). The runtime first speaks the
//          text with the installed Piper voice, then this worker re-voices that
//          speech in the reference speaker's voice, matching WavLM features of
//          the speech against WavLM features of the consented reference and
//          vocoding the matches with a HiFi-GAN.
// Inputs:  Two WAVs the runtime wrote itself (the Piper speech and the
//          re-encoded reference), a worker executable the person installed and
//          named in `NEXUS_VOICE_CLONE_BIN`, and the converted weights folder
//          `<models>/voice-clone-knnvc/` (safetensors + JSON + MANIFEST.json).
// Outputs: WAV bytes (mono PCM16, 16 kHz) that the caller marks and stores.
// Trust boundary: the worker is a separate, user-installed Python program in
//          its own virtual environment. It never decides policy; the route has
//          already applied the content gate and the voice-cloning consent.
// Security controls:
//   - `UNX-SR-24` / `UNX-SEC-19`: cleared environment, argument vector (no
//     shell), isolation profile `IsolationTarget::GpuHelper` (no network
//     syscalls, no-new-privs, die-with-parent, CPU and descriptor limits) and
//     at most 16 GiB of address space (`CLONE_RLIMITS`, CWE-770); refused
//     before any spawn where the profile cannot be enforced (CWE-250, CWE-636).
//   - CWE-78 / CWE-22: every path on the command line is one the runtime made
//     (scratch folder, models folder scan); nothing comes from the request.
//   - CWE-502: the weights folder must hold the safetensors files and a
//     manifest; the worker checks the manifest digests and reads no pickle.
//   - CWE-400: wall-clock timeout, output size cap, WAV shape check.
//   - CWE-377: a fresh scratch folder with an unguessable name, removed after.
//   - CWE-426 / CWE-59: the executable is an absolute regular file; the
//     weights files must be regular files (symlinks refused).
// Dependencies: `std`, `getrandom`, `hex` and the crate's `isolation` and
//          `speech_tts_worker` helpers.
// =============================================================================

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The weights folder name below the models folder.
pub const MODELS_FOLDER: &str = "voice-clone-knnvc";
/// The files the folder must hold (all regular files).
pub const REQUIRED_FILES: [&str; 5] = [
    "MANIFEST.json",
    "wavlm-large.safetensors",
    "wavlm-large.config.json",
    "hifigan-prematched.safetensors",
    "hifigan.config.json",
];
/// Shortest and longest accepted reference recording (seconds).
pub const MIN_REFERENCE_SECS: f64 = 3.0;
pub const MAX_REFERENCE_SECS: f64 = 60.0;
/// Largest WAV the worker may produce (bytes).
pub const MAX_WAV_BYTES: u64 = 64 * 1024 * 1024;
/// Wall-clock limit for one conversion (model load included).
pub const TIMEOUT: Duration = Duration::from_secs(300);
/// Limit of the voice clone worker on top of the isolation profile: 16 GiB of address space (`resource, cur, max`; 9
/// is RLIMIT_AS on Linux). The worker computes on the processor with about 1.3 GB of weights; PyTorch reserves much
/// more address space than it uses, so the limit is wide and only stops a broken or hostile worker from taking the
/// memory of the computer.
pub const CLONE_RLIMITS: &[(i32, u64, u64)] = &[(9, 16 << 30, 16 << 30)];

/// An installed worker and weights folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloneWorker {
    /// The executable (absolute path).
    pub bin: PathBuf,
    /// `<models>/voice-clone-knnvc/`.
    pub weights: PathBuf,
}

/// The executable from `NEXUS_VOICE_CLONE_BIN`: an absolute path to a regular file.
pub fn configured_bin() -> Option<PathBuf> {
    let raw = std::env::var_os("NEXUS_VOICE_CLONE_BIN")?;
    let p = PathBuf::from(raw);
    (p.is_absolute() && p.is_file()).then_some(p)
}

/// The weights folder when every required file is present as a regular file.
///
/// SECURITY: `symlink_metadata` so a planted link is not followed (CWE-59).
pub fn find_weights(models_dir: &Path) -> Option<PathBuf> {
    let dir = models_dir.join(MODELS_FOLDER);
    let meta = std::fs::symlink_metadata(&dir).ok()?;
    if !meta.is_dir() {
        return None;
    }
    REQUIRED_FILES
        .iter()
        .all(|f| {
            std::fs::symlink_metadata(dir.join(f))
                .map(|m| m.is_file() && m.len() > 0)
                .unwrap_or(false)
        })
        .then_some(dir)
}

/// The installed worker, or `None` when the executable or the weights are missing.
pub fn discover(models_dir: &Path) -> Option<CloneWorker> {
    Some(CloneWorker {
        bin: configured_bin()?,
        weights: find_weights(models_dir)?,
    })
}

/// The SHA-256 the manifest records for the WavLM weights (stored with each output).
pub fn weights_digest(w: &CloneWorker) -> String {
    std::fs::read(w.weights.join("MANIFEST.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
        .and_then(|v| {
            v["files"]["wavlm-large.safetensors"]
                .as_str()
                .map(str::to_string)
        })
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or_default()
}

/// The arguments for one conversion; every path is one the runtime made.
pub fn build_args(w: &CloneWorker, scratch: &Path) -> Vec<String> {
    vec![
        "--models".into(),
        w.weights.display().to_string(),
        "--source".into(),
        scratch.join("source.wav").display().to_string(),
        "--reference".into(),
        scratch.join("reference.wav").display().to_string(),
        "--output".into(),
        scratch.join("out.wav").display().to_string(),
    ]
}

/// Converts `source_wav` into the voice of `reference_wav`. Blocking.
///
/// Both inputs must be WAVs the runtime encoded itself (the route re-encodes
/// the uploaded reference with the bounded decoder first).
///
/// SECURITY: see the module header; every failure is a fixed string.
pub fn convert(
    w: &CloneWorker,
    models_dir: &Path,
    source_wav: &[u8],
    reference_wav: &[u8],
) -> Result<Vec<u8>, String> {
    if !crate::speech_tts_worker::looks_like_wav(source_wav)
        || !crate::speech_tts_worker::looks_like_wav(reference_wav)
    {
        return Err("input-not-wav".into());
    }
    crate::isolation::require_spawn_hardening(Some(crate::isolation::IsolationTarget::GpuHelper))
        .map_err(|_| "isolation-unavailable".to_string())?;
    let mut rnd = [0u8; 8];
    getrandom::getrandom(&mut rnd).map_err(|_| "random-source-unavailable".to_string())?;
    let scratch = models_dir
        .join("production-jobs")
        .join(format!("vc-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&scratch).map_err(|_| "scratch-unavailable".to_string())?;
    let result = (|| {
        std::fs::write(scratch.join("source.wav"), source_wav)
            .map_err(|_| "scratch-write-failed".to_string())?;
        std::fs::write(scratch.join("reference.wav"), reference_wav)
            .map_err(|_| "scratch-write-failed".to_string())?;
        run_worker(w, &scratch)
    })();
    // SECURITY: the reference voice and the result never outlive the request in scratch.
    let _ = std::fs::remove_dir_all(&scratch);
    result
}

fn run_worker(w: &CloneWorker, scratch: &Path) -> Result<Vec<u8>, String> {
    let out = scratch.join("out.wav");
    let mut cmd = Command::new(&w.bin);
    cmd.args(build_args(w, scratch))
        .env_clear()
        // SECURITY: the same cleared, offline environment as the Piper worker (no inherited secrets).
        .envs(crate::speech_tts_worker::worker_env(scratch))
        .current_dir(scratch)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SECURITY: the seccomp program is built before the fork; the child only makes syscalls.
        // The profile has no memory limit of its own, so the worker gets one here (CWE-770).
        let plan = crate::isolation::pre_exec_plan(crate::isolation::IsolationTarget::GpuHelper)
            .with_extra_rlimits(CLONE_RLIMITS);
        // SAFETY: the closure only calls async-signal-safe syscalls on data it owns; a failure fails the spawn.
        unsafe {
            cmd.pre_exec(move || crate::isolation::pre_exec_hardening(&plan));
        }
    }
    let mut child = cmd.spawn().map_err(|_| "worker-start-failed".to_string())?;
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() > TIMEOUT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("worker-timeout".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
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
    if !crate::speech_tts_worker::looks_like_wav(&bytes) {
        return Err("worker-output-not-wav".into());
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("nexus_vc_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn wav() -> Vec<u8> {
        crate::audio_musicgen_candle::encode_wav_mono16(&[0i16; 1600], 16000)
    }

    #[test]
    fn weights_are_found_only_when_every_file_is_a_regular_file() {
        let d = dir("find");
        let w = d.join(MODELS_FOLDER);
        std::fs::create_dir_all(&w).unwrap();
        for f in &REQUIRED_FILES[..4] {
            std::fs::write(w.join(f), b"x").unwrap();
        }
        assert!(find_weights(&d).is_none(), "one file is missing");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(w.join("MANIFEST.json"), w.join(REQUIRED_FILES[4])).unwrap();
            assert!(find_weights(&d).is_none(), "a symlink is refused");
            std::fs::remove_file(w.join(REQUIRED_FILES[4])).unwrap();
        }
        std::fs::write(w.join(REQUIRED_FILES[4]), b"x").unwrap();
        assert_eq!(find_weights(&d), Some(w.clone()));
        std::fs::write(
            w.join("MANIFEST.json"),
            format!(
                r#"{{"files":{{"wavlm-large.safetensors":"{}"}}}}"#,
                "ab".repeat(32)
            ),
        )
        .unwrap();
        let cw = CloneWorker {
            bin: "/x/w".into(),
            weights: w,
        };
        assert_eq!(weights_digest(&cw), "ab".repeat(32));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_arguments_hold_only_runtime_made_paths() {
        let cw = CloneWorker {
            bin: "/x/w".into(),
            weights: "/m/voice-clone-knnvc".into(),
        };
        let a = build_args(&cw, Path::new("/s"));
        assert_eq!(a.len(), 8);
        assert!(a.contains(
            &Path::new("/s")
                .join("reference.wav")
                .to_string_lossy()
                .into_owned()
        ));
        assert!(a.contains(&"/m/voice-clone-knnvc".to_string()));
    }

    #[test]
    fn non_wav_input_and_a_missing_worker_fail_with_fixed_strings() {
        let d = dir("host");
        let cw = CloneWorker {
            bin: "/nonexistent/worker".into(),
            weights: d.clone(),
        };
        assert_eq!(
            convert(&cw, &d, b"not a wav", &wav()).unwrap_err(),
            "input-not-wav"
        );
        let expected = if cfg!(windows) {
            "isolation-unavailable"
        } else {
            "worker-start-failed"
        };
        assert_eq!(convert(&cw, &d, &wav(), &wav()).unwrap_err(), expected);
        // The scratch folder (with the reference voice) is gone afterwards.
        assert_eq!(
            std::fs::read_dir(d.join("production-jobs"))
                .map(|r| r.count())
                .unwrap_or(0),
            0
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The worker really runs under its memory limit: a script takes its place and writes down the limit it sees.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn the_worker_runs_with_a_memory_limit() {
        use std::os::unix::fs::PermissionsExt;
        let d = dir("limit");
        let bin = d.join("worker.sh");
        std::fs::write(&bin, "#!/bin/sh\nulimit -v > \"$2/limit\"\n").unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        let cw = CloneWorker {
            bin,
            weights: d.clone(),
        };
        // A child that another test forks in this moment can still hold the new script open for writing; the kernel
        // then refuses to start it ("text file busy"), so a failed start is tried again for a short time.
        let mut result = convert(&cw, &d, &wav(), &wav());
        for _ in 0..40 {
            if result != Err("worker-start-failed".to_string()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
            result = convert(&cw, &d, &wav(), &wav());
        }
        // The script makes no audio, which is reported as such.
        assert_eq!(result.unwrap_err(), "worker-produced-no-audio");
        let seen = std::fs::read_to_string(d.join("limit")).unwrap();
        // `ulimit -v` counts in KiB.
        assert_eq!(seen.trim(), (CLONE_RLIMITS[0].1 / 1024).to_string());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_relative_or_missing_executable_is_not_configured() {
        std::env::set_var("NEXUS_VOICE_CLONE_BIN", "worker");
        assert!(configured_bin().is_none());
        std::env::set_var("NEXUS_VOICE_CLONE_BIN", "/nonexistent/worker");
        assert!(configured_bin().is_none());
        std::env::remove_var("NEXUS_VOICE_CLONE_BIN");
    }
}
