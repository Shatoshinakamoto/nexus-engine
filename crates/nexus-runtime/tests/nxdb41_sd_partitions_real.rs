//! @security NIST SP 800-53 SI-7 / SI-10, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! tests/nxdb41_sd_partitions_real.rs -- PC-NXDB-41-1: SD 2.1 loaded from NXDB partitions draws the same pixels.
//!
//! Purpose: on the real SD 2.1-base weights (`NEXUS_REAL_SD2_DIR`, fetched with
//! `scripts/real/fetch_models.py fetch sd21-base`), build a second model folder whose three weight files (text
//! encoder, U-Net, VAE) are NXDB safetensors partitions (`nxdb safetensors import` layout, `<name>.nxdbp`), then load
//! both folders with the runtime's own `SdPipeline` and check that the same requests give byte-identical pixels and
//! the same U-Net hash. Prints import, load and generate times. Skipped when the variable is not set.
//! `NEXUS_NXDB41_OUT` names the scratch folder (default CARGO_TARGET_TMPDIR); it needs about the model's size free.
//! Inputs: the model folder (read only). Outputs: the partition folder (removed at the end) and timings on stderr.
//! Security: no network, no secrets; the prompts are fixed, harmless scenes. Partitions are read back through the
//! hash-checked loader (chunk hashes + source SHA-256), so this also proves the verified path, not a shortcut.

use nexus_nxdb::safetensors::{import, Limits};
use nexus_runtime::image_diffusion_sd::{
    is_sd2_multistep_folder, SdPipeline, SdRequest, SdScheduler,
};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Copies every non-weight file of `src` (configs, tokenizer files) into `dst`, and imports each `.safetensors`
/// file into a `.nxdbp` partition of the same stem. Returns the bytes imported.
fn mirror_as_partitions(src: &Path, dst: &Path) -> u64 {
    let mut total = 0;
    for sub in ["text_encoder", "tokenizer", "unet", "vae", "scheduler"] {
        let (s, d) = (src.join(sub), dst.join(sub));
        std::fs::create_dir_all(&d).unwrap();
        for e in std::fs::read_dir(&s).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            // SECURITY: only plain files are copied; links are skipped (CWE-59).
            if !e.file_type().unwrap().is_file() {
                continue;
            }
            let name = p.file_name().unwrap().to_string_lossy().to_string();
            if let Some(stem) = name.strip_suffix(".safetensors") {
                let rep = import(&p, &d.join(format!("{stem}.nxdbp")), &Limits::default()).unwrap();
                eprintln!(
                    "imported {sub}/{name}: {} tensors, {:.0} MiB in {:.1} s",
                    rep.tensors,
                    rep.bytes as f64 / 1048576.0,
                    rep.seconds
                );
                total += rep.bytes;
            } else if !name.ends_with(".bin") && !name.ends_with(".ckpt") {
                std::fs::copy(&p, d.join(&name)).unwrap();
            }
        }
    }
    total
}

/// Count of differing bytes and the largest per-byte difference between two images of the same size.
fn compare(a: &[u8], b: &[u8]) -> (usize, u8) {
    assert_eq!(a.len(), b.len(), "image sizes differ");
    let diff = a.iter().zip(b).filter(|(x, y)| x != y).count();
    let max = a
        .iter()
        .zip(b)
        .map(|(x, y)| x.abs_diff(*y))
        .max()
        .unwrap_or(0);
    (diff, max)
}

#[test]
fn sd21_from_nxdb_partitions_is_pixel_identical() {
    let Ok(dir) = std::env::var("NEXUS_REAL_SD2_DIR") else {
        eprintln!("skipped: NEXUS_REAL_SD2_DIR not set");
        return;
    };
    let src = PathBuf::from(dir);
    assert!(
        is_sd2_multistep_folder(&src),
        "not an SD 2 multi-step folder"
    );
    let root = std::env::var("NEXUS_NXDB41_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
    let dst = root.join(format!("nxdb41-sd21-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dst);
    let t0 = Instant::now();
    let bytes = mirror_as_partitions(&src, &dst);
    eprintln!(
        "import: {:.0} MiB in {:.1} s",
        bytes as f64 / 1048576.0,
        t0.elapsed().as_secs_f64()
    );
    // The mirror has no safetensors file at all: the runtime can only load it through the partitions.
    assert!(
        is_sd2_multistep_folder(&dst),
        "partition folder must be accepted"
    );

    let t = Instant::now();
    let plain = SdPipeline::load(&src).unwrap();
    eprintln!("load safetensors: {:.1} s", t.elapsed().as_secs_f64());
    let t = Instant::now();
    let nxdb = SdPipeline::load(&dst).unwrap();
    eprintln!("load nxdb partitions: {:.1} s", t.elapsed().as_secs_f64());
    assert_eq!(plain.model_sha256, nxdb.model_sha256, "same U-Net hash");

    let cases = [
        SdRequest {
            prompt: "a lighthouse on a rocky coast at sunset, oil painting",
            negative: "blurry",
            width: 512,
            height: 512,
            steps: 20,
            guidance: 7.5,
            scheduler: SdScheduler::Ddim,
            seed: 42,
        },
        SdRequest {
            prompt: "a red apple on a wooden table",
            negative: "",
            width: 256,
            height: 256,
            steps: 12,
            guidance: 5.0,
            scheduler: SdScheduler::UniPc,
            seed: 7,
        },
    ];
    // Every case runs and is reported before any verdict, so one differing case does not hide the others.
    let mut failed = Vec::new();
    for (i, req) in cases.iter().enumerate() {
        let t = Instant::now();
        let a = plain.generate(req).unwrap();
        let ta = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let b = nxdb.generate(req).unwrap();
        let tb = t.elapsed().as_secs_f64();
        let (diff, max) = compare(&a, &b);
        eprintln!(
            "case {i}: {}x{} {} steps: safetensors {ta:.1} s, nxdb {tb:.1} s, differing bytes {diff} of {}, max diff {max}",
            req.width,
            req.height,
            req.steps,
            a.len()
        );
        if diff != 0 {
            failed.push(i);
        }
    }
    if !failed.is_empty() {
        // Machine-noise control (2026-12-21, after the PC run): draw the small case twice more from the SAME
        // safetensors load. If those differ too, this machine's generator is not bit-repeatable, so the comparison
        // above cannot judge the partitions: say so instead of blaming NXDB. The U-Net hash check above still holds.
        let a = plain.generate(&cases[1]).unwrap();
        let b = plain.generate(&cases[1]).unwrap();
        let (diff, max) = compare(&a, &b);
        eprintln!(
            "control: same request, same safetensors load: differing bytes {diff}, max diff {max}"
        );
        assert_eq!(
            diff, 0,
            "INCONCLUSIVE: this machine's generator is not bit-repeatable (cases {failed:?} differ, but so do two \
             plain draws); run sd21_same_request_repeat_control and check memory"
        );
        panic!("cases {failed:?}: NXDB partitions gave different pixels while plain draws repeat exactly");
    }
    let _ = std::fs::remove_dir_all(&dst);
    eprintln!("PC-NXDB-41-1 PASS: {} cases byte-identical", cases.len());
}

/// Control for PC-NXDB-41-1 (no NXDB involved): load the safetensors folder once and draw the same request several
/// times. If these images already differ, the runtime's CPU generator is not bit-repeatable on that machine and the
/// partition comparison above cannot judge byte identity there. `NEXUS_SD2_REPEATS` (2..16, default 4) sets the count.
#[test]
fn sd21_same_request_repeat_control() {
    let Ok(dir) = std::env::var("NEXUS_REAL_SD2_DIR") else {
        eprintln!("skipped: NEXUS_REAL_SD2_DIR not set");
        return;
    };
    let repeats = std::env::var("NEXUS_SD2_REPEATS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(4)
        .clamp(2, 16);
    let pipe = SdPipeline::load(&PathBuf::from(dir)).unwrap();
    let req = SdRequest {
        prompt: "a red apple on a wooden table",
        negative: "",
        width: 256,
        height: 256,
        steps: 12,
        guidance: 5.0,
        scheduler: SdScheduler::UniPc,
        seed: 7,
    };
    let first = pipe.generate(&req).unwrap();
    let mut worst = 0usize;
    for r in 1..repeats {
        let next = pipe.generate(&req).unwrap();
        let (diff, max) = compare(&first, &next);
        eprintln!(
            "repeat {r}: differing bytes {diff} of {}, max diff {max}",
            first.len()
        );
        worst = worst.max(diff);
    }
    eprintln!("repeat control: worst {worst} differing bytes over {repeats} draws");
    assert_eq!(
        worst, 0,
        "same request, same load, different pixels: generator not bit-repeatable here"
    );
}

/// Partition mirror under `NEXUS_NXDB41_OUT` (or the cargo temp dir) for one test; `tag` keeps tests apart.
fn mirror_for(src: &Path, tag: &str) -> PathBuf {
    let root = std::env::var("NEXUS_NXDB41_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
    let dst = root.join(format!("nxdb41-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dst);
    let t0 = Instant::now();
    let bytes = mirror_as_partitions(src, &dst);
    eprintln!(
        "import: {:.0} MiB in {:.1} s",
        bytes as f64 / 1048576.0,
        t0.elapsed().as_secs_f64()
    );
    dst
}

/// PC-NXDB-41-2: the runtime's native video model (Text2Video-Zero on SD 2.1, `video_zero.rs`) loaded from NXDB
/// partitions renders the same frames, byte for byte, as from the safetensors folder.
#[test]
fn sd21_video_from_nxdb_partitions_is_frame_identical() {
    use nexus_runtime::video_zero::VideoRequest;
    let Ok(dir) = std::env::var("NEXUS_REAL_SD2_DIR") else {
        eprintln!("skipped: NEXUS_REAL_SD2_DIR not set");
        return;
    };
    let src = PathBuf::from(dir);
    let dst = mirror_for(&src, "video");
    let plain = SdPipeline::load(&src).unwrap();
    let nxdb = SdPipeline::load(&dst).unwrap();
    assert_eq!(plain.model_sha256, nxdb.model_sha256, "same U-Net hash");
    let req = VideoRequest {
        prompt: "a sailing boat on a calm sea, golden hour",
        negative: "blurry",
        width: 256,
        height: 256,
        frames: 4,
        steps: 12,
        guidance: 6.0,
        motion: (12.0, 12.0),
        seed: 11,
        init: None,
    };
    let t = Instant::now();
    let (a, _) = plain.generate_video(&req, &mut |_, _| true).unwrap();
    let ta = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let (b, rep) = nxdb.generate_video(&req, &mut |_, _| true).unwrap();
    let tb = t.elapsed().as_secs_f64();
    assert_eq!(a.len(), b.len(), "frame count");
    let mut total = 0;
    for (i, (fa, fb)) in a.iter().zip(&b).enumerate() {
        let (diff, max) = compare(fa, fb);
        eprintln!(
            "frame {i}: differing bytes {diff} of {}, max diff {max}",
            fa.len()
        );
        total += diff;
    }
    eprintln!(
        "video {} frames {}x{} {} steps: safetensors {ta:.1} s, nxdb {tb:.1} s, joint steps {}",
        rep.frames, req.width, req.height, req.steps, rep.joint_steps
    );
    let _ = std::fs::remove_dir_all(&dst);
    assert_eq!(total, 0, "video frames must be byte-identical");
    eprintln!("PC-NXDB-41-2 PASS: {} frames byte-identical", a.len());
}

/// PC-NXDB-41-3: latent-cache resume. Run A computes a 512x512 DDIM picture and stores its latent every 5 steps in
/// an NXDB generation cache. Run B of the same request finds the latest stored latent and finishes from there.
/// B's pixels must equal A's byte for byte; prints both times (resume vs recompute) and the cache size.
#[test]
fn sd21_latent_cache_resume_matches_recompute() {
    use nexus_nxdb::imagegen::{CacheLimits, GenCache};
    use nexus_runtime::sd_resume::generate_with_cache;
    let Ok(dir) = std::env::var("NEXUS_REAL_SD2_DIR") else {
        eprintln!("skipped: NEXUS_REAL_SD2_DIR not set");
        return;
    };
    let pipe = SdPipeline::load(&PathBuf::from(dir)).unwrap();
    let root = std::env::var("NEXUS_NXDB41_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")));
    let cdir = root.join(format!("nxdb41-latents-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cdir);
    let limits = CacheLimits {
        max_entry_bytes: 1 << 20,
        max_total_bytes: 64 << 20,
    };
    let mut cache = GenCache::open(&cdir, limits).unwrap();
    let req = SdRequest {
        prompt: "a lighthouse on a rocky coast at sunset, oil painting",
        negative: "blurry",
        width: 512,
        height: 512,
        steps: 20,
        guidance: 7.5,
        scheduler: SdScheduler::Ddim,
        seed: 42,
    };
    let t = Instant::now();
    let (full, ra) = generate_with_cache(&pipe, &req, &mut cache, 5).unwrap();
    let t_full = t.elapsed().as_secs_f64();
    assert_eq!(ra.resumed_from, 0, "first run starts from noise");
    assert_eq!(ra.stored, 3, "latents before steps 5, 10, 15");
    eprintln!(
        "recompute: {t_full:.1} s, stored {} latents, cache {} bytes",
        ra.stored,
        cache.cache.total_bytes()
    );

    // Reopen the cache as a new process would.
    drop(cache);
    let mut cache = GenCache::open(&cdir, limits).unwrap();
    let t = Instant::now();
    let (resumed, rb) = generate_with_cache(&pipe, &req, &mut cache, 5).unwrap();
    let t_res = t.elapsed().as_secs_f64();
    let (diff, max) = compare(&full, &resumed);
    eprintln!(
        "resume from step {}: {t_res:.1} s ({:.0} % of recompute), differing bytes {diff}, max diff {max}",
        rb.resumed_from,
        100.0 * t_res / t_full
    );
    assert_eq!(rb.resumed_from, 15, "latest stored step");
    assert_eq!(diff, 0, "resumed pixels must equal the uninterrupted run");

    // A different seed or a changed setting must not find these latents (key covers every setting).
    let other = SdRequest {
        guidance: 7.0,
        ..req.clone()
    };
    let id_a = nexus_runtime::sd_resume::resume_model_id(&pipe, &req);
    let id_b = nexus_runtime::sd_resume::resume_model_id(&pipe, &other);
    assert_ne!(id_a, id_b, "guidance is part of the key");
    assert!(cache.latest_step(&id_b, req.prompt, req.seed, 19).is_none());
    assert!(cache.latest_step(&id_a, req.prompt, 43, 19).is_none());
    let _ = std::fs::remove_dir_all(&cdir);
    eprintln!("PC-NXDB-41-3 PASS: resume byte-identical");
}
