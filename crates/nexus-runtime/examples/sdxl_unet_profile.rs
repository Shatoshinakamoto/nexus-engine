//! PRC-20 speed work (TEST TOOLING, not shipped): times SDXL U-Net passes and, with `spans`, adds up the inclusive
//! time of every tracing span the U-Net blocks open (conv2d, linear, xa-attn, resnet2d, ...), so the slow parts can be
//! compared with PyTorch on the same box.
//!
//! Usage: `sdxl_unet_profile <sdxl folder> [side=512] [batch=2] [reps=2] [spans=1] [vae=1]` (k=v arguments;
//! `vae=1` times the VAE decode of one picture instead of the U-Net; `turbo=1` times SD-Turbo instead, see below).
//! LTX-E32: with `turbo=1` the folder is an SD-Turbo folder and one whole picture is made per repetition with the
//! kernels and the decoder the environment chooses (`NEXUS_SD_KERNELS`, `NEXUS_SD_DECODE`); the span totals of the
//! U-Net pass and of the decoder are printed apart. Use `side=512 reps=2`.
//! Inputs are seeded random latents and text conditioning of SDXL's shapes (timing only, no picture).
//! Local files only; no network.
//!
//! Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use candle_core::{Device, Tensor};
use nexus_runtime::image_diffusion_sdxl as x;
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

/// A minimal subscriber: inclusive wall time and call count per span name (per thread stacks are not needed: the
/// U-Net opens spans on the calling thread only).
struct Prof {
    next: AtomicU64,
    names: Mutex<HashMap<u64, &'static str>>,
    open: Mutex<HashMap<u64, Instant>>,
    total: Mutex<HashMap<&'static str, (f64, u64)>>,
    /// Only the measured pass is counted.
    on: std::sync::atomic::AtomicBool,
}

/// Handle passed to tracing (the totals stay readable through the shared `Prof`).
struct ProfH(&'static Prof);

impl Subscriber for ProfH {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, a: &Attributes<'_>) -> Id {
        let id = self.0.next.fetch_add(1, Ordering::Relaxed) + 1;
        self.0.names.lock().unwrap().insert(id, a.metadata().name());
        Id::from_u64(id)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, _: &Event<'_>) {}
    fn enter(&self, id: &Id) {
        self.0
            .open
            .lock()
            .unwrap()
            .insert(id.into_u64(), Instant::now());
    }
    fn exit(&self, id: &Id) {
        let t = self.0.open.lock().unwrap().remove(&id.into_u64());
        if let (Some(t), true) = (t, self.0.on.load(Ordering::Relaxed)) {
            let name = self
                .0
                .names
                .lock()
                .unwrap()
                .get(&id.into_u64())
                .copied()
                .unwrap_or("?");
            let mut tot = self.0.total.lock().unwrap();
            let e = tot.entry(name).or_insert((0.0, 0));
            e.0 += t.elapsed().as_secs_f64();
            e.1 += 1;
        }
    }
    fn try_close(&self, id: Id) -> bool {
        self.0.names.lock().unwrap().remove(&id.into_u64());
        true
    }
}

fn main() -> Result<(), String> {
    let a: Vec<String> = std::env::args().collect();
    let dir = Path::new(a.get(1).ok_or("usage: sdxl_unet_profile <dir> [k=v]")?);
    let kv: HashMap<&str, &str> = a[2..].iter().filter_map(|s| s.split_once('=')).collect();
    let n = |k: &str, d: usize| kv.get(k).and_then(|v| v.parse().ok()).unwrap_or(d);
    let (side, batch, reps, spans) = (
        n("side", 512),
        n("batch", 2),
        n("reps", 2),
        n("spans", 1) == 1,
    );
    let prof: &'static Prof = Box::leak(Box::new(Prof {
        next: AtomicU64::new(0),
        names: Mutex::new(HashMap::new()),
        open: Mutex::new(HashMap::new()),
        total: Mutex::new(HashMap::new()),
        on: std::sync::atomic::AtomicBool::new(false),
    }));
    // The blocks create their spans at load time, so the subscriber must be in place before the U-Net is built.
    if spans {
        tracing::subscriber::set_global_default(ProfH(prof)).map_err(|e| e.to_string())?;
    }
    if n("turbo", 0) == 1 {
        return turbo(dir, side as u32, reps.max(1), spans.then_some(prof));
    }
    if n("vae", 0) == 1 {
        // VAE decode timing only: one picture of `side` x `side` from seeded random latents.
        let t0 = Instant::now();
        let vae = x::SdxlVae::load(dir)?;
        let load_s = t0.elapsed().as_secs_f64();
        let l = side / 8;
        let lat =
            Tensor::randn(0f32, 1.0, (1, 4, l, l), &Device::Cpu).map_err(|e| e.to_string())?;
        let mut times = Vec::new();
        for r in 0..reps.max(1) {
            prof.on
                .store(spans && r == reps.max(1) - 1, Ordering::Relaxed);
            let t = Instant::now();
            vae.decode(&lat)?;
            times.push(t.elapsed().as_secs_f64());
            prof.on.store(false, Ordering::Relaxed);
        }
        println!("{{\"vae_load_s\":{load_s:.1},\"side\":{side},\"decode_s_all\":{times:?}}}");
        print_spans(prof);
        return Ok(());
    }
    let t0 = Instant::now();
    let unet = x::SdxlUnet::load(dir)?;
    println!(
        "{{\"load_s\":{:.1},\"threads\":{}}}",
        t0.elapsed().as_secs_f64(),
        candle_core::utils::get_num_threads()
    );
    let dev = Device::Cpu;
    let e = |e: candle_core::Error| e.to_string();
    let l = side / 8;
    let lat = Tensor::randn(0f32, 1.0, (batch, 4, l, l), &dev).map_err(e)?;
    let ctx = Tensor::randn(
        0f32,
        1.0,
        (batch, 77, unet.spec.config.cross_attention_dim),
        &dev,
    )
    .map_err(e)?;
    let pooled = Tensor::randn(0f32, 1.0, (batch, unet.spec.text_dim), &dev).map_err(e)?;
    let ids: Vec<f32> = (0..batch)
        .flat_map(|_| [side as f32, side as f32, 0., 0., side as f32, side as f32])
        .collect();
    let ids = Tensor::from_vec(ids, (batch, 6), &dev).map_err(e)?;
    // Warm-up pass (first-touch page faults of the weights).
    unet.forward(&lat, 500.0, &ctx, &pooled, &ids)?;
    let mut times = Vec::new();
    for r in 0..reps {
        let go = || -> Result<f64, String> {
            let t = Instant::now();
            unet.forward(&lat, 500.0, &ctx, &pooled, &ids)?;
            Ok(t.elapsed().as_secs_f64())
        };
        prof.on.store(spans && r == reps - 1, Ordering::Relaxed);
        let s = go()?;
        prof.on.store(false, Ordering::Relaxed);
        times.push(s);
    }
    times.sort_by(|p, q| p.partial_cmp(q).unwrap());
    println!(
        "{{\"side\":{side},\"batch\":{batch},\"pass_s_min\":{:.3},\"pass_s_all\":{:?}}}",
        times[0], times
    );
    if spans {
        print_spans(prof);
    }
    Ok(())
}

/// LTX-E32: SD-Turbo, two U-Net passes and the decoder of one picture. The last repetition is the measured one; the
/// totals of its second U-Net pass (the first one also holds the text encoder) and of its decoder are printed apart.
fn turbo(dir: &Path, side: u32, reps: usize, prof: Option<&'static Prof>) -> Result<(), String> {
    use nexus_runtime::image_diffusion_candle::SdTurbo;
    let model = SdTurbo::load(dir)?;
    println!(
        "{{\"kernels\":\"{}\",\"threads\":{}}}",
        model.kernels().name(),
        candle_core::utils::get_num_threads()
    );
    for r in 0..reps {
        let measured = prof.filter(|_| r == reps - 1);
        let mut at = Vec::new();
        let mut hook = |i: usize, _: &Tensor, _: &Tensor| {
            at.push(Instant::now());
            if let Some(p) = measured {
                if i == 1 {
                    println!("{{\"part\":\"unet\"}}");
                    print_spans(p);
                }
                p.total.lock().unwrap().clear();
                p.on.store(true, Ordering::Relaxed);
            }
            Ok(None)
        };
        let t0 = Instant::now();
        model.generate_with_step_hook("a red apple", side, side, 2, 7, &mut hook)?;
        let end = Instant::now();
        println!(
            "{{\"side\":{side},\"first_s\":{:.3},\"step_s\":{:.3},\"decode_s\":{:.3}}}",
            (at[0] - t0).as_secs_f64(),
            (at[1] - at[0]).as_secs_f64(),
            (end - at[1]).as_secs_f64()
        );
    }
    if let Some(p) = prof {
        println!("{{\"part\":\"decoder\"}}");
        print_spans(p);
    }
    Ok(())
}

/// Prints the per-span totals, slowest first (JSON lines).
fn print_spans(prof: &Prof) {
    let mut v: Vec<_> = prof
        .total
        .lock()
        .unwrap()
        .iter()
        .map(|(k, v)| (*k, *v))
        .collect();
    v.sort_by(|p, q| q.1 .0.partial_cmp(&p.1 .0).unwrap());
    for (name, (s, c)) in v {
        println!("{{\"span\":\"{name}\",\"s\":{s:.3},\"calls\":{c}}}");
    }
}
