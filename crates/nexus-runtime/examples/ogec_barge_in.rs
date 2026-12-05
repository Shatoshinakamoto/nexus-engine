// =============================================================================
// @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
// File: crates/nexus-runtime/examples/ogec_barge_in.rs
// Purpose: OGEC-5 measurement harness (docs/roadmap/OMNIMODAL-GENERATIVE-CORTEX-PLAN.md,
//          claim OGEC-C9): the native Parler-TTS engine speaks a long answer
//          in streaming chunks into a `PlaybackQueue` that a 20 ms playback
//          tick drains; at the same time a simulated microphone feeds 20 ms
//          pieces into the live VAD (`speech_vad::StreamingVad`). The person
//          starts talking at a different moment in every trial; when the VAD
//          confirms speech, `barge_in()` drops the queue and raises the
//          engine's cancel flag. Per trial it records: VAD delay (voice onset
//          to confirmed start, microphone time), time to silence after the
//          detection, time until the engine thread has stopped, and the
//          samples dropped.
// Modes:   `step`  - the cancel flag is installed on the engine (checked
//                    before every decoder step; the OGEC-5 change);
//          `chunk` - the old behaviour: only the chunk callback returning
//                    false stops the engine (for comparison).
// Synopsis: ogec_barge_in <parler-dir> <mode> <trials> <seed>
// Inputs:  the Parler folder installed by the person. The "person" is
//          Parler's own voice saying a fixed benign phrase, resampled to
//          16 kHz with a low noise floor added (no recording of a real person).
// Outputs: one JSON line per trial and a final summary line on stdout.
// Assumes: the microphone does not hear the speaker (headphones or echo
//          cancellation); an energy VAD cannot tell the person from our own
//          voice coming out of a loudspeaker. Recorded as a limitation.
// Security: development tool, never shipped; trials capped at 50 (CWE-400);
//          fixed benign text; nothing is written to disk.
// Dependencies: the crate itself, serde_json.
// =============================================================================

use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nexus_runtime::audio_musicgen_candle::StreamPlan;
use nexus_runtime::ogec_barge::{summarize, PlaybackQueue};
use nexus_runtime::ogec_tts::{ParlerTts, Precision, DEFAULT_DESCRIPTION, SAMPLE_RATE};
use nexus_runtime::speech_vad::{StreamingVad, VadEvent, VadParams};

const ANSWER: &str = "Here is a longer answer about the weather this week. Mornings stay sunny and mild, the afternoons turn cloudy, and a little rain arrives on Friday evening before a clear weekend.";
const INTERRUPT: &str = "Wait, stop, I have a question.";
const TICK_MS: u64 = 20;

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(2)
}

/// 44.1 kHz i16 -> 16 kHz f32 (windowed-sinc low-pass; same as ogec_tts_stream).
fn to_16k(x: &[i16]) -> Vec<f32> {
    let ratio = SAMPLE_RATE as f64 / 16_000.0;
    let n_out = (x.len() as f64 / ratio) as usize;
    let half = 16i64;
    let fc = 0.9 * 8_000.0 / SAMPLE_RATE as f64;
    (0..n_out)
        .map(|i| {
            let t = i as f64 * ratio;
            let c = t.floor() as i64;
            let mut acc = 0.0;
            for j in (c - half)..=(c + half) {
                if j < 0 || j as usize >= x.len() {
                    continue;
                }
                let d = t - j as f64;
                let sinc = if d.abs() < 1e-9 {
                    2.0 * fc
                } else {
                    (std::f64::consts::PI * 2.0 * fc * d).sin() / (std::f64::consts::PI * d)
                };
                let w = 0.5 + 0.5 * (std::f64::consts::PI * d / (half as f64 + 1.0)).cos();
                acc += x[j as usize] as f64 / 32768.0 * sinc * w;
            }
            acc as f32
        })
        .collect()
}

/// Deterministic xorshift in 0..1.
fn rng(state: &mut u64) -> f64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    (*state >> 11) as f64 / (1u64 << 53) as f64
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() != 5 {
        die("usage: ogec_barge_in <parler-dir> <step|chunk> <trials> <seed>");
    }
    let step_mode = match a[2].as_str() {
        "step" => true,
        "chunk" => false,
        _ => die("mode must be step or chunk"),
    };
    let trials: usize = a[3].parse().unwrap_or_else(|_| die("trials"));
    if !(1..=50).contains(&trials) {
        die("trials must be 1..=50");
    }
    let seed: u64 = a[4].parse().unwrap_or_else(|_| die("seed"));
    let mut tts = ParlerTts::load_with(Path::new(&a[1]), Precision::Q8).unwrap_or_else(|e| die(&e));
    // The person's voice: a different description, fixed seed.
    let mut voice: Vec<i16> = Vec::new();
    tts.generate_streaming(
        INTERRUPT,
        "A male speaker with a low-pitched voice speaks quickly and clearly.",
        7,
        1.0,
        10.0,
        StreamPlan::whole_clip(),
        &mut |c| {
            voice.extend_from_slice(&c.samples);
            true
        },
    )
    .unwrap_or_else(|e| die(&e));
    let mut voice16 = to_16k(&voice);
    // Trim leading silence so the onset is where we put it.
    let lead = voice16.iter().position(|s| s.abs() > 0.02).unwrap_or(0);
    voice16.drain(..lead.saturating_sub(160));
    let mut noise_state = seed | 1;
    let mut onset_state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let plan = StreamPlan {
        chunk_frames: 20,
        context_frames: 10,
        lookahead_frames: 3,
    };
    let (mut vad_delay, mut to_silence, mut engine_stop) = (Vec::new(), Vec::new(), Vec::new());
    let mut no_barge = 0usize;
    let mut slot = Some(tts);
    for trial in 0..trials {
        let onset_ms = 300 + (rng(&mut onset_state) * 2200.0) as u64;
        let flag = Arc::new(AtomicBool::new(false));
        let queue = Arc::new(Mutex::new(PlaybackQueue::new(
            SAMPLE_RATE as usize * 40,
            flag.clone(),
        )));
        let mut engine = slot.take().unwrap_or_else(|| die("engine lost"));
        engine.set_cancel_flag(if step_mode { Some(flag.clone()) } else { None });
        let (q2, s2) = (queue.clone(), seed.wrapping_add(trial as u64));
        let t_req = Instant::now();
        let gen = std::thread::spawn(move || {
            let rep = engine.generate_streaming(
                ANSWER,
                DEFAULT_DESCRIPTION,
                s2,
                1.0,
                30.0,
                plan,
                &mut |c| q2.lock().map(|mut q| q.push(&c.samples)).unwrap_or(false),
            );
            (engine, rep, Instant::now())
        });
        // Wait for the first audio, then run the 20 ms tick.
        while queue.lock().map(|q| q.queued()).unwrap_or(0) == 0 && !gen.is_finished() {
            std::thread::sleep(Duration::from_millis(2));
        }
        let first_audio_ms = t_req.elapsed().as_secs_f64() * 1000.0;
        let mut vad = StreamingVad::new(VadParams {
            min_speech_ms: 60,
            ..VadParams::default()
        })
        .unwrap_or_else(|e| die(e));
        let mut mic_ms = 0u64;
        let mut detect: Option<(u64, Instant, f64, usize)> = None;
        let mut next_tick = Instant::now();
        // Up to 8 s of microphone time per trial.
        while mic_ms < 8_000 {
            next_tick += Duration::from_millis(TICK_MS);
            let _played = queue
                .lock()
                .map(|mut q| q.pull(SAMPLE_RATE as usize * TICK_MS as usize / 1000))
                .unwrap_or_default();
            let mut mic: Vec<f32> = (0..320)
                .map(|_| (rng(&mut noise_state) as f32 * 2.0 - 1.0) * 0.003)
                .collect();
            if mic_ms + TICK_MS > onset_ms {
                for (i, m) in mic.iter_mut().enumerate() {
                    let t = mic_ms * 16 + i as u64;
                    if t >= onset_ms * 16 {
                        if let Some(v) = voice16.get((t - onset_ms * 16) as usize) {
                            *m += *v;
                        }
                    }
                }
            }
            mic_ms += TICK_MS;
            let started = vad.push(&mic).into_iter().find_map(|e| match e {
                VadEvent::SpeechStarted { detected_ms, .. } => Some(detected_ms),
                _ => None,
            });
            if let Some(d) = started {
                let t0 = Instant::now();
                let rec = queue
                    .lock()
                    .map(|mut q| q.barge_in())
                    .unwrap_or_else(|_| die("queue poisoned"));
                // The next tick pulls from an empty queue: silence from here.
                let silent_us = t0.elapsed().as_secs_f64() * 1e6;
                detect = Some((d, t0, silent_us, rec.dropped_samples));
                break;
            }
            if gen.is_finished() && queue.lock().map(|q| q.queued()).unwrap_or(0) == 0 {
                break;
            }
            if let Some(w) = next_tick.checked_duration_since(Instant::now()) {
                std::thread::sleep(w);
            }
        }
        let (engine, rep, done_at) = gen.join().unwrap_or_else(|_| die("generator panicked"));
        let rep = rep.unwrap_or_else(|e| die(&e));
        slot = Some(engine);
        let line = match detect {
            Some((d, t0, silent_us, dropped)) => {
                let delay = d.saturating_sub(onset_ms) as f64;
                let stop_ms = done_at.saturating_duration_since(t0).as_secs_f64() * 1000.0;
                vad_delay.push(delay);
                to_silence.push(delay + silent_us / 1000.0);
                engine_stop.push(stop_ms);
                serde_json::json!({
                    "trial": trial, "mode": a[2], "onset_ms": onset_ms, "detected_ms": d,
                    "vad_delay_ms": delay, "drop_us": (silent_us * 10.0).round() / 10.0,
                    "speech_start_to_silence_ms": ((delay + silent_us / 1000.0) * 10.0).round() / 10.0,
                    "engine_stop_after_detect_ms": (stop_ms * 10.0).round() / 10.0,
                    "dropped_samples": dropped, "decoder_steps": rep.decoder_steps,
                    "chunks": rep.chunks, "cancelled": rep.cancelled,
                    "first_audio_ms": (first_audio_ms * 10.0).round() / 10.0,
                })
            }
            None => {
                no_barge += 1;
                serde_json::json!({"trial": trial, "mode": a[2], "onset_ms": onset_ms,
                    "barge_in": false, "cancelled": rep.cancelled})
            }
        };
        println!("{line}");
    }
    println!(
        "{}",
        serde_json::json!({
            "summary": true, "mode": a[2], "trials": trials, "missed": no_barge,
            "vad_delay_ms": summarize(&vad_delay),
            "speech_start_to_silence_ms": summarize(&to_silence),
            "engine_stop_after_detect_ms": summarize(&engine_stop),
        })
    );
}
