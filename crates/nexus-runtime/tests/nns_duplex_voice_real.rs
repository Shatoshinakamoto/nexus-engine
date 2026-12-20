//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-400.
//! tests/nns_duplex_voice_real.rs -- NNS-8: full-duplex voice through `ThalamusMux` on real native models.
//!
//! Purpose: one session that listens while it speaks. Two receptors on one mux:
//!   - "mouth" (text packets): native Parler-TTS tiny streams speech, with the session's interrupt flag as its
//!     cancel flag;
//!   - "ears" (audio packets): the streaming VAD on 100 ms microphone packets; speech start raises the interrupt
//!     (barge-in), speech end runs native Whisper on the utterance.
//!
//! The test asks the mouth to speak, then feeds a real speech clip at real-time pace while the mouth is talking.
//! Measured: how long audio packets wait for the ears while the mouth runs (wake latency), barge-in latency (VAD
//! speech start to the TTS stopping), the transcript, and the CPU the receptor threads use once idle. Prints one
//! `NNS_DUPLEX` JSON line.
//! `NEXUS_NNS_DUPLEX_LEAD_S` sets the silence before the clip (default 3 s).
//! Skipped unless `NEXUS_REAL_WHISPER_DIR`, `NEXUS_REAL_PARLER_DIR` and `NEXUS_REAL_AUDIO` (a WAV) are set.
//! Security: no network, no secrets; model folders and the clip are read only; prints numbers and the transcript.

use nexus_runtime::audio_musicgen_candle::StreamPlan;
use nexus_runtime::neuro_thalamus::{Packet, PacketKind, ThalamusConfig, ThalamusMux};
use nexus_runtime::ogec_tts::ParlerTts;
use nexus_runtime::speech_asr_candle::{decode_wav_to_mono_16k, WhisperAsr};
use nexus_runtime::speech_vad::{StreamingVad, VadEvent, VadParams};
use std::sync::mpsc::channel;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Utterances the VAD closed and handed to Whisper.
static UTTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[derive(Debug)]
enum Ev {
    MouthChunk {
        at: Instant,
    },
    MouthDone {
        at: Instant,
        cancelled: bool,
        chunks: usize,
        first_chunk_ms: Option<f64>,
    },
    EarsWake {
        wait_us: u128,
    },
    BargeIn {
        at: Instant,
        speech_ms: u64,
        detected_ms: u64,
    },
    Heard {
        text: String,
        asr_s: f64,
    },
}

/// (summed utime + stime in clock ticks, of threads whose name starts with `prefix`).
fn thread_ticks(prefix: &str) -> u64 {
    let mut ticks = 0;
    for e in std::fs::read_dir("/proc/self/task")
        .into_iter()
        .flatten()
        .flatten()
    {
        if !std::fs::read_to_string(e.path().join("comm"))
            .unwrap_or_default()
            .starts_with(prefix)
        {
            continue;
        }
        let stat = std::fs::read_to_string(e.path().join("stat")).unwrap_or_default();
        let f: Vec<&str> = stat
            .rsplit_once(')')
            .map(|x| x.1)
            .unwrap_or("")
            .split_whitespace()
            .collect();
        ticks += f.get(11).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0)
            + f.get(12).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    }
    ticks
}

fn rss_mib() -> f64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    s.lines()
        .find(|l| l.starts_with("VmRSS:"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|v| v.parse::<f64>().ok())
        .unwrap_or(0.0)
        / 1024.0
}

#[test]
fn listen_while_speaking_with_barge_in() {
    let (Ok(wdir), Ok(pdir), Ok(clip)) = (
        std::env::var("NEXUS_REAL_WHISPER_DIR"),
        std::env::var("NEXUS_REAL_PARLER_DIR"),
        std::env::var("NEXUS_REAL_AUDIO"),
    ) else {
        eprintln!(
            "skipped: NEXUS_REAL_WHISPER_DIR, NEXUS_REAL_PARLER_DIR or NEXUS_REAL_AUDIO not set"
        );
        return;
    };
    let pcm = decode_wav_to_mono_16k(&std::fs::read(&clip).unwrap())
        .unwrap()
        .samples;
    let rss0 = rss_mib();
    let mux = ThalamusMux::new(ThalamusConfig::default()).unwrap();
    let (tx, rx) = channel::<Ev>();

    // Mouth: native TTS, cancelled through the session's interrupt flag.
    let mut tts = ParlerTts::load(std::path::Path::new(&pdir)).unwrap();
    let mtx = tx.clone();
    mux.attach("mouth", &[PacketKind::Text], move |env, d| {
        let Packet::Text(text) = env.packet else {
            return;
        };
        d.clear_interrupt();
        tts.set_cancel_flag(Some(d.interrupt_flag()));
        let plan = StreamPlan {
            chunk_frames: 25,
            context_frames: 25,
            lookahead_frames: 3,
        };
        let mut n = 0;
        let rep = tts.generate_streaming(&text, "", 7, 1.0, 30.0, plan, &mut |_c| {
            n += 1;
            let _ = mtx.send(Ev::MouthChunk { at: Instant::now() });
            true
        });
        let (cancelled, first) = rep
            .as_ref()
            .map(|r| (r.cancelled, r.first_chunk_ms))
            .unwrap_or((false, None));
        // A cancel flag raised mid-step may also surface as an error string; either way the mouth stopped.
        let cancelled = cancelled || (rep.is_err() && d.interrupted());
        let _ = mtx.send(Ev::MouthDone {
            at: Instant::now(),
            cancelled,
            chunks: n,
            first_chunk_ms: first,
        });
    })
    .unwrap();

    // Ears: streaming VAD; speech start raises the interrupt, speech end transcribes the utterance.
    // Whisper runs on its own thread, fed whole utterances, so transcribing never holds up the next audio packet.
    let mut asr = WhisperAsr::load(std::path::Path::new(&wdir)).unwrap();
    let (utx, urx) = channel::<Vec<f32>>();
    let atx = tx.clone();
    let asr_thread = std::thread::Builder::new()
        .name("nexus-thal-asr".into())
        .spawn(move || {
            while let Ok(u) = urx.recv() {
                let t0 = Instant::now();
                let text = asr.transcribe(&u, Some("en")).unwrap_or_default();
                let _ = atx.send(Ev::Heard {
                    text,
                    asr_s: t0.elapsed().as_secs_f64(),
                });
            }
        })
        .unwrap();
    let mut vad = StreamingVad::new(VadParams::default()).unwrap();
    let mut heard: Vec<f32> = Vec::new();
    let mut in_speech = false;
    let etx = tx.clone();
    mux.attach("ears", &[PacketKind::Audio], move |env, d| {
        let _ = etx.send(Ev::EarsWake {
            wait_us: env.sent_at.elapsed().as_micros(),
        });
        let Packet::Audio(samples) = env.packet else {
            return;
        };
        let events = vad.push(&samples);
        // Keep audio from the start so the utterance's first word is not lost to the confirmation delay.
        heard.extend_from_slice(&samples);
        for ev in events {
            match ev {
                VadEvent::SpeechStarted { at_ms, detected_ms } if !in_speech => {
                    in_speech = true;
                    // SECURITY-relevant behaviour: barge-in stops the response at once (CWE-400 on the engine).
                    d.interrupt_flag()
                        .store(true, std::sync::atomic::Ordering::Release);
                    let _ = etx.send(Ev::BargeIn {
                        at: Instant::now(),
                        speech_ms: at_ms,
                        detected_ms,
                    });
                }
                VadEvent::SpeechStopped { .. } if in_speech => {
                    in_speech = false;
                    UTTER.fetch_add(1, std::sync::atomic::Ordering::AcqRel);
                    let _ = utx.send(std::mem::take(&mut heard));
                }
                _ => {}
            }
        }
    })
    .unwrap();
    drop(tx);
    let rss_loaded = rss_mib();

    mux.open(1).unwrap();
    let t_start = Instant::now();
    mux.send(1, Packet::Text("Once upon a time, in a quiet harbour town, an old lighthouse keeper climbed the stairs every evening to light the lamp for the fishing boats.".into())).unwrap();
    // Wait until the mouth is actually speaking.
    let mut events = Vec::new();
    loop {
        let e = rx
            .recv_timeout(Duration::from_secs(600))
            .expect("first speech chunk");
        let is_chunk = matches!(e, Ev::MouthChunk { .. });
        events.push(e);
        if is_chunk {
            break;
        }
    }
    let speaking_after = t_start.elapsed().as_secs_f64();
    // Microphone: 100 ms packets at real-time pace, then 1 s of silence so the VAD closes the utterance.
    // `NEXUS_NNS_DUPLEX_LEAD_S` (0..=20, default 3) seconds of room silence come first, so the mouth keeps talking
    // while the ears listen before the person speaks.
    let lead: usize = std::env::var("NEXUS_NNS_DUPLEX_LEAD_S")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|v| *v <= 20)
        .unwrap_or(3);
    let mut mic = vec![0.0f32; lead * 16_000];
    mic.extend_from_slice(&pcm);
    mic.extend(std::iter::repeat_n(0.0f32, 16_000));
    let t_mic = Instant::now();
    for (i, c) in mic.chunks(1600).enumerate() {
        let due = t_mic + Duration::from_millis(100 * i as u64);
        if let Some(w) = due.checked_duration_since(Instant::now()) {
            std::thread::sleep(w);
        }
        mux.send(1, Packet::Audio(Arc::new(c.to_vec()))).unwrap();
    }
    // Wait until the ears handled every packet, then until every utterance the VAD closed was transcribed.
    let deadline = Instant::now() + Duration::from_secs(300);
    while mux.in_flight(1) > 0 {
        assert!(Instant::now() < deadline, "ears did not drain");
        std::thread::sleep(Duration::from_millis(20));
    }
    loop {
        let heard = events
            .iter()
            .filter(|e| matches!(e, Ev::Heard { .. }))
            .count();
        let done = events.iter().any(|e| matches!(e, Ev::MouthDone { .. }));
        let utterances = UTTER.load(std::sync::atomic::Ordering::Acquire);
        if done && heard == utterances {
            break;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(
            !left.is_zero(),
            "timed out waiting for transcripts and mouth end: {events:?}"
        );
        if let Ok(e) = rx.recv_timeout(left) {
            events.push(e);
        }
    }
    let waits: Vec<u128> = events
        .iter()
        .filter_map(|e| {
            if let Ev::EarsWake { wait_us } = e {
                Some(*wait_us)
            } else {
                None
            }
        })
        .collect();
    let barge = events.iter().find_map(|e| {
        if let Ev::BargeIn {
            at,
            speech_ms,
            detected_ms,
        } = e
        {
            Some((*at, *speech_ms, *detected_ms))
        } else {
            None
        }
    });
    let done = events
        .iter()
        .find_map(|e| {
            if let Ev::MouthDone {
                at,
                cancelled,
                chunks,
                first_chunk_ms,
            } = e
            {
                Some((*at, *cancelled, *chunks, *first_chunk_ms))
            } else {
                None
            }
        })
        .unwrap();
    let heard: Vec<(String, f64)> = events
        .iter()
        .filter_map(|e| {
            if let Ev::Heard { text, asr_s } = e {
                Some((text.trim().to_string(), *asr_s))
            } else {
                None
            }
        })
        .collect();
    let text = heard
        .iter()
        .map(|h| h.0.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let asr_s = heard.iter().map(|h| h.1).sum::<f64>();
    let chunks_during_mic = events
        .iter()
        .filter(|e| matches!(e, Ev::MouthChunk { at } if *at >= t_mic))
        .count();
    let barge_ms =
        barge.map(|(at, _, _)| done.0.saturating_duration_since(at).as_secs_f64() * 1000.0);
    let mut sorted = waits.clone();
    sorted.sort_unstable();
    let p50 = sorted.get(sorted.len() / 2).copied().unwrap_or(0);
    let p99 = sorted.get(sorted.len() * 99 / 100).copied().unwrap_or(0);
    let max = sorted.last().copied().unwrap_or(0);

    // Idle: both receptors asleep in their blocking receive; their threads must not use CPU.
    std::thread::sleep(Duration::from_millis(200));
    let t0 = thread_ticks("nexus-thal-");
    std::thread::sleep(Duration::from_secs(3));
    let idle_ticks = thread_ticks("nexus-thal-") - t0;
    let rss_idle = rss_mib();

    eprintln!("speaking after {speaking_after:.1} s; mouth chunks while listening {chunks_during_mic}; ears wake p50 {p50} us p99 {p99} us max {max} us over {} packets", waits.len());
    eprintln!("barge-in: speech at {:?} ms detected at {:?} ms, mouth stopped {:?} ms after detection (cancelled {}), chunks {}", barge.map(|b| b.1), barge.map(|b| b.2), barge_ms, done.1, done.2);
    eprintln!("heard ({asr_s:.1} s): {text}");
    eprintln!("idle receptor CPU over 3 s: {idle_ticks} ticks; RSS {rss0:.0} -> loaded {rss_loaded:.0} -> idle {rss_idle:.0} MiB; mux {:?}", mux.stats());
    println!(
        "NNS_DUPLEX {}",
        serde_json::json!({
        "speaking_after_s": speaking_after, "lead_silence_s": lead, "mouth_chunks_while_listening": chunks_during_mic,
        "ears_packets": waits.len(), "ears_wake_us": {"p50": p50, "p99": p99, "max": max},
        "barge_in": {"speech_ms": barge.map(|b| b.1), "detected_ms": barge.map(|b| b.2), "mouth_stop_ms": barge_ms, "cancelled": done.1},
        "mouth_chunks": done.2, "mouth_first_chunk_ms": done.3, "transcript": text, "utterances": heard.len(), "asr_s": asr_s,
        "idle_ticks_3s": idle_ticks, "rss_mib": {"start": rss0, "loaded": rss_loaded, "idle": rss_idle}, "stats": mux.stats()})
    );

    assert!(barge.is_some(), "the VAD must hear the speech");
    assert!(done.1, "barge-in must cancel the speech");
    assert!(
        text.to_lowercase().contains("country"),
        "transcript: {text}"
    );
    assert_eq!(idle_ticks, 0, "idle receptors must not use CPU");
    drop(mux);
    asr_thread.join().unwrap();
}
