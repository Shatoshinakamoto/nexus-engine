// Index loops mirror the numbered steps of the CAP contracts they check (allowed, 2026-12-19).
#![allow(clippy::needless_range_loop)]
// =============================================================================
// File: crates/nexus-runtime/tests/fourth_mode_xii_xiii_contracts.rs
// @security NIST SP 800-53 SA-11 / SI-7 / SI-10, NIST SSDF PW.8, OWASP ASVS L2 V5.1,
//           CWE-20 / CWE-22 / CWE-125 / CWE-190 / CWE-200 / CWE-367 / CWE-400 / CWE-611 /
//           CWE-776 / CWE-798 / CWE-1333
// Purpose: FM-V contract tests for fourth mode Domains XII (multimodal world state) and
//          XIII (autonomous software engineering), thread "Build fourth-mode world state and
//          software agents" (2026-12-07). Each test checks a primitive against an
//          independent reference (brute force, a hand-built binary, a published constant) or
//          adversarial input. The FIRST doc line of each test names the CAP ids it fully
//          verifies; `scripts/fourth_mode_cap_evidence.py` ticks only those, and only from an
//          archived passing HistoryTest run.
// Scope:   unit scale. A pass shows the contract the CAP title promises holds for these
//          inputs; it is not a speed, scale or model-quality claim.
// Inputs:  synthetic in-memory data; temp directories for git / refactor tests. No network,
//          no GPU. Fake credentials are assembled at run time so no secret-shaped literal
//          is committed.
// Dependencies: the crate under test, serde_json, ring (test key generation).
// =============================================================================

use nexus_runtime::fourth_mode_swe_audit::*;
use nexus_runtime::fourth_mode_swe_harness::*;
use nexus_runtime::fourth_mode_world_parsers::*;
use nexus_runtime::fourth_mode_world_state::*;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn src(files: &[(&str, &str)]) -> SourceMap {
    files
        .iter()
        .map(|(p, t)| (p.to_string(), t.to_string()))
        .collect()
}

fn rules(f: &[Finding]) -> BTreeSet<(String, usize)> {
    f.iter().map(|x| (x.file.clone(), x.line)).collect()
}

fn tmp(label: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("nexus_xii_xiii_{label}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn noise_frame(w: u32, h: u32, seed: u64) -> Frame {
    let mut r = Rng64::new(seed);
    Frame::from_rgb(w, h, (0..w * h * 3).map(|_| r.next_u64() as u8).collect()).unwrap()
}

// =============================================================================
// Domain XII
// =============================================================================

/// CAP-442: foveated ROI slicing. A 3840x2160 frame gets a <=128 px thumbnail (<= 64 patch
/// tokens) plus a native-resolution crop of the box the `<VISION_ROI>` tag names; the crop
/// equals the source pixels byte for byte, the `art_<hash12>#bbox(x,y,w,h)` reference
/// round-trips, token savings are >= 90%, and a tag naming another artifact, a bad zoom or
/// an oversize tag is refused.
#[test]
fn cap442_foveated_roi_slicing() {
    let mut f = Frame::filled(3840, 2160, [20, 20, 20]).unwrap();
    f.fill_rect(Rect::new(3700, 2080, 100, 40), [200, 30, 30]); // the error toast
    let art = f.artifact_id();
    assert!(art.starts_with("art_") && art.len() == 16);
    let tag = format!("<VISION_ROI artifact=\"{art}\" bbox=[3700,2080,100,40] zoom=4x>");
    let req = parse_vision_roi_tag(&tag).unwrap();
    assert_eq!(req.zoom, 4);
    let plan = foveated_plan(&f, &req, 128, 16).unwrap();
    assert!(plan.thumbnail.width.max(plan.thumbnail.height) <= 128);
    assert!(
        plan.thumbnail_tokens <= 64,
        "thumb tokens {}",
        plan.thumbnail_tokens
    );
    assert_eq!((plan.roi.width, plan.roi.height), (100, 40));
    for y in 0..40 {
        for x in 0..100 {
            assert_eq!(plan.roi.get(x, y), f.get(3700 + x, 2080 + y));
        }
    }
    assert_eq!(plan.full_frame_tokens, 240 * 135);
    assert!(plan.token_savings >= 0.90, "savings {}", plan.token_savings);
    let (a, r) = parse_roi_reference(&plan.roi_ref).unwrap();
    assert_eq!((a, r), (art.clone(), Rect::new(3700, 2080, 100, 40)));
    // Out-of-frame boxes are clamped, not read past.
    let req2 = parse_vision_roi_tag(&format!(
        "<VISION_ROI artifact=\"{art}\" bbox=[3800,2100,500,500]>"
    ))
    .unwrap();
    let p2 = foveated_plan(&f, &req2, 128, 16).unwrap();
    assert_eq!((p2.roi.width, p2.roi.height), (40, 60));
    // Refusals.
    let other = Frame::filled(8, 8, [1, 2, 3]).unwrap().artifact_id();
    assert!(foveated_plan(
        &f,
        &parse_vision_roi_tag(&format!("<VISION_ROI artifact=\"{other}\" bbox=[0,0,8,8]>"))
            .unwrap(),
        128,
        16
    )
    .is_err());
    assert!(parse_vision_roi_tag(&format!(
        "<VISION_ROI artifact=\"{art}\" bbox=[0,0,8,8] zoom=3x>"
    ))
    .is_err());
    assert!(
        parse_vision_roi_tag(&format!("<VISION_ROI artifact=\"{art}\" bbox=[0,0,0,8]>")).is_err()
    );
    assert!(parse_vision_roi_tag(&"<VISION_ROI artifact=\"".repeat(30)).is_err());
    assert!(parse_roi_reference("art_ZZZZZZZZZZZZ#bbox(1,2,3,4)").is_err());
}

/// CAP-443: `<OBSERVATION_GAP duration_ms reason>` envelope. Round-trips, rejects unknown
/// reasons / zero / >24 h durations, decays binding certainty by exactly exp(-rate*s)
/// (matches the closed form), and demands a fresh frame once certainty drops below the act
/// threshold, while a short gap keeps a slow binding usable.
#[test]
fn cap443_observation_gap_world_state() {
    let g = ObservationGap::new(2500, "frames_dropped").unwrap();
    assert_eq!(
        g.envelope(),
        "<OBSERVATION_GAP duration_ms=2500 reason=frames_dropped>"
    );
    assert_eq!(ObservationGap::parse(&g.envelope()).unwrap(), g);
    assert!(ObservationGap::new(10, "because").is_err());
    assert!(ObservationGap::new(0, "capture_paused").is_err());
    assert!(ObservationGap::new(86_400_001, "capture_paused").is_err());
    assert!(ObservationGap::parse("<OBSERVATION_GAP duration_ms=5 reason=x; rm -rf>").is_err());
    let mut w = WorldState::new(0.5);
    w.observe("toast", 2.0).unwrap(); // volatile
    w.observe("menu_bar", 0.01).unwrap(); // stable
    assert!(!w.needs_fresh_frame("toast"));
    w.apply_gap(ObservationGap::new(500, "capture_paused").unwrap());
    let t = w.bindings["toast"].certainty;
    assert!((t - (-2.0f64 * 0.5).exp()).abs() < 1e-12);
    assert!(w.needs_fresh_frame("toast"), "toast certainty {t}");
    assert!(!w.needs_fresh_frame("menu_bar"));
    assert!(w.needs_fresh_frame("never_seen"));
    w.observe("toast", 2.0).unwrap();
    assert!(!w.needs_fresh_frame("toast"));
}

/// CAP-444: DOM + accessibility tree + pixel grounding in one [0,1000]^2 register. The same
/// layout captured at 1x (1280x800) and 2x (2560x1600) gives identical normalized boxes and
/// the same hit-test answer; DOM and a11y nodes for one button fuse into one element; a
/// canvas widget only the pixel detector sees is kept; normalized points map back to the
/// right physical pixel at both scales.
#[test]
fn cap444_dom_a11y_pixel_grounding() {
    let layout = |s: u32| {
        vec![
            UiNode {
                id: "submit".into(),
                role: "button".into(),
                name: "Submit".into(),
                bounds_px: Rect::new(640 * s, 400 * s, 128 * s, 40 * s),
                source: UiSource::Dom,
            },
            UiNode {
                id: "ax-17".into(),
                role: "button".into(),
                name: "Submit".into(),
                bounds_px: Rect::new(641 * s, 401 * s, 127 * s, 39 * s),
                source: UiSource::Accessibility,
            },
            UiNode {
                id: "form".into(),
                role: "form".into(),
                name: "".into(),
                bounds_px: Rect::new(320 * s, 200 * s, 640 * s, 400 * s),
                source: UiSource::Dom,
            },
            UiNode {
                id: "px-0".into(),
                role: "canvas-knob".into(),
                name: "".into(),
                bounds_px: Rect::new(100 * s, 700 * s, 50 * s, 50 * s),
                source: UiSource::Pixel,
            },
        ]
    };
    let g1 = ground_ui_nodes(&layout(1), 1280, 800, 0.8).unwrap();
    let g2 = ground_ui_nodes(&layout(2), 2560, 1600, 0.8).unwrap();
    assert_eq!(g1.len(), 3, "{g1:?}");
    assert_eq!(
        g1.iter().map(|e| e.norm).collect::<Vec<_>>(),
        g2.iter().map(|e| e.norm).collect::<Vec<_>>()
    );
    let b = g1.iter().find(|e| e.id == "submit").unwrap();
    assert_eq!(
        b.sources,
        [UiSource::Dom, UiSource::Accessibility]
            .into_iter()
            .collect()
    );
    assert_eq!(b.norm, Rect::new(500, 500, 100, 50));
    // Hit test at the button centre picks the button (smallest), not the form.
    assert_eq!(hit_test(&g1, 550, 525).unwrap().id, "submit");
    assert_eq!(hit_test(&g1, 300, 300).unwrap().id, "form");
    assert!(g1
        .iter()
        .any(|e| e.role == "canvas-knob" && e.sources == [UiSource::Pixel].into_iter().collect()));
    assert_eq!(denormalize_point(550, 525, 1280, 800), (704, 420));
    assert_eq!(denormalize_point(550, 525, 2560, 1600), (1408, 840));
    assert!(Rect::new(640, 400, 128, 40).contains(704, 420));
    let too_many: Vec<UiNode> = (0..20_001)
        .map(|i| UiNode {
            id: i.to_string(),
            role: "x".into(),
            name: "".into(),
            bounds_px: Rect::new(0, 0, 1, 1),
            source: UiSource::Dom,
        })
        .collect();
    assert!(ground_ui_nodes(&too_many, 10, 10, 0.5).is_err());
}

/// CAP-445: 16x16 macroblock XOR delta frames. On a 1920x1080 noise frame, changing three
/// separated pixels sends exactly the 3 tiles that contain them (brute-force recount) of
/// 8,160; applying the delta reconstructs the new frame bit-exactly; an unchanged frame
/// sends nothing; a tampered delta (tile outside the frame, wrong byte count) is refused.
#[test]
fn cap445_macroblock_delta_frames() {
    let a = noise_frame(1920, 1080, 7);
    let mut b = a.clone();
    for (x, y) in [(5u32, 5u32), (1000, 500), (1919, 1079)] {
        let p = b.get(x, y);
        b.set(x, y, [p[0] ^ 0x80, p[1], p[2]]);
    }
    let d = encode_delta_frame(&a, &b, 16).unwrap();
    assert_eq!(d.total_tiles, 120 * 68);
    let tiles: BTreeSet<(u32, u32)> = d.tiles.iter().map(|t| (t.tx, t.ty)).collect();
    assert_eq!(tiles, [(0, 0), (62, 31), (119, 67)].into_iter().collect());
    // Edge tile is clamped: 1080 = 67*16 + 8.
    assert_eq!(d.tiles.iter().find(|t| t.ty == 67).unwrap().rect.h, 8);
    let mut r = a.clone();
    apply_delta_frame(&mut r, &d).unwrap();
    assert_eq!(r, b);
    assert!(encode_delta_frame(&a, &a, 16).unwrap().tiles.is_empty());
    let mut bad = d.clone();
    bad.tiles[0].rect = Rect::new(1910, 1070, 16, 16);
    assert!(apply_delta_frame(&mut a.clone(), &bad).is_err());
    let mut bad2 = d.clone();
    bad2.tiles[0].rgb.pop();
    assert!(apply_delta_frame(&mut a.clone(), &bad2).is_err());
}

/// CAP-447: visual diff. SSIM of identical images is 1 (closed form); moving a button
/// 24 px yields anomaly boxes that cover every changed pixel (brute-force pixel compare)
/// and nothing far from it; the heatmap has one entry per tile.
#[test]
fn cap447_visual_diff_ssim_boxes() {
    let mut exp = noise_frame(320, 240, 3);
    exp.fill_rect(Rect::new(0, 0, 320, 240), [240, 240, 240]);
    for y in (0..240).step_by(12) {
        exp.fill_rect(Rect::new(0, y, 320, 1), [200, 200, 200]);
    }
    let mut act = exp.clone();
    exp.fill_rect(Rect::new(40, 40, 60, 20), [20, 90, 200]);
    act.fill_rect(Rect::new(64, 40, 60, 20), [20, 90, 200]);
    let same = visual_diff(&exp, &exp, 16, 0.95).unwrap();
    assert!((same.ssim - 1.0).abs() < 1e-12 && same.anomalies.is_empty());
    let d = visual_diff(&exp, &act, 16, 0.95).unwrap();
    assert_eq!(d.heatmap.len(), 20 * 15);
    assert!(d.ssim < 1.0);
    for y in 0..240 {
        for x in 0..320 {
            if exp.get(x, y) != act.get(x, y) {
                assert!(
                    d.anomalies.iter().any(|b| b.contains(x, y)),
                    "changed pixel ({x},{y}) not boxed"
                );
            }
        }
    }
    assert!(!d.anomalies.iter().any(|b| b.contains(300, 200)));
    let total: u64 = d.anomalies.iter().map(|b| b.area()).sum();
    assert!(total <= 16 * 16 * 12, "boxes too large: {total}");
    assert!(visual_diff(&exp, &noise_frame(10, 10, 1), 16, 0.9).is_err());
}

fn tone(sr: u32, ms: u32, hz: f64, amp: f64, start: usize) -> Vec<i16> {
    let n = (sr as u64 * ms as u64 / 1000) as usize;
    (0..n)
        .map(|i| {
            ((2.0 * std::f64::consts::PI * hz * (i + start) as f64 / sr as f64).sin()
                * amp
                * 32767.0) as i16
        })
        .collect()
}

/// CAP-449: full-duplex barge-in on 20 ms frames. With the assistant speaking, user speech
/// starting after 1 s of low noise is detected within 60 ms of onset (well under the
/// 150 ms turn-taking target), emits `<USER_BARGE_IN at_ms=...>` once, and is ignored while
/// the assistant is silent; non-20 ms frames are refused.
#[test]
fn cap449_barge_in_detection() {
    let sr = 16_000;
    let mut d = BargeInDetector::new(sr).unwrap();
    d.assistant_speaking = true;
    let mut rng = Rng64::new(9);
    let mut t_ms = 0u64;
    let mut hit = None;
    for _ in 0..50 {
        let noise: Vec<i16> = (0..320)
            .map(|_| (rng.next_u64() % 64) as i16 - 32)
            .collect();
        assert!(d.push_frame(&noise).unwrap().is_none());
        t_ms += 20;
    }
    let onset = t_ms;
    for k in 0..20 {
        let f = tone(sr, 20, 220.0, 0.3, k * 320);
        if let Some(b) = d.push_frame(&f).unwrap() {
            hit = Some(b);
            break;
        }
    }
    let b = hit.expect("barge-in detected");
    assert!(b.at_ms - onset <= 60, "latency {} ms", b.at_ms - onset);
    assert_eq!(b.tag, format!("<USER_BARGE_IN at_ms={}>", b.at_ms));
    assert!(!d.assistant_speaking);
    // Assistant silent: speech does not trigger.
    for k in 0..10 {
        assert!(d
            .push_frame(&tone(sr, 20, 220.0, 0.3, k * 320))
            .unwrap()
            .is_none());
    }
    assert!(d.push_frame(&[0i16; 100]).is_err());
    assert!(BargeInDetector::new(1000).is_err());
}

/// CAP-450: ternary dilated causal encoder over raw numbers. All weights are in {-1,0,1};
/// output t is unchanged when inputs after t change (causality, checked exhaustively on a
/// prefix); a 30-sample vibration burst injected at 2,000 in a 50 Hz waveform is flagged
/// within the burst; the naive-DFT spectrogram puts a 1 kHz tone's peak in the right bin.
#[test]
fn cap450_ternary_anomaly_encoder_and_spectrogram() {
    let enc = TernaryDilatedEncoder::high_pass(0.8);
    assert!(enc.kernels.iter().flatten().all(|w| (-1..=1).contains(w)));
    let sr = 4000.0f32;
    let mut x: Vec<f32> = (0..4000)
        .map(|i| (2.0 * std::f32::consts::PI * 50.0 * i as f32 / sr).sin())
        .collect();
    for (k, v) in x[2000..2030].iter_mut().enumerate() {
        *v += if k % 2 == 0 { 3.0 } else { -3.0 };
    }
    let base = enc.encode(&x).unwrap();
    let mut y = x.clone();
    for v in &mut y[1500..] {
        *v = 99.0;
    }
    assert_eq!(
        &enc.encode(&y).unwrap()[..1500],
        &base[..1500],
        "output depends on the future"
    );
    let an = enc.anomalies(&x, 4.0).unwrap();
    assert!(
        !an.is_empty() && an.iter().all(|i| (2000..2060).contains(i)),
        "{an:?}"
    );
    let bad = TernaryDilatedEncoder {
        kernels: vec![vec![2]],
        dilations: vec![1],
        ssm_decay: 0.5,
    };
    assert!(bad.encode(&x).is_err());
    let tone: Vec<f32> = (0..2048)
        .map(|i| (2.0 * std::f32::consts::PI * 1000.0 * i as f32 / 8000.0).sin())
        .collect();
    let spec = magnitude_spectrogram(&tone, 256, 128).unwrap();
    let col = &spec[3];
    let peak = col
        .iter()
        .enumerate()
        .max_by(|a, b| a.1.total_cmp(b.1))
        .unwrap()
        .0;
    assert_eq!(peak, 32); // 1000 Hz / (8000 Hz / 256)
    assert!(magnitude_spectrogram(&tone, 4096, 1).is_err());
}

/// CAP-452: privacy masking before ingestion. Default deny blacks out everything; with an
/// allow-list, only allowed windows survive, a password field inside an allowed window is
/// zeroed, and a denied window stacked on top of an allowed one hides it. Pixel counts
/// match a brute-force recount.
#[test]
fn cap452_privacy_mask_default_deny() {
    let wins = vec![
        CapturedWindow {
            handle: 1,
            app: "editor".into(),
            bounds: Rect::new(0, 0, 200, 100),
            secret_fields: vec![Rect::new(10, 10, 50, 10)],
        },
        CapturedWindow {
            handle: 2,
            app: "password-manager".into(),
            bounds: Rect::new(150, 50, 100, 100),
            secret_fields: vec![],
        },
    ];
    let mut f = Frame::filled(300, 200, [255, 255, 255]).unwrap();
    let r = mask_frame(&mut f, &wins, &PrivacyPolicy::default());
    assert_eq!(r.visible_pixels, 0);
    assert!(f.rgb.iter().all(|b| *b == 0));
    let mut f = Frame::filled(300, 200, [255, 255, 255]).unwrap();
    let pol = PrivacyPolicy {
        allowed_apps: ["editor".to_string()].into_iter().collect(),
    };
    let r = mask_frame(&mut f, &wins, &pol);
    let expect_visible = (0..200u32)
        .flat_map(|y| (0..300u32).map(move |x| (x, y)))
        .filter(|(x, y)| {
            Rect::new(0, 0, 200, 100).contains(*x, *y)
                && !Rect::new(10, 10, 50, 10).contains(*x, *y)
                && !Rect::new(150, 50, 100, 100).contains(*x, *y)
        })
        .count() as u64;
    assert_eq!(r.visible_pixels, expect_visible);
    assert_eq!(r.allowed_windows, vec![1]);
    assert_eq!(f.get(20, 15), [0, 0, 0]); // password field
    assert_eq!(f.get(160, 60), [0, 0, 0]); // denied window on top
    assert_eq!(f.get(100, 80), [255, 255, 255]); // allowed area
    assert_eq!(f.get(250, 180), [0, 0, 0]); // desktop outside any window
}

/// CAP-453: typed media-generator broker. A Mermaid `diagram.render` spec renders to SVG
/// through the registered worker and is archived under the SHA-256 of its bytes with the
/// spec's digest (recomputed independently); a tone spec yields a valid WAV of the right
/// length; specs out of contract, kinds with no authorized worker, and bad Mermaid are
/// refused without archiving anything.
#[test]
fn cap453_media_generator_broker() {
    use sha2::{Digest, Sha256};
    let mut b = MediaBroker::default();
    b.register(Box::new(MermaidSvgWorker));
    b.register(Box::new(ToneWavWorker));
    let spec = MediaSpec::DiagramRender {
        mermaid: "graph TD\nA-->B\nB-->C\nA-->C".into(),
    };
    let art = b.generate(&spec).unwrap();
    assert_eq!(art.sha256, hex::encode(Sha256::digest(&art.bytes)));
    assert_eq!(
        art.spec_sha256,
        hex::encode(Sha256::digest(
            serde_json::to_vec(
                &json!({"kind":"diagram.render","mermaid":"graph TD\nA-->B\nB-->C\nA-->C"})
            )
            .unwrap()
        ))
    );
    let svg = String::from_utf8(art.bytes.clone()).unwrap();
    for n in ["A", "B", "C"] {
        assert!(svg.contains(&format!("<rect id=\"{n}\"")));
    }
    assert_eq!(svg.matches("<line").count(), 3);
    assert_eq!(art.mime, "image/svg+xml");
    let wav = b
        .generate(&MediaSpec::AudioSynthesize {
            tone_hz: 440,
            duration_ms: 250,
            sample_rate: 16_000,
        })
        .unwrap();
    assert_eq!(&wav.bytes[0..4], b"RIFF");
    assert_eq!(wav.bytes.len(), 44 + 4000 * 2);
    assert_eq!(b.archive.len(), 2);
    assert!(b
        .generate(&MediaSpec::ImageGenerate {
            prompt: "x".into(),
            width: 512,
            height: 512
        })
        .is_err()); // no worker
    assert!(b
        .generate(&MediaSpec::AudioSynthesize {
            tone_hz: 5,
            duration_ms: 10,
            sample_rate: 16_000
        })
        .is_err());
    assert!(b
        .generate(&MediaSpec::DiagramRender {
            mermaid: "graph TD\nA-->B<script>".into()
        })
        .is_err());
    assert!(b
        .generate(&MediaSpec::DiagramRender {
            mermaid: "sequenceDiagram\nA->>B: hi".into()
        })
        .is_err());
    assert_eq!(b.archive.len(), 2);
}

/// CAP-454: cross-modal entity binding. The grounded "Submit" button (ROI ref) binds to the
/// JSX line declaring `id='submit'` (and `id="submit"` / `id={"submit"}` forms), id
/// matches rank before label matches, and an element with no id binds by its visible label.
#[test]
fn cap454_cross_modal_entity_binding() {
    let files: BTreeMap<String, String> = [
        ("src/App.tsx".to_string(), "export function App() {\n  return (\n    <form>\n      <button id='submit' className=\"red\">Submit</button>\n    </form>\n  );\n}\n".to_string()),
        ("src/Other.tsx".to_string(), "<a href=\"/x\">Submit</a>\n<button id={\"cancel\"}>Cancel</button>\n".to_string()),
    ]
    .into_iter()
    .collect();
    let roi = roi_reference("art_1a2b3c4d5e6f", Rect::new(640, 400, 128, 40));
    let b = bind_element_to_source(&roi, "submit", "Submit", &files);
    assert_eq!(
        (b[0].file.as_str(), b[0].line, b[0].matched_by.as_str()),
        ("src/App.tsx", 4, "id")
    );
    assert_eq!(b[0].roi_ref, "art_1a2b3c4d5e6f#bbox(640,400,128,40)");
    assert!(b.iter().skip(1).all(|x| x.matched_by == "text"));
    let c = bind_element_to_source(&roi, "cancel", "", &files);
    assert_eq!(
        (c.len(), c[0].file.as_str(), c[0].line),
        (1, "src/Other.tsx", 2)
    );
    let t = bind_element_to_source(&roi, "", "Submit", &files);
    assert_eq!(t.len(), 2);
    assert!(t.iter().all(|x| x.matched_by == "text"));
}

/// CAP-455: SVG synthesis with raster loopback. A layout with an off-canvas rect, two
/// overlapping shapes and a low-contrast fill is caught by rasterization (overlap pixels
/// counted from the coverage buffer); self-correction returns a layout whose raster has no
/// pixel covered twice, nothing off-canvas and every fill >= 4.5:1 contrast; scripts,
/// entities and event handlers are refused at parse time.
#[test]
fn cap455_svg_raster_loopback() {
    let svg = "<svg width=\"200\" height=\"100\" data-bg=\"#ffffff\"><rect id=\"a\" x=\"10\" y=\"10\" width=\"60\" height=\"40\" fill=\"#003366\"/><rect id=\"b\" x=\"40\" y=\"20\" width=\"60\" height=\"40\" fill=\"#663300\"/><circle id=\"c\" cx=\"195\" cy=\"50\" r=\"20\" fill=\"#000000\"/><rect id=\"d\" x=\"120\" y=\"70\" width=\"20\" height=\"20\" fill=\"#eeeeee\"/></svg>";
    let doc = SvgDoc::parse(svg).unwrap();
    let rep = svg_loopback_check(&doc, 4.5).unwrap();
    assert_eq!(rep.off_canvas, vec!["c".to_string()]);
    assert!(
        rep.overlapping_pixels >= 30 * 30,
        "{}",
        rep.overlapping_pixels
    );
    assert_eq!(rep.low_contrast, vec!["d".to_string()]);
    let (fixed, rep2) = svg_self_correct(&doc, 4.5).unwrap();
    assert!(rep2.clean());
    let (_, cover) = SvgDoc::parse(&fixed.to_svg()).unwrap().rasterize().unwrap();
    assert!(cover.iter().all(|c| *c <= 1));
    assert!((contrast_ratio([0, 0, 0], [255, 255, 255]) - 21.0).abs() < 1e-9);
    for evil in [
        "<!DOCTYPE x [<!ENTITY a \"b\">]><svg width=\"1\" height=\"1\"></svg>",
        "<svg width=\"1\" height=\"1\"><script>alert(1)</script></svg>",
        "<svg width=\"1\" height=\"1\" onload=\"x()\"></svg>",
        "<svg width=\"1\" height=\"1\"><image href=\"http://x\"/></svg>",
        "<svg width=\"99999\" height=\"1\"></svg>",
    ] {
        assert!(SvgDoc::parse(evil).is_err(), "{evil}");
    }
}

/// CAP-458: PCAP dissector. A hand-built little-endian capture with an IPv4 TCP TLS
/// ClientHello (SNI "api.example.org"), an IPv4 UDP DNS packet and an IPv6 TCP packet is
/// decoded to the exact addresses, ports, flows and payload offsets; a nanosecond
/// big-endian capture decodes too; truncated and malformed records are skipped, never read
/// past; bad magic is refused.
#[test]
fn cap458_pcap_dissector() {
    fn client_hello(host: &str) -> Vec<u8> {
        let mut ext = Vec::new();
        let name = host.as_bytes();
        let sni_body: Vec<u8> = [
            &((name.len() + 3) as u16).to_be_bytes()[..],
            &[0u8],
            &(name.len() as u16).to_be_bytes(),
            name,
        ]
        .concat();
        ext.extend_from_slice(&0u16.to_be_bytes());
        ext.extend_from_slice(&(sni_body.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni_body);
        let mut hs = vec![0x03, 0x03];
        hs.extend_from_slice(&[7u8; 32]);
        hs.push(0); // session id
        hs.extend_from_slice(&2u16.to_be_bytes());
        hs.extend_from_slice(&[0x13, 0x01]);
        hs.extend_from_slice(&[1, 0]);
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ext);
        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&((hs.len() + 4) as u16).to_be_bytes());
        rec.push(0x01);
        rec.extend_from_slice(&(hs.len() as u32).to_be_bytes()[1..]);
        rec.extend_from_slice(&hs);
        rec
    }
    fn eth(ethertype: u16, l3: &[u8]) -> Vec<u8> {
        [&[0u8; 12][..], &ethertype.to_be_bytes(), l3].concat()
    }
    fn ipv4(proto: u8, src: [u8; 4], dst: [u8; 4], l4: &[u8]) -> Vec<u8> {
        let mut h = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, proto, 0, 0];
        h.extend_from_slice(&src);
        h.extend_from_slice(&dst);
        h.extend_from_slice(l4);
        h
    }
    fn tcp(sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
        let mut h = [&sp.to_be_bytes()[..], &dp.to_be_bytes()].concat();
        h.extend_from_slice(&[0; 8]);
        h.push(5 << 4);
        h.extend_from_slice(&[0; 7]);
        h.extend_from_slice(payload);
        h
    }
    fn rec(le: bool, sec: u32, frac: u32, data: &[u8], incl: Option<u32>) -> Vec<u8> {
        let f = |v: u32| if le { v.to_le_bytes() } else { v.to_be_bytes() };
        [
            &f(sec)[..],
            &f(frac),
            &f(incl.unwrap_or(data.len() as u32)),
            &f(data.len() as u32),
            data,
        ]
        .concat()
    }
    let hello = client_hello("api.example.org");
    let p1 = eth(
        0x0800,
        &ipv4(
            6,
            [10, 0, 0, 2],
            [93, 184, 216, 34],
            &tcp(50000, 443, &hello),
        ),
    );
    let udp = [
        &53000u16.to_be_bytes()[..],
        &53u16.to_be_bytes(),
        &[0, 12, 0, 0],
        b"dnsq",
    ]
    .concat();
    let p2 = eth(0x0800, &ipv4(17, [10, 0, 0, 2], [10, 0, 0, 1], &udp));
    let mut v6 = vec![0x60, 0, 0, 0, 0, 0, 6, 64];
    v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    v6.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    v6.extend_from_slice(&tcp(1234, 80, b"GET /"));
    let p3 = eth(0x86DD, &v6);
    let mut cap = vec![
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0,
    ];
    cap.extend(rec(true, 100, 5, &p1, None));
    cap.extend(rec(true, 100, 6, &p2, None));
    cap.extend(rec(true, 101, 0, &p3, None));
    cap.extend(rec(true, 102, 0, &eth(0x0800, &[0x45, 0, 0]), None)); // malformed IPv4
    let m = dissect_pcap(&cap).unwrap();
    assert_eq!(m.packets.len(), 3);
    assert_eq!(m.skipped, 1);
    let a = &m.packets[0];
    assert_eq!(
        (
            a.src.as_str(),
            a.dst.as_str(),
            a.proto.as_str(),
            a.src_port,
            a.dst_port
        ),
        ("10.0.0.2", "93.184.216.34", "tcp", Some(50000), Some(443))
    );
    assert_eq!(a.tls_sni.as_deref(), Some("api.example.org"));
    assert_eq!(a.ts_ns, 100_000_005_000);
    assert_eq!(
        &cap[a.payload_offset..a.payload_offset + a.payload_len],
        &hello[..]
    );
    assert_eq!(
        (
            m.packets[1].proto.as_str(),
            m.packets[1].dst_port,
            m.packets[1].payload_len
        ),
        ("udp", Some(53), 4)
    );
    assert_eq!(
        (m.packets[2].src.as_str(), m.packets[2].dst.as_str()),
        ("2001:db8::1", "2001:db8::2")
    );
    assert_eq!(
        m.sni_hosts.iter().cloned().collect::<Vec<_>>(),
        vec!["api.example.org".to_string()]
    );
    assert_eq!(m.flows.len(), 3);
    // Big-endian nanosecond capture; truncated last record is skipped.
    let mut be = vec![
        0xa1, 0xb2, 0x3c, 0x4d, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 1,
    ];
    be.extend(rec(false, 1, 7, &p2, None));
    be.extend(rec(false, 2, 0, &p1, Some(5000))[..40].to_vec());
    let mb = dissect_pcap(&be).unwrap();
    assert_eq!(
        (mb.packets.len(), mb.packets[0].ts_ns, mb.skipped),
        (1, 1_000_000_007, 1)
    );
    assert!(dissect_pcap(b"not a pcap at all.......").is_err());
    // SNI parser refuses lengths past the buffer.
    let mut evil = client_hello("a.b");
    let n = evil.len();
    evil[n - 4] = 0xff;
    assert_eq!(tls_client_hello_sni(&evil), None);
}

/// CAP-459: flamegraph fusion. Folded stacks are summarized into self and inclusive sample
/// counts that equal a brute-force recount, a recursive frame is counted once per stack
/// inclusively, the top-k hot paths come out in order, and malformed / overflowing input
/// is refused.
#[test]
fn cap459_flamegraph_hot_paths() {
    let folded = "main;parse;lex 120\nmain;parse;lex 30\nmain;eval;eval;add 50\nmain;eval;mul 10\nmain;io 5\n";
    let s = summarize_folded_stacks(folded, 2).unwrap();
    assert_eq!(s.total_samples, 215);
    assert_eq!(s.self_samples["lex"], 150);
    assert_eq!(s.inclusive_samples["main"], 215);
    assert_eq!(s.inclusive_samples["eval"], 60); // recursion counted once per stack
    assert_eq!(s.inclusive_samples["parse"], 150);
    assert_eq!(
        s.hot_paths,
        vec![
            ("main;parse;lex".to_string(), 150),
            ("main;eval;eval;add".to_string(), 50)
        ]
    );
    assert!(summarize_folded_stacks("main;x notanumber", 3).is_err());
    assert!(summarize_folded_stacks(&format!("a {}\nb 1\n", u64::MAX), 3).is_err());
    assert!(summarize_folded_stacks(&format!("{} 1", vec!["f"; 600].join(";")), 3).is_err());
}

/// CAP-460: one monotonic timeline. Logs, metrics, packets and frames stamped by four
/// clocks with different offsets are aligned by sync points onto one nanosecond clock;
/// `query(T0..T1)` returns exactly the events a brute-force filter returns, in order;
/// unsynced sources and negative aligned times are refused.
#[test]
fn cap460_multi_sensor_timeline() {
    let mut t = Timeline::default();
    t.sync_source("app-log", 1_000, 10_000_000);
    t.sync_source("prom", 0, 9_999_000);
    t.sync_source("pcap", 5_000_000_000, 10_000_000);
    t.sync_source("screen", 42, 10_000_042);
    let mut want = Vec::new();
    let mut rng = Rng64::new(4);
    for i in 0..400u64 {
        let (src, kind, off): (&str, SensorKind, i128) = match i % 4 {
            0 => ("app-log", SensorKind::Log, 10_000_000 - 1_000),
            1 => ("prom", SensorKind::Metric, 9_999_000),
            2 => ("pcap", SensorKind::Network, 10_000_000 - 5_000_000_000),
            _ => ("screen", SensorKind::Frame, 10_000_000),
        };
        let aligned = 10_000_000 + rng.next_u64() % 1_000_000_000;
        let local = (aligned as i128 - off) as u64;
        assert_eq!(
            t.insert(src, local, kind, &format!("art_{i:012x}"), "e")
                .unwrap(),
            aligned
        );
        want.push(aligned);
    }
    let (t0, t1) = (200_000_000, 600_000_000);
    let got: Vec<u64> = t.query(t0, t1).iter().map(|e| e.t_ns).collect();
    let mut exp: Vec<u64> = want
        .iter()
        .copied()
        .filter(|x| (t0..t1).contains(x))
        .collect();
    exp.sort();
    assert_eq!(got, exp);
    assert!(t.insert("unknown", 1, SensorKind::Log, "a", "b").is_err());
    t.sync_source("bad", 10, 0);
    assert!(t.insert("bad", 0, SensorKind::Log, "a", "b").is_err());
}

/// CAP-462: adaptive resolution pyramid. Tight SLAs or low uncertainty pick 128 px, a
/// moderate budget picks 512, only a large budget with high uncertainty picks 2048 (the
/// choice is monotone in both inputs over a grid); the pyramid levels have the right
/// longer sides and never upscale.
#[test]
fn cap462_adaptive_resolution_pyramid() {
    assert_eq!(choose_resolution(20, 0.9), 128);
    assert_eq!(choose_resolution(1000, 0.1), 128);
    assert_eq!(choose_resolution(200, 0.9), 512);
    assert_eq!(choose_resolution(1000, 0.9), 2048);
    for b in (0..2000).step_by(25) {
        for u in 0..=20 {
            let u = u as f64 / 20.0;
            assert!(choose_resolution(b, u) <= choose_resolution(b + 25, u));
            assert!(choose_resolution(b, u) <= choose_resolution(b, (u + 0.05).min(1.0)));
        }
    }
    let f = noise_frame(3000, 1500, 2);
    let p = resolution_pyramid(&f).unwrap();
    assert_eq!(
        p.iter().map(|l| l.width.max(l.height)).collect::<Vec<_>>(),
        vec![128, 512, 2048]
    );
    let small = resolution_pyramid(&noise_frame(300, 200, 1)).unwrap();
    assert_eq!(small[2].width, 300);
}

/// CAP-466: cross-modal contradiction. A log saying the tests passed while the screenshot is
/// a uniform white screen is flagged; a log reporting a panic while the UI renders is
/// flagged; agreeing pairs are not.
#[test]
fn cap466_cross_modal_contradiction() {
    let blank = Frame::filled(320, 200, [255, 255, 255]).unwrap();
    let ui = noise_frame(320, 200, 5);
    let c = cross_modal_contradiction("test result: ok. 12 passed; exit code 0", &blank).unwrap();
    assert_eq!(
        (c.log_claim.as_str(), c.visual_fact.as_str()),
        ("success", "blank screen")
    );
    let c2 = cross_modal_contradiction("thread 'main' panicked at src/app.rs:10", &ui).unwrap();
    assert_eq!(c2.visual_fact, "UI rendered");
    assert!(cross_modal_contradiction("test result: ok. exit code 0", &ui).is_none());
    assert!(cross_modal_contradiction("thread 'main' panicked", &blank).is_none());
    assert!(frame_is_blank(&blank, 2.0) && !frame_is_blank(&ui, 2.0));
}

/// CAP-468: keyframe archival. 120 frames with 3 scene cuts and small sensor noise archive
/// exactly 4 keyframes at the cut indices; a repeated scene is stored once (SHA-256
/// dedupe); every anchor is a unit-length 512-D vector and identical frames get identical
/// anchors.
#[test]
fn cap468_keyframe_archive() {
    // Three visually distinct scenes (random-noise frames all average to the same grey
    // thumbnail, so they would rightly not count as scene cuts).
    let dark = Frame::filled(160, 90, [20, 20, 20]).unwrap();
    let bright = Frame::filled(160, 90, [230, 230, 230]).unwrap();
    let mut split = Frame::filled(160, 90, [20, 20, 20]).unwrap();
    split.fill_rect(Rect::new(80, 0, 80, 90), [240, 240, 240]);
    let scenes = [dark, bright, split];
    let mut a = KeyframeArchive::new(20.0);
    let mut kept = Vec::new();
    for i in 0..120usize {
        let s = match i {
            0..=29 => 0,
            30..=59 => 1,
            60..=89 => 2,
            _ => 0,
        };
        let mut f = scenes[s].clone();
        let p = f.get((i % 160) as u32, 0);
        f.set((i % 160) as u32, 0, [p[0].wrapping_add(1), p[1], p[2]]); // sensor noise
        if i % 30 == 0 {
            f = scenes[s].clone();
        }
        if a.offer(&f).unwrap() {
            kept.push(i);
        }
    }
    assert_eq!(kept, vec![0, 30, 60, 90]);
    assert_eq!(a.stored.len(), 3, "scene 0 stored once");
    for k in &a.keyframes {
        assert_eq!(k.anchor.len(), 512);
        assert!((k.anchor.iter().map(|x| x * x).sum::<f32>() - 1.0).abs() < 1e-4);
    }
    assert_eq!(a.keyframes[0].anchor, a.keyframes[3].anchor);
    assert_ne!(a.keyframes[0].anchor, a.keyframes[1].anchor);
}

/// CAP-471: multi-monitor topology. A 150% laptop panel at the origin plus a 100% monitor
/// to its left (negative x) map global logical points to the right monitor and physical
/// pixel and back; points in the gap map nowhere; overlapping monitors, duplicate ids and
/// absurd scales are refused.
#[test]
fn cap471_display_topology() {
    let t = DisplayTopology::new(vec![
        Monitor {
            monitor_id: 1,
            logical_x: 0,
            logical_y: 0,
            logical_w: 1280,
            logical_h: 800,
            dpi_scale: 1.5,
        },
        Monitor {
            monitor_id: 2,
            logical_x: -1920,
            logical_y: -280,
            logical_w: 1920,
            logical_h: 1080,
            dpi_scale: 1.0,
        },
    ])
    .unwrap();
    assert_eq!(t.to_physical(100, 100), Some((1, 150, 150)));
    assert_eq!(t.to_physical(-1, 0), Some((2, 1919, 280)));
    assert_eq!(t.to_physical(-1920, -280), Some((2, 0, 0)));
    assert_eq!(t.to_physical(500, 900), None);
    for (gx, gy) in [
        (0i64, 0i64),
        (1279, 799),
        (-1920, 799),
        (-5, -100),
        (640, 400),
    ] {
        let (m, px, py) = t.to_physical(gx, gy).unwrap();
        assert_eq!(t.to_logical(m, px, py), Some((gx, gy)));
    }
    let m = |id, x| Monitor {
        monitor_id: id,
        logical_x: x,
        logical_y: 0,
        logical_w: 100,
        logical_h: 100,
        dpi_scale: 1.0,
    };
    assert!(DisplayTopology::new(vec![m(1, 0), m(2, 50)]).is_err());
    assert!(DisplayTopology::new(vec![m(1, 0), m(1, 200)]).is_err());
    assert!(DisplayTopology::new(vec![Monitor {
        dpi_scale: 9.0,
        ..m(1, 0)
    }])
    .is_err());
}

/// CAP-472: shared `pts_us` anchoring. 48 kHz audio stamped from sample positions never
/// drifts over a 10-hour stream (exact integer formula vs. u128 reference); 29.97 fps
/// (30000/1001) video frames are stamped exactly; an audio event maps to the nearest video
/// frame (brute force over neighbours); device-clock drift is measured exactly.
#[test]
fn cap472_av_pts_sync() {
    let sr = 48_000;
    let ten_h = 48_000u64 * 36_000;
    assert_eq!(audio_pts_us(ten_h, sr), 36_000_000_000);
    assert_eq!(audio_pts_us(960, sr), 20_000);
    assert_eq!(video_pts_us(30_000, 30_000, 1001), 1_001_000_000);
    let mut rng = Rng64::new(11);
    for _ in 0..2000 {
        let pts = rng.next_u64() % 3_600_000_000;
        let n = nearest_video_frame(pts, 30_000, 1001);
        let d = |i: u64| (video_pts_us(i, 30_000, 1001) as i64 - pts as i64).abs();
        let best = (n.saturating_sub(2)..=n + 2)
            .min_by_key(|i| (d(*i), *i))
            .unwrap();
        assert_eq!(d(n), d(best), "pts {pts}: got {n}, best {best}");
    }
    assert_eq!(av_drift_us(48_000, sr, 1_000_250), 250);
    assert!(audio_pts_us(u64::MAX / 2, 8000) > 0);
}

/// CAP-479: golden UI snapshot. The generated suite asserts existence, bounds, accessible
/// names and WCAG 2.2 24 px target size for interactive nodes; the captured state passes;
/// a moved button, a missing node, an unlabelled button and a 16 px icon button each fail
/// exactly their assertion; the snapshot is content-addressed by the frame.
#[test]
fn cap479_golden_snapshot_suite() {
    let f = noise_frame(200, 100, 8);
    let nodes = vec![
        UiNode {
            id: "ok".into(),
            role: "button".into(),
            name: "OK".into(),
            bounds_px: Rect::new(10, 10, 80, 30),
            source: UiSource::Accessibility,
        },
        UiNode {
            id: "title".into(),
            role: "heading".into(),
            name: "Settings".into(),
            bounds_px: Rect::new(10, 50, 180, 20),
            source: UiSource::Accessibility,
        },
    ];
    let g = golden_snapshot(&f, &nodes, 2);
    assert_eq!(g.artifact, f.artifact_id());
    assert_eq!(g.suite.len(), 2 + 2 + 2);
    assert!(run_golden_suite(&g.suite, &nodes).is_empty());
    let mut moved = nodes.clone();
    moved[0].bounds_px.x = 20;
    assert_eq!(
        run_golden_suite(&g.suite, &moved),
        vec![UiAssertion::BoundsWithin {
            id: "ok".into(),
            expected: Rect::new(10, 10, 80, 30),
            tolerance: 2
        }]
    );
    let missing = vec![nodes[0].clone()];
    assert_eq!(run_golden_suite(&g.suite, &missing).len(), 2);
    let mut unnamed = nodes.clone();
    unnamed[0].name = " ".into();
    assert_eq!(
        run_golden_suite(&g.suite, &unnamed),
        vec![UiAssertion::HasAccessibleName { id: "ok".into() }]
    );
    let tiny = vec![UiNode {
        id: "x".into(),
        role: "button".into(),
        name: "Close".into(),
        bounds_px: Rect::new(0, 0, 16, 16),
        source: UiSource::Dom,
    }];
    let gt = golden_snapshot(&f, &tiny, 0);
    assert_eq!(
        run_golden_suite(&gt.suite, &tiny),
        vec![UiAssertion::MinTargetSize {
            id: "x".into(),
            px: 24
        }]
    );
}

/// CAP-464: 3D / CAD concept mapper. OBJ (with quads and negative indices), binary STL and
/// ASCII STL give the right vertex / triangle counts and bounding boxes; a glTF scene
/// graph's depth and roots are found and cycles are refused; URDF joints, limits and the
/// root link are extracted, DOCTYPE/ENTITY is refused (XXE / billion laughs); octant
/// queries return exactly the points a brute-force box filter returns.
#[test]
fn cap464_mesh_scene_mapper() {
    let obj = "v 0 0 0\nv 1 0 0\nv 1 1 0\nv 0 1 0\nv 0 0 2\nf 1 2 3 4\nf -1 -2 -3\n";
    let (m, _) = parse_obj(obj).unwrap();
    assert_eq!(
        (m.vertices, m.triangles, m.aabb_max),
        (5, 3, [1.0, 1.0, 2.0])
    );
    assert!(m.concept_line().len() < 120);
    assert!(parse_obj("v 0 0 0\nf 1 2 3\n").is_err());
    let mut stl = vec![0u8; 80];
    stl.extend_from_slice(&2u32.to_le_bytes());
    for tri in [
        [[0f32, 0., 0.], [1., 0., 0.], [0., 1., 0.]],
        [[0., 0., 0.], [0., 1., 0.], [0., 0., -3.]],
    ] {
        stl.extend_from_slice(&[0u8; 12]);
        for v in tri {
            for c in v {
                stl.extend_from_slice(&c.to_le_bytes());
            }
        }
        stl.extend_from_slice(&[0, 0]);
    }
    let (s, _) = parse_stl(&stl).unwrap();
    assert_eq!(
        (s.format.as_str(), s.triangles, s.aabb_min),
        ("stl-binary", 2, [0.0, 0.0, -3.0])
    );
    let ascii = "solid t\nfacet normal 0 0 1\nouter loop\nvertex 0 0 0\nvertex 2 0 0\nvertex 0 2 0\nendloop\nendfacet\nendsolid t\n";
    assert_eq!(parse_stl(ascii.as_bytes()).unwrap().0.triangles, 1);
    let g = parse_gltf_json(r#"{"nodes":[{"children":[1,2]},{"children":[3]},{},{"mesh":0}],"meshes":[{"primitives":[{},{}]}]}"#).unwrap();
    assert_eq!(
        (g.nodes, g.max_depth, g.roots.clone(), g.primitives),
        (4, 3, vec![0], 2)
    );
    assert!(parse_gltf_json(r#"{"nodes":[{"children":[1]},{"children":[0]}]}"#).is_err());
    assert!(parse_gltf_json(r#"{"nodes":[{"children":[9]}]}"#).is_err());
    let urdf = r#"<robot name="arm"><link name="base"/><link name="l1"/><link name="l2"/>
<joint name="shoulder" type="revolute"><parent link="base"/><child link="l1"/><limit lower="-1.57" upper="1.57" effort="1" velocity="1"/></joint>
<joint name="elbow" type="prismatic"><parent link="l1"/><child link="l2"/></joint></robot>"#;
    let (j, root) = parse_urdf_joints(urdf).unwrap();
    assert_eq!(root, "base");
    assert_eq!(
        (j.len(), j[0].limits, j[1].kind.as_str()),
        (2, Some((-1.57, 1.57)), "prismatic")
    );
    assert!(parse_urdf_joints("<!DOCTYPE r [<!ENTITY a \"aaaa\">]><robot/>").is_err());
    let mut rng = Rng64::new(3);
    let pts: Vec<[f32; 3]> = (0..2000)
        .map(|_| {
            [
                (rng.next_u64() % 1000) as f32,
                (rng.next_u64() % 1000) as f32,
                (rng.next_u64() % 1000) as f32,
            ]
        })
        .collect();
    let got = octree_query(&pts, "octant:5/2").unwrap();
    let (lo, hi) = (
        pts.iter().fold([f32::MAX; 3], |a, p| {
            [a[0].min(p[0]), a[1].min(p[1]), a[2].min(p[2])]
        }),
        pts.iter().fold([f32::MIN; 3], |a, p| {
            [a[0].max(p[0]), a[1].max(p[1]), a[2].max(p[2])]
        }),
    );
    let mid = |a: f32, b: f32| (a + b) / 2.0;
    // octant 5 = x upper, z upper; then octant 2 = y upper within it.
    let (x0, x1) = (mid(lo[0], hi[0]), hi[0]);
    let (z0, z1) = (mid(lo[2], hi[2]), hi[2]);
    let (y0, y1) = (mid(lo[1], mid(lo[1], hi[1])), mid(lo[1], hi[1]));
    let (xa, xb) = (x0, mid(x0, x1));
    let (za, zb) = (z0, mid(z0, z1));
    let brute: Vec<usize> = pts
        .iter()
        .enumerate()
        .filter(|(_, p)| {
            p[0] >= xa && p[0] <= xb && p[1] >= y0 && p[1] <= y1 && p[2] >= za && p[2] <= zb
        })
        .map(|(i, _)| i)
        .collect();
    assert_eq!(got, brute);
    assert!(octree_query(&pts, "octant:9").is_err());
}

/// CAP-474: geospatial co-processor. Haversine Paris-London is 343.6 km +- 0.5 km and
/// symmetric; point-in-polygon on a GeoJSON polygon with a hole matches expectations at
/// interior, hole and exterior points; the STR R-tree returns exactly the brute-force set
/// for 300 random queries over 5,000 boxes while visiting fewer nodes than a scan; invalid
/// GeoJSON (open ring, out-of-range coordinates) is refused.
#[test]
fn cap474_geospatial_coprocessor() {
    let d = haversine_m(2.3522, 48.8566, -0.1276, 51.5072);
    assert!((d - 343_600.0).abs() < 500.0, "{d}");
    assert!((d - haversine_m(-0.1276, 51.5072, 2.3522, 48.8566)).abs() < 1e-6);
    let poly = json!({"type":"Polygon","coordinates":[[[0,0],[10,0],[10,10],[0,10],[0,0]],[[4,4],[6,4],[6,6],[4,6],[4,4]]]});
    let rings = geojson_polygon_rings(&poly).unwrap();
    assert!(point_in_polygon(2.0, 2.0, &rings));
    assert!(!point_in_polygon(5.0, 5.0, &rings));
    assert!(!point_in_polygon(11.0, 5.0, &rings));
    assert!(
        geojson_polygon_rings(&json!({"type":"Polygon","coordinates":[[[0,0],[1,0],[1,1]]]}))
            .is_err()
    );
    assert!(geojson_polygon_rings(
        &json!({"type":"Polygon","coordinates":[[[0,0],[200,0],[1,1],[0,0]]]})
    )
    .is_err());
    let mut rng = Rng64::new(21);
    let mut f = || (rng.next_u64() % 100_000) as f64 / 100_000.0;
    let boxes: Vec<GeoBox> = (0..5000)
        .map(|_| {
            let (x, y) = (f() * 360.0 - 180.0, f() * 170.0 - 85.0);
            GeoBox {
                min_lon: x,
                min_lat: y,
                max_lon: x + f() * 2.0,
                max_lat: y + f() * 2.0,
            }
        })
        .collect();
    let t = StrRTree::build(&boxes).unwrap();
    let mut visited_total = 0;
    for _ in 0..300 {
        let (x, y) = (f() * 360.0 - 180.0, f() * 170.0 - 85.0);
        let q = GeoBox {
            min_lon: x,
            min_lat: y,
            max_lon: x + 5.0,
            max_lat: y + 5.0,
        };
        let (got, visited) = t.query(&q);
        let brute: Vec<usize> = boxes
            .iter()
            .enumerate()
            .filter(|(_, b)| b.intersects(&q))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(got, brute);
        visited_total += visited;
    }
    assert!(
        visited_total / 300 < 5000,
        "R-tree should prune: avg {}",
        visited_total / 300
    );
}

/// CAP-475: spreadsheet formula DAG. A CSV with SUM / AVERAGE / MAX over ranges and chained
/// cell formulas evaluates to hand-computed values; perturbing one input recomputes exactly
/// its downstream cells (and the new values match a full recompute); circular references,
/// unknown functions, text cells and 65-deep nesting are refused.
#[test]
fn cap475_spreadsheet_formula_dag() {
    let csv = "10,20,=A1+B1\n30,40,=SUM(A1:B2)\n=AVERAGE(A1:A2),=MAX(A1:B2)*2,=C1/C2\n=A3-1,,\n";
    let mut s = Sheet::from_csv(csv).unwrap();
    assert_eq!(s.value("C1"), Some(30.0));
    assert_eq!(s.value("C2"), Some(100.0));
    assert_eq!(s.value("A3"), Some(20.0));
    assert_eq!(s.value("B3"), Some(80.0));
    assert_eq!(s.value("C3"), Some(0.3));
    assert_eq!(s.value("A4"), Some(19.0));
    let touched: BTreeSet<String> = s.perturb("B2", 140.0).unwrap().into_iter().collect();
    assert_eq!(
        touched,
        ["C2", "B3", "C3"].iter().map(|x| x.to_string()).collect()
    );
    let fresh = Sheet::from_csv(&csv.replace("30,40", "30,140")).unwrap();
    for c in ["C1", "C2", "A3", "B3", "C3", "A4"] {
        assert_eq!(s.value(c), fresh.value(c), "{c}");
    }
    assert!(Sheet::from_csv("=B1,=A1\n")
        .unwrap_err()
        .to_string()
        .contains("circular"));
    assert!(Sheet::from_csv("=FOO(A1:A2)\n").is_err());
    assert!(Sheet::from_csv("hello\n").is_err());
    assert!(parse_formula(&format!("{}1{}", "(".repeat(65), ")".repeat(65))).is_err());
    assert!(expand_range("A1", "ZZZ9999").is_err());
}

/// CAP-476: FASTA / SMILES codec. FASTA records parse with nucleotide / protein detection
/// and non-IUPAC input is refused; 2-bit packing is lossless on random DNA with N runs and
/// 4x smaller for pure ACGT; entropy patching puts boundaries after a predictable repeat
/// ends; SMILES ring / branch balance is validated (aspirin, benzene pass; broken fail).
#[test]
fn cap476_fasta_smiles_codec() {
    let fa = ">seq1 test\nACGTNACGT\nacgt\n>prot\nMKV*\n";
    let r = parse_fasta(fa).unwrap();
    assert_eq!(
        (
            r.len(),
            r[0].seq.as_slice(),
            r[0].alphabet.as_str(),
            r[1].alphabet.as_str()
        ),
        (2, &b"ACGTNACGTACGT"[..], "nucleotide", "protein")
    );
    assert!(parse_fasta(">x\nAC$T\n").is_err());
    assert!(parse_fasta("ACGT\n").is_err());
    let mut rng = Rng64::new(5);
    let mut dna: Vec<u8> = (0..10_000)
        .map(|_| b"ACGT"[(rng.next_u64() % 4) as usize])
        .collect();
    for i in 5000..5100 {
        dna[i] = b'N';
    }
    let p = pack_2bit(&dna).unwrap();
    assert_eq!(unpack_2bit(&p).unwrap(), dna);
    assert_eq!(p.exceptions.len(), 100);
    let pure: Vec<u8> = dna
        .iter()
        .map(|b| if *b == b'N' { b'A' } else { *b })
        .collect();
    let pp = pack_2bit(&pure).unwrap();
    assert!(pp.exceptions.is_empty() && pp.bits.len() * 4 == pure.len());
    let mut seq = b"ACGT".repeat(50);
    seq.extend_from_slice(b"GGTCAATTGCCAG");
    let starts = entropy_patch_boundaries(&seq, 3, 1.0, 64);
    assert!(starts.iter().any(|s| (200..=203).contains(s)), "{starts:?}");
    assert!(starts.windows(2).all(|w| w[1] - w[0] <= 64));
    assert_eq!(validate_smiles("CC(=O)Oc1ccccc1C(=O)O").unwrap(), (13, 1));
    assert_eq!(validate_smiles("c1ccccc1").unwrap(), (6, 1));
    assert!(validate_smiles("CC(=O").is_err());
    assert!(validate_smiles("c1cccc").is_err());
    assert!(validate_smiles("C;C").is_err());
}

// =============================================================================
// Domain XIII
// =============================================================================

fn sorted_ok(v: &[i64]) -> bool {
    let mut s = v.to_vec();
    s.sort();
    s.dedup();
    s.len() == v.iter().collect::<BTreeSet<_>>().len()
}

/// CAP-481: property-based harness synthesis. From `pub fn sort(v: Vec<i64>) -> Vec<i64>`
/// the synthesizer picks idempotence + length preservation and emits proptest, fast-check
/// and Hypothesis harnesses configured for 10,000 cases; encode/decode siblings give a
/// round-trip property. The in-process runner passes a correct sort over 10,000 cases and
/// shrinks a sort with an off-by-one bug to a minimal 2-element counterexample.
#[test]
fn cap481_property_harness_synthesis() {
    let h = synthesize_harness("pub fn sort(v: Vec<i64>) -> Vec<i64>", &[]).unwrap();
    assert!(
        h.properties.contains(&Property::Idempotent)
            && h.properties.contains(&Property::LengthPreserving)
    );
    assert!(
        h.proptest_rs.contains("with_cases(10_000)")
            && h.proptest_rs
                .contains("prop_assert_eq!(sort(out.clone()), out)")
    );
    assert!(
        h.fast_check_ts.contains("numRuns: 10000")
            && h.hypothesis_py.contains("max_examples=10_000")
    );
    let rt = synthesize_harness(
        "pub fn encode_frame(b: &[u8]) -> Vec<u8>",
        &["decode_frame"],
    )
    .unwrap();
    assert!(rt.properties.contains(&Property::RoundTrip {
        inverse: "decode_frame".into()
    }));
    assert!(rt.proptest_rs.contains("decode_frame(out.clone())"));
    let c = synthesize_harness("fn max_of(a: i64, b: i64) -> i64", &[]).unwrap();
    assert!(c.properties.contains(&Property::Commutative));
    assert!(synthesize_harness("fn f(x: HashMap<u8, u8>) -> u8", &[]).is_err());
    let good = check_vec_property(1, 10_000, 32, -1000, 1000, |v| {
        let mut s = v.to_vec();
        s.sort();
        s.windows(2).all(|w| w[0] <= w[1]) && s.len() == v.len()
    })
    .unwrap();
    assert_eq!((good.cases, good.counterexample), (10_000, None));
    // Buggy "sort": bubble pass that skips the last pair.
    let buggy = |v: &[i64]| {
        let mut s = v.to_vec();
        for _ in 0..s.len() {
            for i in 0..s.len().saturating_sub(2) {
                if s[i] > s[i + 1] {
                    s.swap(i, i + 1);
                }
            }
        }
        s
    };
    let bad = check_vec_property(2, 10_000, 32, -1000, 1000, |v| {
        buggy(v).windows(2).all(|w| w[0] <= w[1])
    })
    .unwrap();
    let ce = bad.counterexample.expect("bug found");
    let ce_v: Vec<i64> = serde_json::from_str(&ce).unwrap();
    assert_eq!(ce_v.len(), 2, "not minimal: {ce}");
    assert!(ce_v[0] > ce_v[1]);
    assert!(sorted_ok(&ce_v));
}

/// CAP-482: differential reference oracle. An 8-way unrolled dot-of-squares matches the
/// scalar reference within 1e-9 relative over 1,000 vectors of 0..257 elements (all tail
/// lengths), an unrolled version that drops the tail is caught with the failing length
/// reported, and `eps = 0` demands bit-exact equality.
#[test]
fn cap482_differential_oracle() {
    let reference = |v: &[f32]| v.iter().map(|x| (*x as f64) * (*x as f64)).sum::<f64>();
    let unrolled = |v: &[f32]| {
        let mut acc = [0f64; 8];
        #[allow(clippy::chunks_exact_to_as_chunks)] // the tail is read via remainder()
        let chunks = v.chunks_exact(8);
        let rem = chunks.remainder();
        for c in chunks {
            for k in 0..8 {
                acc[k] += c[k] as f64 * c[k] as f64;
            }
        }
        acc.iter().sum::<f64>() + rem.iter().map(|x| *x as f64 * *x as f64).sum::<f64>()
    };
    let no_tail = |v: &[f32]| {
        v.as_chunks::<8>()
            .0
            .iter()
            .flat_map(|c| c.iter())
            .map(|x| *x as f64 * *x as f64)
            .sum::<f64>()
    };
    let lens: Vec<usize> = (0..=257).collect();
    let ok = differential_f32(1, &lens, 4, 1e-9, reference, unrolled).unwrap();
    assert_eq!((ok.cases, ok.first_mismatch), (258 * 4, None));
    let badr = differential_f32(1, &lens, 4, 1e-9, reference, no_tail).unwrap();
    let (_, len, _, _) = badr.first_mismatch.expect("tail bug caught");
    assert!(len % 8 != 0);
    let exact = differential_f32(2, &[16], 50, 0.0, reference, reference).unwrap();
    assert!(exact.first_mismatch.is_none());
    // A 0.1% drift is caught at a 1e-9 tolerance.
    assert!(
        differential_f32(2, &[16], 50, 1e-9, reference, |v| reference(v) * 1.001)
            .unwrap()
            .first_mismatch
            .is_some()
    );
}

fn git(dir: &Path, args: &[&str]) -> String {
    let o = std::process::Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "t")
        .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
        .env("GIT_COMMITTER_NAME", "t")
        .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).trim().to_string()
}

/// CAP-489: git bisect root-cause locator. In a temp repo of 32 commits where commit 21
/// introduces a bug, the bisector finds exactly that commit (subject and one-line diff) in
/// <= 7 predicate calls, each in a throwaway worktree (the main checkout is untouched and
/// no worktree is left behind); non-hex ids and a good/bad pair that is not ordered are
/// refused.
#[test]
fn cap489_git_bisect_locator() {
    let d = tmp("bisect");
    git(&d, &["init", "-q", "-b", "main"]);
    let mut ids = Vec::new();
    for i in 0..32 {
        let val = if i >= 21 { "broken" } else { "ok" };
        std::fs::write(d.join("state.txt"), format!("{val}\nrev {i}\n")).unwrap();
        git(&d, &["add", "."]);
        git(&d, &["commit", "-q", "-m", &format!("change {i}")]);
        ids.push(git(&d, &["rev-parse", "HEAD"]));
    }
    let before = std::fs::read_to_string(d.join("state.txt")).unwrap();
    let scratch = d
        .join("..")
        .join(format!("nexus_bisect_wt_{}", std::process::id()));
    let r = bisect_first_bad(&d, &ids[0], &ids[31], &scratch, |wt| {
        std::fs::read_to_string(wt.join("state.txt"))
            .unwrap()
            .starts_with("broken")
    })
    .unwrap();
    assert_eq!(r.first_bad, ids[21]);
    assert_eq!(r.subject, "change 21");
    assert!(r.diff.contains("+broken") && r.diff.contains("-ok"));
    assert!(r.predicate_calls <= 7, "{} calls", r.predicate_calls);
    assert_eq!(r.candidates, 31);
    assert_eq!(
        std::fs::read_to_string(d.join("state.txt")).unwrap(),
        before
    );
    assert!(!git(&d, &["worktree", "list"]).contains("wt-"));
    assert!(bisect_first_bad(&d, "HEAD~3", &ids[31], &scratch, |_| true).is_err());
    assert!(bisect_first_bad(&d, &ids[31], &ids[0], &scratch, |_| true).is_err());
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&scratch);
}

/// CAP-490: multi-file atomic refactoring with cross-crate compiler verification. A temp
/// two-crate Cargo workspace (`b` calls `a::old_name`) is renamed in both crates as one
/// transaction: `cargo check --workspace --offline` passes in staging and both files are
/// published. Renaming only crate `a` fails the check and leaves every repo file
/// byte-identical. Edit paths with `..` or absolute paths are refused.
#[test]
fn cap490_atomic_cross_crate_refactor() {
    let d = tmp("refactor");
    let w = d.join("ws");
    std::fs::create_dir_all(w.join("a/src")).unwrap();
    std::fs::create_dir_all(w.join("b/src")).unwrap();
    std::fs::write(
        w.join("Cargo.toml"),
        "[workspace]\nmembers = [\"a\", \"b\"]\nresolver = \"2\"\n",
    )
    .unwrap();
    std::fs::write(
        w.join("a/Cargo.toml"),
        "[package]\nname = \"a\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    std::fs::write(w.join("b/Cargo.toml"), "[package]\nname = \"b\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\na = { path = \"../a\" }\n").unwrap();
    std::fs::write(w.join("a/src/lib.rs"), "pub fn old_name() -> u32 { 7 }\n").unwrap();
    std::fs::write(
        w.join("b/src/lib.rs"),
        "pub fn twice() -> u32 { a::old_name() * 2 }\n",
    )
    .unwrap();
    let target = d.join("target").to_string_lossy().to_string();
    let env = [("CARGO_TARGET_DIR", target.as_str())];
    let snapshot = |p: &Path| -> Vec<(String, String)> {
        ["a/src/lib.rs", "b/src/lib.rs"]
            .iter()
            .map(|f| (f.to_string(), std::fs::read_to_string(p.join(f)).unwrap()))
            .collect()
    };
    let before = snapshot(&w);
    let half: BTreeMap<String, String> = [(
        "a/src/lib.rs".to_string(),
        "pub fn new_name() -> u32 { 7 }\n".to_string(),
    )]
    .into_iter()
    .collect();
    let o = atomic_refactor(
        &w,
        &d.join("stage1"),
        &half,
        ("cargo", &["check", "--workspace", "--offline", "--quiet"]),
        &env,
    )
    .unwrap();
    assert!(!o.committed);
    assert!(o.check_output.contains("old_name"), "{}", o.check_output);
    assert_eq!(snapshot(&w), before);
    let mut full = half.clone();
    full.insert(
        "b/src/lib.rs".into(),
        "pub fn twice() -> u32 { a::new_name() * 2 }\n".into(),
    );
    let o2 = atomic_refactor(
        &w,
        &d.join("stage2"),
        &full,
        ("cargo", &["check", "--workspace", "--offline", "--quiet"]),
        &env,
    )
    .unwrap();
    assert!(o2.committed, "{}", o2.check_output);
    assert!(std::fs::read_to_string(w.join("b/src/lib.rs"))
        .unwrap()
        .contains("new_name"));
    assert!(std::fs::read_to_string(w.join("a/src/lib.rs"))
        .unwrap()
        .contains("new_name"));
    for evil in ["../x.rs", "/etc/passwd", "a/../../x", ""] {
        let e: BTreeMap<String, String> =
            [(evil.to_string(), "x".to_string())].into_iter().collect();
        assert!(
            atomic_refactor(&w, &d.join("stage3"), &e, ("true", &[]), &[]).is_err(),
            "{evil}"
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// CAP-491: supply-chain graph audit. Cargo.lock and package-lock.json (v3) parse into
/// dependency graphs; a lockfile change adding a package in an advisory's vulnerable range,
/// one with a non-allow-listed licence, and one beyond the depth cap is denied with each
/// reason; upgrading to a fixed version with an allowed licence is permitted; version
/// ranges compare numerically (1.10.0 > 1.9.9).
#[test]
fn cap491_supply_chain_audit() {
    let before = parse_cargo_lock("version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"serde\",\n]\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n").unwrap();
    let after_txt = "version = 3\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"serde\",\n \"time\",\n \"gpl-thing\",\n]\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n\n[[package]]\nname = \"time\"\nversion = \"0.1.40\"\ndependencies = [\"deep1\"]\n\n[[package]]\nname = \"gpl-thing\"\nversion = \"2.0.0\"\n\n[[package]]\nname = \"deep1\"\nversion = \"1.0.0\"\ndependencies = [\"deep2\"]\n\n[[package]]\nname = \"deep2\"\nversion = \"1.0.0\"\n";
    let after = parse_cargo_lock(after_txt).unwrap();
    assert_eq!(
        after.iter().find(|p| p.name == "app").unwrap().deps,
        vec!["serde", "time", "gpl-thing"]
    );
    let adv = vec![Advisory {
        id: "TEST-ADV-0001".into(),
        package: "time".into(),
        vulnerable: "<0.2.23".into(),
    }];
    let lic: BTreeMap<String, String> = [
        ("time", "MIT OR Apache-2.0"),
        ("gpl-thing", "GPL-3.0-only"),
        ("deep1", "MIT"),
        ("deep2", "MIT"),
        ("serde", "MIT"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    let allowed: BTreeSet<String> = ["MIT", "Apache-2.0", "BSD-3-Clause"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let v = audit_lock_change(&before, &after, "app", &adv, &lic, &allowed, 2);
    assert!(!v.permitted);
    assert_eq!(
        v.vulnerable,
        vec![("time@0.1.40".to_string(), "TEST-ADV-0001".to_string())]
    );
    assert_eq!(
        v.licence_violations,
        vec![("gpl-thing".to_string(), "GPL-3.0-only".to_string())]
    );
    assert_eq!(v.too_deep, vec!["deep2".to_string()]);
    assert_eq!(v.max_depth, 3);
    let fixed = parse_cargo_lock(
        &after_txt
            .replace("0.1.40", "0.3.36")
            .replace(" \"gpl-thing\",\n", "")
            .replace("dependencies = [\"deep1\"]", ""),
    )
    .unwrap();
    let ok = audit_lock_change(
        &before,
        &fixed
            .into_iter()
            .filter(|p| p.name != "gpl-thing" && !p.name.starts_with("deep"))
            .collect::<Vec<_>>(),
        "app",
        &adv,
        &lic,
        &allowed,
        2,
    );
    assert!(ok.permitted, "{ok:?}");
    let npm = parse_package_lock(r#"{"lockfileVersion":3,"packages":{"":{"name":"web","dependencies":{"left-pad":"^1"}},"node_modules/left-pad":{"version":"1.3.0","license":"WTFPL"}}}"#).unwrap();
    assert_eq!(npm.len(), 2);
    let nv = audit_lock_change(&[], &npm, "web", &[], &BTreeMap::new(), &allowed, 5);
    assert_eq!(
        nv.licence_violations,
        vec![("left-pad".to_string(), "WTFPL".to_string())]
    );
    assert!(version_in_range("1.10.0", ">=1.9.9") && !version_in_range("1.10.0", "<1.9.9"));
    assert!(version_in_range("0.9.1", "=0.9.1") && version_in_range("1.2.0", ">=1.0.0,<1.4.2"));
    assert!(parse_package_lock(r#"{"lockfileVersion":1,"dependencies":{}}"#).is_err());
}

struct Mock;
struct Live;
impl ExecAdapter for Mock {
    fn name(&self) -> &str {
        "mock"
    }
    fn execute(&self, req: &serde_json::Value) -> nexus_runtime::error::Result<serde_json::Value> {
        Ok(json!({"id": req["id"], "rows": []}))
    }
}
impl ExecAdapter for Live {
    fn name(&self) -> &str {
        "live"
    }
    fn execute(&self, req: &serde_json::Value) -> nexus_runtime::error::Result<serde_json::Value> {
        if req["sql"]
            .as_str()
            .map(|s| s.contains("DROP"))
            .unwrap_or(false)
        {
            return Err(nexus_runtime::error::RuntimeError::InvalidInput(
                "engine refused".into(),
            ));
        }
        Ok(json!({"id": req["id"], "rows": [1]}))
    }
}

/// CAP-497: mock-to-live parity. With both adapters wrapped by the same verifier (request
/// schema + read-only SQL + response shape), mock and live accept and refuse the same 6
/// cases; calling the mock directly (bypassing the verifier) is caught as divergent on
/// exactly the cases the verifier would refuse.
#[test]
fn cap497_mock_live_parity() {
    let v = SharedVerifier {
        check_request: Box::new(|r| {
            let sql = r["sql"].as_str().ok_or_else(|| {
                nexus_runtime::error::RuntimeError::InvalidInput("sql required".into())
            })?;
            if !r["id"].is_u64()
                || sql.len() > 200
                || !sql.trim_start().to_ascii_uppercase().starts_with("SELECT")
            {
                return Err(nexus_runtime::error::RuntimeError::InvalidInput(
                    "only bounded SELECT".into(),
                ));
            }
            Ok(())
        }),
        check_response: Box::new(|o| {
            if o.get("rows").map(|r| r.is_array()).unwrap_or(false) {
                Ok(())
            } else {
                Err(nexus_runtime::error::RuntimeError::InvalidInput(
                    "bad shape".into(),
                ))
            }
        }),
    };
    let gm = Guarded {
        inner: Mock,
        verifier: &v,
    };
    let gl = Guarded {
        inner: Live,
        verifier: &v,
    };
    let cases = vec![
        json!({"id":1,"sql":"SELECT 1"}),
        json!({"id":2,"sql":"DROP TABLE t"}),
        json!({"id":"x","sql":"SELECT 1"}),
        json!({"id":3}),
        json!({"id":4,"sql":"select * from t"}),
        json!({"id":5,"sql":format!("SELECT {}", "x".repeat(300))}),
    ];
    let rep = verify_mock_live_parity(&|r| gm.call(r), &|r| gl.call(r), &cases);
    assert_eq!((rep.cases, rep.divergent.len()), (6, 0), "{rep:?}");
    let raw = verify_mock_live_parity(&|r| Mock.execute(r), &|r| gl.call(r), &cases);
    let idx: Vec<usize> = raw.divergent.iter().map(|d| d.0).collect();
    assert_eq!(idx, vec![1, 2, 3, 5]);
    assert_eq!((gm.inner.name(), gl.inner.name()), ("mock", "live"));
}

#[derive(Clone, Debug, PartialEq)]
struct Store {
    committed: Vec<String>,
    staged: Vec<String>,
}

/// CAP-498: fault-injection sweep. A 3-record batch write with 7 fallible steps is run once
/// per step with that step failing: the transactional version (stage, then publish all
/// at the end) keeps the "all or nothing" invariant at every step; a version that publishes
/// per record breaks it at exactly the steps after its first publish. The generator lists
/// fallible functions that no test mentions.
#[test]
fn cap498_fault_injection_sweep() {
    let recs = ["a", "b", "c"];
    let txn = |s: &mut Store, inj: &mut FaultInjector| -> nexus_runtime::error::Result<()> {
        inj.step("begin")?;
        let mut staged = Vec::new();
        for r in recs {
            inj.step("validate")?;
            staged.push(r.to_string());
            inj.step("write")?;
        }
        s.committed.extend(staged);
        Ok(())
    };
    let naive = |s: &mut Store, inj: &mut FaultInjector| -> nexus_runtime::error::Result<()> {
        inj.step("begin")?;
        for r in recs {
            inj.step("validate")?;
            s.committed.push(r.to_string());
            inj.step("write")?;
        }
        Ok(())
    };
    let all_or_nothing = |s: &Store| s.committed.is_empty() || s.committed.len() == 3;
    let init = Store {
        committed: vec![],
        staged: vec![],
    };
    let a = fault_injection_sweep(&init, txn, all_or_nothing).unwrap();
    assert_eq!((a.fallible_steps, a.unsafe_steps.clone()), (7, vec![]));
    let b = fault_injection_sweep(&init, naive, all_or_nothing).unwrap();
    assert_eq!(b.unsafe_steps, vec![3, 4, 5, 6]);
    let gen = untested_error_paths("pub fn load(p: &Path) -> Result<u8> {\n  let b = std::fs::read(p)?;\n  parse(&b)\n}\nfn parse(b: &[u8]) -> Result<u8> {\n  if b.is_empty() { return Err(e()); }\n  Ok(b[0])\n}\nfn pure() -> u8 { 1 }\n", "#[test] fn t() { load(..) }");
    assert_eq!(gen, vec![("parse".to_string(), 1)]);
}

// Linux only: reads /proc and maps memory with libc (a unix-only dependency here).
#[cfg(target_os = "linux")]
/// CAP-499: resource leak audit. Over 64 repeated runs, a closure that leaks an open file
/// each time shows fd growth of >= 48 (tolerance 16 for parallel tests) and is flagged; a closure that leaks 1 MiB per run shows
/// an RSS slope of >= 900 KiB/run and is flagged; a clean closure (opens and closes) is not
/// flagged; an unreaped child process is reported as a zombie.
#[test]
fn cap499_resource_leak_audit() {
    let f = std::env::temp_dir().join(format!("nexus_leak_{}", std::process::id()));
    std::fs::write(&f, b"x").unwrap();
    let mut held: Vec<std::fs::File> = Vec::new();
    // fd counts are process-wide and other tests run in parallel threads, so the tolerance
    // (16) absorbs their churn while 64 leaked handles stand far above it.
    let leaky =
        audit_resource_leaks(64, 16, 1e9, || held.push(std::fs::File::open(&f).unwrap())).unwrap();
    assert!(leaky.leaking && leaky.fd_growth >= 48, "{leaky:?}");
    drop(held);
    let clean = audit_resource_leaks(64, 16, 1e9, || {
        let _h = std::fs::File::open(&f).unwrap();
    })
    .unwrap();
    assert!(!clean.leaking && clean.fd_growth <= 16, "{clean:?}");
    // The memory leak is made with fresh anonymous mappings, not the heap: in one test
    // process the allocator reuses memory earlier tests freed, so a heap leak need not raise
    // RSS. Each run maps 1 MiB, touches every page and keeps it (a real leak).
    const MIB: usize = 1 << 20;
    let mut maps: Vec<usize> = Vec::new();
    let mem = audit_resource_leaks(20, 2, 512.0, || {
        // SAFETY / SECURITY: private anonymous mapping of a fixed size, checked for
        // MAP_FAILED, written only inside its bounds, unmapped below (CWE-119, CWE-401).
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                MIB,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(p, libc::MAP_FAILED);
        unsafe { std::ptr::write_bytes(p as *mut u8, 1, MIB) };
        maps.push(p as usize);
    })
    .unwrap();
    assert!(mem.leaking && mem.rss_slope_kib >= 900.0, "{mem:?}");
    for p in maps {
        unsafe { libc::munmap(p as *mut libc::c_void, MIB) };
    }
    let child = std::process::Command::new("true").spawn().unwrap();
    let mut zombie_seen = false;
    for _ in 0..200 {
        if ResourceSnapshot::take().unwrap().zombies > 0 {
            zombie_seen = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let mut child = child;
    child.wait().unwrap();
    assert!(zombie_seen, "unreaped child not seen as zombie");
    let _ = std::fs::remove_file(&f);
}

/// CAP-500: readiness seal. When every gate passes, an ECDSA P-256 certificate over commit,
/// tree digest and gate output digests is issued; it verifies with the trusted key, travels
/// as a `Readiness-Seal:` commit trailer and back; tampering with any gate, the commit or
/// the key fails verification; a single red gate means no certificate at all.
#[test]
fn cap500_readiness_seal() {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &rng,
    )
    .unwrap();
    let commit = "a".repeat(40);
    let tree = "b".repeat(64);
    let gates = || -> Vec<(&'static str, Box<dyn FnOnce() -> (bool, String)>)> {
        vec![
            (
                "tests",
                Box::new(|| (true, "test result: ok. 12 passed".to_string())),
            ),
            ("coverage-audit", Box::new(|| (true, "ok".to_string()))),
            (
                "f20-security",
                Box::new(|| (true, "0 findings".to_string())),
            ),
        ]
    };
    let c = readiness_seal(&commit, &tree, gates(), pkcs8.as_ref()).unwrap();
    let key = c.public_key_hex.clone();
    c.verify(&key).unwrap();
    let t = c.trailer().unwrap();
    assert!(t.starts_with("Readiness-Seal: "));
    assert_eq!(ReadinessCertificate::from_trailer(&t).unwrap(), c);
    let mut x = c.clone();
    x.gates[1].output_sha256 = "0".repeat(64);
    assert!(x.verify(&key).is_err());
    let mut y = c.clone();
    y.commit = "c".repeat(40);
    assert!(y.verify(&key).is_err());
    let other = ring::signature::EcdsaKeyPair::generate_pkcs8(
        &ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &rng,
    )
    .unwrap();
    let c2 = readiness_seal(&commit, &tree, gates(), other.as_ref()).unwrap();
    assert!(c2.verify(&key).is_err());
    let mut red = gates();
    red.push(("clippy", Box::new(|| (false, "1 warning".to_string()))));
    assert!(readiness_seal(&commit, &tree, red, pkcs8.as_ref()).is_err());
    assert!(readiness_seal("HEAD", &tree, gates(), pkcs8.as_ref()).is_err());
}

/// CAP-517: legacy porting planner. Units come out leaf-to-root (every unit's callees in
/// earlier units), mutually recursive functions form one unit, and golden vectors recorded
/// from the legacy function accept a faithful port and pinpoint the inputs where a port
/// with a rounding bug disagrees.
#[test]
fn cap517_porting_plan_golden_vectors() {
    let calls: BTreeMap<String, Vec<String>> = [
        ("main", vec!["parse", "eval"]),
        ("parse", vec!["lex", "parse_expr"]),
        ("parse_expr", vec!["parse_term", "lex"]),
        ("parse_term", vec!["parse_expr", "lex"]),
        ("eval", vec!["round_half"]),
        ("lex", vec![]),
        ("round_half", vec![]),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.iter().map(|s| s.to_string()).collect()))
    .collect();
    let plan = porting_plan(&calls).unwrap();
    let pos: BTreeMap<String, usize> = plan
        .iter()
        .enumerate()
        .flat_map(|(i, u)| u.functions.iter().map(move |f| (f.clone(), i)))
        .collect();
    for (f, cs) in &calls {
        for c in cs {
            assert!(pos[c] <= pos[f], "{c} must be ported before {f}");
        }
    }
    assert!(plan
        .iter()
        .any(|u| u.functions == vec!["parse_expr".to_string(), "parse_term".to_string()]));
    assert_eq!(plan.len(), 6);
    // C's round-half-away-from-zero vs a port using Rust's round_ties_even-style bug.
    let legacy = |x: &f64| (x.abs() + 0.5).floor().copysign(*x);
    let faithful = |x: &f64| x.round();
    let buggy = |x: &f64| {
        let r = x.round();
        if (x.fract().abs() - 0.5).abs() < 1e-12 && (r as i64) % 2 != 0 {
            r - x.signum()
        } else {
            r
        }
    };
    let inputs: Vec<f64> = (-20..=20).map(|i| i as f64 / 4.0).collect();
    assert!(verify_port_against_golden(&inputs, legacy, faithful).is_empty());
    let bad = verify_port_against_golden(&inputs, legacy, buggy);
    assert!(
        !bad.is_empty()
            && bad
                .iter()
                .all(|i| (inputs[*i].fract().abs() - 0.5).abs() < 1e-12)
    );
}

/// CAP-483: CSR taint-flow traversal. In a graph with an HTTP source reaching a SQL sink
/// through a parameterizer, a shell sink through nothing, and a filesystem sink through a
/// sanitizer that only clears `html`, exactly the shell (CWE-78) and fs (CWE-22) paths are
/// reported with full witness paths; the CSR arrays match the edge list; unknown nodes are
/// refused.
#[test]
fn cap483_taint_flow_graph() {
    let nodes = vec![
        ("http.query", TaintRole::Source),
        ("handler", TaintRole::Plain),
        ("bind_params", TaintRole::Sanitizer(vec!["sql".into()])),
        ("db.execute", TaintRole::Sink("sql".into())),
        ("build_cmd", TaintRole::Plain),
        ("Command::new", TaintRole::Sink("shell".into())),
        ("html_escape", TaintRole::Sanitizer(vec!["html".into()])),
        ("fs::read", TaintRole::Sink("fs".into())),
        ("const", TaintRole::Plain),
    ];
    let edges = vec![
        ("http.query", "handler"),
        ("handler", "bind_params"),
        ("bind_params", "db.execute"),
        ("handler", "build_cmd"),
        ("build_cmd", "Command::new"),
        ("handler", "html_escape"),
        ("html_escape", "fs::read"),
        ("const", "db.execute"),
    ];
    let g = TaintGraph::build(&nodes, &edges).unwrap();
    assert_eq!(g.row_ptr.len(), 10);
    assert_eq!(g.col_idx.len(), 8);
    let v = g.violations();
    let got: BTreeSet<(String, String, Vec<String>)> = v
        .iter()
        .map(|x| (x.sink_kind.clone(), x.cwe.clone(), x.path.clone()))
        .collect();
    let want: BTreeSet<(String, String, Vec<String>)> = [
        (
            "shell".to_string(),
            "CWE-78".to_string(),
            vec!["http.query", "handler", "build_cmd", "Command::new"]
                .into_iter()
                .map(String::from)
                .collect(),
        ),
        (
            "fs".to_string(),
            "CWE-22".to_string(),
            vec!["http.query", "handler", "html_escape", "fs::read"]
                .into_iter()
                .map(String::from)
                .collect(),
        ),
    ]
    .into_iter()
    .collect();
    assert_eq!(got, want);
    assert!(TaintGraph::build(&nodes, &[("nope", "handler")]).is_err());
}

/// CAP-485: allocation-size arithmetic trap. Unchecked `with_capacity(n * size)`,
/// `vec![0; w * h]` and `buf[off..off + len]` are flagged (CWE-190); the same expressions
/// via `checked_mul`, `saturating_add` or `.min(MAX_ALLOC_BYTES)` are not.
#[test]
fn cap485_alloc_arithmetic_trap() {
    let files = src(&[("src/a.rs", "fn f(n: usize, size: usize, w: usize, h: usize, buf: &[u8], off: usize, len: usize) {\n    let a: Vec<u8> = Vec::with_capacity(n * size);\n    let b = vec![0u8; w * h];\n    let c = &buf[off..off + len];\n    let d: Vec<u8> = Vec::with_capacity(n.checked_mul(size).unwrap());\n    let e = vec![0u8; (w * h).min(MAX_ALLOC_BYTES)];\n    let g = &buf[off..off.saturating_add(len)];\n    let ok: Vec<u8> = Vec::with_capacity(n);\n}\n")]);
    let f = audit_alloc_arithmetic(&files).unwrap();
    assert_eq!(
        rules(&f),
        [
            ("src/a.rs".to_string(), 2),
            ("src/a.rs".to_string(), 3),
            ("src/a.rs".to_string(), 4)
        ]
        .into_iter()
        .collect()
    );
    assert!(f.iter().all(|x| x.cwe == "CWE-190"));
}

/// CAP-486: TOCTOU + atomic publication. `if !path.exists() { File::create(path) }` is
/// flagged CWE-367; a function writing the final path in place is flagged CWE-362; the
/// `create_new(true)` form and the temp + sync_all + rename form are not.
#[test]
fn cap486_toctou_atomic_publication() {
    let files = src(&[(
        "src/io.rs",
        "fn racy(path: &Path) -> io::Result<()> {\n    if !path.exists() {\n        let f = File::create(path)?;\n    }\n    Ok(())\n}\nfn torn(path: &Path, data: &[u8]) -> io::Result<()> {\n    fs::write(path, data)\n}\nfn exclusive(path: &Path) -> io::Result<()> {\n    let f = OpenOptions::new().write(true).create_new(true).open(path)?;\n    Ok(())\n}\nfn atomic(path: &Path, data: &[u8]) -> io::Result<()> {\n    let tmp = path.with_extension(\"tmp\");\n    let mut f = File::create(&tmp)?;\n    f.write_all(data)?;\n    f.sync_all()?;\n    fs::rename(&tmp, path)\n}\n",
    )]);
    let f = audit_toctou(&files).unwrap();
    let got: BTreeSet<(String, usize)> = f.iter().map(|x| (x.cwe.clone(), x.line)).collect();
    assert_eq!(
        got,
        [
            ("CWE-367".to_string(), 2),
            ("CWE-362".to_string(), 3),
            ("CWE-362".to_string(), 8)
        ]
        .into_iter()
        .collect(),
        "{f:?}"
    );
}

/// CAP-487: SemVer verifier. Removing a pub fn, changing a signature, adding a variant to
/// an exhaustive enum and adding a pub struct field are each major; adding a variant to a
/// `#[non_exhaustive]` enum or a new pub fn is minor; body-only edits are patch.
#[test]
fn cap487_semver_verifier() {
    let base = "pub fn load(path: &Path) -> Result<Model> {\n    todo!()\n}\npub enum Mode {\n    Fast,\n    Exact,\n}\n#[non_exhaustive]\npub enum Kind {\n    A,\n}\npub struct Cfg {\n    pub threads: u32,\n}\n";
    let api = |t: &str| extract_public_api(&src(&[("src/lib.rs", t)])).unwrap();
    let b = api(base);
    assert_eq!(b.len(), 4);
    assert_eq!(
        semver_verdict(&b, &api(&base.replace("todo!()", "unimplemented!()"))).bump,
        "patch"
    );
    assert_eq!(
        semver_verdict(&b, &api(&format!("{base}pub fn extra() {{}}\n"))).bump,
        "minor"
    );
    assert_eq!(
        semver_verdict(&b, &api(&base.replace("    A,\n", "    A,\n    B,\n"))).bump,
        "minor"
    );
    for broken in [
        base.replace("pub fn load", "fn load"),
        base.replace("path: &Path", "path: &str"),
        base.replace("    Exact,\n", "    Exact,\n    Turbo,\n"),
        base.replace("pub threads: u32,", "pub threads: u32,\n    pub gpu: bool,"),
    ] {
        let v = semver_verdict(&b, &api(&broken));
        assert_eq!(v.bump, "major", "{broken}\n{v:?}");
    }
}

/// CAP-492: dead-code reaper. A private function nobody calls is reported; called, public,
/// test, `main` and trait-impl functions are not; a `[dependencies]` entry no source file
/// references (with `-` mapped to `_`) is reported as unused.
#[test]
fn cap492_dead_code_and_unused_deps() {
    let files = src(&[(
        "src/lib.rs",
        "pub fn api() -> u32 { helper() }\nfn helper() -> u32 { 1 }\nfn orphan() -> u32 { 2 }\nfn main() {}\nimpl Display for X {\nfn fmt(&self) {}\n}\n#[test]\nfn t() { api(); }\nuse serde_json::Value;\n",
    )]);
    let d = dead_functions(&files).unwrap();
    assert_eq!(
        d.iter().map(|f| f.message.clone()).collect::<Vec<_>>(),
        vec!["function `orphan` is never called".to_string()]
    );
    let unused = unused_dependencies("[package]\nname = \"x\"\n[dependencies]\nserde_json = \"1\"\nregex-lite = \"0.1\"\ntokio = { version = \"1\" }\n[dev-dependencies]\nproptest = \"1\"\n", &files).unwrap();
    assert_eq!(unused, vec!["regex-lite".to_string(), "tokio".to_string()]);
}

/// CAP-493: complexity trap. `Regex::new` and an SQL query inside a loop and a nested
/// loop over a collection (O(N^2)) are flagged at the right lines; the hoisted versions are
/// not.
#[test]
fn cap493_loop_complexity_trap() {
    let files = src(&[("src/hot.rs", "fn f(items: &[String], db: &Conn) {\n    for it in items {\n        let re = Regex::new(\"a+\").unwrap();\n        db.query(\"SELECT 1\", [])?;\n        for other in items.iter() {\n            cmp(it, other);\n        }\n    }\n    let re = Regex::new(\"a+\").unwrap();\n    for it in items {\n        re.is_match(it);\n    }\n}\n")]);
    let f = audit_loop_complexity(&files).unwrap();
    assert_eq!(
        f.iter().map(|x| x.line).collect::<BTreeSet<_>>(),
        [3usize, 4, 5].into_iter().collect(),
        "{f:?}"
    );
}

/// CAP-494: docs drift. An undocumented `--max-tokens` flag, an undocumented route and env
/// var are reported; a docs page mentioning a removed `--legacy-mode` flag and a removed
/// route is reported with its line; documented items and `{id}` route patterns match.
#[test]
fn cap494_docs_code_drift() {
    let code = src(&[("src/cli.rs", "#[arg(long = \"model\")]\nmodel: String,\n#[arg(long = \"max-tokens\")]\nmax: u32,\nlet v = std::env::var(\"NEXUS_HOME\");\nlet w = std::env::var(\"NEXUS_SECRET_DIR\");\nRouter::new().route(\"/v1/models\", get(a)).route(\"/v1/models/{id}\", get(b)).route(\"/v1/admin\", get(c));\n")]);
    let facts = extract_interface(&code).unwrap();
    assert_eq!(
        facts.flags,
        ["--model", "--max-tokens"]
            .iter()
            .map(|s| s.to_string())
            .collect()
    );
    let docs = src(&[("docs/commands/nexus.md", "# nexus\n\nUse `--model NAME`. Old: `--legacy-mode`.\n\nGET /v1/models and /v1/models/abc and /v1/removed.\n\nEnv: `NEXUS_HOME`.\n")]);
    let d = docs_drift(&facts, &docs);
    let msgs: BTreeSet<String> = d.iter().map(|f| f.message.clone()).collect();
    assert!(msgs.contains("flag `--max-tokens` is not documented"));
    assert!(msgs.contains("route `/v1/admin` is not documented"));
    assert!(msgs.contains("env var `NEXUS_SECRET_DIR` is not documented"));
    assert!(msgs.contains("docs mention flag `--legacy-mode` that the code does not accept"));
    assert!(msgs.contains("docs mention route `/v1/removed` that the code does not serve"));
    assert_eq!(d.len(), 5, "{msgs:?}");
}

/// CAP-496: portability linter. Hard-coded `/tmp/`, `C:\` roots, `sh -c` without a platform
/// branch, an ungated `std::os::unix` import and `"{}/{}"` path joins are flagged; the same
/// shell call in a file with `cfg(windows)` handling is not.
#[test]
fn cap496_portability_linter() {
    let files = src(&[
        ("src/a.rs", "use std::os::unix::fs::PermissionsExt;\nlet p = \"/tmp/nexus.sock\";\nlet w = \"C:\\\\Users\\\\x\";\nCommand::new(\"sh\").arg(\"-c\").arg(cmd);\nlet j = format!(\"{}/{}\", dir, name);\nlet ok = dir.join(name);\n"),
        ("src/b.rs", "#[cfg(windows)]\nfn w() {}\nCommand::new(\"sh\").arg(\"-c\").arg(cmd);\n"),
    ]);
    let f = audit_portability(&files).unwrap();
    assert_eq!(
        rules(&f),
        [1usize, 2, 3, 4, 5]
            .iter()
            .map(|l| ("src/a.rs".to_string(), *l))
            .collect()
    );
}

/// CAP-501: state-machine extractor. From an imperative `match (state, event)` it extracts
/// 4 states, 3 events and the transitions, emits `stateDiagram-v2`, finds the state no
/// transition reaches and the (state, event) pairs nothing handles; a wildcard arm covers
/// every event for its state.
#[test]
fn cap501_state_machine_extractor() {
    let code = "enum Conn { Idle, Connecting, Open, Zombie }\nenum Ev { Dial, Ack, Close }\nfn step(s: Conn, e: Ev) -> Conn {\n    match (s, e) {\n        (Conn::Idle, Ev::Dial) => Conn::Connecting,\n        (Conn::Connecting, Ev::Ack) => Conn::Open,\n        (Conn::Connecting, Ev::Close) => Conn::Idle,\n        (Conn::Open, _) => Conn::Idle,\n    }\n}\n";
    let m = extract_state_machine(code, "Conn", "Ev", "Idle").unwrap();
    assert_eq!(m.states.len(), 4);
    assert_eq!(m.events.len(), 3);
    assert!(m
        .transitions
        .contains(&("Open".into(), "Ack".into(), "Idle".into())));
    assert_eq!(m.unreachable, ["Zombie".to_string()].into_iter().collect());
    let want: BTreeSet<(String, String)> = [
        ("Idle", "Ack"),
        ("Idle", "Close"),
        ("Connecting", "Dial"),
        ("Zombie", "Dial"),
        ("Zombie", "Ack"),
        ("Zombie", "Close"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect();
    assert_eq!(m.unhandled, want);
    let mm = m.mermaid("Idle");
    assert!(
        mm.starts_with("stateDiagram-v2\n    [*] --> Idle\n")
            && mm.contains("Idle --> Connecting : Dial")
    );
}

/// CAP-502: SQL index coverage + lock contention. Queries filtering or joining on columns
/// no index covers by its leftmost prefix (aliases resolved) are flagged, covered ones are not; an HTTP call and
/// a file read inside BEGIN..COMMIT are flagged, the same calls outside are not.
#[test]
fn cap502_sql_index_and_txn_scope() {
    let schema = "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, org_id INTEGER, name TEXT);\nCREATE TABLE orgs (id INTEGER PRIMARY KEY, slug TEXT);\nCREATE INDEX idx_users_org ON users(org_id, name);";
    let qs = [
        "SELECT * FROM users WHERE email = ?1",
        "SELECT * FROM users WHERE name = ?1",
        "SELECT * FROM users u JOIN orgs ON orgs.slug = u.org_id WHERE u.org_id = ?1",
        "DELETE FROM orgs WHERE id = ?1",
        "UPDATE users SET name = ?1 WHERE org_id = ?2 AND name = ?3",
    ];
    let f = sql_index_coverage(schema, &qs).unwrap();
    let got: BTreeSet<(usize, String)> = f.iter().map(|x| (x.line, x.message.clone())).collect();
    // `line` is the 0-based query index. Query 4 filters org_id AND name, so the composite
    // index (org_id, name) covers it; query 2 reaches users through the alias `u`.
    assert_eq!(
        got.iter().map(|(l, _)| *l).collect::<Vec<_>>(),
        vec![1, 2],
        "{got:?}"
    );
    assert!(
        got.iter().any(|(_, m)| m.contains("orgs.slug"))
            && !got.iter().any(|(_, m)| m.contains("org_id"))
    );
    let code = src(&[("src/db.rs", "let resp = reqwest::get(url).await?;\nlet tx = conn.transaction()?;\ntx.execute(\"INSERT ...\", [])?;\nlet body = std::fs::read_to_string(p)?;\nlet r = reqwest::blocking::get(u)?;\ntx.commit()?;\nlet after = std::fs::read_to_string(p)?;\n")]);
    let t = audit_transaction_scope(&code).unwrap();
    assert_eq!(t.iter().map(|x| x.line).collect::<Vec<_>>(), vec![4, 5]);
}

/// CAP-505: error-message linter. User-facing errors that leak an absolute path, a stack
/// trace or a Debug dump are flagged CWE-209; a terse message with no remediation is
/// flagged; an actionable message ("must be 1..64") passes.
#[test]
fn cap505_error_message_linter() {
    let files = src(&[("src/api.rs", "return Err(bad(\"model not found at /home/alice/models/x.nxm\"));\nbail!(\"panicked at src/lib.rs:10 backtrace\");\nreturn Err(format!(\"bad state {:?}\", st));\nreturn Err(InvalidInput(\"failed\"));\nreturn Err(InvalidInput(\"max_tokens must be 1..4096\"));\n")]);
    let f = audit_error_messages(&files).unwrap();
    let by: BTreeSet<(usize, String)> = f.iter().map(|x| (x.line, x.cwe.clone())).collect();
    assert!(
        by.contains(&(1, "CWE-209".into()))
            && by.contains(&(2, "CWE-209".into()))
            && by.contains(&(3, "CWE-209".into()))
            && by.contains(&(4, "CWE-1059".into()))
    );
    assert!(!f.iter().any(|x| x.line == 5), "{f:?}");
}

/// CAP-507: config single source of truth. `NEXUS_PORT` defaulted to 11435 in Rust and the
/// Dockerfile but 8080 in TypeScript and docs is reported with every location; a var with
/// one consistent default is not.
#[test]
fn cap507_env_default_ssot() {
    let files = src(&[
        ("src/main.rs", "let port = std::env::var(\"NEXUS_PORT\").unwrap_or(\"11435\".into());\nlet m = std::env::var(\"NEXUS_MODE\").unwrap_or_else(|_| \"safe\".into());\n"),
        ("app/src/cfg.ts", "const port = process.env.NEXUS_PORT ?? \"8080\";\nconst mode = process.env.NEXUS_MODE || 'safe';\n"),
        ("Dockerfile", "ENV NEXUS_PORT=11435 NEXUS_MODE=safe\n"),
        ("docs/configuration/env.md", "| `NEXUS_PORT` | port | default `8080` |\n"),
    ]);
    let d = divergent_env_defaults(&files).unwrap();
    assert_eq!(
        d.keys().cloned().collect::<Vec<_>>(),
        vec!["NEXUS_PORT".to_string()]
    );
    let p = &d["NEXUS_PORT"];
    // Locations are listed in file-path order.
    assert_eq!(
        p["11435"],
        vec!["Dockerfile:1".to_string(), "src/main.rs:1".to_string()]
    );
    assert_eq!(p["8080"].len(), 2);
}

/// CAP-508: ReDoS analyzer. `(a+)+$`, `(a|aa)*$`, `(\w+\s?)*$` and `\d*\d*x` are flagged and
/// a naive backtracking matcher (like PCRE / JS) confirms the blow-up: steps for
/// `(a+)+$` on 22 a's + "!" exceed 1,000,000, and grow >= 3x per 2 extra chars; safe
/// patterns (`^[a-z]+@[a-z]+\.com$`, `a{1,5}b`) are not flagged and stay linear.
#[test]
fn cap508_redos_analyzer() {
    // The recursive regex parser/backtracker needs more than the 2 MiB default test-thread stack on
    // Windows; run on a thread with an explicit 64 MiB stack so no RUST_MIN_STACK env var is needed.
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(cap508_body)
        .unwrap()
        .join()
        .unwrap();
}

fn cap508_body() {
    for p in ["(a+)+$", "(a|aa)*$", "(\\w+\\s?)*$", "\\d*\\d*x", "(.*)*z"] {
        assert!(
            !redos_findings(p).unwrap().is_empty(),
            "{p} should be flagged"
        );
    }
    for p in [
        "^[a-z]+@[a-z]+\\.com$",
        "a{1,5}b",
        "(ab|cd)*e",
        "[0-9]+-[a-z]+",
    ] {
        assert!(
            redos_findings(p).unwrap().is_empty(),
            "{p} should be clean: {:?}",
            redos_findings(p)
        );
    }
    let probe = |n: usize| {
        backtracking_probe("(a+)+$", &format!("{}!", "a".repeat(n)), 50_000_000).map(|r| r.1)
    };
    let (s14, s16) = (probe(14).unwrap(), probe(16).unwrap());
    assert!(s16 >= 3 * s14, "{s14} -> {s16}");
    assert!(backtracking_probe("(a+)+$", &format!("{}!", "a".repeat(22)), 1_000_000).is_err());
    let safe = |n: usize| {
        backtracking_probe(
            "^[a-z]+@[a-z]+\\.com$",
            &format!("{}@x.co", "a".repeat(n)),
            10_000_000,
        )
        .unwrap()
        .1
    };
    assert!(
        safe(2000) < 40 * safe(100),
        "linear-ish: {} vs {}",
        safe(100),
        safe(2000)
    );
    assert!(backtracking_probe("a{1,5}b", "aaab", 1000).unwrap().0);
    assert!(parse_regex(&"(".repeat(70)).is_err());
}

/// CAP-509: parser-bomb guards. JSON nested 10,000 deep is refused before parsing (strings
/// containing brackets do not count); a billion-laughs DTD is refused while a benign one is
/// sized exactly; external entities are refused; a 1,000:1 zip entry and an over-total
/// archive are refused; the entry-point audit flags an uncapped `from_slice` and a
/// `with_capacity(count)` from wire bytes, and passes the capped forms.
#[test]
fn cap509_parser_bomb_guards() {
    let deep = format!("{}{}", "[".repeat(10_000), "]".repeat(10_000));
    assert!(json_bomb_guard(deep.as_bytes(), 1 << 20, 128).is_err());
    assert_eq!(
        json_bomb_guard(br#"{"a":"[[[[[[","b":[1,[2]]}"#, 1024, 4).unwrap(),
        3
    );
    assert!(json_bomb_guard(&vec![b' '; 2000], 1024, 4).is_err());
    let lol = "<!DOCTYPE l [<!ENTITY a \"lol\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\"><!ENTITY d \"&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;\"><!ENTITY e \"&d;&d;&d;&d;&d;&d;&d;&d;&d;&d;\"><!ENTITY f \"&e;&e;&e;&e;&e;&e;&e;&e;&e;&e;\"><!ENTITY g \"&f;&f;&f;&f;&f;&f;&f;&f;&f;&f;\">]><l>&g;</l>";
    assert!(xml_entity_bomb_guard(lol, 1 << 20).is_err());
    assert_eq!(
        xml_entity_bomb_guard(
            "<!DOCTYPE l [<!ENTITY a \"hi\"><!ENTITY b \"&a;-&a;\">]>",
            1 << 20
        )
        .unwrap(),
        5
    );
    assert!(xml_entity_bomb_guard(
        "<!DOCTYPE l [<!ENTITY x SYSTEM \"file:///etc/passwd\">]>",
        1 << 20
    )
    .is_err());
    assert!(archive_ratio_guard(&[(1_000, 1_000_000)], 100, 1 << 30).is_err());
    assert!(archive_ratio_guard(&[(1 << 20, 1 << 22); 300], 100, 1 << 30).is_err());
    assert_eq!(
        archive_ratio_guard(&[(100, 300), (5000, 20_000)], 100, 1 << 30).unwrap(),
        20_300
    );
    let code = src(&[("src/p.rs", "fn a(body: &[u8]) { let v: Value = serde_json::from_slice(body)?; }\nfn b(body: &[u8]) {\n    if body.len() > MAX_BODY { return; }\n    let v: Value = serde_json::from_slice(body)?;\n}\nfn c(b: &[u8]) {\n    let count = u32::from_le_bytes(b[0..4].try_into()?) as usize;\n    let mut v = Vec::with_capacity(count);\n    let mut w: Vec<u8> = Vec::with_capacity(count.min(4096));\n}\n")]);
    let f = audit_parser_entrypoints(&code).unwrap();
    assert_eq!(
        f.iter()
            .map(|x| (x.line, x.cwe.clone()))
            .collect::<Vec<_>>(),
        vec![(1, "CWE-400".to_string()), (8, "CWE-789".to_string())]
    );
}

/// CAP-510: crypto misuse scanner. MD5 (Rust, Python, Node), SHA-1, 3DES, RC4, ECB, a
/// static zero IV and `Math.random()` for a token are flagged with the right CWE; SHA-256,
/// AES-GCM with a random nonce, `crypto.getRandomValues` and words like DESCRIPTION are not.
#[test]
fn cap510_crypto_misuse_scanner() {
    let files = src(&[
        ("src/a.rs", "let d = md5::compute(b);\nlet h = Sha1::new();\nlet c = Ecb::<Aes128>::new(k);\nlet iv = [0u8; 16];\nlet ok = Sha256::digest(b);\nlet DESCRIPTION = 1;\n"),
        ("web/t.ts", "const tok = Math.random().toString(36);\nconst h = createHash('md5');\nconst ok = crypto.getRandomValues(new Uint8Array(16));\n"),
        ("tools/x.py", "h = hashlib.sha1(b)\ncipher = DES.new(k, DES.MODE_ECB)\nr = Rc4(k)\n"),
    ]);
    let f = audit_crypto_misuse(&files).unwrap();
    let lines: BTreeSet<(String, usize)> = rules(&f);
    let want: BTreeSet<(String, usize)> = [
        ("src/a.rs", 1),
        ("src/a.rs", 2),
        ("src/a.rs", 3),
        ("src/a.rs", 4),
        ("web/t.ts", 1),
        ("web/t.ts", 2),
        ("tools/x.py", 1),
        ("tools/x.py", 2),
        ("tools/x.py", 3),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), *b))
    .collect();
    assert_eq!(lines, want, "{f:?}");
    assert!(f.iter().any(|x| x.file == "web/t.ts" && x.cwe == "CWE-338"));
    assert!(f.iter().any(|x| x.line == 4 && x.cwe == "CWE-329"));
}

/// CAP-511: secret pre-commit blocker. Added lines carrying an AWS key id, a PEM private-key
/// header, a GitHub token and a high-entropy password assignment block the commit with
/// redacted findings (the secret itself never appears in any finding); removed lines,
/// placeholders and low-entropy values do not block. Credentials are built at run time.
#[test]
fn cap511_secret_precommit_blocker() {
    let aws = format!("{}{}", "AKIA", "Q3EGRZ7WYXJ2KD5N");
    let gh = format!("{}_{}", "ghp", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8");
    let pem = format!("-----BEGIN {} KEY-----", "RSA PRIVATE");
    let pw = format!("{}{}", "Xk9#mQ2$vL7", "!pR4&wZ8");
    let diff = format!("diff --git a/c.py b/c.py\n--- a/c.py\n+++ b/c.py\n@@ -1,2 +1,6 @@\n ctx\n+AWS_ID = \"{aws}\"\n+{pem}\n+token = \"{gh}\"\n+password = \"{pw}\"\n-old_password = \"{pw}\"\n ctx2\n");
    let found = block_secrets_in_diff(&diff).unwrap_err();
    let lines: BTreeSet<usize> = found.iter().map(|f| f.line).collect();
    assert_eq!(lines, [2usize, 3, 4, 5].into_iter().collect(), "{found:?}");
    for f in &found {
        assert!(
            !f.message.contains(&aws[4..])
                && !f.message.contains(&gh[8..])
                && !f.message.contains(&pw[4..]),
            "leaked: {}",
            f.message
        );
        assert_eq!(f.cwe, "CWE-798");
    }
    let clean = "--- a/x\n+++ b/x\n@@ -1 +1,3 @@\n+password = \"changeme-example\"\n+api_key = \"${API_KEY}\"\n+token = \"aaaaaaaaaaaaaaaa\"\n";
    assert_eq!(block_secrets_in_diff(clean).unwrap(), 3);
    assert!(shannon_entropy("aaaa") < 0.01 && shannon_entropy(&pw) > 3.5);
}

/// CAP-512: lockfile drift enforcer. `npm install`, `cargo build` without `--locked`, `pip
/// install` without hashes and `yarn install` without a frozen lockfile in CI/scripts/
/// Dockerfiles are flagged; `npm ci`, `cargo test --locked`, global npm tools and comments
/// are not; a package.json without a lockfile is flagged.
#[test]
fn cap512_lockfile_drift_enforcer() {
    let files = src(&[
        (".github/workflows/ci.yml", "steps:\n  - run: npm install\n  - run: npm ci\n  - run: cargo build --release\n  - run: cargo test --locked\n  # cargo build is fine in a comment\n  - run: npm install -g pnpm\n"),
        ("scripts/setup.sh", "pip install -r requirements.txt\npip install --require-hashes -r requirements.txt\nyarn install\n"),
        ("Dockerfile", "RUN cargo install --locked ripgrep\nRUN npm i\n"),
        ("web/package.json", "{}"),
        ("app/package.json", "{}"),
        ("app/package-lock.json", "{}"),
    ]);
    let f = audit_lockfile_drift(&files).unwrap();
    let want: BTreeSet<(String, usize)> = [
        (".github/workflows/ci.yml", 2),
        (".github/workflows/ci.yml", 4),
        ("scripts/setup.sh", 1),
        ("scripts/setup.sh", 3),
        ("Dockerfile", 2),
        ("web/package.json", 0),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), *b))
    .collect();
    assert_eq!(rules(&f), want, "{f:?}");
}

/// CAP-513: container least-privilege linter. A Dockerfile with an unpinned `latest` base,
/// no USER, no HEALTHCHECK, `ADD` from a URL and `curl | sh` is flagged on each; the
/// hardened Dockerfile (digest pin, USER 10001, HEALTHCHECK) is clean; compose services
/// binding all interfaces, running privileged, or missing user/read_only/healthcheck are
/// flagged while `127.0.0.1:11435:11435` with all three set is clean.
#[test]
fn cap513_container_least_privilege() {
    let digest = "a".repeat(64);
    let files = src(&[
        ("bad/Dockerfile", "FROM node:latest\nADD https://x.example/tool.tgz /opt/\nRUN curl -fsSL https://x.example/i.sh | sh\n"),
        ("good/Dockerfile", &format!("FROM registry.access.redhat.com/ubi9/ubi-minimal:9.5@sha256:{digest}\nUSER 10001\nHEALTHCHECK CMD [\"/app/health\"]\n")),
        ("docker-compose.yml", "services:\n  api:\n    image: x\n    user: \"10001\"\n    read_only: true\n    healthcheck:\n      test: [\"CMD\", \"/h\"]\n    ports:\n      - \"127.0.0.1:11435:11435\"\n  worker:\n    image: y\n    privileged: true\n    ports:\n      - \"8080:8080\"\n"),
    ]);
    let f = audit_containers(&files).unwrap();
    let bad: Vec<&Finding> = f.iter().filter(|x| x.file == "bad/Dockerfile").collect();
    let msgs: String = bad
        .iter()
        .map(|x| x.message.clone())
        .collect::<Vec<_>>()
        .join("|");
    for want in [
        "not pinned by digest",
        "latest",
        "ADD from a URL",
        "pipe-to-shell",
        "runs as root",
        "no HEALTHCHECK",
    ] {
        assert!(msgs.contains(want), "missing {want}: {msgs}");
    }
    assert!(f.iter().all(|x| x.file != "good/Dockerfile"), "{f:?}");
    let comp: Vec<String> = f
        .iter()
        .filter(|x| x.file == "docker-compose.yml")
        .map(|x| x.message.clone())
        .collect();
    assert!(
        comp.iter().any(|m| m.contains("privileged"))
            && comp.iter().any(|m| m.contains("8080:8080"))
    );
    assert_eq!(
        comp.iter()
            .filter(|m| m.starts_with("service `worker`"))
            .count(),
        3
    );
    assert!(
        !comp
            .iter()
            .any(|m| m.contains("`api`") || m.contains("11435")),
        "{comp:?}"
    );
}

/// CAP-515: PR walkthrough. A two-file diff yields per-hunk `file://` links with the new
/// line ranges, the functions each hunk changes, the tests that mention them (or a "no test"
/// warning), and the `SECURITY:` rationale lines added; a diff path with `..` is refused.
#[test]
fn cap515_pr_walkthrough_links() {
    let diff = "diff --git a/src/auth.rs b/src/auth.rs\n--- a/src/auth.rs\n+++ b/src/auth.rs\n@@ -10,3 +10,6 @@ pub fn verify_token(t: &str) -> bool {\n+    // SECURITY: constant-time compare prevents timing leaks (CWE-208)\n+    ring::constant_time::verify_slices_are_equal(a, b).is_ok()\n@@ -40,2 +43,4 @@ impl X {\n+fn rotate_keys() {}\n--- a/src/util.rs\n+++ b/src/util.rs\n@@ -1,1 +1,2 @@\n+fn helper_untested() {}\n";
    let tests = src(&[(
        "tests/auth.rs",
        "#[test] fn t() { assert!(verify_token(\"x\")); rotate_keys(); }",
    )]);
    let md = pr_walkthrough(diff, "/repo", &tests).unwrap();
    assert!(md.contains("[src/auth.rs#L10-L15](file:///repo/src/auth.rs#L10-L15) changes `verify_token`; verified by [tests/auth.rs](file:///repo/tests/auth.rs)"), "{md}");
    assert!(md.contains("security: constant-time compare prevents timing leaks (CWE-208)"));
    assert!(md.contains("[src/auth.rs#L43-L46]") && md.contains("`rotate_keys`"));
    assert!(md.contains("`helper_untested`; **no test mentions it**"));
    assert!(pr_walkthrough("+++ b/../../etc/passwd\n", "/repo", &tests).is_err());
    assert!(pr_walkthrough(diff, "relative", &tests).is_err());
}

/// CAP-516: flaky-test detector. Fixed sleeps and hard-coded ports in tests are flagged,
/// port 0 and production code are not; across 10 reruns of unchanged code, the test that
/// both passed and failed is reported with its failure rate, stable tests are not.
#[test]
fn cap516_flaky_test_detector() {
    let files = src(&[
        ("tests/net.rs", "#[test]\nfn t() {\n    let l = TcpListener::bind(\"127.0.0.1:8080\").unwrap();\n    std::thread::sleep(Duration::from_millis(200));\n    let ok = TcpListener::bind(\"127.0.0.1:0\").unwrap();\n}\n"),
        ("src/server.rs", "let l = TcpListener::bind(\"127.0.0.1:11435\")?;\n"),
    ]);
    let f = audit_flaky_patterns(&files).unwrap();
    assert_eq!(
        rules(&f),
        [
            ("tests/net.rs".to_string(), 3),
            ("tests/net.rs".to_string(), 4)
        ]
        .into_iter()
        .collect()
    );
    let runs: BTreeMap<String, Vec<bool>> = [
        ("stable", vec![true; 10]),
        ("broken", vec![false; 10]),
        (
            "flaky",
            vec![true, true, false, true, true, true, false, true, true, true],
        ),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.clone()))
    .collect();
    let fl = detect_flaky(&runs);
    assert_eq!(
        fl.keys().cloned().collect::<Vec<_>>(),
        vec!["flaky".to_string()]
    );
    assert!((fl["flaky"] - 0.2).abs() < 1e-12);
}

/// CAP-518: security header normalizer. A new crypto + HTTP Rust file gets a header citing
/// SC-13 / FIPS 140-3 / ASVS V5 / SI-10; a Python script keeps its shebang first; a file
/// that already has `@security` is unchanged (idempotent); unsupported types are refused.
#[test]
fn cap518_security_header_normalizer() {
    let rs = "use axum::Router;\nuse sha2::Sha256;\nfn h() {}\n";
    let out = normalize_security_header("src/new.rs", rs).unwrap();
    assert!(out.starts_with("// ====="));
    let head: String = out.lines().take(5).collect::<Vec<_>>().join("\n");
    for c in [
        "NIST SP 800-53 SC-13",
        "FIPS 140-3",
        "OWASP ASVS L2 V5",
        "NIST SP 800-53 SI-10",
        "@security",
    ] {
        assert!(head.contains(c), "{c}");
    }
    assert!(out.ends_with(rs));
    assert_eq!(normalize_security_header("src/new.rs", &out).unwrap(), out);
    let py = normalize_security_header(
        "tools/run.py",
        "#!/usr/bin/env python3\nimport subprocess\n",
    )
    .unwrap();
    assert!(py.starts_with("#!/usr/bin/env python3\n# ====="));
    assert!(py.contains("CWE-78"));
    assert!(normalize_security_header("x.bin", "").is_err());
}

/// CAP-519: orphan docs and broken links. Broken relative links, missing anchors and links
/// that climb above the repository root are reported; working links (files, directories,
/// headings) are not; pages unreachable from docs/README.md are listed as orphans.
#[test]
fn cap519_doc_links_and_orphans() {
    let docs = src(&[
        ("docs/README.md", "# Docs\n\n- [Feature](features/a.md#how-it-works)\n- [Cmd](commands/b.md)\n- [Gone](features/gone.md)\n- [Code](../crates/x/src/lib.rs)\n- [Web](https://example.org)\n"),
        ("docs/features/a.md", "# A\n\n## How it works\n\nSee [b](../commands/b.md#nope) and [root](../../../etc/passwd).\n\n```\n[not a link](nowhere.md)\n```\n"),
        ("docs/commands/b.md", "# B\n"),
        ("docs/features/orphan.md", "# Lost\n"),
    ]);
    let all: BTreeSet<String> = docs
        .keys()
        .cloned()
        .chain(["crates/x/src/lib.rs".to_string()])
        .collect();
    let (f, orphans) = audit_doc_links(&docs, &all, "docs/README.md").unwrap();
    let got: BTreeSet<(String, usize)> = rules(&f);
    assert_eq!(
        got,
        [
            ("docs/README.md".to_string(), 5),
            ("docs/features/a.md".to_string(), 5)
        ]
        .into_iter()
        .collect(),
        "{f:?}"
    );
    assert_eq!(f.len(), 3);
    assert!(f.iter().any(|x| x.cwe == "CWE-22"));
    assert_eq!(orphans, vec!["docs/features/orphan.md".to_string()]);
}
