// =============================================================================
// File: crates/nexus-runtime/src/video_frames.rs
// Purpose: UNX-RUN-17 video input for language models: decodes a short video a chat request carries and samples
//          frames from it with the `av.rs` sampling policy (frame rate or frame count, uniform timestamps), so a
//          model with a native vision encoder (SmolVLM, Qwen2-VL, Gemma 3) can answer about the clip.
//          Supported containers: animated GIF (pinned `gif` crate) and Motion-JPEG AVI (in-tree RIFF walk, frames
//          through the existing JPEG decoder). MP4/H.264, WebM and other codecs are refused by name.
// Inputs:  untrusted video bytes (already base64-decoded and size-capped by the caller) and a sampling policy.
// Outputs: `SampledVideo` - the sampled RGB8 frames with their timestamps and the clip facts.
// Trust boundary: everything here is client input.
// Security controls:
//   - CWE-400 / CWE-409: input bytes, source frames, frame sides, canvas pixels, duration and sampled frames are all
//     capped before allocation; the GIF decoder runs with a per-frame memory limit.
//   - CWE-125 / CWE-787: every RIFF chunk offset and size is checked against the buffer (checked arithmetic);
//     GIF sub-frames are clipped to the canvas.
//   - CWE-20: formats are chosen by magic bytes only; unknown containers are refused with a fixed message.
//   - CWE-209: refusals are fixed strings plus numbers, never echoing client data.
// Dependencies: `gif` =0.14.2 (pure Rust, image-rs; OSV checked 2026-12-08, no advisories), `crate::av` (sampling
//          math), `crate::image_codec` (bounded JPEG/PNG decode).
// =============================================================================

use crate::av::{frame_timestamps, SamplingPolicy, MAX_MEDIA_SECONDS};
use crate::image_codec::{decode_image_rgb, Rgb};

/// Most source frames a clip may have (`CWE-400`): 10 minutes at about 16 fps.
pub const MAX_SOURCE_FRAMES: usize = 10_000;
/// Largest frame side accepted (`CWE-400`).
pub const MAX_FRAME_SIDE: u32 = 4096;
/// Largest canvas in pixels (`CWE-400`): 4096 x 4096.
pub const MAX_FRAME_PIXELS: u64 = 4096 * 4096;
/// Largest video payload in bytes (`CWE-400`).
pub const MAX_VIDEO_BYTES: usize = 48 * 1024 * 1024;
/// GIF frames with a delay below 2/100 s play at 1/10 s in browsers; the same rule is used here.
const GIF_MIN_DELAY_CS: u16 = 2;
const GIF_DEFAULT_DELAY_CS: u16 = 10;

/// The frames sampled from one clip.
#[derive(Debug, Clone)]
pub struct SampledVideo {
    /// `gif` or `mjpeg-avi`.
    pub format: &'static str,
    /// Frames in the clip.
    pub source_frames: usize,
    /// Clip length in seconds.
    pub duration_s: f64,
    /// The sample times in seconds (same order as `frames`).
    pub timestamps: Vec<f64>,
    /// The source frame index each sample came from.
    pub indices: Vec<usize>,
    /// The sampled frames, RGB8.
    pub frames: Vec<Rgb>,
}

/// Decodes `bytes` and samples frames with `policy`, at most `max_frames` of them (the caller's per-request picture
/// budget, at least 1).
///
/// # Errors
/// A fixed refusal string for unknown containers, malformed data, or any cap.
///
/// # Security
/// See the file header: every size is capped before allocation; formats are sniffed, never trusted from labels.
pub fn sample_video(
    bytes: &[u8],
    policy: SamplingPolicy,
    max_frames: usize,
) -> Result<SampledVideo, String> {
    if bytes.len() > MAX_VIDEO_BYTES {
        return Err(format!(
            "video-too-large:{}>{}",
            bytes.len(),
            MAX_VIDEO_BYTES
        ));
    }
    if max_frames == 0 {
        return Err("no picture budget left for video frames".into());
    }
    if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        sample_gif(bytes, policy, max_frames)
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"AVI " {
        sample_mjpeg_avi(bytes, policy, max_frames)
    } else if bytes.len() >= 12 && &bytes[4..8] == b"ftyp" {
        Err(
            "mp4/mov video is not decoded natively; send an animated GIF or a Motion-JPEG AVI"
                .into(),
        )
    } else if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        Err(
            "webm/mkv video is not decoded natively; send an animated GIF or a Motion-JPEG AVI"
                .into(),
        )
    } else {
        Err("unsupported video format; send an animated GIF or a Motion-JPEG AVI".into())
    }
}

/// The sample times for a clip of `duration_s`, capped at `max_frames` uniform points.
fn sample_times(
    policy: SamplingPolicy,
    duration_s: f64,
    max_frames: usize,
) -> Result<Vec<f64>, String> {
    if duration_s > MAX_MEDIA_SECONDS {
        return Err(format!(
            "video-too-long:{duration_s:.1}>{MAX_MEDIA_SECONDS}s"
        ));
    }
    let (ts, _) = frame_timestamps(&policy, duration_s)?;
    if ts.len() <= max_frames {
        return Ok(ts);
    }
    // The request's picture budget is smaller than the policy's count: the same uniform linspace, fewer points.
    if max_frames == 1 {
        return Ok(vec![0.0]);
    }
    Ok((0..max_frames)
        .map(|i| i as f64 * duration_s / (max_frames - 1) as f64)
        .collect())
}

/// Index of the frame showing at time `t`, given each frame's start time (ascending, first = 0).
fn frame_at(starts: &[f64], t: f64) -> usize {
    match starts.partition_point(|&s| s <= t + 1e-9) {
        0 => 0,
        n => n - 1,
    }
}

/// Distinct-preserving map from sample times to frame indices.
fn pick(starts: &[f64], times: &[f64]) -> Vec<usize> {
    times.iter().map(|&t| frame_at(starts, t)).collect()
}

fn check_canvas(w: u32, h: u32) -> Result<(), String> {
    if w == 0
        || h == 0
        || w > MAX_FRAME_SIDE
        || h > MAX_FRAME_SIDE
        || u64::from(w) * u64::from(h) > MAX_FRAME_PIXELS
    {
        return Err(format!("video-frame-size-invalid:{w}x{h}"));
    }
    Ok(())
}

fn gif_decoder(bytes: &[u8]) -> Result<gif::Decoder<&[u8]>, String> {
    let mut opts = gif::DecodeOptions::new();
    opts.set_color_output(gif::ColorOutput::RGBA);
    // SECURITY: per-frame output cap (CWE-409); a frame is at most the canvas cap in RGBA.
    let limit = std::num::NonZeroU64::new(MAX_FRAME_PIXELS * 4).expect("non-zero");
    opts.set_memory_limit(gif::MemoryLimit::Bytes(limit));
    opts.read_info(bytes)
        .map_err(|_| "the GIF could not be decoded".to_string())
}

/// Animated GIF: pass 1 reads every frame's delay (decoding is the only way to walk the stream); pass 2 composites
/// the frames onto the canvas (disposal methods honoured) and keeps the sampled ones.
fn sample_gif(
    bytes: &[u8],
    policy: SamplingPolicy,
    max_frames: usize,
) -> Result<SampledVideo, String> {
    let mut dec = gif_decoder(bytes)?;
    let (w, h) = (u32::from(dec.width()), u32::from(dec.height()));
    check_canvas(w, h)?;
    let mut starts: Vec<f64> = Vec::new();
    let mut t = 0.0f64;
    while let Some(f) = dec
        .read_next_frame()
        .map_err(|_| "the GIF could not be decoded".to_string())?
    {
        if starts.len() >= MAX_SOURCE_FRAMES {
            return Err(format!("video-too-many-frames:>{MAX_SOURCE_FRAMES}"));
        }
        starts.push(t);
        let cs = if f.delay < GIF_MIN_DELAY_CS {
            GIF_DEFAULT_DELAY_CS
        } else {
            f.delay
        };
        t += f64::from(cs) / 100.0;
    }
    if starts.is_empty() {
        return Err("the GIF has no frames".into());
    }
    let duration = t;
    let times = sample_times(policy, duration, max_frames)?;
    let indices = pick(&starts, &times);
    let last_needed = *indices.iter().max().expect("non-empty");
    // Pass 2: composite.
    let mut dec = gif_decoder(bytes)?;
    let (wu, hu) = (w as usize, h as usize);
    let mut canvas = vec![0u8; wu * hu * 4];
    let mut snaps: std::collections::HashMap<usize, Rgb> = std::collections::HashMap::new();
    let mut i = 0usize;
    while let Some(f) = dec
        .read_next_frame()
        .map_err(|_| "the GIF could not be decoded".to_string())?
    {
        let before = (f.dispose == gif::DisposalMethod::Previous).then(|| canvas.clone());
        let (fl, ft, fw, fh) = (
            f.left as usize,
            f.top as usize,
            f.width as usize,
            f.height as usize,
        );
        if f.buffer.len() < fw * fh * 4 {
            return Err("the GIF could not be decoded".into());
        }
        // SECURITY: clip the sub-frame to the canvas (CWE-787).
        for y in 0..fh {
            let cy = ft + y;
            if cy >= hu {
                break;
            }
            for x in 0..fw {
                let cx = fl + x;
                if cx >= wu {
                    break;
                }
                let s = (y * fw + x) * 4;
                if f.buffer[s + 3] == 0 {
                    continue; // transparent: the canvas shows through
                }
                let d = (cy * wu + cx) * 4;
                canvas[d..d + 4].copy_from_slice(&f.buffer[s..s + 4]);
            }
        }
        if indices.contains(&i) {
            let mut px = Vec::with_capacity(wu * hu * 3);
            for c in canvas.as_chunks::<4>().0 {
                px.extend_from_slice(&c[..3]);
            }
            snaps.insert(
                i,
                Rgb {
                    width: w,
                    height: h,
                    pixels: px,
                },
            );
        }
        match f.dispose {
            gif::DisposalMethod::Background => {
                for y in ft..(ft + fh).min(hu) {
                    for x in fl..(fl + fw).min(wu) {
                        let d = (y * wu + x) * 4;
                        canvas[d..d + 4].fill(0);
                    }
                }
            }
            gif::DisposalMethod::Previous => {
                if let Some(b) = before {
                    canvas = b;
                }
            }
            _ => {}
        }
        if i >= last_needed {
            break;
        }
        i += 1;
    }
    let frames = indices
        .iter()
        .map(|k| {
            snaps
                .get(k)
                .cloned()
                .ok_or_else(|| "the GIF could not be decoded".to_string())
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(SampledVideo {
        format: "gif",
        source_frames: starts.len(),
        duration_s: duration,
        timestamps: times,
        indices,
        frames,
    })
}

fn le_u32(b: &[u8], at: usize) -> Option<u32> {
    b.get(at..at.checked_add(4)?)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Walks RIFF chunks in `b[start..end]`, calling `f(id, body_start, body_len)`; LISTs are passed with their list type
/// as `id` (`LIST:movi`, ...). Every offset is bounds-checked (CWE-125).
fn walk_chunks(
    b: &[u8],
    start: usize,
    end: usize,
    f: &mut dyn FnMut(&[u8], usize, usize) -> Result<(), String>,
) -> Result<(), String> {
    let mut at = start;
    let mut guard = 0usize;
    while at.checked_add(8).is_some_and(|e| e <= end) {
        guard += 1;
        if guard > 4 * MAX_SOURCE_FRAMES + 1024 {
            return Err(format!("video-too-many-frames:>{MAX_SOURCE_FRAMES}"));
        }
        let id = &b[at..at + 4];
        let size = le_u32(b, at + 4).ok_or("the AVI could not be read")? as usize;
        let body = at + 8;
        let body_end = body
            .checked_add(size)
            .filter(|&e| e <= end)
            .ok_or("the AVI is truncated")?;
        f(id, body, size)?;
        // Chunks are padded to an even size.
        at = body_end
            .checked_add(size & 1)
            .ok_or("the AVI could not be read")?;
    }
    Ok(())
}

/// Motion-JPEG AVI: reads `avih` (microseconds per frame) and the `00dc`/`00db` frame chunks of `movi` (including
/// `rec ` groups); only the sampled frames are JPEG-decoded.
fn sample_mjpeg_avi(
    bytes: &[u8],
    policy: SamplingPolicy,
    max_frames: usize,
) -> Result<SampledVideo, String> {
    let riff_len = le_u32(bytes, 4).ok_or("the AVI could not be read")? as usize;
    let end = riff_len
        .checked_add(8)
        .map(|e| e.min(bytes.len()))
        .ok_or("the AVI could not be read")?;
    let mut us_per_frame: Option<u32> = None;
    let mut frames: Vec<(usize, usize)> = Vec::new();
    let mut lists: Vec<(Vec<u8>, usize, usize)> = Vec::new();
    walk_chunks(bytes, 12, end, &mut |id, body, size| {
        if id == b"LIST" && size >= 4 {
            lists.push((bytes[body..body + 4].to_vec(), body + 4, body + size));
        }
        Ok(())
    })?;
    // Breadth-first over LISTs: hdrl -> avih; movi (and rec) -> frame chunks.
    let mut queue = lists;
    let mut hops = 0usize;
    while let Some((kind, s, e)) = queue.pop() {
        hops += 1;
        if hops > 64 {
            return Err("the AVI could not be read".into());
        }
        let mut nested: Vec<(Vec<u8>, usize, usize)> = Vec::new();
        let movi = kind == b"movi" || kind == b"rec ";
        walk_chunks(bytes, s, e, &mut |id, body, size| {
            if id == b"avih" && size >= 4 {
                us_per_frame = le_u32(bytes, body);
            } else if id == b"LIST" && size >= 4 {
                nested.push((bytes[body..body + 4].to_vec(), body + 4, body + size));
            } else if movi
                && id.len() == 4
                && (&id[2..4] == b"dc" || &id[2..4] == b"db")
                && size > 0
            {
                if frames.len() >= MAX_SOURCE_FRAMES {
                    return Err(format!("video-too-many-frames:>{MAX_SOURCE_FRAMES}"));
                }
                frames.push((body, size));
            }
            Ok(())
        })?;
        queue.extend(nested);
    }
    let us = us_per_frame
        .filter(|&u| u > 0)
        .ok_or("the AVI has no frame rate (avih)")?;
    if frames.is_empty() {
        return Err("the AVI has no video frames".into());
    }
    // `rec ` groups may be visited out of order; frame order is file order.
    frames.sort_by_key(|&(o, _)| o);
    let step = f64::from(us) / 1e6;
    let duration = step * frames.len() as f64;
    let starts: Vec<f64> = (0..frames.len()).map(|i| i as f64 * step).collect();
    let times = sample_times(policy, duration, max_frames)?;
    let indices = pick(&starts, &times);
    let mut out = Vec::with_capacity(indices.len());
    for &k in &indices {
        let (o, n) = frames[k];
        let jpeg = &bytes[o..o + n];
        if !jpeg.starts_with(&[0xFF, 0xD8]) {
            return Err("only Motion-JPEG AVI is decoded natively (a frame is not JPEG)".into());
        }
        let rgb = decode_image_rgb(jpeg)
            .map_err(|e| format!("an AVI frame could not be decoded: {e}"))?;
        check_canvas(rgb.width, rgb.height)?;
        out.push(rgb);
    }
    Ok(SampledVideo {
        format: "mjpeg-avi",
        source_frames: frames.len(),
        duration_s: duration,
        timestamps: times,
        indices,
        frames: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 4x2 animated GIF with `colors.len()` frames of 50 cs each, one solid color per frame.
    fn gif_of(colors: &[[u8; 3]]) -> Vec<u8> {
        let mut out = Vec::new();
        {
            let mut enc = gif::Encoder::new(&mut out, 4, 2, &[]).unwrap();
            for c in colors {
                let mut f = gif::Frame::from_palette_pixels(4, 2, vec![0u8; 8], c.to_vec(), None);
                f.delay = 50;
                enc.write_frame(&f).unwrap();
            }
        }
        out
    }

    #[test]
    fn gif_frames_are_sampled_uniformly_and_composited() {
        let colors = [
            [255, 0, 0],
            [0, 255, 0],
            [0, 0, 255],
            [255, 255, 0],
            [0, 255, 255],
            [255, 0, 255],
        ];
        let g = gif_of(&colors);
        let v = sample_video(
            &g,
            SamplingPolicy {
                fps: None,
                nframes: Some(4),
            },
            8,
        )
        .unwrap();
        assert_eq!(v.format, "gif");
        assert_eq!(v.source_frames, 6);
        assert!((v.duration_s - 3.0).abs() < 1e-9);
        assert_eq!(v.indices, vec![0, 2, 4, 5]);
        for (f, &k) in v.frames.iter().zip(&v.indices) {
            assert_eq!(&f.pixels[..3], &colors[k], "frame {k}");
        }
        // The request's picture budget caps the count.
        let v = sample_video(&g, SamplingPolicy::default(), 2).unwrap();
        assert_eq!(v.indices, vec![0, 5]);
    }

    #[test]
    fn mjpeg_avi_chunks_are_walked_with_bounds() {
        // Two "frames" that are not JPEG: the walk finds them, the decode refuses by name.
        let mut movi = Vec::new();
        for _ in 0..2 {
            movi.extend_from_slice(b"00dc");
            movi.extend_from_slice(&3u32.to_le_bytes());
            movi.extend_from_slice(b"abc\0");
        }
        let mut avih = b"avih".to_vec();
        avih.extend_from_slice(&56u32.to_le_bytes());
        let mut body = 500_000u32.to_le_bytes().to_vec();
        body.resize(56, 0);
        avih.extend_from_slice(&body);
        let mut hdrl = b"LIST".to_vec();
        hdrl.extend_from_slice(&((4 + avih.len()) as u32).to_le_bytes());
        hdrl.extend_from_slice(b"hdrl");
        hdrl.extend_from_slice(&avih);
        let mut ml = b"LIST".to_vec();
        ml.extend_from_slice(&((4 + movi.len()) as u32).to_le_bytes());
        ml.extend_from_slice(b"movi");
        ml.extend_from_slice(&movi);
        let mut avi = b"RIFF".to_vec();
        avi.extend_from_slice(&((4 + hdrl.len() + ml.len()) as u32).to_le_bytes());
        avi.extend_from_slice(b"AVI ");
        avi.extend_from_slice(&hdrl);
        avi.extend_from_slice(&ml);
        let err = sample_video(&avi, SamplingPolicy::default(), 8).unwrap_err();
        assert!(err.contains("not JPEG"), "{err}");
        // A truncated chunk size is refused, never read past the end.
        let mut bad = avi.clone();
        let n = bad.len();
        bad.truncate(n - 3);
        bad[4..8].copy_from_slice(&((n - 3 - 8) as u32).to_le_bytes());
        assert!(sample_video(&bad, SamplingPolicy::default(), 8).is_err());
    }

    #[test]
    fn unknown_and_unsupported_containers_are_refused_by_name() {
        let mut mp4 = vec![0, 0, 0, 24];
        mp4.extend_from_slice(b"ftypisom");
        mp4.resize(32, 0);
        assert!(sample_video(&mp4, SamplingPolicy::default(), 8)
            .unwrap_err()
            .contains("mp4"));
        assert!(sample_video(b"hello world!", SamplingPolicy::default(), 8)
            .unwrap_err()
            .contains("unsupported"));
        let g = gif_of(&[[1, 2, 3]]);
        assert!(sample_video(&g, SamplingPolicy::default(), 0).is_err());
    }
}
