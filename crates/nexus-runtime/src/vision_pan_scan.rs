//! @security NIST SP 800-53 SI-10 / SC-5, OWASP ASVS L2 V5.1, CWE-20, CWE-190, CWE-400.
//! Gemma 3 pan-and-scan (NRT-1, PRC-13): extra crops of a wide or tall picture, opt-in.
//!
//! Purpose: Gemma 3's SigLIP tower sees every picture squeezed to 896 x 896, so a panorama or a long receipt loses
//! detail. Hugging Face's `Gemma3ImageProcessor` (`do_pan_and_scan=True`) adds 2-4 crops of the original picture, each
//! encoded as its own 256-token picture, and its processor writes "Here is the original image ... and here are some
//! crops to help you see better ..." around them. This module computes the same crops with the same integer rule
//! (`pan_and_scan_batched`: crops along the long side, count from the aspect ratio rounded half up, capped by the
//! minimum crop size and the maximum crop count, refused below the activation ratio); the tokenizer writes the same
//! text (`tokenizer.rs`, `encode_chat_with_images_pas`) and the engine encodes each crop like any picture
//! (`engine.rs`, `chat_prompt_with_images`). llama.cpp has no pan-and-scan, so this is a native-only extra.
//!
//! Opt-in: off unless `NEXUS_GEMMA3_PAN_AND_SCAN=1` (each crop costs another 256 prompt tokens and one more encoder
//! pass). Only SigLIP (Gemma 3) towers use it; dynamic-resolution towers already see the whole picture.
//!
//! Inputs: an already decoded, size-capped picture (`image_codec::decode_image_rgb`). Outputs: owned crop pictures.
//! Security controls: at most [`MAX_CROPS`] crops per picture (CWE-400); every crop box is checked to lie inside the
//! picture before any copy (CWE-125, CWE-190); a malformed picture (pixel buffer not `w * h * 3`) is refused (CWE-20).
//! Dependencies: none beyond std.

use crate::image_codec::Rgb;

/// Hugging Face `pan_and_scan_min_crop_size` default: no crop narrower than this many pixels.
pub const MIN_CROP_SIZE: u32 = 256;
/// Hugging Face `pan_and_scan_max_num_crops` default, and this module's hard cap.
pub const MAX_CROPS: u32 = 4;
/// Hugging Face `pan_and_scan_min_ratio_to_activate` default: pictures closer to square get no crops.
pub const MIN_RATIO: f64 = 1.2;

/// True when pan-and-scan is turned on for this process (`NEXUS_GEMMA3_PAN_AND_SCAN=1`).
pub fn enabled() -> bool {
    std::env::var("NEXUS_GEMMA3_PAN_AND_SCAN").is_ok_and(|v| v == "1")
}

/// Crop boxes `(x, y, width, height)` for a `width` x `height` picture, in Hugging Face's order (row by row), or none
/// when the picture is close to square or the crops would be smaller than [`MIN_CROP_SIZE`].
///
/// The rule is `Gemma3ImageProcessor.pan_and_scan_batched` with its defaults: along the long side
/// `n = clamp(min(floor(ratio + 0.5), floor(long / 256)), 2, 4)`, crop size `ceil(long / n)`; the last crop is cut at
/// the picture's edge like a Python slice.
pub fn crop_boxes(width: u32, height: u32) -> Vec<(u32, u32, u32, u32)> {
    if width == 0 || height == 0 {
        return Vec::new();
    }
    let (long, short) = if width >= height {
        (width, height)
    } else {
        (height, width)
    };
    let ratio = long as f64 / short as f64;
    if ratio < MIN_RATIO {
        return Vec::new();
    }
    // floor(ratio + 0.5): half rounds up, as in the reference.
    let by_ratio = (ratio + 0.5).floor() as u64;
    let n = by_ratio
        .min((long / MIN_CROP_SIZE) as u64)
        .max(2)
        .min(MAX_CROPS as u64) as u32;
    // ceil(long / n) without overflow (CWE-190): n >= 2.
    let size = long.div_ceil(n);
    if size.min(short) < MIN_CROP_SIZE {
        return Vec::new();
    }
    (0..n)
        .filter_map(|i| {
            let start = size.checked_mul(i)?;
            // SECURITY: a start at or past the edge gives no crop; the last crop stops at the edge (CWE-125).
            if start >= long {
                return None;
            }
            let len = size.min(long - start);
            Some(if width >= height {
                (start, 0, len, height)
            } else {
                (0, start, width, len)
            })
        })
        .collect()
}

/// The crops of `img` (see [`crop_boxes`]), copied out as pictures of their own.
///
/// # Errors
/// The pixel buffer does not hold exactly `width * height` RGB pixels (CWE-20).
pub fn crops(img: &Rgb) -> Result<Vec<Rgb>, &'static str> {
    let (w, h) = (img.width as usize, img.height as usize);
    // SECURITY: the buffer must be exactly w*h*3 before any index is computed from it (CWE-20, CWE-125).
    if w.checked_mul(h).and_then(|p| p.checked_mul(3)) != Some(img.pixels.len()) {
        return Err("picture pixel buffer does not match its size");
    }
    let mut out = Vec::new();
    for (x, y, cw, ch) in crop_boxes(img.width, img.height) {
        let (x, y, cw, ch) = (x as usize, y as usize, cw as usize, ch as usize);
        // SECURITY: re-checked box inside the picture (crop_boxes guarantees it; this keeps the copy local) (CWE-125).
        if x + cw > w || y + ch > h || cw == 0 || ch == 0 {
            return Err("crop outside the picture");
        }
        let mut pixels = Vec::with_capacity(cw * ch * 3);
        for row in y..y + ch {
            let at = (row * w + x) * 3;
            pixels.extend_from_slice(&img.pixels[at..at + cw * 3]);
        }
        out.push(Rgb {
            width: cw as u32,
            height: ch as u32,
            pixels,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Boxes from Hugging Face transformers 5.27.1 `Gemma3ImageProcessor.pan_and_scan_batched(img, 256, 4, 1.2)`
    /// (reference script archived with the PRC-13 run): `(w, h) -> [(x, y, cw, ch)]`.
    #[test]
    fn crop_boxes_match_the_reference_processor() {
        let cases: &[((u32, u32), &[(u32, u32, u32, u32)])] = &[
            (
                (1200, 400),
                &[(0, 0, 400, 400), (400, 0, 400, 400), (800, 0, 400, 400)],
            ),
            (
                (400, 1200),
                &[(0, 0, 400, 400), (0, 400, 400, 400), (0, 800, 400, 400)],
            ),
            ((896, 896), &[]),
            ((1000, 820), &[(0, 0, 500, 820), (500, 0, 500, 820)]),
            ((1000, 840), &[]),
            (
                (2000, 300),
                &[
                    (0, 0, 500, 300),
                    (500, 0, 500, 300),
                    (1000, 0, 500, 300),
                    (1500, 0, 500, 300),
                ],
            ),
            (
                (300, 2000),
                &[
                    (0, 0, 300, 500),
                    (0, 500, 300, 500),
                    (0, 1000, 300, 500),
                    (0, 1500, 300, 500),
                ],
            ),
            ((600, 255), &[]),
            (
                (5000, 1000),
                &[
                    (0, 0, 1250, 1000),
                    (1250, 0, 1250, 1000),
                    (2500, 0, 1250, 1000),
                    (3750, 0, 1250, 1000),
                ],
            ),
            ((1000, 510), &[(0, 0, 500, 510), (500, 0, 500, 510)]),
            (
                (1025, 333),
                &[(0, 0, 342, 333), (342, 0, 342, 333), (684, 0, 341, 333)],
            ),
            (
                (257, 1100),
                &[
                    (0, 0, 257, 275),
                    (0, 275, 257, 275),
                    (0, 550, 257, 275),
                    (0, 825, 257, 275),
                ],
            ),
            ((512, 256), &[(0, 0, 256, 256), (256, 0, 256, 256)]),
        ];
        for ((w, h), want) in cases {
            assert_eq!(crop_boxes(*w, *h), want.to_vec(), "{w}x{h}");
        }
    }

    #[test]
    fn crops_copy_the_right_pixels_and_refuse_bad_buffers() {
        let (w, h) = (600u32, 280u32);
        let pixels: Vec<u8> = (0..h)
            .flat_map(|y| (0..w).flat_map(move |x| [(x % 251) as u8, (y % 251) as u8, 7]))
            .collect();
        let img = Rgb {
            width: w,
            height: h,
            pixels,
        };
        let c = crops(&img).unwrap();
        assert_eq!(c.len(), 2);
        assert_eq!((c[1].width, c[1].height), (300, 280));
        // Pixel (0, 0) of the second crop is pixel (300, 0) of the picture.
        assert_eq!(&c[1].pixels[..3], &[(300 % 251) as u8, 0, 7]);
        let bad = Rgb {
            width: 600,
            height: 280,
            pixels: vec![0; 10],
        };
        assert!(crops(&bad).is_err());
        assert!(crop_boxes(0, 10).is_empty());
        assert!(crop_boxes(u32::MAX, 300).len() <= MAX_CROPS as usize);
    }
}
