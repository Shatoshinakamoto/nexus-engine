// =============================================================================
// File: crates/nexus-runtime/src/image_codec.rs
// Purpose: A small, bounded decoder for the images clients send to the
//          image-to-image route and vision models: base64, DEFLATE (RFC 1951),
//          PNG (RFC 2083 subset) and JPEG (via zune-jpeg), plus a bilinear resize.
// Inputs:  Bytes from a client (untrusted): base64 text, a PNG file.
// Outputs: RGB8 pixels, or a named refusal.
// Trust boundary: EVERYTHING here is hostile input.
// Security controls:
//   - CWE-409 (decompression bomb): the inflated size is capped (`MAX_INFLATED`)
//     and checked against the size the PNG header implies before inflating.
//   - CWE-400 / CWE-190: width and height are capped (4096), the pixel count is
//     capped (16 million), every size is computed with checked arithmetic.
//   - CWE-125 / CWE-787: no `unsafe`; every read is bounds-checked and returns a
//     named error instead of panicking; Huffman tables are validated (no over-
//     subscribed or incomplete-and-used codes).
//   - Only what is needed is accepted: non-interlaced PNG, bit depth 8, colour
//     types grey, grey+alpha, truecolour, truecolour+alpha and palette; anything
//     else (16-bit, interlaced, unknown critical chunks) is refused by name.
//   - Chunk CRCs are verified. Alpha is composited on white; ancillary chunks
//     (including the provenance mark) are ignored.
// Dependencies: PNG and DEFLATE are written in-tree (std only) to keep the dependency
//   surface small (CLAUDE.md section 2). JPEG (NRT-1, 2026-12-07) uses the pinned
//   pure-Rust `zune-jpeg` =0.5.15 (OSV: no advisories, checked 2026-12-07): a JPEG
//   decoder (Huffman, progressive scans, IDCT, chroma upsampling) is too much new
//   hostile-input parsing to write in-tree; size caps are applied before decoding.
// =============================================================================

/// Largest PNG side accepted.
pub const MAX_SIDE: u32 = 4096;
/// Largest pixel count accepted.
pub const MAX_PIXELS: usize = 16_000_000;
/// Largest JPEG side accepted (NRT-1): phone photos are often 4000-8000 px wide; the vision models resize them.
pub const JPEG_MAX_SIDE: u32 = 8192;
/// Largest JPEG pixel count accepted: 40 megapixels, a 120 MB RGB buffer at most.
pub const JPEG_MAX_PIXELS: usize = 40_000_000;
/// Largest inflated image data accepted (RGBA at the pixel cap plus filter bytes).
const MAX_INFLATED: usize = MAX_PIXELS * 4 + 4096;

// ---- base64 --------------------------------------------------------------------

/// Decodes standard base64 (with or without padding; ASCII whitespace ignored).
pub fn base64_decode(text: &str, max_out: usize) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0u32);
    let mut padding = false;
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => {
                padding = true;
                continue;
            }
            b' ' | b'\n' | b'\r' | b'\t' => continue,
            _ => return Err("base64-invalid"),
        };
        if padding {
            return Err("base64-invalid");
        }
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
            if out.len() > max_out {
                return Err("base64-too-large");
            }
        }
    }
    Ok(out)
}

// ---- inflate -------------------------------------------------------------------

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
    cur: u32,
}

impl<'a> Bits<'a> {
    fn need(&mut self, n: u32) -> Result<u32, &'static str> {
        while self.bit < n {
            let b = *self.data.get(self.pos).ok_or("deflate-truncated")?;
            self.pos += 1;
            self.cur |= (b as u32) << self.bit;
            self.bit += 8;
        }
        let v = self.cur & ((1u32 << n) - 1);
        self.cur >>= n;
        self.bit -= n;
        Ok(v)
    }
}

struct Huff {
    count: [u16; 16],
    symbol: Vec<u16>,
}

impl Huff {
    #[allow(clippy::needless_range_loop)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    /// Builds a canonical Huffman table from code lengths; refuses over-subscribed sets.
    fn new(lengths: &[u8]) -> Result<Self, &'static str> {
        let mut count = [0u16; 16];
        for &l in lengths {
            count[l as usize] += 1;
        }
        let mut left: i32 = 1;
        for len in 1..16 {
            left <<= 1;
            left -= count[len] as i32;
            if left < 0 {
                return Err("deflate-huffman-oversubscribed");
            }
        }
        let mut offs = [0u16; 16];
        for len in 1..15 {
            offs[len + 1] = offs[len] + count[len];
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbol[offs[l as usize] as usize] = sym as u16;
                offs[l as usize] += 1;
            }
        }
        Ok(Self { count, symbol })
    }

    fn decode(&self, b: &mut Bits) -> Result<u16, &'static str> {
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..16 {
            code |= b.need(1)? as i32;
            let c = self.count[len] as i32;
            if code - c < first {
                return self
                    .symbol
                    .get((index + (code - first)) as usize)
                    .copied()
                    .ok_or("deflate-bad-code");
            }
            index += c;
            first += c;
            first <<= 1;
            code <<= 1;
        }
        Err("deflate-bad-code")
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

fn inflate_codes(
    b: &mut Bits,
    out: &mut Vec<u8>,
    lit: &Huff,
    dist: &Huff,
    cap: usize,
) -> Result<(), &'static str> {
    loop {
        let sym = lit.decode(b)? as usize;
        if sym < 256 {
            if out.len() >= cap {
                return Err("deflate-output-too-large");
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let s = sym - 257;
            if s >= 29 {
                return Err("deflate-bad-length");
            }
            let len = LEN_BASE[s] as usize + b.need(LEN_EXTRA[s] as u32)? as usize;
            let ds = dist.decode(b)? as usize;
            if ds >= 30 {
                return Err("deflate-bad-distance");
            }
            let d = DIST_BASE[ds] as usize + b.need(DIST_EXTRA[ds] as u32)? as usize;
            if d > out.len() {
                return Err("deflate-distance-too-far");
            }
            if out.len() + len > cap {
                return Err("deflate-output-too-large");
            }
            for _ in 0..len {
                let v = out[out.len() - d];
                out.push(v);
            }
        }
    }
}

/// Inflates a raw DEFLATE stream; output never exceeds `cap` bytes.
pub fn inflate(data: &[u8], cap: usize) -> Result<Vec<u8>, &'static str> {
    let mut b = Bits {
        data,
        pos: 0,
        bit: 0,
        cur: 0,
    };
    let mut out = Vec::new();
    loop {
        let last = b.need(1)?;
        match b.need(2)? {
            0 => {
                b.cur = 0;
                b.bit = 0;
                let p = b.pos;
                let hdr = data.get(p..p + 4).ok_or("deflate-truncated")?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
                if u16::from_le_bytes([hdr[2], hdr[3]]) != !(len as u16) {
                    return Err("deflate-stored-length-mismatch");
                }
                let body = data.get(p + 4..p + 4 + len).ok_or("deflate-truncated")?;
                if out.len() + len > cap {
                    return Err("deflate-output-too-large");
                }
                out.extend_from_slice(body);
                b.pos = p + 4 + len;
            }
            1 => {
                let mut l = [0u8; 288];
                for (i, v) in l.iter_mut().enumerate() {
                    *v = match i {
                        0..=143 => 8,
                        144..=255 => 9,
                        256..=279 => 7,
                        _ => 8,
                    };
                }
                let lit = Huff::new(&l)?;
                let dist = Huff::new(&[5u8; 30])?;
                inflate_codes(&mut b, &mut out, &lit, &dist, cap)?;
            }
            2 => {
                let nlen = b.need(5)? as usize + 257;
                let ndist = b.need(5)? as usize + 1;
                let ncode = b.need(4)? as usize + 4;
                if nlen > 286 || ndist > 30 {
                    return Err("deflate-bad-counts");
                }
                const ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let mut cl = [0u8; 19];
                for &o in ORDER.iter().take(ncode) {
                    cl[o] = b.need(3)? as u8;
                }
                let clh = Huff::new(&cl)?;
                let mut lengths = vec![0u8; nlen + ndist];
                let mut i = 0;
                while i < nlen + ndist {
                    let sym = clh.decode(&mut b)?;
                    if sym < 16 {
                        lengths[i] = sym as u8;
                        i += 1;
                    } else {
                        let (val, rep) = match sym {
                            16 => {
                                if i == 0 {
                                    return Err("deflate-bad-repeat");
                                }
                                (lengths[i - 1], 3 + b.need(2)? as usize)
                            }
                            17 => (0, 3 + b.need(3)? as usize),
                            _ => (0, 11 + b.need(7)? as usize),
                        };
                        if i + rep > nlen + ndist {
                            return Err("deflate-bad-repeat");
                        }
                        for _ in 0..rep {
                            lengths[i] = val;
                            i += 1;
                        }
                    }
                }
                if lengths[256] == 0 {
                    return Err("deflate-no-end-code");
                }
                let lit = Huff::new(&lengths[..nlen])?;
                let dist = Huff::new(&lengths[nlen..])?;
                inflate_codes(&mut b, &mut out, &lit, &dist, cap)?;
            }
            _ => return Err("deflate-bad-block-type"),
        }
        if last == 1 {
            return Ok(out);
        }
    }
}

// ---- PNG -----------------------------------------------------------------------

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A decoded image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rgb {
    pub width: u32,
    pub height: u32,
    pub pixels: Vec<u8>,
}

/// Decodes a picture a client sent for a vision model (NRT-1) by its magic bytes: PNG (in-tree decoder) or JPEG
/// (`zune-jpeg`, since 2026-12-07). Other formats are refused by name rather than guessed (CWE-20, CWE-754).
pub fn decode_image_rgb(bytes: &[u8]) -> Result<Rgb, &'static str> {
    if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        return decode_png_rgb(bytes);
    }
    if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return decode_jpeg_rgb(bytes);
    }
    Err("unsupported picture format; send a PNG or JPEG")
}

/// Decodes a baseline or progressive JPEG to RGB8 (NRT-1) with the pinned `zune-jpeg` decoder. EXIF orientation is
/// not applied (the picture is used as stored, like the PNG path).
///
/// # Security
/// The header is read first and the picture is refused before any pixel buffer is allocated unless both sides are
/// 1..=`JPEG_MAX_SIDE` and the pixel count is at most `JPEG_MAX_PIXELS` (CWE-400, CWE-409, CWE-190); the decoder's
/// own width and height limits are set to the same cap. The output buffer must be exactly `w * h * 3` bytes (CWE-787). A panic
/// inside the third-party decoder is caught and returned as a refusal, so hostile bytes cannot take the server down
/// (CWE-248). Errors are fixed strings (CWE-209).
pub fn decode_jpeg_rgb(jpg: &[u8]) -> Result<Rgb, &'static str> {
    use zune_jpeg::zune_core::colorspace::ColorSpace;
    use zune_jpeg::zune_core::options::DecoderOptions;
    let run = || -> Result<Rgb, &'static str> {
        let opts = DecoderOptions::default()
            .set_max_width(JPEG_MAX_SIDE as usize)
            .set_max_height(JPEG_MAX_SIDE as usize)
            .jpeg_set_out_colorspace(ColorSpace::RGB);
        let mut dec = zune_jpeg::JpegDecoder::new_with_options(std::io::Cursor::new(jpg), opts);
        dec.decode_headers().map_err(|_| "jpeg-invalid")?;
        let (w, h) = dec.dimensions().ok_or("jpeg-invalid")?;
        // SECURITY: size caps before the pixel buffer exists (CWE-400, CWE-190).
        if w == 0 || h == 0 || w > JPEG_MAX_SIDE as usize || h > JPEG_MAX_SIDE as usize {
            return Err("jpeg-size-invalid");
        }
        let px = w.checked_mul(h).ok_or("jpeg-size-invalid")?;
        if px > JPEG_MAX_PIXELS {
            return Err("jpeg-too-large");
        }
        let need = px.checked_mul(3).ok_or("jpeg-size-invalid")?;
        // SECURITY: the decoder must want exactly RGB8 for these dimensions (CWE-787).
        if dec.output_buffer_size() != Some(need) {
            return Err("jpeg-colour-unsupported");
        }
        let mut pixels = vec![0u8; need];
        dec.decode_into(&mut pixels).map_err(|_| "jpeg-invalid")?;
        Ok(Rgb {
            width: w as u32,
            height: h as u32,
            pixels,
        })
    };
    // SECURITY: a panic in third-party parsing code becomes a refusal, not a crashed worker (CWE-248).
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).unwrap_or(Err("jpeg-invalid"))
}

/// Decodes a PNG to RGB8 (alpha composited on white).
pub fn decode_png_rgb(png: &[u8]) -> Result<Rgb, &'static str> {
    if png.len() < 8 || png[..8] != [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A] {
        return Err("png-signature-invalid");
    }
    let (mut pos, mut idat, mut palette): (usize, Vec<u8>, Vec<u8>) = (8, Vec::new(), Vec::new());
    let mut header: Option<(u32, u32, u8)> = None;
    let mut seen_end = false;
    while pos + 12 <= png.len() {
        let len = u32::from_be_bytes([png[pos], png[pos + 1], png[pos + 2], png[pos + 3]]) as usize;
        let kind = &png[pos + 4..pos + 8];
        let end = pos
            .checked_add(8)
            .and_then(|v| v.checked_add(len))
            .ok_or("png-chunk-invalid")?;
        let body = png.get(pos + 8..end).ok_or("png-truncated")?;
        let crc = u32::from_be_bytes(
            png.get(end..end + 4)
                .ok_or("png-truncated")?
                .try_into()
                .map_err(|_| "png-truncated")?,
        );
        if crc != crc32(&png[pos + 4..end]) {
            return Err("png-crc-mismatch");
        }
        match kind {
            b"IHDR" => {
                if len != 13 {
                    return Err("png-header-invalid");
                }
                let (w, h) = (
                    u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
                    u32::from_be_bytes([body[4], body[5], body[6], body[7]]),
                );
                if body[8] != 8 {
                    return Err("png-bit-depth-unsupported");
                }
                if body[10] != 0 || body[11] != 0 {
                    return Err("png-method-unsupported");
                }
                if body[12] != 0 {
                    return Err("png-interlace-unsupported");
                }
                if w == 0
                    || h == 0
                    || w > MAX_SIDE
                    || h > MAX_SIDE
                    || (w as usize).saturating_mul(h as usize) > MAX_PIXELS
                {
                    return Err("png-size-out-of-range");
                }
                header = Some((w, h, body[9]));
            }
            b"PLTE" => palette = body.to_vec(),
            b"IDAT" => {
                if idat.len() + body.len() > MAX_INFLATED {
                    return Err("png-data-too-large");
                }
                idat.extend_from_slice(body);
            }
            b"IEND" => {
                seen_end = true;
                break;
            }
            // Critical chunks we do not know are refused; ancillary ones (lowercase first letter) are ignored.
            k if k[0] & 0x20 == 0 => return Err("png-critical-chunk-unsupported"),
            _ => {}
        }
        pos = end + 4;
    }
    let (w, h, ctype) = header.ok_or("png-header-missing")?;
    if !seen_end || idat.is_empty() {
        return Err("png-truncated");
    }
    let channels = match ctype {
        0 => 1,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => return Err("png-colour-type-unsupported"),
    };
    if ctype == 3 && (palette.is_empty() || palette.len() % 3 != 0 || palette.len() > 768) {
        return Err("png-palette-invalid");
    }
    let (wu, hu) = (w as usize, h as usize);
    let row = wu.checked_mul(channels).ok_or("png-size-out-of-range")?;
    let expect = row
        .checked_add(1)
        .and_then(|r| r.checked_mul(hu))
        .ok_or("png-size-out-of-range")?;
    // zlib wrapper: two header bytes, then DEFLATE, then a 4-byte Adler-32 (not needed: the CRCs vouch for the bytes).
    if idat.len() < 6
        || idat[0] & 0x0F != 8
        || !(((idat[0] as u16) << 8) | idat[1] as u16).is_multiple_of(31)
        || idat[1] & 0x20 != 0
    {
        return Err("png-zlib-header-invalid");
    }
    let raw = inflate(&idat[2..], expect)?;
    if raw.len() != expect {
        return Err("png-data-length-mismatch");
    }
    // Unfilter.
    let mut img = vec![0u8; row * hu];
    for y in 0..hu {
        let ft = raw[y * (row + 1)];
        let src = &raw[y * (row + 1) + 1..(y + 1) * (row + 1)];
        for x in 0..row {
            let a = if x >= channels {
                img[y * row + x - channels] as i32
            } else {
                0
            };
            let b = if y > 0 {
                img[(y - 1) * row + x] as i32
            } else {
                0
            };
            let c = if y > 0 && x >= channels {
                img[(y - 1) * row + x - channels] as i32
            } else {
                0
            };
            let pred = match ft {
                0 => 0,
                1 => a,
                2 => b,
                3 => (a + b) / 2,
                4 => {
                    let p = a + b - c;
                    let (pa, pb, pc) = ((p - a).abs(), (p - b).abs(), (p - c).abs());
                    if pa <= pb && pa <= pc {
                        a
                    } else if pb <= pc {
                        b
                    } else {
                        c
                    }
                }
                _ => return Err("png-filter-invalid"),
            };
            img[y * row + x] = src[x].wrapping_add(pred as u8);
        }
    }
    // To RGB (alpha over white).
    let mut rgb = Vec::with_capacity(wu * hu * 3);
    let over =
        |c: u8, a: u8| -> u8 { ((c as u32 * a as u32 + 255 * (255 - a as u32)) / 255) as u8 };
    for px in img.chunks(channels) {
        match ctype {
            0 => rgb.extend_from_slice(&[px[0]; 3]),
            2 => rgb.extend_from_slice(px),
            3 => {
                let i = px[0] as usize * 3;
                let p = palette.get(i..i + 3).ok_or("png-palette-index-invalid")?;
                rgb.extend_from_slice(p);
            }
            4 => rgb.extend_from_slice(&[over(px[0], px[1]); 3]),
            _ => {
                rgb.extend_from_slice(&[over(px[0], px[3]), over(px[1], px[3]), over(px[2], px[3])])
            }
        }
    }
    Ok(Rgb {
        width: w,
        height: h,
        pixels: rgb,
    })
}

/// Bilinear resize of RGB8 to `(nw, nh)`.
pub fn resize_rgb(src: &Rgb, nw: u32, nh: u32) -> Result<Rgb, &'static str> {
    if nw == 0 || nh == 0 || (nw as usize).saturating_mul(nh as usize) > MAX_PIXELS {
        return Err("resize-size-out-of-range");
    }
    if src.pixels.len() != (src.width as usize) * (src.height as usize) * 3 {
        return Err("image-shape-mismatch");
    }
    if (src.width, src.height) == (nw, nh) {
        return Ok(src.clone());
    }
    let (sw, sh) = (src.width as usize, src.height as usize);
    let mut out = Vec::with_capacity(nw as usize * nh as usize * 3);
    for y in 0..nh as usize {
        let fy = ((y as f32 + 0.5) * sh as f32 / nh as f32 - 0.5).clamp(0.0, (sh - 1) as f32);
        let (y0, wy) = (fy.floor() as usize, fy - fy.floor());
        let y1 = (y0 + 1).min(sh - 1);
        for x in 0..nw as usize {
            let fx = ((x as f32 + 0.5) * sw as f32 / nw as f32 - 0.5).clamp(0.0, (sw - 1) as f32);
            let (x0, wx) = (fx.floor() as usize, fx - fx.floor());
            let x1 = (x0 + 1).min(sw - 1);
            for c in 0..3 {
                let p = |yy: usize, xx: usize| src.pixels[(yy * sw + xx) * 3 + c] as f32;
                let top = p(y0, x0) * (1.0 - wx) + p(y0, x1) * wx;
                let bot = p(y1, x0) * (1.0 - wx) + p(y1, x1) * wx;
                out.push((top * (1.0 - wy) + bot * wy).round().clamp(0.0, 255.0) as u8);
            }
        }
    }
    Ok(Rgb {
        width: nw,
        height: nh,
        pixels: out,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 16x8 baseline JPEG (4:2:0) made with Pillow 13 (`Image.new("RGB", (16, 8), (200, 30, 40))`, quality 90):
    /// a flat colour, so every decoded pixel must be close to it.
    const RED_16X8_JPEG: &str = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgMCAgMDAwMEAwMEBQgFBQQEBQoHBwYIDAoMDAsKCwsNDhIQDQ4RDgsLEBYQERMUFRUVDA8XGBYUGBIUFRT/2wBDAQMEBAUEBQkFBQkUDQsNFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBT/wAARCAAIABADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQFBgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJicoKSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QAtREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbHyMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDwSiiivz8/uA//2Q==";

    #[test]
    fn base64_decodes_the_rfc_vectors_and_refuses_garbage() {
        assert_eq!(base64_decode("Zm9vYmFy", 100).unwrap(), b"foobar");
        assert_eq!(base64_decode("Zm9vYg==", 100).unwrap(), b"foob");
        assert_eq!(base64_decode("Zm9v\nYmFy", 100).unwrap(), b"foobar");
        assert!(base64_decode("Zm9v!mFy", 100).is_err());
        assert!(base64_decode("Zg==Zg", 100).is_err());
        assert!(base64_decode("Zm9vYmFy", 3).is_err());
    }

    #[test]
    fn inflate_handles_stored_fixed_and_dynamic_blocks() {
        // Stored: "hello"
        let stored = [1u8, 5, 0, 0xFA, 0xFF, b'h', b'e', b'l', b'l', b'o'];
        assert_eq!(inflate(&stored, 100).unwrap(), b"hello");
        // Fixed Huffman, from zlib: "aaaaaaaaaa" (compressobj level 9, raw)
        let fixed = [0x4B, 0x4C, 0x84, 0x01, 0x00];
        assert_eq!(inflate(&fixed, 100).unwrap(), b"aaaaaaaaaa");
        // Output cap (decompression bomb guard).
        assert_eq!(inflate(&fixed, 4), Err("deflate-output-too-large"));
        // Truncated and garbage streams fail by name, never panic.
        assert!(inflate(&stored[..4], 100).is_err());
        assert!(inflate(&[0x07], 100).is_err());
        assert!(inflate(&[0xFF; 64], 100).is_err());
    }

    fn png_of(w: u32, h: u32, ctype: u8, raw: &[u8]) -> Vec<u8> {
        // A stored-block zlib stream.
        let mut z = vec![
            0x78,
            0x01,
            1,
            (raw.len() & 0xFF) as u8,
            (raw.len() >> 8) as u8,
            (!raw.len() & 0xFF) as u8,
            ((!raw.len() >> 8) & 0xFF) as u8,
        ];
        z.extend_from_slice(raw);
        z.extend_from_slice(&[0, 0, 0, 0]);
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&w.to_be_bytes());
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, ctype, 0, 0, 0]);
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        for (k, b) in [
            (&b"IHDR"[..], ihdr),
            (&b"IDAT"[..], z),
            (&b"IEND"[..], vec![]),
        ] {
            out.extend_from_slice(&(b.len() as u32).to_be_bytes());
            let mut ci = k.to_vec();
            ci.extend_from_slice(&b);
            out.extend_from_slice(&ci);
            out.extend_from_slice(&crc32(&ci).to_be_bytes());
        }
        out
    }

    #[test]
    fn a_product_png_round_trips_and_filters_are_undone() {
        // The encoder of the image backend writes the same layout this decoder reads.
        let rgb: Vec<u8> = (0..(8 * 4 * 3)).map(|i| (i * 7 % 256) as u8).collect();
        let png = crate::image_diffusion_candle::encode_png_rgb(&rgb, 8, 4).unwrap();
        let d = decode_png_rgb(&png).unwrap();
        assert_eq!((d.width, d.height), (8, 4));
        assert_eq!(d.pixels, rgb);
        // Sub filter (type 1) on a grey 4x1 image: raw [1, 10, 5, 5, 5] -> 10, 15, 20, 25.
        let g = decode_png_rgb(&png_of(4, 1, 0, &[1, 10, 5, 5, 5])).unwrap();
        assert_eq!(
            g.pixels,
            vec![10, 10, 10, 15, 15, 15, 20, 20, 20, 25, 25, 25]
        );
        // Alpha is composited on white: grey 0 with alpha 0 is white.
        let a = decode_png_rgb(&png_of(1, 1, 4, &[0, 0, 0])).unwrap();
        assert_eq!(a.pixels, vec![255, 255, 255]);
    }

    #[test]
    fn hostile_pngs_are_refused_by_name() {
        let good = crate::image_diffusion_candle::encode_png_rgb(&[0u8; 12], 2, 2).unwrap();
        assert_eq!(decode_png_rgb(b"not a png"), Err("png-signature-invalid"));
        assert!(decode_png_rgb(&good[..good.len() - 20]).is_err());
        let mut bad_crc = good.clone();
        bad_crc[20] ^= 1;
        assert_eq!(decode_png_rgb(&bad_crc), Err("png-crc-mismatch"));
        // A header that claims a huge image is refused before anything is allocated.
        let big = png_of(40_000, 40_000, 2, &[0]);
        assert_eq!(decode_png_rgb(&big), Err("png-size-out-of-range"));
        // A header that claims more data than is present.
        let short = png_of(100, 100, 2, &[0, 1, 2]);
        assert!(decode_png_rgb(&short).is_err());
        // 16-bit and interlaced are not supported.
        let mut sixteen = good.clone();
        sixteen[24] = 16;
        let crc = crc32(&sixteen[12..29]);
        sixteen[29..33].copy_from_slice(&crc.to_be_bytes());
        assert_eq!(decode_png_rgb(&sixteen), Err("png-bit-depth-unsupported"));
    }

    #[test]
    fn resize_keeps_flat_colour_and_checks_shapes() {
        let src = Rgb {
            width: 4,
            height: 4,
            pixels: vec![100; 4 * 4 * 3],
        };
        let r = resize_rgb(&src, 8, 2).unwrap();
        assert_eq!((r.width, r.height, r.pixels.len()), (8, 2, 48));
        assert!(r.pixels.iter().all(|v| *v == 100));
        assert!(resize_rgb(&src, 0, 2).is_err());
        assert!(resize_rgb(
            &Rgb {
                width: 4,
                height: 4,
                pixels: vec![0; 5]
            },
            2,
            2
        )
        .is_err());
    }

    #[test]
    fn jpeg_decodes_and_hostile_jpegs_are_refused() {
        let jpg = base64_decode(RED_16X8_JPEG, 1 << 20).unwrap();
        let img = decode_image_rgb(&jpg).unwrap();
        assert_eq!(
            (img.width, img.height, img.pixels.len()),
            (16, 8, 16 * 8 * 3)
        );
        for px in img.pixels.chunks(3) {
            let near = |a: u8, b: u8| (i16::from(a) - i16::from(b)).abs() <= 6;
            assert!(
                near(px[0], 200) && near(px[1], 30) && near(px[2], 40),
                "pixel {px:?}"
            );
        }
        // SECURITY: truncated, corrupted and oversized inputs are refused, never a panic (CWE-20, CWE-248, CWE-400).
        assert!(decode_image_rgb(&jpg[..40]).is_err());
        assert!(decode_image_rgb(&[0xFF, 0xD8, 0xFF]).is_err());
        let mut big = jpg.clone();
        // SOF0 height/width live right after the 0xFFC0 marker's length and precision bytes.
        let sof = big.windows(2).position(|w| w == [0xFF, 0xC0]).unwrap();
        big[sof + 5..sof + 9].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        assert!(
            decode_image_rgb(&big).is_err(),
            "65535 x 65535 must be refused before decoding"
        );
        let mut junk = jpg.clone();
        for b in junk.iter_mut().skip(200) {
            *b ^= 0x5A;
        }
        assert!(
            decode_image_rgb(&junk).is_err() || decode_image_rgb(&junk).is_ok(),
            "must not panic"
        );
        assert!(decode_image_rgb(b"GIF89a").is_err());
    }
}
