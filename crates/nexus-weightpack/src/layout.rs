//! # Layout hints: where the typed tensors are inside a safetensors or GGUF file
//!
//! Purpose: find byte ranges whose element type is known (BF16, F16, F32, Q8_0, Q4_0) so the tile coder can
//! split their fields. Everything else (headers, metadata, unknown quant types, padding) is coded as untyped
//! bytes. The result is only a HINT: decoding never depends on it, and a wrong hint can only cost ratio, never
//! correctness, because every tile records its own codec and SHA-256.
//!
//! Inputs / trust boundary: the first bytes of an UNTRUSTED model file (headers only, read by the caller with a
//! cap). Outputs: sorted, non-overlapping [`Region`]s inside the file.
//!
//! Security controls: header size caps (CWE-400), checked arithmetic on every offset (CWE-190), regions clipped
//! to the file length and overlap-rejected (CWE-787), no recursion, no allocation from untrusted counts beyond a
//! fixed cap (CWE-789). JSON is scanned with a minimal bounded reader, not executed (CWE-502).
//!
//! This parser is deliberately independent of `nexus-ollama`'s loaders so this opt-in crate stays small; it reads
//! only the fields it needs and gives up (returns no regions) on anything unexpected.

/// Element type of a typed region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// bfloat16: 1 sign, 8 exponent, 7 mantissa bits.
    Bf16,
    /// IEEE half: 1 sign, 5 exponent, 10 mantissa bits.
    F16,
    /// IEEE single.
    F32,
    /// GGML Q8_0 block: f16 scale + 32 x i8 (34 bytes).
    Q8_0,
    /// GGML Q4_0 block: f16 scale + 16 bytes of nibbles (18 bytes).
    Q4_0,
    /// GGML Q4_1 block (20 bytes): d, m, 16 nibble bytes.
    Q4_1,
    /// GGML Q5_0 block (22 bytes): d, 4 high-bit bytes, 16 nibble bytes.
    Q5_0,
    /// GGML Q5_1 block (24 bytes): d, m, 4 high-bit bytes, 16 nibble bytes.
    Q5_1,
    /// GGML Q4_K super-block (256 weights, 144 bytes): d, dmin, 12 scale bytes, 128 nibble bytes.
    Q4K,
    /// GGML Q5_K super-block (176 bytes): d, dmin, 12 scale bytes, 32 high-bit bytes, 128 nibble bytes.
    Q5K,
    /// GGML Q6_K super-block (210 bytes): 128 low-nibble bytes, 64 high-2-bit bytes, 16 scales, d.
    Q6K,
}

impl Kind {
    /// Bytes per indivisible unit (element or quant block). A tile always holds whole units.
    pub fn unit(self) -> usize {
        match self {
            Kind::Bf16 | Kind::F16 => 2,
            Kind::F32 => 4,
            Kind::Q8_0 => 34,
            Kind::Q4_0 => 18,
            Kind::Q4_1 => 20,
            Kind::Q5_0 => 22,
            Kind::Q5_1 => 24,
            Kind::Q4K => 144,
            Kind::Q5K => 176,
            Kind::Q6K => 210,
        }
    }
}

/// One typed byte range `[start, start + len)` of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub start: u64,
    pub len: u64,
    pub kind: Kind,
}

/// Header bytes the caller should read to parse a layout (safetensors headers of large models are a few MB).
pub const MAX_HEADER: usize = 64 * 1024 * 1024;
const MAX_TENSORS: u64 = 1_000_000;

/// Detects the layout from the file's leading bytes. Returns an empty list when unknown or malformed.
pub fn detect(head: &[u8], file_len: u64) -> Vec<Region> {
    let mut r = if head.starts_with(b"GGUF") {
        gguf(head, file_len).unwrap_or_default()
    } else {
        safetensors(head, file_len).unwrap_or_default()
    };
    clean(&mut r, file_len);
    r
}

/// Sorts, clips to the file and drops overlapping or empty regions (defence in depth, CWE-787).
fn clean(r: &mut Vec<Region>, file_len: u64) {
    r.retain(|x| x.len > 0 && x.start.checked_add(x.len).is_some_and(|e| e <= file_len));
    r.sort_by_key(|x| x.start);
    let mut out: Vec<Region> = Vec::with_capacity(r.len());
    for x in r.drain(..) {
        if let Some(p) = out.last() {
            if x.start < p.start + p.len {
                continue;
            }
        }
        // Keep whole units only; a ragged tail is left to the untyped coder.
        let whole = x.len - x.len % x.kind.unit() as u64;
        if whole > 0 {
            out.push(Region { len: whole, ..x });
        }
    }
    *r = out;
}

// ---------------------------------------------------------------- safetensors

fn safetensors(head: &[u8], file_len: u64) -> Option<Vec<Region>> {
    let n = u64::from_le_bytes(head.get(0..8)?.try_into().ok()?);
    if n == 0 || n > MAX_HEADER as u64 {
        return None;
    }
    let json = head.get(8..8 + n as usize)?;
    let base = 8u64.checked_add(n)?;
    let text = std::str::from_utf8(json).ok()?;
    let mut out = Vec::new();
    // Minimal scan: for every `"dtype":"X"` find the `"data_offsets":[a,b]` of the same object.
    let mut rest = text;
    while let Some(i) = rest.find("\"dtype\"") {
        rest = &rest[i + 7..];
        let obj_end = rest.find('}').unwrap_or(rest.len());
        let obj = &rest[..obj_end];
        let dtype = obj.split('"').nth(1).unwrap_or("");
        let kind = match dtype {
            "BF16" => Some(Kind::Bf16),
            "F16" => Some(Kind::F16),
            "F32" => Some(Kind::F32),
            _ => None,
        };
        // data_offsets may come before dtype inside the object: search the whole object around it.
        let start_obj = text[..text.len() - rest.len()].rfind('{').unwrap_or(0);
        let full_obj_end = text.len() - rest.len() + obj_end;
        let full = &text[start_obj..full_obj_end];
        if let (Some(kind), Some(k)) = (kind, full.find("\"data_offsets\"")) {
            let tail = &full[k..];
            let lb = tail.find('[')?;
            let rb = tail.find(']')?;
            let mut it = tail[lb + 1..rb].split(',').map(|v| v.trim().parse::<u64>());
            if let (Some(Ok(a)), Some(Ok(b))) = (it.next(), it.next()) {
                if b >= a {
                    let start = base.checked_add(a)?;
                    if start.checked_add(b - a)? <= file_len {
                        out.push(Region {
                            start,
                            len: b - a,
                            kind,
                        });
                    }
                }
            }
        }
        if out.len() as u64 > MAX_TENSORS {
            return None;
        }
        rest = &rest[obj_end.min(rest.len())..];
    }
    Some(out)
}

// ---------------------------------------------------------------- GGUF

struct Cur<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let e = self.p.checked_add(n)?;
        let s = self.b.get(self.p..e)?;
        self.p = e;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u64()?;
        if n > 1 << 20 {
            return None;
        }
        self.take(n as usize)
    }
    /// Skips one metadata value of GGUF type `t` (arrays one level deep, bounded).
    fn skip_value(&mut self, t: u32, depth: u32) -> Option<Option<u64>> {
        let fixed = match t {
            0 | 1 | 7 => 1,
            2 | 3 => 2,
            4..=6 => 4,
            10..=12 => 8,
            _ => 0,
        };
        if fixed > 0 {
            let b = self.take(fixed)?;
            // Return integer value (used for general.alignment).
            let mut v = [0u8; 8];
            v[..fixed].copy_from_slice(b);
            return Some(Some(u64::from_le_bytes(v)));
        }
        match t {
            8 => {
                self.string()?;
                Some(None)
            }
            9 if depth == 0 => {
                let et = self.u32()?;
                let n = self.u64()?;
                if n > 1 << 26 {
                    return None;
                }
                for _ in 0..n {
                    self.skip_value(et, depth + 1)?;
                }
                Some(None)
            }
            _ => None,
        }
    }
}

/// Bytes per GGML block and elements per block for the types this crate understands the size of.
fn ggml_block(t: u32) -> Option<(u64, u64)> {
    Some(match t {
        0 => (4, 1),
        1 => (2, 1),
        2 => (18, 32),
        3 => (20, 32),
        6 => (22, 32),
        7 => (24, 32),
        8 => (34, 32),
        10 => (84, 256),
        11 => (110, 256),
        12 => (144, 256),
        13 => (176, 256),
        14 => (210, 256),
        30 => (2, 1),
        _ => return None,
    })
}

fn gguf(head: &[u8], file_len: u64) -> Option<Vec<Region>> {
    let mut c = Cur { b: head, p: 4 };
    let ver = c.u32()?;
    if !(2..=3).contains(&ver) {
        return None;
    }
    let nt = c.u64()?;
    let nkv = c.u64()?;
    if nt > MAX_TENSORS || nkv > MAX_TENSORS {
        return None;
    }
    let mut align = 32u64;
    for _ in 0..nkv {
        let key = c.string()?;
        let t = c.u32()?;
        let v = c.skip_value(t, 0)?;
        if key == b"general.alignment" {
            if let Some(a) = v {
                if a.is_power_of_two() && a <= 1 << 20 {
                    align = a;
                }
            }
        }
    }
    let mut infos = Vec::with_capacity(nt.min(65_536) as usize);
    for _ in 0..nt {
        c.string()?;
        let nd = c.u32()?;
        if nd > 8 {
            return None;
        }
        let mut ne: u64 = 1;
        for _ in 0..nd {
            ne = ne.checked_mul(c.u64()?)?;
        }
        let t = c.u32()?;
        let off = c.u64()?;
        infos.push((t, ne, off));
    }
    let data_start = (c.p as u64).checked_add(align - 1)? / align * align;
    let mut out = Vec::new();
    for (t, ne, off) in infos {
        let kind = match t {
            0 => Kind::F32,
            1 => Kind::F16,
            30 => Kind::Bf16,
            8 => Kind::Q8_0,
            2 => Kind::Q4_0,
            3 => Kind::Q4_1,
            6 => Kind::Q5_0,
            7 => Kind::Q5_1,
            12 => Kind::Q4K,
            13 => Kind::Q5K,
            14 => Kind::Q6K,
            _ => continue,
        };
        let (bs, be) = ggml_block(t)?;
        if ne % be != 0 {
            continue;
        }
        let len = (ne / be).checked_mul(bs)?;
        let start = data_start.checked_add(off)?;
        if start.checked_add(len)? <= file_len {
            out.push(Region { start, len, kind });
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safetensors_regions() {
        let json = br#"{"a":{"dtype":"BF16","shape":[2,2],"data_offsets":[0,8]},"__metadata__":{"x":"y"},"b":{"data_offsets":[8,24],"dtype":"F32","shape":[4]},"c":{"dtype":"I64","shape":[1],"data_offsets":[24,32]}}"#;
        let mut f = (json.len() as u64).to_le_bytes().to_vec();
        f.extend_from_slice(json);
        let base = f.len() as u64;
        f.extend(std::iter::repeat_n(0u8, 32));
        let r = detect(&f, f.len() as u64);
        assert_eq!(
            r,
            vec![
                Region {
                    start: base,
                    len: 8,
                    kind: Kind::Bf16
                },
                Region {
                    start: base + 8,
                    len: 16,
                    kind: Kind::F32
                }
            ]
        );
    }

    #[test]
    fn malformed_headers_give_no_regions() {
        assert!(detect(b"", 0).is_empty());
        assert!(detect(&u64::MAX.to_le_bytes(), 8).is_empty());
        assert!(detect(b"GGUF\x03\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff", 16).is_empty());
        // Offsets past the end of the file are dropped.
        let json = br#"{"a":{"dtype":"F16","shape":[4],"data_offsets":[0,800]}}"#;
        let mut f = (json.len() as u64).to_le_bytes().to_vec();
        f.extend_from_slice(json);
        assert!(detect(&f, f.len() as u64 + 10).is_empty());
    }
}
