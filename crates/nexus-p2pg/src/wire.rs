//! Big-endian writer and bounds-checked reader shared by the codecs (internal).
//!
//! Security: every read checks the remaining length first and latches a `bad` flag instead of panicking, so a
//! truncated or lying input can only produce an error (CWE-125, CWE-130). Strings are `u32` length + bytes; the
//! length is compared with the caller's cap before anything is copied (CWE-770).

/// Appends a big-endian `u8`.
pub(crate) fn put_u8(o: &mut Vec<u8>, v: u8) {
    o.push(v);
}
/// Appends a big-endian `u16`.
pub(crate) fn put_u16(o: &mut Vec<u8>, v: u16) {
    o.extend_from_slice(&v.to_be_bytes());
}
/// Appends a big-endian `u32`.
pub(crate) fn put_u32(o: &mut Vec<u8>, v: u32) {
    o.extend_from_slice(&v.to_be_bytes());
}
/// Appends a big-endian `u64`.
pub(crate) fn put_u64(o: &mut Vec<u8>, v: u64) {
    o.extend_from_slice(&v.to_be_bytes());
}
/// Appends `u32` length + bytes. Callers only pass strings they already bounded (all far below `u32::MAX`).
pub(crate) fn put_str(o: &mut Vec<u8>, s: &[u8]) {
    put_u32(o, s.len() as u32);
    o.extend_from_slice(s);
}

/// Bounded reader over untrusted bytes.
pub(crate) struct Reader<'a> {
    p: &'a [u8],
    pub(crate) off: usize,
    pub(crate) bad: bool,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(p: &'a [u8]) -> Self {
        Self {
            p,
            off: 0,
            bad: false,
        }
    }

    fn take(&mut self, k: usize) -> Option<&'a [u8]> {
        // SECURITY: checked subtraction; never index past the end (CWE-125).
        if self.bad || self.p.len() - self.off < k {
            self.bad = true;
            return None;
        }
        let s = &self.p[self.off..self.off + k];
        self.off += k;
        Some(s)
    }

    pub(crate) fn u16(&mut self) -> u16 {
        self.take(2)
            .map(|b| u16::from_be_bytes([b[0], b[1]]))
            .unwrap_or(0)
    }
    pub(crate) fn u32(&mut self) -> u32 {
        self.take(4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .unwrap_or(0)
    }
    pub(crate) fn u64(&mut self) -> u64 {
        self.take(8)
            .map(|b| u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
            .unwrap_or(0)
    }
    /// `u32` length + bytes, refused when the length exceeds `max_len` (checked before the copy, CWE-770).
    pub(crate) fn str(&mut self, max_len: usize) -> Vec<u8> {
        let l = self.u32() as usize;
        if self.bad || l > max_len {
            self.bad = true;
            return Vec::new();
        }
        self.take(l).map(<[u8]>::to_vec).unwrap_or_default()
    }
    pub(crate) fn bytes(&mut self, k: usize) -> Vec<u8> {
        self.take(k).map(<[u8]>::to_vec).unwrap_or_default()
    }
    pub(crate) fn len(&self) -> usize {
        self.p.len()
    }
}

/// Lowercase hex of `b`.
pub(crate) fn to_hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

/// Value of one hex digit (either case), or `None`.
pub(crate) fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Decodes exactly `N` bytes of hex (either case). `None` on any other length or character.
pub(crate) fn from_hex<const N: usize>(s: &[u8]) -> Option<[u8; N]> {
    if s.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = (nibble(s[2 * i])? << 4) | nibble(s[2 * i + 1])?;
    }
    Some(out)
}
