// crates/nexus-swarm/src/mdns.rs
//
// Purpose: a standards-compliant, dependency-free wire codec for multicast DNS (RFC 6762) and
// DNS-Based Service Discovery (RFC 6763), plus DNS-SD helpers for the NEXUS service type. This
// closes the engine audit's item #7 "mDNS-DNS-SD-ZeroConf (P02): STUB - only a label; the real LAN
// discovery is nexus-swarm UDP multicast". Before this, `LanMdnsDevMesh` was an enum variant with no
// protocol code; NEXUS nodes could only find each other with the proprietary NXSWLAN1 multicast
// (see `discovery.rs`), invisible to standard Zeroconf browsers (Avahi, Bonjour, `dns-sd`).
//
// Scope and trust boundary: this module is the PURE, fully-testable wire format only - it turns DNS
// messages and DNS-SD service records to and from bytes, and never touches a socket. Every `parse_*`
// input is UNTRUSTED network data (a multicast packet any LAN host can send), so parsing is strict
// and fail-closed. Binding the multicast group 224.0.0.251:5353 / ff02::fb, joining it, and sending
// or receiving is the integration follow-up (P02-IO) and MUST reuse the hardened socket patterns in
// `discovery.rs` (reusable socket, TTL control, non-public source checks, per-source rate limits).
//
// Security controls (references):
//   * CWE-20 (improper input validation): strict length/label/count checks on every parsed field.
//   * CWE-835 (infinite loop) / CWE-400 (resource exhaustion): DNS name-compression pointers are
//     followed with a strict "pointers must point strictly backwards" rule plus a hard jump cap, and
//     total message size, record counts, name length and label length are all bounded. A crafted
//     pointer loop (the classic mDNS parser DoS) is rejected, not hung on.
//   * CWE-345 (data authenticity): this layer carries no trust. A discovered instance is only a hint;
//     a NEXUS node is trusted solely via the signed advert in its TXT record, verified by
//     `advert.rs` / `envelope.rs` - never because it answered an mDNS query.
//   * No `unsafe`, no `eval`, no allocation driven by an unchecked length (vectors are reserved only
//     after the byte range is validated to exist). Pure functions; no I/O, no clock, no randomness.
//
// Dependencies: std only (no new crate). `std::net` for address types.

use std::net::{Ipv4Addr, Ipv6Addr};

/// The IPv4 multicast group for mDNS (RFC 6762 section 3). Used by the (follow-up) socket layer.
pub const MDNS_GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
/// The IPv6 multicast group for mDNS (RFC 6762 section 3): ff02::fb.
pub const MDNS_GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x00fb);
/// The mDNS UDP port (RFC 6762 section 3).
pub const MDNS_PORT: u16 = 5353;

/// The DNS-SD service type NEXUS advertises on the LAN (RFC 6763 section 7). A standard browser
/// enumerating `_nexus._udp.local` discovers NEXUS nodes.
pub const NEXUS_SERVICE_TYPE: &str = "_nexus._udp.local";

/// Largest mDNS message accepted or produced. RFC 6762 section 17 keeps a message within one
/// Ethernet frame without IP fragmentation; 9000 is a safe ceiling for jumbo frames too.
/// SECURITY: bounds the work any single packet can cause (CWE-400).
pub const MAX_MESSAGE: usize = 9000;

/// Largest fully-qualified name, in wire bytes (RFC 1035 section 3.1).
const MAX_NAME_WIRE: usize = 255;
/// Largest single label, in bytes (RFC 1035 section 3.1).
const MAX_LABEL: usize = 63;
/// Largest number of questions + records (across all sections) a parsed message may carry.
/// SECURITY: an attacker cannot force unbounded record allocation (CWE-400).
const MAX_RECORDS: usize = 256;
/// Largest number of name-compression pointer jumps while expanding one name.
/// SECURITY: terminates a crafted pointer chain (CWE-835).
const MAX_POINTER_JUMPS: usize = 64;

/// DNS record TYPE values this codec understands by name (RFC 1035, 3596, 2782). Anything else is
/// preserved as [`Rdata::Raw`] so a message round-trips without loss but needs no bespoke parser.
pub mod rtype {
    pub const A: u16 = 1;
    pub const PTR: u16 = 12;
    pub const TXT: u16 = 16;
    pub const AAAA: u16 = 28;
    pub const SRV: u16 = 33;
    /// Request every record type (RFC 1035 QTYPE *). Only valid in a question.
    pub const ANY: u16 = 255;
}

/// DNS CLASS IN (Internet). mDNS uses the top bit of the class field as a flag (RFC 6762 sections
/// 5.4, 10.2), so the real class is always the low 15 bits.
pub const CLASS_IN: u16 = 1;
/// The top bit of an mDNS record class is the cache-flush bit (RFC 6762 section 10.2); the top bit
/// of a question class is the unicast-response (QU) bit (RFC 6762 section 5.4).
const CLASS_TOP_BIT: u16 = 0x8000;
const CLASS_LOW_MASK: u16 = 0x7fff;

/// Errors from parsing untrusted mDNS bytes. Messages are generic so a reply cannot be used to probe
/// internal state (CWE-209); none carry attacker-controlled content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MdnsError {
    /// The buffer ended inside a field that needed more bytes.
    Truncated,
    /// A label exceeded 63 bytes, or a name exceeded 255 wire bytes.
    NameTooLong,
    /// A label length byte used reserved high bits (only 0b00 literal and 0b11 pointer are legal).
    BadLabel,
    /// A compression pointer did not point strictly backwards, or the jump cap was hit.
    PointerLoop,
    /// The message or a section declared more records than [`MAX_RECORDS`].
    TooManyRecords,
    /// The message exceeded [`MAX_MESSAGE`].
    TooLarge,
    /// A record's RDATA did not match the length or shape its type requires.
    BadRdata,
    /// A name was not valid UTF-8 / printable, or a DNS-SD string was malformed.
    Malformed,
}

/// A DNS name as its sequence of labels (no trailing empty root label stored). Labels are kept as
/// raw bytes because DNS labels are not required to be UTF-8; [`Name::to_string`] renders them with
/// dot-escaping for display only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Name {
    labels: Vec<Vec<u8>>,
}

impl Name {
    /// Builds a name from dotted text (e.g. `_nexus._udp.local`). A literal dot inside a label must
    /// be written `\.`; a backslash as `\\`. Rejects a label over 63 bytes or a name whose wire form
    /// would exceed 255 bytes.
    ///
    /// SECURITY: enforces the RFC 1035 size limits up front so an over-long name can never be built
    /// and later emitted (CWE-20).
    pub fn from_text(text: &str) -> Result<Name, MdnsError> {
        let mut labels = Vec::new();
        let bytes = text.as_bytes();
        let mut cur: Vec<u8> = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => {
                    // Escaped next byte is taken literally (so "\." is a dot inside a label).
                    i += 1;
                    if i >= bytes.len() {
                        return Err(MdnsError::Malformed);
                    }
                    cur.push(bytes[i]);
                }
                b'.' => {
                    // A dot ends the current label. A trailing/leading dot yields an empty label,
                    // which is only legal as the implicit root (handled by not storing it).
                    if !cur.is_empty() {
                        if cur.len() > MAX_LABEL {
                            return Err(MdnsError::NameTooLong);
                        }
                        labels.push(std::mem::take(&mut cur));
                    }
                }
                b => cur.push(b),
            }
            i += 1;
        }
        if !cur.is_empty() {
            if cur.len() > MAX_LABEL {
                return Err(MdnsError::NameTooLong);
            }
            labels.push(cur);
        }
        let n = Name { labels };
        // Validate the resulting wire length (1 length byte per label + bytes + 1 root byte).
        if n.wire_len() > MAX_NAME_WIRE {
            return Err(MdnsError::NameTooLong);
        }
        Ok(n)
    }

    /// The exact number of bytes this name occupies on the wire when emitted uncompressed.
    fn wire_len(&self) -> usize {
        self.labels.iter().map(|l| 1 + l.len()).sum::<usize>() + 1
    }

    /// The labels, as raw byte slices.
    pub fn labels(&self) -> &[Vec<u8>] {
        &self.labels
    }

    /// Renders the name as dotted text for display/logging, escaping dots and backslashes and
    /// hex-escaping non-printable bytes. For comparison use [`Name::eq_ignore_ascii_case`].
    #[allow(clippy::inherent_to_string)]
    pub fn to_string(&self) -> String {
        let mut out = String::new();
        for (i, label) in self.labels.iter().enumerate() {
            if i > 0 {
                out.push('.');
            }
            for &b in label {
                match b {
                    b'.' => out.push_str("\\."),
                    b'\\' => out.push_str("\\\\"),
                    0x20..=0x7e => out.push(b as char),
                    _ => out.push_str(&format!("\\x{b:02x}")),
                }
            }
        }
        out
    }

    /// Case-insensitive label-by-label comparison (DNS names are case-insensitive, RFC 1035 3.1 /
    /// RFC 6762 section 16). Used to match a service type without allocating.
    pub fn eq_ignore_ascii_case(&self, other: &Name) -> bool {
        self.labels.len() == other.labels.len()
            && self
                .labels
                .iter()
                .zip(&other.labels)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// Emits the name uncompressed (RFC 1035 section 3.1). We never write compression pointers: an
    /// uncompressed name is always valid, and this removes a whole class of encoder bugs.
    fn encode(&self, out: &mut Vec<u8>) {
        for label in &self.labels {
            out.push(label.len() as u8); // len <= 63 guaranteed by construction
            out.extend_from_slice(label);
        }
        out.push(0); // root
    }

    /// Parses a name starting at `pos` in the whole `msg`, following compression pointers. Returns
    /// the name and the offset just past the name IN THE SECTION WHERE IT STARTED (i.e. past the
    /// first pointer, per RFC 1035 section 4.1.4).
    ///
    /// SECURITY: a pointer must point strictly before the position it was read at (so a chain always
    /// makes progress and terminates), and the number of jumps is capped (CWE-835); total expanded
    /// name length is bounded by [`MAX_NAME_WIRE`] (CWE-400).
    fn parse(msg: &[u8], pos: usize) -> Result<(Name, usize), MdnsError> {
        let mut labels: Vec<Vec<u8>> = Vec::new();
        let mut wire = 0usize; // accumulated uncompressed length for the 255-byte cap
        let mut cur = pos;
        let mut jumps = 0usize;
        let mut end_after_first_pointer: Option<usize> = None;
        loop {
            if cur >= msg.len() {
                return Err(MdnsError::Truncated);
            }
            let len = msg[cur];
            match len & 0xc0 {
                0x00 => {
                    let n = len as usize;
                    if n == 0 {
                        // Root label: name ends here.
                        cur += 1;
                        break;
                    }
                    if n > MAX_LABEL {
                        return Err(MdnsError::NameTooLong);
                    }
                    let start = cur + 1;
                    let end = start + n;
                    if end > msg.len() {
                        return Err(MdnsError::Truncated);
                    }
                    wire += 1 + n;
                    if wire + 1 > MAX_NAME_WIRE {
                        return Err(MdnsError::NameTooLong);
                    }
                    labels.push(msg[start..end].to_vec());
                    cur = end;
                }
                0xc0 => {
                    // A 2-byte pointer: offset = low 14 bits.
                    if cur + 1 >= msg.len() {
                        return Err(MdnsError::Truncated);
                    }
                    let ptr = (((len & 0x3f) as usize) << 8) | msg[cur + 1] as usize;
                    // Record where the name's bytes end in the original section (just past the
                    // first pointer) before we jump away.
                    if end_after_first_pointer.is_none() {
                        end_after_first_pointer = Some(cur + 2);
                    }
                    // SECURITY: must point strictly backwards, else a loop or self-reference.
                    if ptr >= cur {
                        return Err(MdnsError::PointerLoop);
                    }
                    jumps += 1;
                    if jumps > MAX_POINTER_JUMPS {
                        return Err(MdnsError::PointerLoop);
                    }
                    cur = ptr;
                }
                _ => return Err(MdnsError::BadLabel), // 0x40 / 0x80 are reserved
            }
        }
        let end = end_after_first_pointer.unwrap_or(cur);
        Ok((Name { labels }, end))
    }
}

/// A question (query) record (RFC 1035 section 4.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: Name,
    pub qtype: u16,
    /// The real low-15-bit class (usually [`CLASS_IN`]).
    pub qclass: u16,
    /// RFC 6762 section 5.4 unicast-response bit (the top bit of the wire class field).
    pub unicast_response: bool,
}

/// Parsed RDATA for the record types this codec understands; everything else is [`Rdata::Raw`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rdata {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(Name),
    /// TXT is a sequence of length-prefixed strings (RFC 1035 3.3.14, RFC 6763 section 6).
    Txt(Vec<Vec<u8>>),
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: Name,
    },
    /// Any other type, kept verbatim so the message round-trips losslessly.
    Raw {
        rtype: u16,
        data: Vec<u8>,
    },
}

/// A resource record (RFC 1035 section 4.1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    /// The real low-15-bit class (usually [`CLASS_IN`]).
    pub class: u16,
    /// RFC 6762 section 10.2 cache-flush bit (the top bit of the wire class field).
    pub cache_flush: bool,
    pub ttl: u32,
    pub rdata: Rdata,
}

impl Record {
    /// The numeric record TYPE of this record's RDATA.
    pub fn rtype(&self) -> u16 {
        match &self.rdata {
            Rdata::A(_) => rtype::A,
            Rdata::Aaaa(_) => rtype::AAAA,
            Rdata::Ptr(_) => rtype::PTR,
            Rdata::Txt(_) => rtype::TXT,
            Rdata::Srv { .. } => rtype::SRV,
            Rdata::Raw { rtype, .. } => *rtype,
        }
    }
}

/// A whole mDNS message (RFC 1035 section 4.1, RFC 6762).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    /// Transaction id. mDNS normally uses 0 (RFC 6762 section 18.1).
    pub id: u16,
    /// True for a response (QR bit set), false for a query.
    pub response: bool,
    pub questions: Vec<Question>,
    pub answers: Vec<Record>,
    pub authority: Vec<Record>,
    pub additional: Vec<Record>,
}

impl Message {
    /// A fresh query message (QR=0, id=0 per mDNS convention).
    pub fn query() -> Message {
        Message::default()
    }

    /// A fresh response message (QR=1). RFC 6762 section 18: an mDNS response has AA set; we set the
    /// QR and AA bits on encode.
    pub fn response() -> Message {
        Message {
            response: true,
            ..Message::default()
        }
    }

    /// Encodes the message to wire bytes (names uncompressed). Returns [`MdnsError::TooLarge`] if the
    /// result would exceed [`MAX_MESSAGE`], and [`MdnsError::TooManyRecords`] if any count overflows
    /// the 16-bit section counters or the record cap.
    pub fn encode(&self) -> Result<Vec<u8>, MdnsError> {
        if self.questions.len() > MAX_RECORDS
            || self.answers.len() > MAX_RECORDS
            || self.authority.len() > MAX_RECORDS
            || self.additional.len() > MAX_RECORDS
        {
            return Err(MdnsError::TooManyRecords);
        }
        let mut out = Vec::with_capacity(64);
        // Header: id, flags, 4 section counts (RFC 1035 section 4.1.1).
        out.extend_from_slice(&self.id.to_be_bytes());
        // QR (bit 15) + AA (bit 10) when a response; mDNS queries and responses are otherwise 0.
        let flags: u16 = if self.response { 0x8400 } else { 0x0000 };
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&(self.questions.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.answers.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.authority.len() as u16).to_be_bytes());
        out.extend_from_slice(&(self.additional.len() as u16).to_be_bytes());
        for q in &self.questions {
            q.name.encode(&mut out);
            out.extend_from_slice(&q.qtype.to_be_bytes());
            let cls =
                (q.qclass & CLASS_LOW_MASK) | if q.unicast_response { CLASS_TOP_BIT } else { 0 };
            out.extend_from_slice(&cls.to_be_bytes());
        }
        for section in [&self.answers, &self.authority, &self.additional] {
            for r in section {
                encode_record(r, &mut out);
            }
        }
        if out.len() > MAX_MESSAGE {
            return Err(MdnsError::TooLarge);
        }
        Ok(out)
    }

    /// Parses an mDNS message from untrusted bytes, fail-closed.
    ///
    /// SECURITY: rejects a buffer over [`MAX_MESSAGE`]; every section count is checked against
    /// [`MAX_RECORDS`] before any allocation; name compression is loop-guarded; an RDATA length that
    /// runs past the buffer is [`MdnsError::Truncated`] (CWE-20, CWE-400, CWE-835).
    pub fn parse(buf: &[u8]) -> Result<Message, MdnsError> {
        if buf.len() > MAX_MESSAGE {
            return Err(MdnsError::TooLarge);
        }
        if buf.len() < 12 {
            return Err(MdnsError::Truncated);
        }
        let id = u16::from_be_bytes([buf[0], buf[1]]);
        let flags = u16::from_be_bytes([buf[2], buf[3]]);
        let response = flags & 0x8000 != 0;
        let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
        let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;
        let ns = u16::from_be_bytes([buf[8], buf[9]]) as usize;
        let ar = u16::from_be_bytes([buf[10], buf[11]]) as usize;
        if qd > MAX_RECORDS || an > MAX_RECORDS || ns > MAX_RECORDS || ar > MAX_RECORDS {
            return Err(MdnsError::TooManyRecords);
        }
        let mut pos = 12;
        let mut questions = Vec::with_capacity(qd.min(16));
        for _ in 0..qd {
            let (name, p) = Name::parse(buf, pos)?;
            pos = p;
            if pos + 4 > buf.len() {
                return Err(MdnsError::Truncated);
            }
            let qtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
            let raw_class = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
            pos += 4;
            questions.push(Question {
                name,
                qtype,
                qclass: raw_class & CLASS_LOW_MASK,
                unicast_response: raw_class & CLASS_TOP_BIT != 0,
            });
        }
        let answers = parse_records(buf, &mut pos, an)?;
        let authority = parse_records(buf, &mut pos, ns)?;
        let additional = parse_records(buf, &mut pos, ar)?;
        Ok(Message {
            id,
            response,
            questions,
            answers,
            authority,
            additional,
        })
    }
}

/// Encodes one resource record, writing the RDLENGTH as a true back-patched 16-bit length.
fn encode_record(r: &Record, out: &mut Vec<u8>) {
    r.name.encode(out);
    out.extend_from_slice(&r.rtype().to_be_bytes());
    let cls = (r.class & CLASS_LOW_MASK) | if r.cache_flush { CLASS_TOP_BIT } else { 0 };
    out.extend_from_slice(&cls.to_be_bytes());
    out.extend_from_slice(&r.ttl.to_be_bytes());
    // Reserve the RDLENGTH slot, write RDATA, then back-patch the exact length.
    let len_at = out.len();
    out.extend_from_slice(&[0, 0]);
    let rd_start = out.len();
    match &r.rdata {
        Rdata::A(ip) => out.extend_from_slice(&ip.octets()),
        Rdata::Aaaa(ip) => out.extend_from_slice(&ip.octets()),
        Rdata::Ptr(name) => name.encode(out),
        Rdata::Txt(strings) => {
            for s in strings {
                // Each TXT string is length-prefixed; a string over 255 bytes is clamped by the
                // writer's own construction (callers use `encode_txt`, which bounds each entry).
                let n = s.len().min(255);
                out.push(n as u8);
                out.extend_from_slice(&s[..n]);
            }
        }
        Rdata::Srv {
            priority,
            weight,
            port,
            target,
        } => {
            out.extend_from_slice(&priority.to_be_bytes());
            out.extend_from_slice(&weight.to_be_bytes());
            out.extend_from_slice(&port.to_be_bytes());
            target.encode(out);
        }
        Rdata::Raw { data, .. } => out.extend_from_slice(data),
    }
    let rd_len = (out.len() - rd_start) as u16;
    out[len_at..len_at + 2].copy_from_slice(&rd_len.to_be_bytes());
}

/// Parses `count` resource records starting at `*pos`, advancing `*pos`.
fn parse_records(buf: &[u8], pos: &mut usize, count: usize) -> Result<Vec<Record>, MdnsError> {
    let mut out = Vec::with_capacity(count.min(16));
    for _ in 0..count {
        let (name, p) = Name::parse(buf, *pos)?;
        *pos = p;
        if *pos + 10 > buf.len() {
            return Err(MdnsError::Truncated);
        }
        let rtype = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
        let raw_class = u16::from_be_bytes([buf[*pos + 2], buf[*pos + 3]]);
        let ttl = u32::from_be_bytes([buf[*pos + 4], buf[*pos + 5], buf[*pos + 6], buf[*pos + 7]]);
        let rdlen = u16::from_be_bytes([buf[*pos + 8], buf[*pos + 9]]) as usize;
        *pos += 10;
        let rd_start = *pos;
        let rd_end = rd_start.checked_add(rdlen).ok_or(MdnsError::BadRdata)?;
        if rd_end > buf.len() {
            return Err(MdnsError::Truncated);
        }
        let rdata = parse_rdata(buf, rtype, rd_start, rd_end)?;
        *pos = rd_end;
        out.push(Record {
            name,
            class: raw_class & CLASS_LOW_MASK,
            cache_flush: raw_class & CLASS_TOP_BIT != 0,
            ttl,
            rdata,
        });
    }
    Ok(out)
}

/// Parses one record's RDATA given its byte range `[start, end)` inside `msg`.
fn parse_rdata(msg: &[u8], rtype: u16, start: usize, end: usize) -> Result<Rdata, MdnsError> {
    let rd = &msg[start..end];
    match rtype {
        rtype::A => {
            if rd.len() != 4 {
                return Err(MdnsError::BadRdata);
            }
            Ok(Rdata::A(Ipv4Addr::new(rd[0], rd[1], rd[2], rd[3])))
        }
        rtype::AAAA => {
            if rd.len() != 16 {
                return Err(MdnsError::BadRdata);
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(rd);
            Ok(Rdata::Aaaa(Ipv6Addr::from(o)))
        }
        rtype::PTR => {
            // The target name may use compression pointing earlier in the whole message.
            let (name, _) = Name::parse(msg, start)?;
            Ok(Rdata::Ptr(name))
        }
        rtype::TXT => {
            let mut strings = Vec::new();
            let mut i = start;
            while i < end {
                let n = msg[i] as usize;
                let s_start = i + 1;
                let s_end = s_start + n;
                if s_end > end {
                    return Err(MdnsError::BadRdata);
                }
                strings.push(msg[s_start..s_end].to_vec());
                i = s_end;
            }
            Ok(Rdata::Txt(strings))
        }
        rtype::SRV => {
            if rd.len() < 7 {
                return Err(MdnsError::BadRdata);
            }
            let priority = u16::from_be_bytes([rd[0], rd[1]]);
            let weight = u16::from_be_bytes([rd[2], rd[3]]);
            let port = u16::from_be_bytes([rd[4], rd[5]]);
            let (target, _) = Name::parse(msg, start + 6)?;
            Ok(Rdata::Srv {
                priority,
                weight,
                port,
                target,
            })
        }
        other => Ok(Rdata::Raw {
            rtype: other,
            data: rd.to_vec(),
        }),
    }
}

// --- DNS-SD helpers (RFC 6763) ---

/// Builds a DNS-SD browse query for `service_type` (e.g. `_nexus._udp.local`): a single PTR question
/// with the mDNS unicast-response bit clear (standard multicast query).
pub fn browse_query(service_type: &str) -> Result<Message, MdnsError> {
    let mut m = Message::query();
    m.questions.push(Question {
        name: Name::from_text(service_type)?,
        qtype: rtype::PTR,
        qclass: CLASS_IN,
        unicast_response: false,
    });
    Ok(m)
}

/// Encodes a list of `key=value` pairs as DNS-SD TXT strings (RFC 6763 section 6.3). A key with an
/// empty value is written as the bare key (a boolean attribute). Each resulting string is bounded to
/// 255 bytes (RFC 6763 section 6.1); an over-long pair is rejected rather than truncated.
///
/// SECURITY: rejects a key containing `=` or control bytes and an over-long entry (CWE-20) so the
/// TXT record cannot be built into an ambiguous or oversized shape.
pub fn encode_txt(pairs: &[(String, String)]) -> Result<Vec<Vec<u8>>, MdnsError> {
    let mut out = Vec::with_capacity(pairs.len());
    for (k, v) in pairs {
        if k.is_empty() || k.bytes().any(|b| b == b'=' || b < 0x20 || b == 0x7f) {
            return Err(MdnsError::Malformed);
        }
        let mut s = Vec::with_capacity(k.len() + 1 + v.len());
        s.extend_from_slice(k.as_bytes());
        if !v.is_empty() {
            s.push(b'=');
            s.extend_from_slice(v.as_bytes());
        }
        if s.len() > 255 {
            return Err(MdnsError::NameTooLong);
        }
        out.push(s);
    }
    Ok(out)
}

/// Decodes DNS-SD TXT strings into `(key, value)` pairs (RFC 6763 section 6.3). A string with no `=`
/// is a key with an empty value. Keys are compared case-insensitively by the caller; non-UTF-8 keys
/// are dropped (a well-formed DNS-SD key is printable US-ASCII).
pub fn decode_txt(strings: &[Vec<u8>]) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(strings.len());
    for s in strings {
        if s.is_empty() {
            continue; // an empty TXT string is the "no attributes" placeholder
        }
        let (k, v) = match s.iter().position(|&b| b == b'=') {
            Some(eq) => (&s[..eq], &s[eq + 1..]),
            None => (&s[..], &b""[..]),
        };
        if let Ok(key) = std::str::from_utf8(k) {
            // Value may be arbitrary bytes per the RFC, but NEXUS uses printable values; keep it
            // only when it is valid UTF-8, else render nothing rather than lossy bytes.
            let val = std::str::from_utf8(v).unwrap_or("").to_string();
            out.push((key.to_string(), val));
        }
    }
    out
}

/// A NEXUS service instance to advertise on the LAN via DNS-SD (RFC 6763).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInstance {
    /// The instance label (RFC 6763 section 4.1.1), e.g. a node's short name. One label, not dotted.
    pub instance: String,
    /// The service type, e.g. `_nexus._udp.local`.
    pub service_type: String,
    /// The host name offering the service, e.g. `node-ab12.local`.
    pub host: String,
    /// The TCP/UDP port the service listens on.
    pub port: u16,
    /// IPv4/IPv6 addresses of `host`.
    pub addrs: Vec<std::net::IpAddr>,
    /// TXT key/value attributes (RFC 6763 section 6). NEXUS carries the signed-advert reference here.
    pub txt: Vec<(String, String)>,
    /// Record TTL in seconds (RFC 6762 section 10 recommends 120 for host records).
    pub ttl: u32,
}

impl ServiceInstance {
    /// Builds the mDNS response that announces this instance: a PTR (service type -> instance), an
    /// SRV (instance -> host:port), a TXT, and one A/AAAA per address. Names are validated, so an
    /// over-long instance/host/type is rejected here rather than emitted.
    pub fn announcement(&self) -> Result<Message, MdnsError> {
        // The full instance name is `<instance>.<service_type>`, with the instance label escaped so
        // a dot inside it cannot split it into two labels.
        let instance_fqdn = format!("{}.{}", escape_label(&self.instance), self.service_type);
        let ptr_name = Name::from_text(&self.service_type)?;
        let instance_name = Name::from_text(&instance_fqdn)?;
        let host_name = Name::from_text(&self.host)?;

        let mut m = Message::response();
        m.answers.push(Record {
            name: ptr_name,
            class: CLASS_IN,
            cache_flush: false, // PTR records are shared (RFC 6762 section 10.2), no cache-flush
            ttl: self.ttl,
            rdata: Rdata::Ptr(instance_name.clone()),
        });
        m.answers.push(Record {
            name: instance_name.clone(),
            class: CLASS_IN,
            cache_flush: true, // SRV/TXT/A are unique records -> cache-flush bit set
            ttl: self.ttl,
            rdata: Rdata::Srv {
                priority: 0,
                weight: 0,
                port: self.port,
                target: host_name.clone(),
            },
        });
        m.answers.push(Record {
            name: instance_name,
            class: CLASS_IN,
            cache_flush: true,
            ttl: self.ttl,
            rdata: Rdata::Txt(encode_txt(&self.txt)?),
        });
        for addr in &self.addrs {
            let rdata = match addr {
                std::net::IpAddr::V4(v4) => Rdata::A(*v4),
                std::net::IpAddr::V6(v6) => Rdata::Aaaa(*v6),
            };
            m.answers.push(Record {
                name: host_name.clone(),
                class: CLASS_IN,
                cache_flush: true,
                ttl: self.ttl,
                rdata,
            });
        }
        Ok(m)
    }
}

/// Escapes a single DNS-SD instance label for use in dotted text (so `Node.1` stays one label).
fn escape_label(label: &str) -> String {
    let mut out = String::with_capacity(label.len());
    for c in label.chars() {
        if c == '.' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A service instance discovered by parsing an mDNS response for a browse query. Fields are filled
/// from whichever of the PTR/SRV/TXT/A records the response carried; `port`/`host` are `None` until
/// an SRV is seen.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Discovered {
    /// The full instance name (`<instance>.<type>`), as text.
    pub instance: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub addrs: Vec<std::net::IpAddr>,
    pub txt: Vec<(String, String)>,
}

/// Extracts the service instances of `service_type` from a parsed mDNS response (RFC 6763 section 4
/// and 12). It reads the PTR answers for the type to learn instance names, then gathers the SRV,
/// TXT and A/AAAA records (from any section) that belong to each instance or its host.
///
/// SECURITY: this returns hints only. A caller MUST verify the NEXUS signed advert referenced in the
/// TXT before trusting or dialing a discovered node (CWE-345); reaching a private address learned
/// here must go through the same non-public-source and rate-limit checks `discovery.rs` applies.
pub fn extract_instances(msg: &Message, service_type: &str) -> Result<Vec<Discovered>, MdnsError> {
    let type_name = Name::from_text(service_type)?;
    // 1. Instance names from PTR records whose owner is the service type.
    let mut instances: Vec<(Name, Discovered)> = Vec::new();
    let all = msg
        .answers
        .iter()
        .chain(&msg.authority)
        .chain(&msg.additional);
    for r in all.clone() {
        if let Rdata::Ptr(target) = &r.rdata {
            if r.name.eq_ignore_ascii_case(&type_name) {
                instances.push((
                    target.clone(),
                    Discovered {
                        instance: target.to_string(),
                        ..Discovered::default()
                    },
                ));
            }
        }
    }
    // 2. SRV + TXT keyed by instance name; A/AAAA keyed by host name.
    for (iname, disc) in &mut instances {
        for r in all.clone() {
            if r.name.eq_ignore_ascii_case(iname) {
                match &r.rdata {
                    Rdata::Srv { port, target, .. } => {
                        disc.port = Some(*port);
                        disc.host = Some(target.to_string());
                    }
                    Rdata::Txt(strings) => disc.txt = decode_txt(strings),
                    _ => {}
                }
            }
        }
        // 3. Addresses for the SRV target host.
        if let Some(host) = &disc.host {
            let host_name = Name::from_text(host)?;
            for r in all.clone() {
                if r.name.eq_ignore_ascii_case(&host_name) {
                    match &r.rdata {
                        Rdata::A(v4) => disc.addrs.push((*v4).into()),
                        Rdata::Aaaa(v6) => disc.addrs.push((*v6).into()),
                        _ => {}
                    }
                }
            }
        }
    }
    Ok(instances.into_iter().map(|(_, d)| d).collect())
}

#[cfg(test)]
mod tests {
    //! Security unit tests: round-trips plus malicious inputs (compression loops, over-long names,
    //! truncation, bad RDATA) per the project's secure-coding workflow.
    use super::*;
    use std::net::IpAddr;

    #[test]
    fn name_text_roundtrip_and_limits() {
        let n = Name::from_text("_nexus._udp.local").unwrap();
        assert_eq!(n.labels().len(), 3);
        assert_eq!(n.to_string(), "_nexus._udp.local");
        // A label over 63 bytes is rejected.
        let long = "a".repeat(64);
        assert_eq!(Name::from_text(&long), Err(MdnsError::NameTooLong));
        // Escaped dot stays one label: "my.node" + "_nexus" + "_udp" + "local" = 4 labels.
        let dotted = Name::from_text("my\\.node._nexus._udp.local").unwrap();
        assert_eq!(dotted.labels().len(), 4);
        assert_eq!(dotted.labels()[0], b"my.node");
    }

    #[test]
    fn browse_query_roundtrips() {
        let q = browse_query(NEXUS_SERVICE_TYPE).unwrap();
        let bytes = q.encode().unwrap();
        let back = Message::parse(&bytes).unwrap();
        assert!(!back.response);
        assert_eq!(back.questions.len(), 1);
        assert_eq!(back.questions[0].qtype, rtype::PTR);
        assert!(back.questions[0]
            .name
            .eq_ignore_ascii_case(&Name::from_text(NEXUS_SERVICE_TYPE).unwrap()));
    }

    #[test]
    fn announcement_roundtrips_and_extracts() {
        let inst = ServiceInstance {
            instance: "node-ab12".into(),
            service_type: NEXUS_SERVICE_TYPE.into(),
            host: "node-ab12.local".into(),
            port: 37478,
            addrs: vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            txt: vec![
                ("advert".into(), "sha256:abc".into()),
                ("v".into(), "1".into()),
            ],
            ttl: 120,
        };
        let msg = inst.announcement().unwrap();
        let bytes = msg.encode().unwrap();
        let back = Message::parse(&bytes).unwrap();
        assert!(back.response);
        let found = extract_instances(&back, NEXUS_SERVICE_TYPE).unwrap();
        assert_eq!(found.len(), 1);
        let d = &found[0];
        assert_eq!(d.port, Some(37478));
        assert_eq!(d.host.as_deref(), Some("node-ab12.local"));
        assert_eq!(d.addrs.len(), 2);
        assert!(d
            .txt
            .iter()
            .any(|(k, v)| k == "advert" && v == "sha256:abc"));
        assert!(d.instance.starts_with("node-ab12."));
    }

    #[test]
    fn txt_roundtrip_and_bool_attr() {
        let pairs = vec![
            ("k".to_string(), "v".to_string()),
            ("flag".to_string(), "".to_string()),
        ];
        let enc = encode_txt(&pairs).unwrap();
        assert_eq!(enc[1], b"flag"); // bare key, no '='
        let dec = decode_txt(&enc);
        assert_eq!(
            dec,
            vec![("k".into(), "v".into()), ("flag".into(), "".into())]
        );
        // A key containing '=' is rejected.
        assert_eq!(
            encode_txt(&[("a=b".into(), "c".into())]),
            Err(MdnsError::Malformed)
        );
    }

    #[test]
    fn record_types_roundtrip() {
        let mut m = Message::response();
        m.answers.push(Record {
            name: Name::from_text("host.local").unwrap(),
            class: CLASS_IN,
            cache_flush: true,
            ttl: 120,
            rdata: Rdata::A(Ipv4Addr::new(10, 0, 0, 1)),
        });
        m.answers.push(Record {
            name: Name::from_text("host.local").unwrap(),
            class: CLASS_IN,
            cache_flush: false,
            ttl: 120,
            rdata: Rdata::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
        });
        let back = Message::parse(&m.encode().unwrap()).unwrap();
        assert_eq!(back.answers.len(), 2);
        assert_eq!(back.answers[0].rdata, Rdata::A(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(back.answers[0].cache_flush);
        assert_eq!(
            back.answers[1].rdata,
            Rdata::Aaaa(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1))
        );
        assert!(!back.answers[1].cache_flush);
    }

    #[test]
    fn compression_pointer_loop_is_rejected() {
        // Header (12) + a name at offset 12 that is a pointer to itself (0xC0 0x0C).
        let mut buf = vec![0u8; 12];
        buf[4] = 0;
        buf[5] = 1; // qdcount = 1
        buf.push(0xc0);
        buf.push(12); // points to offset 12 = the pointer itself -> not strictly backwards
        buf.extend_from_slice(&[0, 12, 0, 1]); // qtype/qclass (won't be reached)
        assert_eq!(Message::parse(&buf), Err(MdnsError::PointerLoop));
    }

    #[test]
    fn forward_pointer_is_rejected() {
        // A pointer that points forwards (>= its own position) must be refused.
        let mut buf = vec![0u8; 12];
        buf[5] = 1; // qdcount = 1
        buf.push(0xc0);
        buf.push(200); // forward / out of range
        buf.extend_from_slice(&[0, 12, 0, 1]);
        assert_eq!(Message::parse(&buf), Err(MdnsError::PointerLoop));
    }

    #[test]
    fn truncated_and_oversized_rejected() {
        assert_eq!(Message::parse(&[0u8; 5]), Err(MdnsError::Truncated));
        assert_eq!(
            Message::parse(&vec![0u8; MAX_MESSAGE + 1]),
            Err(MdnsError::TooLarge)
        );
        // Declared qdcount but no question bytes.
        let mut buf = vec![0u8; 12];
        buf[5] = 1;
        assert_eq!(Message::parse(&buf), Err(MdnsError::Truncated));
    }

    #[test]
    fn too_many_records_rejected() {
        let mut buf = vec![0u8; 12];
        buf[6] = 0xff;
        buf[7] = 0xff; // ancount = 65535 > MAX_RECORDS
        assert_eq!(Message::parse(&buf), Err(MdnsError::TooManyRecords));
    }

    #[test]
    fn bad_rdata_length_rejected() {
        // Build an A record whose RDLENGTH is 3 (not 4).
        let mut buf = vec![0u8; 12];
        buf[6] = 0;
        buf[7] = 1; // ancount = 1
        Name::from_text("h.local").unwrap().encode(&mut buf);
        buf.extend_from_slice(&rtype::A.to_be_bytes());
        buf.extend_from_slice(&CLASS_IN.to_be_bytes());
        buf.extend_from_slice(&120u32.to_be_bytes());
        buf.extend_from_slice(&3u16.to_be_bytes()); // RDLENGTH = 3
        buf.extend_from_slice(&[1, 2, 3]);
        assert_eq!(Message::parse(&buf), Err(MdnsError::BadRdata));
    }

    #[test]
    fn rdlength_past_buffer_is_truncated() {
        let mut buf = vec![0u8; 12];
        buf[7] = 1; // ancount = 1
        Name::from_text("h.local").unwrap().encode(&mut buf);
        buf.extend_from_slice(&rtype::A.to_be_bytes());
        buf.extend_from_slice(&CLASS_IN.to_be_bytes());
        buf.extend_from_slice(&120u32.to_be_bytes());
        buf.extend_from_slice(&64u16.to_be_bytes()); // claims 64 RDATA bytes that are not present
        assert_eq!(Message::parse(&buf), Err(MdnsError::Truncated));
    }

    #[test]
    fn unknown_type_preserved_as_raw() {
        let mut m = Message::response();
        m.answers.push(Record {
            name: Name::from_text("x.local").unwrap(),
            class: CLASS_IN,
            cache_flush: false,
            ttl: 60,
            rdata: Rdata::Raw {
                rtype: 99,
                data: vec![9, 8, 7],
            },
        });
        let back = Message::parse(&m.encode().unwrap()).unwrap();
        assert_eq!(
            back.answers[0].rdata,
            Rdata::Raw {
                rtype: 99,
                data: vec![9, 8, 7]
            }
        );
    }

    #[test]
    fn valid_backward_pointer_is_followed() {
        // A legitimate compression pointer (used by real responders) must still parse: build a
        // message with two questions where the second name is a pointer to the first.
        let mut buf = vec![0u8; 12];
        buf[5] = 2; // qdcount = 2
        let name_off = buf.len();
        Name::from_text("_nexus._udp.local")
            .unwrap()
            .encode(&mut buf);
        buf.extend_from_slice(&rtype::PTR.to_be_bytes());
        buf.extend_from_slice(&CLASS_IN.to_be_bytes());
        // Second question: pointer back to the first name.
        buf.push(0xc0);
        buf.push(name_off as u8);
        buf.extend_from_slice(&rtype::PTR.to_be_bytes());
        buf.extend_from_slice(&CLASS_IN.to_be_bytes());
        let back = Message::parse(&buf).unwrap();
        assert_eq!(back.questions.len(), 2);
        assert!(back.questions[1]
            .name
            .eq_ignore_ascii_case(&Name::from_text("_nexus._udp.local").unwrap()));
    }
}
