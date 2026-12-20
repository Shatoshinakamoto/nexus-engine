//! Binary latent thought bus (fourth mode Domain XI / XIV, `CAP-543`; opt-in module, 2026-12-07).
//!
//! # Purpose
//! Agents (`#B` slices, local services) exchange compact binary *latent thought packets*
//! (`application/x-nexus-latent-v1`) instead of English text: anchor vectors in f16, the
//! epistemic estimate (aleatoric / epistemic sigma, support and contradiction probability),
//! provenance artifact ids and task node ids. `POST /v1/nexus/latent/exchange` takes one packet,
//! delivers it to the recipient's mailbox, and answers with the oldest packet waiting for the
//! sender (or `204 No Content`). Nothing on this path touches a tokenizer or a decoder.
//!
//! # Wire format `NXLP\0\x02` (all integers little-endian)
//! ```text
//! magic[6] = "NXLP\0\x02" | flags u16 (bit 0 = POLL, others must be 0)
//! sender_len u8 | sender | recipient_len u8 | recipient
//! dim u16 | dim x f16 anchors
//! sigma_aleatoric f32 | sigma_epistemic f32 | p_supported f32 | p_contradicted f32
//! prov_count u8 | (len u8 | id)*  | task_count u8 | (len u8 | id)*
//! sha256[32] over every byte before it
//! ```
//! The older `NXLP\0\x01` vector-only packet (`LatentThoughtPacket`, `CAP-406`) is unchanged.
//!
//! # Trust boundaries
//! Packet bytes come from HTTP callers and are untrusted. The route is a management route
//! (`/v1/nexus/latent/` prefix): the bearer token is required (deny by default, NIST AC-3,
//! CWE-306). Mailbox contents live in memory only and are never logged.
//!
//! # Security controls
//! - Strict parser: exact lengths, no trailing bytes, every count and length bounded before
//!   allocation (CWE-20, CWE-130, CWE-789); ids from an allow-listed alphabet (CWE-74, log and
//!   header injection); non-finite numbers and out-of-range probabilities refused.
//! - SHA-256 trailer detects corruption in transit (integrity only; authenticity comes from the
//!   management token, NIST SC-8 within the local trust zone, SI-7).
//! - Bounded memory: 256 packets per mailbox, 1,024 mailboxes, 64 MiB queued in total; a full
//!   bus refuses new packets instead of dropping old ones silently (CWE-400, NIST SC-5).
//!
//! # Dependencies
//! `half` (f16 conversion, already in the workspace lock through other crates), `sha2`.

use std::collections::{HashMap, VecDeque};

use half::f16;
use sha2::{Digest, Sha256};

use crate::error::{Result, RuntimeError};

/// MIME type of a latent thought packet on the bus.
pub const LATENT_MIME: &str = "application/x-nexus-latent-v1";
/// Magic and version of the v2 packet.
pub const NXLP_V2_MAGIC: &[u8; 6] = b"NXLP\x00\x02";
/// Flag bit 0: the packet only collects mail for its sender and is not delivered.
pub const FLAG_POLL: u16 = 1;
/// Default anchor width of the universal anchor subspace (`CAP-405` plan).
pub const DEFAULT_ANCHOR_DIM: usize = 512;
/// Largest anchor vector accepted (CWE-789).
pub const MAX_ANCHOR_DIM: usize = 4096;
/// Largest number of provenance or task ids per packet.
pub const MAX_IDS: usize = 64;
/// Longest slice id (sender / recipient).
pub const MAX_SLICE_ID: usize = 64;
/// Longest provenance or task id.
pub const MAX_REF_ID: usize = 128;
/// Largest encoded packet (anchors + ids + header fit well inside).
pub const MAX_PACKET_BYTES: usize = 64 * 1024;
/// Packets queued per mailbox.
pub const MAX_MAILBOX_PACKETS: usize = 256;
/// Mailboxes on one bus.
pub const MAX_MAILBOXES: usize = 1024;
/// Bytes queued on one bus in total.
pub const MAX_BUS_BYTES: usize = 64 * 1024 * 1024;

/// One decoded latent thought packet.
#[derive(Debug, Clone, PartialEq)]
pub struct LatentPacket {
    /// Flags (`FLAG_POLL` or 0).
    pub flags: u16,
    /// Sending slice id.
    pub sender: String,
    /// Receiving slice id.
    pub recipient: String,
    /// Anchor vector, stored as f16 on the wire.
    pub anchors: Vec<f16>,
    /// Aleatoric sigma (>= 0, finite).
    pub sigma_aleatoric: f32,
    /// Epistemic sigma (>= 0, finite).
    pub sigma_epistemic: f32,
    /// Support probability (0..=1).
    pub p_supported: f32,
    /// Contradiction probability (0..=1).
    pub p_contradicted: f32,
    /// Provenance artifact ids (e.g. `art_<hash12>`).
    pub provenance_ids: Vec<String>,
    /// Task graph node ids.
    pub task_node_ids: Vec<String>,
}

fn bad(msg: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("latent packet: {msg}"))
}

/// Checks an id against the allow-list `[A-Za-z0-9._:-]`, length `1..=max`.
///
/// SECURITY: ids reach mailbox keys and response bodies; a fixed alphabet keeps control
/// characters and separators out (CWE-74, CWE-117).
fn check_id(id: &str, max: usize, what: &str) -> Result<()> {
    if id.is_empty() || id.len() > max {
        return Err(bad(&format!("{what} must be 1..={max} bytes")));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(bad(&format!(
            "{what} has characters outside [A-Za-z0-9._:-]"
        )));
    }
    Ok(())
}

impl LatentPacket {
    /// Builds a packet from f32 anchors (rounded to f16, nearest-even).
    pub fn new(sender: &str, recipient: &str, anchors: &[f32]) -> Self {
        Self {
            flags: 0,
            sender: sender.into(),
            recipient: recipient.into(),
            anchors: anchors.iter().map(|&v| f16::from_f32(v)).collect(),
            sigma_aleatoric: 0.0,
            sigma_epistemic: 0.0,
            p_supported: 1.0,
            p_contradicted: 0.0,
            provenance_ids: Vec::new(),
            task_node_ids: Vec::new(),
        }
    }

    /// A poll packet: collects mail for `sender`, delivers nothing.
    pub fn poll(sender: &str) -> Self {
        let mut p = Self::new(sender, sender, &[]);
        p.flags = FLAG_POLL;
        p
    }

    /// Anchors widened back to f32.
    pub fn anchors_f32(&self) -> Vec<f32> {
        self.anchors.iter().map(|v| v.to_f32()).collect()
    }

    /// Validates every field (the same rules the decoder applies).
    pub fn validate(&self) -> Result<()> {
        if self.flags & !FLAG_POLL != 0 {
            return Err(bad("unknown flag bits"));
        }
        check_id(&self.sender, MAX_SLICE_ID, "sender")?;
        check_id(&self.recipient, MAX_SLICE_ID, "recipient")?;
        let poll = self.flags & FLAG_POLL != 0;
        if self.anchors.len() > MAX_ANCHOR_DIM || (!poll && self.anchors.is_empty()) {
            return Err(bad("anchor dimension must be 1..=4096 (0 only for a poll)"));
        }
        // SECURITY: non-finite values would poison any receiver's maths (CWE-20).
        if self.anchors.iter().any(|v| !v.is_finite()) {
            return Err(bad("non-finite anchor value"));
        }
        for (v, name) in [
            (self.sigma_aleatoric, "sigma_aleatoric"),
            (self.sigma_epistemic, "sigma_epistemic"),
        ] {
            if !v.is_finite() || v < 0.0 {
                return Err(bad(&format!("{name} must be finite and >= 0")));
            }
        }
        for (v, name) in [
            (self.p_supported, "p_supported"),
            (self.p_contradicted, "p_contradicted"),
        ] {
            if !v.is_finite() || !(0.0..=1.0).contains(&v) {
                return Err(bad(&format!("{name} must be in 0..=1")));
            }
        }
        for (ids, what) in [
            (&self.provenance_ids, "provenance id"),
            (&self.task_node_ids, "task node id"),
        ] {
            if ids.len() > MAX_IDS {
                return Err(bad("too many ids (max 64)"));
            }
            for id in ids.iter() {
                check_id(id, MAX_REF_ID, what)?;
            }
        }
        Ok(())
    }

    /// Encodes the packet (`NXLP\0\x02`, SHA-256 trailer). Fails on an invalid packet.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut b = Vec::with_capacity(64 + self.anchors.len() * 2);
        b.extend_from_slice(NXLP_V2_MAGIC);
        b.extend_from_slice(&self.flags.to_le_bytes());
        for s in [&self.sender, &self.recipient] {
            b.push(s.len() as u8);
            b.extend_from_slice(s.as_bytes());
        }
        b.extend_from_slice(&(self.anchors.len() as u16).to_le_bytes());
        for v in &self.anchors {
            b.extend_from_slice(&v.to_le_bytes());
        }
        for v in [
            self.sigma_aleatoric,
            self.sigma_epistemic,
            self.p_supported,
            self.p_contradicted,
        ] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        for ids in [&self.provenance_ids, &self.task_node_ids] {
            b.push(ids.len() as u8);
            for id in ids.iter() {
                b.push(id.len() as u8);
                b.extend_from_slice(id.as_bytes());
            }
        }
        let digest = Sha256::digest(&b);
        b.extend_from_slice(&digest);
        if b.len() > MAX_PACKET_BYTES {
            return Err(bad("encoded packet exceeds 64 KiB"));
        }
        Ok(b)
    }

    /// Decodes and validates a packet. Refuses bad magic, a wrong checksum, truncation and
    /// trailing bytes.
    ///
    /// SECURITY: every length is checked against the remaining input before it is used, and the
    /// checksum is verified before any field is trusted (CWE-130, CWE-345).
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PACKET_BYTES {
            return Err(bad("packet exceeds 64 KiB"));
        }
        if bytes.len() < NXLP_V2_MAGIC.len() + 32 || &bytes[..6] != NXLP_V2_MAGIC {
            return Err(bad("missing NXLP v2 magic"));
        }
        let (body, trailer) = bytes.split_at(bytes.len() - 32);
        if Sha256::digest(body).as_slice() != trailer {
            return Err(bad("checksum mismatch"));
        }
        let mut r = Reader { b: body, at: 6 };
        let flags = u16::from_le_bytes(r.take::<2>()?);
        let sender = r.string()?;
        let recipient = r.string()?;
        let dim = u16::from_le_bytes(r.take::<2>()?) as usize;
        if dim > MAX_ANCHOR_DIM {
            return Err(bad("anchor dimension above 4096"));
        }
        let mut anchors = Vec::with_capacity(dim);
        for _ in 0..dim {
            anchors.push(f16::from_le_bytes(r.take::<2>()?));
        }
        let mut f = [0f32; 4];
        for v in f.iter_mut() {
            *v = f32::from_le_bytes(r.take::<4>()?);
        }
        let mut lists = [Vec::new(), Vec::new()];
        for list in lists.iter_mut() {
            let n = r.take::<1>()?[0] as usize;
            if n > MAX_IDS {
                return Err(bad("too many ids (max 64)"));
            }
            for _ in 0..n {
                list.push(r.string()?);
            }
        }
        if r.at != body.len() {
            return Err(bad("trailing bytes"));
        }
        let [provenance_ids, task_node_ids] = lists;
        let p = Self {
            flags,
            sender,
            recipient,
            anchors,
            sigma_aleatoric: f[0],
            sigma_epistemic: f[1],
            p_supported: f[2],
            p_contradicted: f[3],
            provenance_ids,
            task_node_ids,
        };
        p.validate()?;
        Ok(p)
    }
}

/// Bounds-checked cursor over the packet body.
struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self
            .at
            .checked_add(N)
            .filter(|&e| e <= self.b.len())
            .ok_or_else(|| bad("truncated"))?;
        let mut out = [0u8; N];
        out.copy_from_slice(&self.b[self.at..end]);
        self.at = end;
        Ok(out)
    }

    fn string(&mut self) -> Result<String> {
        let n = self.take::<1>()?[0] as usize;
        let end = self
            .at
            .checked_add(n)
            .filter(|&e| e <= self.b.len())
            .ok_or_else(|| bad("truncated"))?;
        let s = std::str::from_utf8(&self.b[self.at..end]).map_err(|_| bad("id is not UTF-8"))?;
        self.at = end;
        Ok(s.to_string())
    }
}

/// What one exchange did.
#[derive(Debug, Clone, PartialEq)]
pub struct ExchangeOutcome {
    /// True when the packet was queued for its recipient (false for a poll).
    pub delivered: bool,
    /// The oldest packet that was waiting for the sender, as encoded bytes.
    pub reply: Option<Vec<u8>>,
    /// Packets still waiting for the sender after this exchange.
    pub sender_backlog: usize,
}

/// In-memory mailboxes keyed by slice id. `Clone` lets the XIV savepoint layer capture and restore the
/// bus around a call (profile row CAP-1823: a faulted `/v1/nexus/latent/exchange` leaves no queued packet).
#[derive(Debug, Default, Clone)]
pub struct LatentBus {
    mailboxes: HashMap<String, VecDeque<Vec<u8>>>,
    queued_bytes: usize,
}

impl LatentBus {
    /// Empty bus.
    pub fn new() -> Self {
        Self::default()
    }

    /// SHA-256 over every mailbox in slice-id order (length-prefixed ids and packets), so two buses with the
    /// same queued packets have the same digest regardless of HashMap order. Used by the savepoint layer to prove
    /// an exact restore.
    pub fn digest(&self) -> [u8; 32] {
        let mut keys: Vec<&String> = self.mailboxes.keys().collect();
        keys.sort();
        let mut h = Sha256::new();
        for k in keys {
            let q = &self.mailboxes[k];
            h.update((k.len() as u64).to_le_bytes());
            h.update(k.as_bytes());
            h.update((q.len() as u64).to_le_bytes());
            for p in q {
                h.update((p.len() as u64).to_le_bytes());
                h.update(p);
            }
        }
        h.finalize().into()
    }

    /// Packets waiting for `slice`.
    pub fn backlog(&self, slice: &str) -> usize {
        self.mailboxes.get(slice).map_or(0, VecDeque::len)
    }

    /// Takes one encoded packet: decodes it, queues it for its recipient (unless it is a poll),
    /// and pops the oldest packet waiting for its sender.
    ///
    /// The queued bytes are the caller's exact (verified) bytes, so a receiver can check the
    /// same SHA-256 trailer end to end.
    ///
    /// SECURITY: a full mailbox, too many mailboxes or the byte cap refuse the new packet
    /// (fail closed, CWE-400); nothing already queued is dropped.
    pub fn exchange(&mut self, bytes: &[u8]) -> Result<ExchangeOutcome> {
        let packet = LatentPacket::decode(bytes)?;
        let delivered = packet.flags & FLAG_POLL == 0;
        if delivered {
            if !self.mailboxes.contains_key(&packet.recipient)
                && self.mailboxes.len() >= MAX_MAILBOXES
            {
                return Err(bad("bus is full (1,024 mailboxes)"));
            }
            if self.queued_bytes + bytes.len() > MAX_BUS_BYTES {
                return Err(bad("bus is full (64 MiB queued)"));
            }
            let mb = self.mailboxes.entry(packet.recipient.clone()).or_default();
            if mb.len() >= MAX_MAILBOX_PACKETS {
                return Err(bad("recipient mailbox is full (256 packets)"));
            }
            mb.push_back(bytes.to_vec());
            self.queued_bytes += bytes.len();
        }
        let mut reply = None;
        let mut sender_backlog = 0;
        if let Some(mb) = self.mailboxes.get_mut(&packet.sender) {
            reply = mb.pop_front();
            sender_backlog = mb.len();
            if mb.is_empty() {
                self.mailboxes.remove(&packet.sender);
            }
        }
        if let Some(r) = &reply {
            self.queued_bytes -= r.len();
        }
        // CAP-1597 telemetry: one exchange; value = sender backlog (ids and counts only, CWE-200).
        crate::telemetry_bus::publish(
            "latent_bus.exchange",
            &crate::telemetry_bus::id_of(&packet.sender),
            crate::telemetry_bus::TelemetryKind::Progress,
            sender_backlog as f64,
            None,
            false,
        );
        Ok(ExchangeOutcome {
            delivered,
            reply,
            sender_backlog,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> LatentPacket {
        let a: Vec<f32> = (0..DEFAULT_ANCHOR_DIM)
            .map(|i| (i as f32 - 256.0) / 64.0)
            .collect();
        let mut p = LatentPacket::new("1b:parser", "1b:cwe-auditor", &a);
        p.sigma_epistemic = 0.25;
        p.provenance_ids = vec!["art_0123456789ab".into()];
        p.task_node_ids = vec!["task-7".into()];
        p
    }

    #[test]
    fn round_trip_and_tamper_detection() {
        let p = sample();
        let b = p.encode().unwrap();
        assert_eq!(LatentPacket::decode(&b).unwrap(), p);
        let mut t = b.clone();
        t[20] ^= 1;
        assert!(LatentPacket::decode(&t).is_err());
        let mut long = b.clone();
        long.push(0);
        assert!(LatentPacket::decode(&long).is_err());
        assert!(LatentPacket::decode(&b[..b.len() - 1]).is_err());
    }

    #[test]
    fn bad_ids_and_values_refused() {
        let mut p = sample();
        p.recipient = "a\nb".into();
        assert!(p.encode().is_err());
        let mut p = sample();
        p.p_supported = 1.5;
        assert!(p.encode().is_err());
        let mut p = sample();
        p.anchors[0] = f16::NAN;
        assert!(p.encode().is_err());
    }

    #[test]
    fn mailbox_cap_fails_closed() {
        let mut bus = LatentBus::new();
        let b = sample().encode().unwrap();
        for _ in 0..MAX_MAILBOX_PACKETS {
            bus.exchange(&b).unwrap();
        }
        assert!(bus.exchange(&b).is_err());
        assert_eq!(bus.backlog("1b:cwe-auditor"), MAX_MAILBOX_PACKETS);
    }
}
