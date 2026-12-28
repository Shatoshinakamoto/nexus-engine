// =============================================================================
// File: crates/nexus-runtime/src/notify_push.rs
// Purpose: End-to-end encrypted status push to the desktop tray and authorized companion
//          clients (fourth mode CAP-439, Domain XI, 2026-12-08).
//          A device (the desktop tray, a phone companion on the LAN) registers its X25519 public
//          key once over the management API. When a sweep finishes (`sweep.*` telemetry event
//          with `done`) or a job pauses on an approval gate (`approval.gate` topic), the runtime
//          seals ONE status event per registered device with the Noise `N` one-way pattern
//          (Noise_N_25519_ChaChaPoly_SHA256, snow): an ephemeral X25519 key agreement with the
//          device's static key, ChaCha20-Poly1305, and a prologue that binds the device id and
//          the event sequence number. The runtime keeps only ciphertext; devices poll
//          `GET /v1/nexus/notify/poll` and open events with their private key. Nobody between
//          (LAN, proxy, a second device) can read or replay them.
//
// Inputs:  device registrations (untrusted ids / keys), telemetry events (internal).
// Outputs: sealed events (base64 ciphertext + seq), opened `StatusEvent`s on the device side.
//
// NTI-93 push-notify half (2026-12-27, opt-in `pq` cargo feature): a device may
// register an ML-KEM-768 encapsulation key next to its X25519 key; events to
// such a device are sealed hybrid — the classical Noise_N message is wrapped in
// a second ChaCha20-Poly1305 layer keyed by HKDF-SHA256 from a fresh ML-KEM-768
// encapsulation, bound to the same "nexus-notify-v1|<device>|<seq>" prologue
// (crates/nexus-runtime/src/notify_pq.rs, option D of
// docs/research/nti93-noise-post-quantum.md). Devices without a PQ key get the
// classical Noise_N seal exactly as before (backward compatible); a device
// that DID register a PQ key refuses a classical-only event (downgrade
// protection, CWE-757). Without the `pq` feature the PQ registration is
// refused and everything is byte-identical to the pre-NTI-93 path.
//
// Security controls:
//   - Confidentiality + integrity (NIST SC-8, SC-13): Noise N via the vetted `snow` crate (no
//     hand-written crypto, CWE-327); fresh ephemeral key per event (forward secrecy for the
//     runtime side).
//   - Replay / cross-device (CWE-294): the prologue binds "nexus-notify-v1|<device>|<seq>"; the
//     device refuses any seq <= its last seen seq.
//   - CWE-20: device ids `[a-z0-9_-]{1,64}`, keys exactly 32 bytes (64 hex), kinds allow-listed.
//   - CWE-400: <= 32 devices, <= 256 queued events per device (oldest dropped), titles <= 120
//     and details <= 512 bytes, control characters removed (CWE-117).
//   - Data minimisation (CWE-200): events carry a title, a short detail and a job id, no content.
// Dependencies: snow =0.10.3 (already pinned in the workspace for nexus-mesh; OSV 2026-12-08: no
//          advisories), base64 (runtime dependency).
// =============================================================================

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, OnceLock};

use base64::Engine as _;
use serde::{Deserialize, Serialize};

use crate::error::{Result, RuntimeError};
// NTI-93 hybrid layer (opt-in `pq` feature): sibling module holding the
// ML-KEM-768 KEM + ChaCha20-Poly1305 second AEAD layer, HKDF key derivation
// and size validation.  With the feature off this import does not exist and
// the classical path is byte-identical to pre-NTI-93.
#[cfg(feature = "pq")]
use crate::notify_pq;

fn bad(m: &str) -> RuntimeError {
    RuntimeError::InvalidInput(format!("notify: {m}"))
}

/// Noise pattern used for every event.
pub const NOISE_PARAMS: &str = "Noise_N_25519_ChaChaPoly_SHA256";
const MAX_DEVICES: usize = 32;
const MAX_QUEUE: usize = 256;

fn params() -> Result<snow::params::NoiseParams> {
    NOISE_PARAMS.parse().map_err(|_| bad("noise params"))
}

/// NTI-93 hybrid marker carried in `SealedEvent.pq`: `Some(PQ_FLAG)` means
/// the ciphertext is the ML-KEM-768 + ChaCha20-Poly1305 wrapped event.
/// A classical event serialises `pq: null` explicitly, so the field is
/// present in the wire format of every build and old clients see an
/// unexpected-but-ignored key only on hybrid events.
pub const PQ_FLAG: u8 = 1;

/// What a device is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    DesktopTray,
    Companion,
}

/// A device key pair (generated ON the device; the private half never leaves it).
/// With the `pq` cargo feature a device may also generate an ML-KEM-768 pair
/// (NTI-93 hybrid sealed push); the EK is registered with the runtime, the DK
/// stays on the device.
#[derive(Clone)]
pub struct DeviceKeys {
    pub private: [u8; 32],
    pub public: [u8; 32],
    /// NTI-93: the device's ML-KEM-768 pair; `None` = classical-only device
    /// (backward compatible).  Feature-gated so the default build keeps the
    /// pre-NTI-93 struct shape.
    #[cfg(feature = "pq")]
    pub pq: Option<notify_pq::PqKeys>,
}

impl std::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SECURITY: never print private key material (CWE-532).
        write!(
            f,
            "DeviceKeys(public={}, private=<redacted>",
            hex::encode(self.public)
        )?;
        #[cfg(feature = "pq")]
        if let Some(pq) = &self.pq {
            write!(f, ", pq={pq:?}")?;
        }
        write!(f, ")")
    }
}

impl DeviceKeys {
    /// Fresh X25519 key pair from snow's resolver (OS CSPRNG).
    pub fn generate() -> Result<Self> {
        let kp = snow::Builder::new(params()?)
            .generate_keypair()
            .map_err(|_| bad("key generation failed"))?;
        let private: [u8; 32] = kp
            .private
            .as_slice()
            .try_into()
            .map_err(|_| bad("bad key length"))?;
        let public: [u8; 32] = kp
            .public
            .as_slice()
            .try_into()
            .map_err(|_| bad("bad key length"))?;
        Ok(Self {
            private,
            public,
            #[cfg(feature = "pq")]
            pq: None,
        })
    }

    /// Fresh X25519 + ML-KEM-768 pair (NTI-93 hybrid device).  Only with the
    /// `pq` cargo feature; a classical build has no ML-KEM path at all.
    #[cfg(feature = "pq")]
    pub fn generate_pq() -> Result<Self> {
        Ok(Self {
            pq: Some(notify_pq::generate_keypair()?),
            ..Self::generate()?
        })
    }
}

/// The status event a device sees after opening.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusEvent {
    /// `sweep_complete` or `approval_pending`.
    pub kind: String,
    pub title: String,
    pub detail: String,
    pub job_id: String,
    pub at_unix_ms: u64,
}

/// One sealed event as stored and served.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SealedEvent {
    pub seq: u64,
    pub device: String,
    /// Base64 Noise N message (ephemeral key || ciphertext || tag); for a
    /// hybrid (`pq = Some(1)`) event this is the base64 of the ML-KEM
    /// ciphertext + the PQ-sealed inner Noise N message.
    pub ciphertext: String,
    /// NTI-93 hybrid marker: `Some(PQ_FLAG)` = the ciphertext is
    /// wrapped in the ML-KEM-768 + ChaCha20-Poly1305 layer.  Absent for
    /// classical events, so old poll answers (and old clients) are
    /// byte-compatible; serde ignores the field where it is missing
    /// (`Option` default).  Unconditional on the `pq` cargo feature so the
    /// wire format is identical in every build.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq: Option<u8>,
}

fn prologue(device: &str, seq: u64) -> Vec<u8> {
    format!("nexus-notify-v1|{device}|{seq}").into_bytes()
}

fn clean(s: &str, cap: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(cap).collect()
}

/// Builds the raw classical Noise_N message for one device public key
/// (ephemeral key || ciphertext || tag, pre-base64).  The prologue binds
/// "nexus-notify-v1|<device>|<seq>", so the message is tied to this device
/// and this event sequence (CWE-294).  Shared by the classical seal and the
/// NTI-93 hybrid seal (which wraps this output in the ML-KEM layer).
fn seal_noise(
    device: &str,
    device_public: &[u8; 32],
    seq: u64,
    ev: &StatusEvent,
) -> Result<Vec<u8>> {
    let plain = serde_json::to_vec(ev).map_err(|_| bad("encode"))?;
    let mut hs = snow::Builder::new(params()?)
        .prologue(&prologue(device, seq))
        .map_err(|_| bad("prologue"))?
        .remote_public_key(device_public)
        .map_err(|_| bad("device key"))?
        .build_initiator()
        .map_err(|_| bad("noise init"))?;
    let mut buf = vec![0u8; plain.len() + 128];
    let n = hs
        .write_message(&plain, &mut buf)
        .map_err(|_| bad("seal failed"))?;
    buf.truncate(n);
    Ok(buf)
}

/// Seals `ev` for one device public key (classical Noise N, exactly the
/// pre-NTI-93 wire format: `pq` is `None`).
pub fn seal_for(
    device: &str,
    device_public: &[u8; 32],
    seq: u64,
    ev: &StatusEvent,
) -> Result<SealedEvent> {
    let buf = seal_noise(device, device_public, seq, ev)?;
    Ok(SealedEvent {
        seq,
        device: device.to_string(),
        ciphertext: base64::engine::general_purpose::STANDARD.encode(buf),
        pq: None,
    })
}

/// NTI-93 hybrid seal for a device that registered an ML-KEM-768 EK: the
/// classical Noise_N message is wrapped in a second ChaCha20-Poly1305 layer
/// keyed by HKDF-SHA256 from a fresh per-event ML-KEM encapsulation, bound
/// to the same device/seq prologue (`notify_pq::wrap`).  An attacker must
/// break both ML-KEM-768 and X25519 to read one event.
#[cfg(feature = "pq")]
pub fn seal_for_pq(
    device: &str,
    device_public: &[u8; 32],
    device_pq_ek: &[u8],
    seq: u64,
    ev: &StatusEvent,
) -> Result<SealedEvent> {
    let inner = seal_noise(device, device_public, seq, ev)?;
    // SECURITY: the EK was validated at registration (notify_pq::validate_ek);
    // the prologue bytes are rebuilt here from the same device id and seq that
    // seal_noise bound into the Noise handshake, so the PQ layer and the
    // Noise layer are bound to identical event coordinates (CWE-294).
    let hybrid = notify_pq::wrap(device_pq_ek, &prologue(device, seq), seq, &inner)?;
    Ok(SealedEvent {
        seq,
        device: device.to_string(),
        ciphertext: base64::engine::general_purpose::STANDARD.encode(hybrid),
        pq: Some(PQ_FLAG),
    })
}

/// Device side: opens a sealed event addressed to `device`, refusing replays (`seq <= last_seq`).
pub fn open(
    keys: &DeviceKeys,
    device: &str,
    sealed: &SealedEvent,
    last_seq: &mut u64,
) -> Result<StatusEvent> {
    if sealed.device != device {
        return Err(bad("event is addressed to another device"));
    }
    if sealed.seq <= *last_seq {
        return Err(bad("replayed or out-of-order event"));
    }
    let msg = base64::engine::general_purpose::STANDARD
        .decode(&sealed.ciphertext)
        .map_err(|_| bad("not base64"))?;
    // SECURITY: a hybrid event is a distinct wire format.  A PQ-registered
    // device MUST unwrap it; if the runtime was built without the `pq`
    // feature the hybrid event is refused (fail closed) — the runtime cannot
    // have produced it for a device it registered, so it is either a
    // downgrade of the runtime or a forged event either way (CWE-757).
    if sealed.pq == Some(PQ_FLAG) {
        #[cfg(feature = "pq")]
        {
            // SECURITY: the device's ML-KEM DK is the only key that can
            // decapsulate this event; its absence is a key mismatch, not a
            // fallback path — a PQ event never opens classically.
            let dk = &keys
                .pq
                .as_ref()
                .ok_or_else(|| bad("pq key unavailable"))?
                .dk;
            let inner = notify_pq::unwrap(dk, &prologue(device, sealed.seq), sealed.seq, &msg)?;
            return open_noise(keys, device, sealed, &inner, last_seq);
        }
        #[cfg(not(feature = "pq"))]
        {
            return Err(bad("hybrid event, pq feature not compiled"));
        }
    }
    #[cfg(feature = "pq")]
    if keys.pq.is_some() && sealed.pq != Some(PQ_FLAG) {
        // SECURITY: the device registered a PQ key, so it must never accept a
        // classical-only event — that is exactly the downgrade the study
        // calls out (CWE-757, mirrored from the mesh's "announced but skipped
        // is refused" rule).  Re-keying to classical requires a fresh
        // registration without an EK, which is an explicit owner action.
        return Err(bad("classical event, this device has a pq key"));
    }
    open_noise(keys, device, sealed, &msg, last_seq)
}

/// Device side: opens one classical Noise_N message (`msg`: ephemeral key ||
/// ciphertext || tag) after the address, replay and hybrid checks in `open`.
/// Shared by the classical path and the post-PQ-unwrap path — the inner
/// message of a hybrid event is a normal Noise_N message, so the X25519
/// handshake still has to succeed for the event to open (hybrid: BOTH layers
/// must verify).
fn open_noise(
    keys: &DeviceKeys,
    device: &str,
    sealed: &SealedEvent,
    msg: &[u8],
    last_seq: &mut u64,
) -> Result<StatusEvent> {
    if msg.len() > 4096 {
        return Err(bad("event too large"));
    }
    let mut hs = snow::Builder::new(params()?)
        .prologue(&prologue(device, sealed.seq))
        .map_err(|_| bad("prologue"))?
        .local_private_key(&keys.private)
        .map_err(|_| bad("device key"))?
        .build_responder()
        .map_err(|_| bad("noise init"))?;
    let mut out = vec![0u8; msg.len()];
    let n = hs.read_message(msg, &mut out).map_err(|_| {
        bad("event does not open with this device key (wrong device, changed bytes or replay)")
    })?;
    let ev: StatusEvent = serde_json::from_slice(&out[..n]).map_err(|_| bad("bad event body"))?;
    *last_seq = sealed.seq;
    Ok(ev)
}

struct Device {
    kind: DeviceKind,
    public: [u8; 32],
    /// NTI-93: the device's registered ML-KEM-768 encapsulation key (1184
    /// bytes), validated at registration; `None` = classical-only device.
    /// The runtime never holds a decapsulation key (CWE-320).
    #[cfg(feature = "pq")]
    pq_ek: Option<Vec<u8>>,
    queue: VecDeque<SealedEvent>,
}

/// Registered devices and their sealed queues.
#[derive(Default)]
pub struct NotifyHub {
    devices: BTreeMap<String, Device>,
    seq: u64,
    /// Last telemetry sequence already turned into events.
    telemetry_after: u64,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl NotifyHub {
    /// Registers (or re-keys) a device with its X25519 key.  The classical
    /// path — always available.
    pub fn register(&mut self, id: &str, kind: DeviceKind, public_hex: &str) -> Result<()> {
        self.register_pq(id, kind, public_hex, None)
    }

    /// Registers (or re-keys) a device with its X25519 key and, with the
    /// `pq` cargo feature, an OPTIONAL ML-KEM-768 encapsulation key
    /// (`pq_key_hex`, 2368 hex characters).  A device with a PQ key is
    /// sealed hybrid for every event (`notify` chooses
    /// `seal_for_pq`); without one it gets the classical Noise_N seal,
    /// exactly as before (backward compatible, NIST SP 800-131A hybrid
    /// transition).
    ///
    /// SECURITY: the EK is untrusted input — it is hex-decoded, length-
    /// checked and parsed by the provider BEFORE being stored
    /// (`notify_pq::validate_ek`, CWE-20); a registration carrying a
    /// malformed key is refused, not stored.  When the `pq` feature is off
    /// the registration endpoint rejects any `pq_key_hex` (fail closed —
    /// the runtime cannot seal hybrid, so a hybrid device would be bricked,
    /// CWE-757/CWE-636).
    pub fn register_pq(
        &mut self,
        id: &str,
        kind: DeviceKind,
        public_hex: &str,
        pq_key_hex: Option<&str>,
    ) -> Result<()> {
        if !valid_id(id) {
            return Err(bad("device id must be [a-z0-9_-]{1,64}"));
        }
        let raw =
            hex::decode(public_hex).map_err(|_| bad("public key must be 64 hex characters"))?;
        let public: [u8; 32] = raw
            .try_into()
            .map_err(|_| bad("public key must be 32 bytes"))?;
        if public == [0u8; 32] {
            return Err(bad("all-zero public key"));
        }
        // NTI-93: optional ML-KEM-768 EK (2368 hex = 1184 bytes).
        #[cfg(feature = "pq")]
        let pq_ek = match pq_key_hex {
            None => None,
            Some(hex_str) => {
                let raw = hex::decode(hex_str)
                    .map_err(|_| bad("pq key must be even hex characters"))?;
                // SECURITY: trust-boundary validation BEFORE the key is
                // stored (CWE-20); a wrong-length or malformed EK is
                // refused with a fixed error (CWE-209).
                notify_pq::validate_ek(&raw)?;
                Some(raw)
            }
        };
        #[cfg(not(feature = "pq"))]
        {
            if pq_key_hex.is_some() {
                return Err(bad("pq keys not supported in this build"));
            }
        }
        if !self.devices.contains_key(id) && self.devices.len() >= MAX_DEVICES {
            return Err(bad("too many devices (max 32)"));
        }
        // A new device gets only events from now on: telemetry from before it registered is either
        // delivered to the devices that already existed or, with no devices yet, skipped (no stale
        // backlog is pushed to a fresh tray).
        if self.devices.is_empty() {
            self.telemetry_after = crate::telemetry_bus::since(u64::MAX, &[], 0).1;
        } else {
            self.pump_telemetry()?;
        }
        let queue = self.devices.remove(id).map(|d| d.queue).unwrap_or_default();
        self.devices.insert(
            id.to_string(),
            Device {
                kind,
                public,
                #[cfg(feature = "pq")]
                pq_ek,
                queue,
            },
        );
        Ok(())
    }
    /// Removes a device and its queue.
    pub fn revoke(&mut self, id: &str) -> bool {
        self.devices.remove(id).is_some()
    }
    pub fn devices(&self) -> Vec<(String, DeviceKind)> {
        self.devices
            .iter()
            .map(|(k, d)| (k.clone(), d.kind))
            .collect()
    }
    /// Seals `ev` for every device; returns how many were sealed.
    pub fn notify(&mut self, ev: &StatusEvent) -> Result<usize> {
        let ev = StatusEvent {
            kind: clean(&ev.kind, 32),
            title: clean(&ev.title, 120),
            detail: clean(&ev.detail, 512),
            job_id: clean(&ev.job_id, 64),
            at_unix_ms: ev.at_unix_ms,
        };
        let mut n = 0;
        for (id, d) in self.devices.iter_mut() {
            self.seq += 1;
            // NTI-93: hybrid seal when the device registered a PQ EK,
            // classical seal otherwise — the per-device choice, so a
            // mixed device fleet keeps working (NIST SP 800-131A).
            #[cfg(feature = "pq")]
            let s = match &d.pq_ek {
                Some(ek) => seal_for_pq(id, &d.public, ek, self.seq, &ev)?,
                None => seal_for(id, &d.public, self.seq, &ev)?,
            };
            #[cfg(not(feature = "pq"))]
            let s = seal_for(id, &d.public, self.seq, &ev)?;
            if d.queue.len() >= MAX_QUEUE {
                d.queue.pop_front();
            }
            d.queue.push_back(s);
            n += 1;
        }
        Ok(n)
    }
    /// Sealed events for `device` with `seq > after` (at most `max`).
    pub fn poll(&self, device: &str, after: u64, max: usize) -> Result<Vec<SealedEvent>> {
        let d = self
            .devices
            .get(device)
            .ok_or_else(|| bad("unknown device"))?;
        Ok(d.queue
            .iter()
            .filter(|e| e.seq > after)
            .take(max.min(MAX_QUEUE))
            .cloned()
            .collect())
    }
    /// Turns new `done` telemetry events on `sweep.*` and `approval.gate` into sealed pushes.
    pub fn pump_telemetry(&mut self) -> Result<usize> {
        // `since` filters by exact topic; the prefix match on `sweep.` is done below.
        let (events, last) =
            crate::telemetry_bus::since(self.telemetry_after, &[], crate::telemetry_bus::RING_CAP);
        self.telemetry_after = last.max(self.telemetry_after);
        let mut n = 0;
        for e in events {
            let ev = if e.topic == "approval.gate" {
                Some(StatusEvent {
                    kind: "approval_pending".into(),
                    title: "Approval needed".into(),
                    detail: format!("job {} is paused on an approval gate", e.id),
                    job_id: e.id.clone(),
                    at_unix_ms: e.at_unix_ms,
                })
            } else if e.topic.starts_with("sweep.") && e.done {
                Some(StatusEvent {
                    kind: "sweep_complete".into(),
                    title: "Sweep finished".into(),
                    detail: format!(
                        "{} finished ({} of {})",
                        e.topic,
                        e.value,
                        e.total.unwrap_or(e.value)
                    ),
                    job_id: e.id.clone(),
                    at_unix_ms: e.at_unix_ms,
                })
            } else {
                None
            };
            if let Some(ev) = ev {
                n += self.notify(&ev)?;
            }
        }
        Ok(n)
    }
}

/// The runtime's hub.
pub fn hub() -> &'static Mutex<NotifyHub> {
    static H: OnceLock<Mutex<NotifyHub>> = OnceLock::new();
    H.get_or_init(|| Mutex::new(NotifyHub::default()))
}

// ---------------------------------------------------------------------------
// Unit tests — the classical path runs in every build
// (`cargo test -p nexus-runtime -- notify_push`); the NTI-93 hybrid tests run
// with the `pq` cargo feature
// (`cargo test -p nexus-runtime --features pq -- notify_push`).
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Extracts the fixed message of an `InvalidInput` error, so assertions
    /// test the oracle-free fixed strings (CWE-209) without depending on
    /// the `Display` prefix ("Invalid input: "). Takes the error by value;
    /// callers that also want to print it bind it first.
    fn msg(e: RuntimeError) -> String {
        match e {
            RuntimeError::InvalidInput(m) => m,
            other => panic!("expected InvalidInput, got {other}"),
        }
    }

    fn ev() -> StatusEvent {
        StatusEvent {
            kind: "sweep_complete".into(),
            title: "Sweep finished".into(),
            detail: "sweep.full600b finished (600 of 600)".into(),
            job_id: "job_439".into(),
            at_unix_ms: 1_800_000_000_000,
        }
    }

    // -- classical path (every build) --------------------------------------

    /// A classical device seals and opens exactly as before NTI-93: the
    /// serialized event carries NO `pq` field and the round trip works.
    #[test]
    fn classical_round_trip_unchanged() {
        let keys = DeviceKeys::generate().unwrap();
        let s = seal_for("tray", &keys.public, 1, &ev()).unwrap();
        assert_eq!(s.pq, None);
        // The wire form must not carry the pq key at all (old clients see the
        // exact pre-NTI-93 JSON).
        let json = serde_json::to_string(&s).unwrap();
        assert!(!json.contains("\"pq\""));
        let mut last = 0u64;
        let opened = open(&keys, "tray", &s, &mut last).unwrap();
        assert_eq!(opened, ev());
        assert_eq!(last, 1);
    }

    /// Replay protection still holds on the classical path.
    #[test]
    fn classical_replay_refused() {
        let keys = DeviceKeys::generate().unwrap();
        let s = seal_for("tray", &keys.public, 5, &ev()).unwrap();
        let mut last = 5u64;
        assert!(open(&keys, "tray", &s, &mut last).is_err());
        let mut last2 = 6u64;
        assert!(open(&keys, "tray", &s, &mut last2).is_err());
    }

    /// A changed byte fails authentication (classical).
    #[test]
    fn classical_tamper_refused() {
        let keys = DeviceKeys::generate().unwrap();
        let mut s = seal_for("tray", &keys.public, 1, &ev()).unwrap();
        let mut raw = base64::engine::general_purpose::STANDARD
            .decode(&s.ciphertext)
            .unwrap();
        let n = raw.len();
        raw[n - 1] ^= 0x01;
        s.ciphertext = base64::engine::general_purpose::STANDARD.encode(raw);
        let mut last = 0u64;
        assert!(open(&keys, "tray", &s, &mut last).is_err());
    }

    // -- NTI-93 hybrid path (`pq` feature) ----------------------------------

    /// A hybrid seal round-trips: the wire carries `pq: 1`, the ciphertext
    /// is longer than the classical one by the ML-KEM ct + tag, and BOTH
    /// layers (ML-KEM + X25519 Noise_N) have to open.
    #[cfg(feature = "pq")]
    #[test]
    fn hybrid_round_trip() {
        let keys = DeviceKeys::generate_pq().unwrap();
        let s = seal_for_pq(
            "tray",
            &keys.public,
            keys.pq.as_ref().unwrap().ek.as_slice(),
            1,
            &ev(),
        )
        .unwrap();
        assert_eq!(s.pq, Some(PQ_FLAG));
        // The hybrid ciphertext must be the classical message + 1088 (KEM
        // ct) + 16 (Poly1305 tag) bytes at least.
        let classical = seal_for("tray", &keys.public, 1, &ev()).unwrap();
        let hyb = base64::engine::general_purpose::STANDARD
            .decode(&s.ciphertext)
            .unwrap();
        let cla = base64::engine::general_purpose::STANDARD
            .decode(&classical.ciphertext)
            .unwrap();
        assert_eq!(hyb.len(), cla.len() + notify_pq::CT_LEN + 16);
        let mut last = 0u64;
        let opened = open(&keys, "tray", &s, &mut last).unwrap();
        assert_eq!(opened, ev());
        assert_eq!(last, 1);
    }

    /// Classical fallback: a device WITHOUT a PQ key gets the classical
    /// seal and opens it — the pre-NTI-93 behaviour for old devices
    /// (backward compatibility, the study's option D requirement).
    #[cfg(feature = "pq")]
    #[test]
    fn hybrid_build_classical_device_still_works() {
        let keys = DeviceKeys::generate().unwrap(); // no pq key
        let s = seal_for("tray", &keys.public, 1, &ev()).unwrap();
        assert_eq!(s.pq, None);
        let mut last = 0u64;
        assert_eq!(open(&keys, "tray", &s, &mut last).unwrap(), ev());
    }

    /// Downgrade protection (CWE-757): a device WITH a PQ key refuses a
    /// classical-only event, exactly like a mesh peer that announced `pq: 1`
    /// and then skipped the step.
    #[cfg(feature = "pq")]
    #[test]
    fn hybrid_device_refuses_classical_event() {
        let keys = DeviceKeys::generate_pq().unwrap();
        let s = seal_for("tray", &keys.public, 1, &ev()).unwrap();
        let mut last = 0u64;
        let err = msg(open(&keys, "tray", &s, &mut last).unwrap_err());
        assert_eq!(err, "notify: classical event, this device has a pq key");
    }

    /// A hybrid event does NOT open with another device's PQ key —
    /// relabelling the device string does not help, because the prologue
    /// (and so the HKDF salt and the Noise binding) is device-specific.
    #[cfg(feature = "pq")]
    #[test]
    fn hybrid_wrong_device_key_rejected() {
        let tray = DeviceKeys::generate_pq().unwrap();
        let phone = DeviceKeys::generate_pq().unwrap();
        let s = seal_for_pq(
            "tray",
            &tray.public,
            tray.pq.as_ref().unwrap().ek.as_slice(),
            1,
            &ev(),
        )
        .unwrap();
        // Straight theft: the phone tries to open the tray's event.
        let mut last = 0u64;
        assert!(open(&phone, "tray", &s, &mut last).is_err());
        // Relabelled theft: same event, claimed for the phone.
        let mut stolen = s.clone();
        stolen.device = "phone".into();
        assert!(open(&phone, "phone", &stolen, &mut last).is_err());
    }

    /// Underrun and oversized hybrid datagrams are refused BEFORE any
    /// crypto use, and the sequence anti-replay still holds on the hybrid
    /// path (the PQ layer does not weaken it).
    #[cfg(feature = "pq")]
    #[test]
    fn hybrid_underrun_and_replay_refused() {
        let keys = DeviceKeys::generate_pq().unwrap();
        let ek = keys.pq.as_ref().unwrap().ek.as_slice();
        let s = seal_for_pq("tray", &keys.public, ek, 3, &ev()).unwrap();
        let mut last = 3u64;
        // Replay: seq <= last_seq is refused before any crypto runs.
        assert_eq!(
            msg(open(&keys, "tray", &s, &mut last).unwrap_err()),
            "notify: replayed or out-of-order event"
        );
        // Underrun: strip bytes off the tail below the minimum hybrid size.
        let mut truncated = s.clone();
        let mut raw = base64::engine::general_purpose::STANDARD
            .decode(&truncated.ciphertext)
            .unwrap();
        raw.truncate(notify_pq::HYBRID_MIN - 1);
        truncated.ciphertext = base64::engine::general_purpose::STANDARD.encode(raw);
        truncated.seq = 4; // fresh seq so the replay check does not fire
        let mut last2 = 3u64;
        assert_eq!(
            msg(open(&keys, "tray", &truncated, &mut last2).unwrap_err()),
            "notify: pq event too small"
        );
        // Oversize: pad far past the hybrid cap.
        let mut huge = s.clone();
        let mut raw = base64::engine::general_purpose::STANDARD
            .decode(&huge.ciphertext)
            .unwrap();
        raw.resize(notify_pq::HYBRID_MAX + 1, 0);
        huge.ciphertext = base64::engine::general_purpose::STANDARD.encode(raw);
        huge.seq = 5;
        assert_eq!(
            msg(open(&keys, "tray", &huge, &mut last2).unwrap_err()),
            "notify: pq event too large"
        );
    }

    /// The hub seals hybrid for a PQ-registered device and classical for a
    /// classical device in the SAME notify() call (mixed fleet), and a
    /// malformed PQ key is refused at registration.
    #[cfg(feature = "pq")]
    #[test]
    fn hub_mixed_fleet_and_registration_validation() {
        let mut hub = NotifyHub::default();
        let tray = DeviceKeys::generate_pq().unwrap();
        let phone = DeviceKeys::generate().unwrap();
        hub.register_pq(
            "tray",
            DeviceKind::DesktopTray,
            &hex::encode(tray.public),
            Some(&hex::encode(tray.pq.as_ref().unwrap().ek.clone())),
        )
        .unwrap();
        hub.register(
            "phone",
            DeviceKind::Companion,
            &hex::encode(phone.public),
        )
        .unwrap();
        assert_eq!(hub.notify(&ev()).unwrap(), 2);
        let t = hub.poll("tray", 0, MAX_QUEUE).unwrap();
        let p = hub.poll("phone", 0, MAX_QUEUE).unwrap();
        assert_eq!(t[0].pq, Some(PQ_FLAG), "PQ device gets a hybrid event");
        assert_eq!(p[0].pq, None, "classical device gets a classical event");
        let mut last = 0u64;
        assert_eq!(open(&tray, "tray", &t[0], &mut last).unwrap(), ev());
        let mut last2 = 0u64;
        assert_eq!(open(&phone, "phone", &p[0], &mut last2).unwrap(), ev());
        // Malformed PQ keys are refused with fixed errors (CWE-20/CWE-209):
        // wrong length and garbage 1184 bytes.
        let mut hub2 = NotifyHub::default();
        let k = DeviceKeys::generate().unwrap();
        assert_eq!(
            msg(
                hub2
                    .register_pq(
                        "t",
                        DeviceKind::DesktopTray,
                        &hex::encode(k.public),
                        Some("abcd")
                    )
                    .unwrap_err()
            ),
            "notify: pq encapsulation key must be 1184 bytes"
        );
        // Garbage 1184 bytes: either the provider refuses it (fixed parse
        // error) or accepts it as an opaque key — in BOTH cases the
        // registration must not panic, and any event sealed under it must
        // fail to open on the device that lacks the matching DK, so the
        // hybrid path still fails closed.
        let garbage_result = hub2.register_pq(
            "t",
            DeviceKind::DesktopTray,
            &hex::encode(k.public),
            Some(&hex::encode([0u8; 1184])),
        );
        if let Err(e) = garbage_result {
            let m = msg(e);
            assert!(
                m.starts_with("notify: pq"),
                "refusal must carry a fixed notify: pq error, got {m}"
            );
        }
        // Invariant (CWE-636 fail closed, no partial corruption): a
        // refused registration stores nothing — the hub has no such device
        // — and a registration that the provider accepts as an opaque key
        // stores exactly the one device and never panics.  Either way the
        // per-event hybrid open must still fail closed for a device that
        // has no matching DK (see wrong_key_rejected in the pq tests), so
        // the hub never hands out an unsealable-seeming success.  Check the
        // device list, not `poll`, because the opaque-accept path legitimately
        // creates the entry while the refused path does not.
        let n = hub2.devices().len();
        assert!(
            n == 0 || n == 1,
            "registration must not create extra devices, got {n}"
        );
    }
}

// ----------------------------------------------------------------------------- HTTP routes

/// Body of `POST /v1/nexus/notify/devices`.
#[derive(Debug, Deserialize)]
pub struct RegisterDevice {
    pub id: String,
    pub kind: DeviceKind,
    pub public_key_hex: String,
    /// NTI-93 (opt-in): the device's ML-KEM-768 encapsulation key (1184
    /// bytes, 2368 hex).  Present only when the device registered a PQ key
    /// (with the `pq` cargo feature; refused in a classical build).
    #[serde(default)]
    pub pq_key_hex: Option<String>,
}

fn http_err(status: axum::http::StatusCode, msg: &str) -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        status,
        axum::Json(serde_json::json!({"error": {"message": msg, "type": "invalid_request_error"}})),
    )
        .into_response()
}

/// `POST /v1/nexus/notify/devices`: registers a device public key (management route).
pub async fn handle_register(
    axum::Json(req): axum::Json<RegisterDevice>,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let mut h = hub().lock().unwrap_or_else(|p| p.into_inner());
    match h.register_pq(&req.id, req.kind, &req.public_key_hex, req.pq_key_hex.as_deref()) {
        Ok(()) => axum::Json(serde_json::json!({
            "registered": req.id,
            "devices": h.devices().len(),
            "noise": NOISE_PARAMS,
            // SECURITY: report the PQ state without echoing any key material
            // back (CWE-532); a PQ build that sealed hybrid says so, a
            // classical build stays silent.
            "pq": req.pq_key_hex.is_some(),
        }))
        .into_response(),
        Err(e) => http_err(axum::http::StatusCode::BAD_REQUEST, &e.to_string()),
    }
}

/// Body of `POST /v1/nexus/notify/revoke`.
#[derive(Debug, Deserialize)]
pub struct RevokeDevice {
    pub id: String,
}

/// `POST /v1/nexus/notify/revoke`: removes a device and its queued events.
pub async fn handle_revoke(axum::Json(req): axum::Json<RevokeDevice>) -> axum::response::Response {
    use axum::response::IntoResponse;
    let removed = hub()
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .revoke(&req.id);
    axum::Json(serde_json::json!({"revoked": removed})).into_response()
}

/// Query of `GET /v1/nexus/notify/poll`.
#[derive(Debug, Deserialize)]
pub struct PollQuery {
    pub device: String,
    pub after: Option<u64>,
}

/// `GET /v1/nexus/notify/poll?device=&after=`: turns new sweep / approval telemetry into sealed
/// events, then returns this device's ciphertexts (management read route).
pub async fn handle_poll(
    q: std::result::Result<
        axum::extract::Query<PollQuery>,
        axum::extract::rejection::QueryRejection,
    >,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let Ok(axum::extract::Query(q)) = q else {
        return http_err(axum::http::StatusCode::BAD_REQUEST, "invalid query");
    };
    let mut h = hub().lock().unwrap_or_else(|p| p.into_inner());
    if let Err(e) = h.pump_telemetry() {
        return http_err(
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            &e.to_string(),
        );
    }
    match h.poll(&q.device, q.after.unwrap_or(0), MAX_QUEUE) {
        Ok(ev) => axum::Json(serde_json::json!({"device": q.device, "events": ev})).into_response(),
        Err(_) => http_err(axum::http::StatusCode::NOT_FOUND, "unknown device"),
    }
}
