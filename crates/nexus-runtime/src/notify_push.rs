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

/// What a device is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceKind {
    DesktopTray,
    Companion,
}

/// A device key pair (generated ON the device; the private half never leaves it).
#[derive(Clone)]
pub struct DeviceKeys {
    pub private: [u8; 32],
    pub public: [u8; 32],
}

impl std::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DeviceKeys(public={}, private=<redacted>)",
            hex::encode(self.public)
        )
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
        Ok(Self { private, public })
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
    /// Base64 Noise N message (ephemeral key || ciphertext || tag).
    pub ciphertext: String,
}

fn prologue(device: &str, seq: u64) -> Vec<u8> {
    format!("nexus-notify-v1|{device}|{seq}").into_bytes()
}

fn clean(s: &str, cap: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(cap).collect()
}

/// Seals `ev` for one device public key.
pub fn seal_for(
    device: &str,
    device_public: &[u8; 32],
    seq: u64,
    ev: &StatusEvent,
) -> Result<SealedEvent> {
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
    Ok(SealedEvent {
        seq,
        device: device.to_string(),
        ciphertext: base64::engine::general_purpose::STANDARD.encode(buf),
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
    let n = hs.read_message(&msg, &mut out).map_err(|_| {
        bad("event does not open with this device key (wrong device, changed bytes or replay)")
    })?;
    let ev: StatusEvent = serde_json::from_slice(&out[..n]).map_err(|_| bad("bad event body"))?;
    *last_seq = sealed.seq;
    Ok(ev)
}

struct Device {
    kind: DeviceKind,
    public: [u8; 32],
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
    /// Registers (or re-keys) a device.
    pub fn register(&mut self, id: &str, kind: DeviceKind, public_hex: &str) -> Result<()> {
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

// ----------------------------------------------------------------------------- HTTP routes

/// Body of `POST /v1/nexus/notify/devices`.
#[derive(Debug, Deserialize)]
pub struct RegisterDevice {
    pub id: String,
    pub kind: DeviceKind,
    pub public_key_hex: String,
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
    match h.register(&req.id, req.kind, &req.public_key_hex) {
        Ok(()) => axum::Json(serde_json::json!({"registered": req.id, "devices": h.devices().len(), "noise": NOISE_PARAMS})).into_response(),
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
