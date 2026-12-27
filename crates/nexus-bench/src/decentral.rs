// =============================================================================
// File: crates/nexus-bench/src/decentral.rs
// Purpose: decentralized benchmark queue records and rules (plan section 8.7, rows NBS-32 and NBS-33; owner rule
//          2026-12-22: benchmarking is decentralized like the community sharing hub). No server decides anything:
//          - `nexus-bench-job-v1`: a job signed by its submitter; job id = CIDv1 (raw) of the signed canonical bytes;
//          - `nexus-bench-witness-v1`: a peer's signed "I saw job X at time T" (order evidence);
//          - `nexus-bench-claim-v1`: a provider's signed lease on one shard (a heartbeat is a newer claim);
//          - `nexus-bench-part-v1`: the producer of a result says which shard of which job it is, and whether it
//            checks another result (NBS-36; parts.rs puts the parts of a job together);
//          - rules every peer computes the same way: queue order (k-th witness time, then CID), claim winner
//            (lowest rendezvous rank), signed verification draws, result agreement.
// Security controls: CWE-347 / NIST SI-7 (hybrid Ed25519 + optional ML-DSA-65 signatures over canonical bytes, one
//          text per record), CWE-345 (order time needs k witnesses other than the submitter, so a backdated job
//          needs k colluding keys; the claim winner is a pure SHA-256 rule among the keys a peer admits; which
//          results get re-run is drawn by each verifier's own signature, which the producer can't predict),
//          CWE-20 / CWE-400 (size cap,
//          every field shape-checked and bounded), CWE-190 (time arithmetic in i64 with range checks).
// Inputs / trust boundaries: every record comes from untrusted peers or relays. Outputs: verified records and rule
//          results. No network code: transport is the bench swarm (NBS-34) or any relay (NBS-35).
// Dependencies: serde/serde_json, sha2, ring, nexus-pq-sign, nexus-share (canonical JSON, CID) - all already used by
//          this crate.
// =============================================================================

//! Decentralized queue records and the shared rules.

use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use nexus_pq_sign::hybrid::Policy;
use nexus_pq_sign::mldsa::PqSigningKey;
use nexus_share::canonical::canonical;
use nexus_share::cid::{Cid, CODEC_RAW};

use crate::record::{cid_ok, hex_ok, parse_canonical, sign_into, time_ok, verify_sig, SigFields};
use crate::registry::id_ok;

/// Job record format id and signature domain.
pub const JOB_FORMAT: &str = "nexus-bench-job-v1";
/// Witness record format id and signature domain.
pub const WITNESS_FORMAT: &str = "nexus-bench-witness-v1";
/// Claim record format id and signature domain.
pub const CLAIM_FORMAT: &str = "nexus-bench-claim-v1";
/// Part record format id and signature domain.
pub const PART_FORMAT: &str = "nexus-bench-part-v1";
/// Domain of a verification draw; no other NEXUS signature starts with it.
const DRAW_DOMAIN: &[u8] = b"NEXUS-BENCH-DRAW-V1\n";
/// Most shards one job may have (same bound as the gateway queue).
pub const MAX_SHARDS: u32 = 256;
/// Longest claim (a heartbeat renews it).
pub const MAX_CLAIM_SECS: i64 = 3600;
/// Largest model / scratch need in MiB (64 TiB).
pub const MAX_MB: u64 = 64 * 1024 * 1024;
/// Allowed clock skew when judging "live" and "not from the future".
pub const SKEW_SECS: i64 = 300;

// Same modality names as the gateway queue (bench_queue.go benchModalites).
const MODALITIES: &[&str] = &[
    "text",
    "vision",
    "image",
    "video",
    "audio",
    "retrieval",
    "omni",
];
const TIERS: &[&str] = &["quick", "standard", "full"];
const ROLES: &[&str] = &["primary", "verify", "tiebreak"];

/// What a shard needs from a provider (checked against its own resources before claiming).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Needs {
    pub disk_mb: u64,
    pub ram_mb: u64,
    pub vram_mb: u64,
    pub modality: String,
}

/// `nexus-bench-job-v1`: one benchmark job, signed by whoever asks for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JobRecord {
    pub format: String,
    /// The exact artefact to score.
    pub model_cid: String,
    /// The signed benchmark pack (NBS-2) the shards run.
    pub pack_cid: String,
    pub benchmark: String,
    pub tier: String,
    pub shards: u32,
    pub needs: Needs,
    /// Share of primary shards re-run by a second provider, in permille (0..=1000).
    pub verify_permille: u32,
    /// The submitter's own clock; ordering uses witnesses, never this alone.
    pub posted_at: String,
    /// For automatic jobs: the CSH catalog listing CID whose publish started the job.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listing_cid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<SigFields>,
}

/// `nexus-bench-witness-v1`: a peer saw a job at a time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WitnessRecord {
    pub format: String,
    pub job_cid: String,
    pub seen_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<SigFields>,
}

/// `nexus-bench-claim-v1`: a provider's lease on one shard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimRecord {
    pub format: String,
    pub job_cid: String,
    pub shard: u32,
    /// `primary`, or `verify` / `tiebreak` re-runs of the same shard.
    pub role: String,
    /// The provider's node key (64 hex Ed25519) that will sign the result record.
    pub node_key: String,
    pub claimed_at: String,
    pub expires_at: String,
    /// Re-run roles only: CID of the primary result being checked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_cid: Option<String>,
    /// `verify` only: the node key's signature that won the draw for `result_cid` (see [`draw`]), 128 hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<SigFields>,
}

/// `nexus-bench-part-v1`: the producer of a result says which shard of which job the result is. A result record
/// itself names no job, so without this statement peers can neither add up the shards of a job nor compare a re-run
/// with the shard it checks. It is kept as long as a result (a claim is gone an hour after it lapses).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartRecord {
    pub format: String,
    pub job_cid: String,
    pub shard: u32,
    /// `primary`, or `verify` / `tiebreak` for a re-run of the same shard.
    pub role: String,
    /// CID of the signed result record. The signer of the part must be its producer (checked where both are known).
    pub result_cid: String,
    pub created_at: String,
    /// Re-run roles only: CID of the result that was run again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checks: Option<String>,
    /// `verify` only: the signer's winning draw for `checks` (see [`draw`]), 128 hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<SigFields>,
}

/// A verified record with its signer and, for jobs, its id.
#[derive(Debug, Clone)]
pub struct Verified<T> {
    pub record: T,
    /// Ed25519 public key (hex) of the signer.
    pub key: String,
    /// CID of the signed canonical bytes (the job id for job records).
    pub cid: String,
}

/// Seconds since 1970 of a `YYYY-MM-DDTHH:MM:SSZ` time, or `None` when the text or the date is invalid.
pub fn unix_secs(t: &str) -> Option<i64> {
    if !time_ok(t) {
        return None;
    }
    let n = |a: usize, b: usize| t[a..b].parse::<i64>().ok();
    let (y, mo, d) = (n(0, 4)?, n(5, 7)?, n(8, 10)?);
    let (h, mi, s) = (n(11, 13)?, n(14, 16)?, n(17, 19)?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = [
        31,
        if leap { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    // SECURITY: a real calendar date and time, so two texts never name the same second (CWE-20).
    if !(1970..=9999).contains(&y)
        || !(1..=12).contains(&mo)
        || d < 1
        || d > dim[(mo - 1) as usize]
        || h > 23
        || mi > 59
        || s > 59
    {
        return None;
    }
    // Days from civil (Howard Hinnant's algorithm), proleptic Gregorian.
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let mp = (mo + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + s)
}

/// The `YYYY-MM-DDTHH:MM:SSZ` text of `secs` since 1970 (the inverse of [`unix_secs`]); `None` outside 1970..9999.
pub fn utc_text(secs: i64) -> Option<String> {
    let (days, s) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    if !(0..=2_932_896).contains(&days) {
        return None;
    }
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    Some(format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    ))
}

fn cid_of(bytes: &[u8]) -> String {
    Cid::of(CODEC_RAW, bytes).to_string()
}

fn finish<T: Serialize>(r: &T) -> Result<Vec<u8>, String> {
    canonical(&serde_json::to_value(r).map_err(|_| "encode_failed")?).map_err(String::from)
}

impl JobRecord {
    /// Checks every field.
    ///
    /// # Errors
    /// A short code naming the first bad field.
    pub fn check(&self) -> Result<(), String> {
        let e = |c: &str| Err(c.to_string());
        if self.format != JOB_FORMAT {
            return e("bad_format");
        }
        if !cid_ok(&self.model_cid) {
            return e("bad_model_cid");
        }
        if !cid_ok(&self.pack_cid) {
            return e("bad_pack_cid");
        }
        if !id_ok(&self.benchmark, 64) {
            return e("bad_benchmark");
        }
        if !TIERS.contains(&self.tier.as_str()) {
            return e("bad_tier");
        }
        if self.shards == 0 || self.shards > MAX_SHARDS {
            return e("bad_shards");
        }
        let n = &self.needs;
        if n.disk_mb > MAX_MB
            || n.ram_mb > MAX_MB
            || n.vram_mb > MAX_MB
            || !MODALITIES.contains(&n.modality.as_str())
        {
            return e("bad_needs");
        }
        if self.verify_permille > 1000 {
            return e("bad_verify_permille");
        }
        if unix_secs(&self.posted_at).is_none() {
            return e("bad_posted_at");
        }
        if let Some(l) = &self.listing_cid {
            if !cid_ok(l) {
                return e("bad_listing_cid");
            }
        }
        Ok(())
    }

    /// Signs in place; returns the canonical bytes (their CID is the job id).
    ///
    /// # Errors
    /// Check failures, `bad_domain`, `pq-sign-failed`.
    pub fn sign(
        &mut self,
        ed: &Ed25519KeyPair,
        pq: Option<&PqSigningKey>,
    ) -> Result<Vec<u8>, String> {
        self.sig = None;
        self.check()?;
        self.sig = Some(sign_into(JOB_FORMAT, self, ed, pq)?);
        finish(self)
    }
}

/// Parses and verifies a job record.
///
/// # Errors
/// `too_big`, `bad_json`, `not_canonical`, `unsigned`, check codes, signature refusal codes.
pub fn verify_job(bytes: &[u8], policy: Policy) -> Result<Verified<JobRecord>, String> {
    let r: JobRecord = parse_canonical(bytes)?;
    r.check()?;
    let sig = r.sig.clone().ok_or("unsigned")?;
    let key = verify_sig(JOB_FORMAT, &r, &sig, policy)?;
    Ok(Verified {
        record: r,
        key,
        cid: cid_of(bytes),
    })
}

impl WitnessRecord {
    /// Checks every field.
    ///
    /// # Errors
    /// `bad_format`, `bad_job_cid`, `bad_seen_at`.
    pub fn check(&self) -> Result<(), String> {
        if self.format != WITNESS_FORMAT {
            return Err("bad_format".into());
        }
        if !cid_ok(&self.job_cid) {
            return Err("bad_job_cid".into());
        }
        if unix_secs(&self.seen_at).is_none() {
            return Err("bad_seen_at".into());
        }
        Ok(())
    }

    /// Signs in place and returns the canonical bytes.
    ///
    /// # Errors
    /// Check failures and signing errors.
    pub fn sign(
        &mut self,
        ed: &Ed25519KeyPair,
        pq: Option<&PqSigningKey>,
    ) -> Result<Vec<u8>, String> {
        self.sig = None;
        self.check()?;
        self.sig = Some(sign_into(WITNESS_FORMAT, self, ed, pq)?);
        finish(self)
    }
}

/// Parses and verifies a witness record.
///
/// # Errors
/// As [`verify_job`].
pub fn verify_witness(bytes: &[u8], policy: Policy) -> Result<Verified<WitnessRecord>, String> {
    let r: WitnessRecord = parse_canonical(bytes)?;
    r.check()?;
    let sig = r.sig.clone().ok_or("unsigned")?;
    let key = verify_sig(WITNESS_FORMAT, &r, &sig, policy)?;
    Ok(Verified {
        record: r,
        key,
        cid: cid_of(bytes),
    })
}

impl ClaimRecord {
    /// Checks every field.
    ///
    /// # Errors
    /// A short code naming the first bad field.
    pub fn check(&self) -> Result<(), String> {
        let e = |c: &str| Err(c.to_string());
        if self.format != CLAIM_FORMAT {
            return e("bad_format");
        }
        if !cid_ok(&self.job_cid) {
            return e("bad_job_cid");
        }
        if self.shard >= MAX_SHARDS {
            return e("bad_shard");
        }
        if !ROLES.contains(&self.role.as_str()) {
            return e("bad_role");
        }
        if !hex_ok(&self.node_key, 64) {
            return e("bad_node_key");
        }
        let (Some(c), Some(x)) = (unix_secs(&self.claimed_at), unix_secs(&self.expires_at)) else {
            return e("bad_time");
        };
        // SECURITY: a re-run names the result it checks; only `verify` carries a draw (CWE-20).
        if self.result_cid.is_some() != (self.role != "primary")
            || self.result_cid.as_deref().is_some_and(|c| !cid_ok(c))
        {
            return e("bad_result_cid");
        }
        if self.ticket.is_some() != (self.role == "verify")
            || self.ticket.as_deref().is_some_and(|t| !hex_ok(t, 128))
        {
            return e("bad_ticket");
        }
        // SECURITY: a claim is short-lived; a heartbeat is a newer claim (CWE-400: no lease held forever).
        if x <= c || x - c > MAX_CLAIM_SECS {
            return e("bad_expiry");
        }
        Ok(())
    }

    /// Signs in place and returns the canonical bytes.
    ///
    /// # Errors
    /// Check failures and signing errors.
    pub fn sign(
        &mut self,
        ed: &Ed25519KeyPair,
        pq: Option<&PqSigningKey>,
    ) -> Result<Vec<u8>, String> {
        self.sig = None;
        self.check()?;
        self.sig = Some(sign_into(CLAIM_FORMAT, self, ed, pq)?);
        finish(self)
    }
}

/// Parses and verifies a claim record.
///
/// # Errors
/// As [`verify_job`].
pub fn verify_claim(bytes: &[u8], policy: Policy) -> Result<Verified<ClaimRecord>, String> {
    let r: ClaimRecord = parse_canonical(bytes)?;
    r.check()?;
    let sig = r.sig.clone().ok_or("unsigned")?;
    let key = verify_sig(CLAIM_FORMAT, &r, &sig, policy)?;
    Ok(Verified {
        record: r,
        key,
        cid: cid_of(bytes),
    })
}

impl PartRecord {
    /// Checks every field.
    ///
    /// # Errors
    /// A short code naming the first bad field.
    pub fn check(&self) -> Result<(), String> {
        let e = |c: &str| Err(c.to_string());
        if self.format != PART_FORMAT {
            return e("bad_format");
        }
        if !cid_ok(&self.job_cid) {
            return e("bad_job_cid");
        }
        if self.shard >= MAX_SHARDS {
            return e("bad_shard");
        }
        if !ROLES.contains(&self.role.as_str()) {
            return e("bad_role");
        }
        if !cid_ok(&self.result_cid) {
            return e("bad_result_cid");
        }
        if unix_secs(&self.created_at).is_none() {
            return e("bad_created_at");
        }
        // SECURITY: a re-run names the result it checks, never itself; only `verify` carries a draw (CWE-20).
        if self.checks.is_some() != (self.role != "primary")
            || self
                .checks
                .as_deref()
                .is_some_and(|c| !cid_ok(c) || c == self.result_cid)
        {
            return e("bad_checks");
        }
        if self.ticket.is_some() != (self.role == "verify")
            || self.ticket.as_deref().is_some_and(|t| !hex_ok(t, 128))
        {
            return e("bad_ticket");
        }
        Ok(())
    }

    /// Signs in place and returns the canonical bytes.
    ///
    /// # Errors
    /// Check failures and signing errors.
    pub fn sign(
        &mut self,
        ed: &Ed25519KeyPair,
        pq: Option<&PqSigningKey>,
    ) -> Result<Vec<u8>, String> {
        self.sig = None;
        self.check()?;
        self.sig = Some(sign_into(PART_FORMAT, self, ed, pq)?);
        finish(self)
    }
}

/// Parses and verifies a part record.
///
/// # Errors
/// As [`verify_job`].
///
/// # Security
/// The signature proves who made the statement, not that it is true or that the signer made the result: use the
/// record only through [`crate::parts`], which compares its signer with the result's producer (CWE-345).
pub fn verify_part(bytes: &[u8], policy: Policy) -> Result<Verified<PartRecord>, String> {
    let r: PartRecord = parse_canonical(bytes)?;
    r.check()?;
    let sig = r.sig.clone().ok_or("unsigned")?;
    let key = verify_sig(PART_FORMAT, &r, &sig, policy)?;
    Ok(Verified {
        record: r,
        key,
        cid: cid_of(bytes),
    })
}

// ---- rules every peer computes the same way (NBS-33) ----

/// The time a job takes its place in the queue: the k-th earliest `seen_at` among witnesses of that job from
/// distinct keys other than the submitter, never earlier than the job's own `posted_at`. `None` until k witnesses exist.
///
/// Security: one key (the submitter included) can't move a job ahead; backdating needs k colluding witnesses
/// (CWE-345), so callers should count only witness keys they already know. Times before `posted_at` are clamped up.
pub fn order_time(
    job: &Verified<JobRecord>,
    witnesses: &[Verified<WitnessRecord>],
    k: usize,
) -> Option<i64> {
    let posted = unix_secs(&job.record.posted_at)?;
    let mut by_key: std::collections::BTreeMap<&str, i64> = std::collections::BTreeMap::new();
    for w in witnesses {
        if w.record.job_cid != job.cid || w.key == job.key {
            continue;
        }
        let Some(t) = unix_secs(&w.record.seen_at) else {
            continue;
        };
        let e = by_key.entry(w.key.as_str()).or_insert(t);
        *e = (*e).min(t); // a key's earliest sighting counts once
    }
    if k == 0 || by_key.len() < k {
        return None;
    }
    let mut times: Vec<i64> = by_key.into_values().collect();
    times.sort_unstable();
    Some(times[k - 1].max(posted))
}

/// The queue as every peer sees it: jobs with at least k witnesses, by order time, then by job CID.
pub fn queue_order(
    jobs: &[Verified<JobRecord>],
    witnesses: &[Verified<WitnessRecord>],
    k: usize,
) -> Vec<(String, i64)> {
    let mut out: Vec<(String, i64)> = jobs
        .iter()
        .filter_map(|j| order_time(j, witnesses, k).map(|t| (j.cid.clone(), t)))
        .collect();
    out.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    out.dedup_by(|a, b| a.0 == b.0);
    out
}

/// Rendezvous rank of a provider key for one shard: lower wins. 64 hex.
pub fn claim_rank(job_cid: &str, shard: u32, role: &str, node_key: &str) -> String {
    let mut h = Sha256::new();
    h.update(b"NEXUS-BENCH-RANK-V1\n");
    h.update(job_cid.as_bytes());
    h.update(b"\n");
    h.update(shard.to_string().as_bytes());
    h.update(b"\n");
    h.update(role.as_bytes());
    h.update(b"\n");
    h.update(node_key.as_bytes());
    hex::encode(h.finalize())
}

/// Which claims compete for a shard.
#[derive(Debug, Clone, Copy)]
pub struct ClaimQuery<'q> {
    pub job_cid: &'q str,
    pub shard: u32,
    pub role: &'q str,
    /// Seconds since 1970.
    pub now: i64,
    /// Node keys that may not take this role: nodes that already ran the shard, and the job's submitter.
    pub exclude: &'q [String],
    /// Node keys this peer admits (known and in good standing BEFORE the job appeared); `None` admits every key.
    pub admitted: Option<&'q [String]>,
    /// The job's `verify_permille`, checked against the draw of `verify` claims.
    pub verify_permille: u32,
    /// Re-run roles: the primary result being checked; claims for another result don't count.
    pub result_cid: Option<&'q str>,
}

/// The winning claim: the lowest rank among live claims signed by their own node key that pass the query. A provider
/// runs a shard only while it is the winner.
///
/// Security: the winner is a pure function of public records, so peers holding the same records and admission list
/// agree without a lock (CWE-362). A rank alone does NOT stop a Sybil: fresh keys can be generated until one ranks
/// low, so callers should pass `admitted` (CWE-345). A submitter can still vary its own job until a known key ranks
/// low; the verification draw below is the control for that.
pub fn claim_winner<'a>(
    claims: &'a [Verified<ClaimRecord>],
    q: &ClaimQuery<'_>,
) -> Option<&'a Verified<ClaimRecord>> {
    claims
        .iter()
        .filter(|c| {
            let r = &c.record;
            let live = match (unix_secs(&r.claimed_at), unix_secs(&r.expires_at)) {
                (Some(a), Some(x)) => a <= q.now.saturating_add(SKEW_SECS) && q.now < x,
                _ => false,
            };
            // SECURITY: a verify claim must hold a winning draw for exactly this result (CWE-347).
            let drawn = r.role != "verify"
                || matches!((&r.result_cid, &r.ticket), (Some(cid), Some(t))
                    if draw_wins(&r.node_key, cid, t, q.verify_permille));
            // SECURITY: the claim must be signed by the node that will sign the result (no claiming for others).
            r.job_cid == q.job_cid
                && r.shard == q.shard
                && r.role == q.role
                && r.result_cid.as_deref() == q.result_cid
                && c.key == r.node_key
                && live
                && drawn
                && !q.exclude.contains(&r.node_key)
                && q.admitted.is_none_or(|a| a.contains(&r.node_key))
        })
        .min_by_key(|c| claim_rank(q.job_cid, q.shard, q.role, &c.record.node_key))
}

fn draw_message(result_cid: &str) -> Vec<u8> {
    [DRAW_DOMAIN, result_cid.as_bytes()].concat()
}

/// A verifier's draw for one published result: its Ed25519 signature over the result CID (hex).
///
/// Security: an Ed25519 signature can't be computed without the private key, so the producer of a result can't know
/// whether an honest peer will draw a check, and re-signing its result until it "escapes" gains nothing (CWE-330,
/// CWE-345). A rule computed from the result CID alone would let it do exactly that.
pub fn draw(ed: &Ed25519KeyPair, result_cid: &str) -> String {
    hex::encode(ed.sign(&draw_message(result_cid)).as_ref())
}

/// Whether `ticket` is `node_key`'s valid draw for `result_cid` and wins at `permille`: the first two bytes of
/// SHA-256(signature) scaled to permille. Any peer can check it. The chance is per verifier, so more admitted
/// verifiers mean more checking.
pub fn draw_wins(node_key: &str, result_cid: &str, ticket: &str, permille: u32) -> bool {
    let (Ok(k), Ok(sig)) = (hex::decode(node_key), hex::decode(ticket)) else {
        return false;
    };
    if UnparsedPublicKey::new(&ED25519, &k)
        .verify(&draw_message(result_cid), &sig)
        .is_err()
    {
        return false; // SECURITY: fail closed (CWE-347)
    }
    let d = Sha256::digest(&sig);
    let x = (u32::from(d[0]) << 8) | u32::from(d[1]);
    x * 1000 < permille.min(1000) * 65536
}

/// Item-level agreement of two result records' item scores (same rule as the gateway, NBS-18): same length, not
/// empty, and at least `tol_permille` of the items equal.
pub fn agree(a: &[i64], b: &[i64], tol_permille: u32) -> bool {
    if a.is_empty() || a.len() != b.len() {
        return false;
    }
    let eq = a.iter().zip(b).filter(|(x, y)| x == y).count() as u64;
    eq * 1000 >= u64::from(tol_permille.min(1000)) * a.len() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::KeyPair;

    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    const CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

    fn job() -> JobRecord {
        JobRecord {
            format: JOB_FORMAT.into(),
            model_cid: CID.into(),
            pack_cid: CID.into(),
            benchmark: "gsm8k".into(),
            tier: "quick".into(),
            shards: 2,
            needs: Needs {
                disk_mb: 2000,
                ram_mb: 4000,
                vram_mb: 0,
                modality: "text".into(),
            },
            verify_permille: 200,
            posted_at: "2026-12-22T08:00:00Z".into(),
            listing_cid: None,
            sig: None,
        }
    }

    fn signed_job(seed: u8) -> Verified<JobRecord> {
        let bytes = job().sign(&key(seed), None).unwrap();
        verify_job(&bytes, Policy::default()).unwrap()
    }

    fn witness(job: &str, seed: u8, at: &str) -> Verified<WitnessRecord> {
        let mut w = WitnessRecord {
            format: WITNESS_FORMAT.into(),
            job_cid: job.into(),
            seen_at: at.into(),
            sig: None,
        };
        verify_witness(&w.sign(&key(seed), None).unwrap(), Policy::default()).unwrap()
    }

    fn claim(job: &str, seed: u8, role: &str, at: &str, until: &str) -> Verified<ClaimRecord> {
        let k = key(seed);
        let mut c = ClaimRecord {
            format: CLAIM_FORMAT.into(),
            job_cid: job.into(),
            shard: 0,
            role: role.into(),
            node_key: hex::encode(k.public_key().as_ref()),
            claimed_at: at.into(),
            expires_at: until.into(),
            result_cid: (role != "primary").then(|| CID.into()),
            ticket: (role == "verify").then(|| draw(&k, CID)),
            sig: None,
        };
        verify_claim(&c.sign(&k, None).unwrap(), Policy::default()).unwrap()
    }

    fn query<'q>(job: &'q str, role: &'q str, exclude: &'q [String]) -> ClaimQuery<'q> {
        ClaimQuery {
            job_cid: job,
            shard: 0,
            role,
            now: unix_secs("2026-12-22T08:10:00Z").unwrap(),
            exclude,
            admitted: None,
            verify_permille: 1000,
            result_cid: (role != "primary").then_some(CID),
        }
    }

    #[test]
    fn unix_secs_matches_known_times() {
        assert_eq!(unix_secs("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(unix_secs("2000-03-01T00:00:00Z"), Some(951_868_800));
        assert_eq!(unix_secs("2026-12-22T08:00:00Z"), Some(1_797_926_400));
        assert_eq!(unix_secs("2025-02-29T00:00:00Z"), None);
        assert!(unix_secs("2024-02-29T00:00:00Z").is_some());
        assert_eq!(unix_secs("2026-13-01T00:00:00Z"), None);
    }

    #[test]
    fn job_round_trip_cid_and_tamper() {
        let v = signed_job(1);
        assert!(v.cid.starts_with("bafkrei"));
        let bytes = job().sign(&key(1), None).unwrap();
        assert_eq!(
            verify_job(&bytes, Policy::default()).unwrap().cid,
            v.cid,
            "same job, same id"
        );
        let t = String::from_utf8(bytes)
            .unwrap()
            .replace("gsm8k", "gsm9k")
            .into_bytes();
        assert!(verify_job(&t, Policy::default()).is_err());
        let mut bad = job();
        bad.shards = 0;
        assert_eq!(bad.sign(&key(1), None).unwrap_err(), "bad_shards");
        let mut bad = job();
        bad.posted_at = "2026-02-30T00:00:00Z".into();
        assert_eq!(bad.sign(&key(1), None).unwrap_err(), "bad_posted_at");
    }

    #[test]
    fn order_needs_k_witnesses_and_ignores_the_submitter() {
        let j = signed_job(1);
        let ws = vec![
            witness(&j.cid, 1, "2026-12-22T07:00:00Z"), // the submitter itself: ignored
            witness(&j.cid, 2, "2026-12-22T08:00:05Z"),
            witness(&j.cid, 2, "2026-12-22T08:00:01Z"), // same key: earliest counts once
            witness(&j.cid, 3, "2026-12-22T08:00:09Z"),
        ];
        assert_eq!(
            order_time(&j, &ws, 3),
            None,
            "only two independent witnesses"
        );
        let t = order_time(&j, &ws, 2).unwrap();
        assert_eq!(t, unix_secs("2026-12-22T08:00:09Z").unwrap());
        // A witness claiming a time before the post is clamped up to posted_at.
        let early = vec![
            witness(&j.cid, 2, "2026-12-22T06:00:00Z"),
            witness(&j.cid, 3, "2026-12-22T06:00:00Z"),
        ];
        assert_eq!(
            order_time(&j, &early, 2).unwrap(),
            unix_secs("2026-12-22T08:00:00Z").unwrap()
        );
        let q = queue_order(&[j.clone(), j.clone()], &ws, 2);
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn utc_text_is_the_inverse_of_unix_secs() {
        for day in (0..2_932_897).step_by(97) {
            let t = day * 86_400 + 86_399;
            assert_eq!(unix_secs(&utc_text(t).unwrap()), Some(t));
        }
        assert_eq!(utc_text(0).unwrap(), "1970-01-01T00:00:00Z");
        assert!(utc_text(-1).is_none() && utc_text(i64::MAX).is_none());
        assert_eq!(
            utc_text(2_932_896 * 86_400).unwrap(),
            "9999-12-31T00:00:00Z"
        );
    }

    #[test]
    fn claim_winner_is_lowest_rank_live_admitted_and_self_signed() {
        let j = signed_job(1).cid;
        let (at, until) = ("2026-12-22T08:05:00Z", "2026-12-22T08:20:00Z");
        let cs = vec![
            claim(&j, 4, "primary", at, until),
            claim(&j, 5, "primary", at, until),
            claim(
                &j,
                6,
                "primary",
                "2026-12-22T07:00:00Z",
                "2026-12-22T07:30:00Z",
            ), // expired
        ];
        let (k4, k5) = (cs[0].record.node_key.clone(), cs[1].record.node_key.clone());
        let best = if claim_rank(&j, 0, "primary", &k4) < claim_rank(&j, 0, "primary", &k5) {
            &k4
        } else {
            &k5
        };
        let q = query(&j, "primary", &[]);
        assert_eq!(&claim_winner(&cs, &q).unwrap().record.node_key, best);
        // Only admitted keys compete, whatever their rank.
        let only5 = [k5.clone()];
        let w = claim_winner(
            &cs,
            &ClaimQuery {
                admitted: Some(&only5),
                ..q
            },
        )
        .unwrap();
        assert_eq!(w.record.node_key, k5);
        assert!(claim_winner(
            &cs,
            &ClaimQuery {
                admitted: Some(&[]),
                ..q
            }
        )
        .is_none());
        // The primary's node can't check itself.
        let v = vec![
            claim(&j, 4, "verify", at, until),
            claim(&j, 5, "verify", at, until),
        ];
        let ex = [best.clone()];
        let vq = query(&j, "verify", &ex);
        assert_ne!(&claim_winner(&v, &vq).unwrap().record.node_key, best);
        // A verify claim without a winning draw, or for another result, never wins.
        assert!(claim_winner(
            &v,
            &ClaimQuery {
                verify_permille: 0,
                ..vq
            }
        )
        .is_none());
        assert!(claim_winner(
            &v,
            &ClaimQuery {
                result_cid: Some("bafyother"),
                ..vq
            }
        )
        .is_none());
        // A claim signed by another key than its node_key never wins.
        let mut forged = claim(&j, 7, "primary", at, until);
        forged.key = hex::encode(key(8).public_key().as_ref());
        assert!(claim_winner(&[forged], &q).is_none());
    }

    #[test]
    fn claims_are_shape_checked() {
        let j = signed_job(1).cid;
        let base = claim(
            &j,
            4,
            "verify",
            "2026-12-22T08:05:00Z",
            "2026-12-22T08:20:00Z",
        )
        .record;
        let refused = |f: &dyn Fn(&mut ClaimRecord)| {
            let mut c = base.clone();
            f(&mut c);
            c.sign(&key(4), None).unwrap_err()
        };
        assert_eq!(
            refused(&|c| c.expires_at = "2026-12-22T09:05:01Z".into()),
            "bad_expiry"
        );
        assert_eq!(refused(&|c| c.ticket = None), "bad_ticket");
        assert_eq!(refused(&|c| c.result_cid = None), "bad_result_cid");
        assert_eq!(refused(&|c| c.role = "primary".into()), "bad_result_cid");
        assert_eq!(refused(&|c| c.shard = MAX_SHARDS), "bad_shard");
    }

    #[test]
    fn parts_are_shape_checked_and_signed() {
        const OTHER: &str = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";
        let k = key(4);
        let base = PartRecord {
            format: PART_FORMAT.into(),
            job_cid: CID.into(),
            shard: 3,
            role: "primary".into(),
            result_cid: OTHER.into(),
            created_at: "2026-12-26T10:00:00Z".into(),
            checks: None,
            ticket: None,
            sig: None,
        };
        let bytes = base.clone().sign(&k, None).unwrap();
        let v = verify_part(&bytes, Policy::default()).unwrap();
        assert_eq!(v.key, hex::encode(k.public_key().as_ref()));
        assert_eq!((v.record.shard, v.record.result_cid.as_str()), (3, OTHER));
        // Another shard under the same signature is refused.
        let t = String::from_utf8(bytes)
            .unwrap()
            .replace("\"shard\":3", "\"shard\":2");
        assert_eq!(
            verify_part(t.as_bytes(), Policy::default()).unwrap_err(),
            "bad_signature"
        );
        let ticket = draw(&k, CID);
        let refused = |f: &dyn Fn(&mut PartRecord)| {
            let mut r = base.clone();
            f(&mut r);
            r.sign(&k, None).err().unwrap_or_default()
        };
        assert_eq!(refused(&|r| r.format = CLAIM_FORMAT.into()), "bad_format");
        assert_eq!(refused(&|r| r.job_cid = "x".into()), "bad_job_cid");
        assert_eq!(refused(&|r| r.shard = MAX_SHARDS), "bad_shard");
        assert_eq!(refused(&|r| r.role = "boss".into()), "bad_role");
        assert_eq!(refused(&|r| r.result_cid = "x".into()), "bad_result_cid");
        assert_eq!(
            refused(&|r| r.created_at = "2026-02-30T00:00:00Z".into()),
            "bad_created_at"
        );
        // A primary run checks nothing; a re-run checks another result than itself; only `verify` has a draw.
        assert_eq!(refused(&|r| r.checks = Some(CID.into())), "bad_checks");
        assert_eq!(refused(&|r| r.role = "tiebreak".into()), "bad_checks");
        let rerun = |role: &str, checks: &str, t: Option<String>| {
            refused(&|r| {
                r.role = role.into();
                r.checks = Some(checks.into());
                r.ticket = t.clone();
            })
        };
        assert_eq!(rerun("tiebreak", OTHER, None), "bad_checks");
        assert_eq!(rerun("tiebreak", CID, None), "");
        assert_eq!(rerun("tiebreak", CID, Some(ticket.clone())), "bad_ticket");
        assert_eq!(rerun("verify", CID, None), "bad_ticket");
        assert_eq!(rerun("verify", CID, Some(ticket[1..].into())), "bad_ticket");
        assert_eq!(rerun("verify", CID, Some(ticket.clone())), "");
    }

    #[test]
    fn draws_are_unforgeable_checkable_and_near_the_rate() {
        let k = key(4);
        let pk = hex::encode(k.public_key().as_ref());
        let t = draw(&k, CID);
        assert!(draw_wins(&pk, CID, &t, 1000));
        assert!(!draw_wins(&pk, CID, &t, 0));
        // Another key's draw, another result's draw and garbage are refused even at 1000 permille.
        assert!(!draw_wins(&pk, CID, &draw(&key(5), CID), 1000));
        assert!(!draw_wins(&pk, "other", &t, 1000));
        assert!(!draw_wins(&pk, CID, "zz", 1000));
        let hits = (0..2000u32)
            .filter(|i| {
                let c = format!("x{i}");
                draw_wins(&pk, &c, &draw(&k, &c), 200)
            })
            .count();
        assert!((320..=480).contains(&hits), "about 20 %: {hits}");
    }

    #[test]
    fn agreement_rule() {
        assert!(agree(&[1, 0, 1, 1], &[1, 0, 1, 1], 950));
        assert!(!agree(&[1, 0, 1, 1], &[1, 1, 1, 1], 950));
        assert!(!agree(&[], &[], 0));
        assert!(!agree(&[1], &[1, 1], 0));
    }
}
