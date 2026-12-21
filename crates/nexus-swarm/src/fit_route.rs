//! File: crates/nexus-swarm/src/fit_route.rs
//!
//! Purpose: fit facts in swarm adverts and a routing score that uses them (roadmap `RTM-19`,
//! docs/roadmap/RUNTIME-METHODS-PLAN.md; idea from arena `P2P-AI/08-runtime-fit-routing-and-assembly-lines.md`).
//!
//! A node that has made fit cards (`nexus-fit --card machine|measured --sign`, `RTM-4`) can put a compact
//! [`FitSummary`] into its advert under the optional key `fit`:
//!
//! ```json
//! "fit": { "card": "<64 hex: SHA-256 of the node's signed machine card>", "bw_mb_s": 38900, "ram_gib": 16,
//!          "decode": [ { "swarm": "<64 hex>", "milli_tok_s": 35000 } ] }
//! ```
//!
//! The advert signature covers it, so the numbers are the node's own signed claim; `card` lets a gateway fetch and
//! verify the full card when it wants the evidence. [`rank`] orders the nodes that offer a swarm for a job:
//! heavy jobs (long answers) go to the node with the highest measured decode speed for that swarm, light jobs to
//! the node with the most free speed per unit of its memory bandwidth (so big nodes stay free for heavy work).
//! Nodes without fit facts are kept, after the measured ones: fit facts steer, they never exclude.
//!
//! Inputs: advert bodies (untrusted until the envelope signature is checked by `advert::verify`).
//! Outputs: a parsed [`FitSummary`] or a ranking.
//!
//! Security controls:
//! - CWE-20 / CWE-400: exact key set, 64-hex ids, numeric ranges (bandwidth <= 10 TB/s, RAM <= 1 PiB, decode
//!   <= 1,000,000 tok/s), at most [`crate::advert::MAX_MODELS`] decode rows, each for a swarm the advert lists,
//!   no duplicates.
//! - CWE-345: the summary is only read from a verified advert; a node can only lie about itself, and a lie
//!   costs it only its own traffic share (a node claiming high speed gets heavy jobs it then has to serve; the
//!   gateway's own latency measurements are the backstop, `SWM-SR` rules).
//! - Compatibility: older readers refuse adverts with unknown keys, so `fit` is only sent when the user turns it
//!   on (same rule as `work`, NT-10).
//!
//! Removal: delete this file, its `pub mod` line in lib.rs and the `fit` branches in advert.rs.
//! Dependencies: serde_json, hex (already used by the crate).

use serde_json::{json, Value};

use crate::advert::{Advert, AdvertError, MAX_MODELS};

/// Largest accepted bandwidth claim, MB/s (10 TB/s). SECURITY: range check (CWE-20).
pub const MAX_BW_MB_S: u64 = 10_000_000;
/// Largest accepted RAM claim, GiB (1 PiB).
pub const MAX_RAM_GIB: u64 = 1 << 20;
/// Largest accepted decode claim, milli tokens per second (1,000,000 tok/s).
pub const MAX_DECODE_MILLI: u64 = 1_000_000_000;

/// Fit facts a node puts in its advert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FitSummary {
    /// SHA-256 of the node's signed machine fit card (lets a gateway ask for and verify the card).
    pub card: [u8; 32],
    /// Measured peak memory read bandwidth, MB/s.
    pub bw_mb_s: u64,
    /// Total RAM, whole GiB.
    pub ram_gib: u64,
    /// Median measured decode speed per swarm, milli tokens per second.
    pub decode: Vec<([u8; 32], u64)>,
}

impl FitSummary {
    /// Measured decode speed (milli tok/s) for `swarm`, if the node reported one.
    pub fn decode_for(&self, swarm: &[u8; 32]) -> Option<u64> {
        self.decode
            .iter()
            .find(|(s, _)| s == swarm)
            .map(|(_, v)| *v)
    }

    /// The advert JSON value.
    pub fn to_json(&self) -> Value {
        json!({
            "card": hex::encode(self.card),
            "bw_mb_s": self.bw_mb_s,
            "ram_gib": self.ram_gib,
            "decode": self.decode.iter().map(|(s, v)| json!({"swarm": hex::encode(s), "milli_tok_s": v})).collect::<Vec<_>>(),
        })
    }

    /// Checks counts and ranges before building (so a node never sends what readers refuse).
    pub(crate) fn check(&self, advertised: &[[u8; 32]]) -> Result<(), AdvertError> {
        if self.decode.len() > MAX_MODELS {
            return Err(AdvertError::TooMany);
        }
        if self.bw_mb_s == 0
            || self.bw_mb_s > MAX_BW_MB_S
            || self.ram_gib == 0
            || self.ram_gib > MAX_RAM_GIB
        {
            return Err(AdvertError::BadShape);
        }
        let mut seen = std::collections::HashSet::new();
        for (s, v) in &self.decode {
            // SECURITY: rows only for swarms this advert lists, once each, in range (CWE-20).
            if !advertised.contains(s) || !seen.insert(*s) || *v == 0 || *v > MAX_DECODE_MILLI {
                return Err(AdvertError::BadShape);
            }
        }
        Ok(())
    }
}

/// Largest accepted `fit-summary.json` (bytes). SECURITY: bounded read (CWE-400).
pub const MAX_SUMMARY_FILE: u64 = 64 * 1024;

impl FitSummary {
    /// A copy with only the decode rows for `listed` swarms, so an advert never carries rows readers would refuse
    /// (a swarm left or its capability switched off since the summary was written).
    pub fn restricted_to(&self, listed: &[[u8; 32]]) -> FitSummary {
        FitSummary {
            decode: self
                .decode
                .iter()
                .filter(|(s, _)| listed.contains(s))
                .cloned()
                .collect(),
            ..self.clone()
        }
    }
}

/// Reads this node's own fit summary (the advert `fit` JSON shape) from `path` (RTM-19).
///
/// Returns `None` when the file is missing, larger than [`MAX_SUMMARY_FILE`], not a regular file, or fails the same
/// checks a reader applies ([`parse`]). Security: the file is the user's own data but is still parsed as untrusted
/// bytes with exact keys and ranges (CWE-20); a bad file only turns the feature off, it never fails the node.
pub fn load_summary(path: &std::path::Path) -> Option<FitSummary> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > MAX_SUMMARY_FILE {
        return None;
    }
    let v: Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    // The swarms named in the file's own rows are the advertised set for this check; the manager narrows them to
    // the swarms it lists when it builds each advert.
    let own: Vec<[u8; 32]> = v
        .get("decode")?
        .as_array()?
        .iter()
        .filter_map(|r| r.get("swarm")?.as_str().and_then(hex32))
        .collect();
    parse(&v, &own).ok()
}

fn hex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

/// Parses the `fit` value of an advert body whose models list `advertised` swarms.
///
/// # Errors
/// [`AdvertError::BadShape`] for a wrong key set, bad hex, out-of-range numbers, rows for swarms the advert does
/// not list, or duplicates; [`AdvertError::TooMany`] above [`MAX_MODELS`] rows.
pub fn parse(v: &Value, advertised: &[[u8; 32]]) -> Result<FitSummary, AdvertError> {
    let m = v.as_object().ok_or(AdvertError::BadShape)?;
    // SECURITY: exact key set (CWE-20), so no extra data rides along.
    if m.len() != 4
        || !["card", "bw_mb_s", "ram_gib", "decode"]
            .iter()
            .all(|k| m.contains_key(*k))
    {
        return Err(AdvertError::BadShape);
    }
    let card = m["card"]
        .as_str()
        .and_then(hex32)
        .ok_or(AdvertError::BadShape)?;
    let bw_mb_s = m["bw_mb_s"].as_u64().ok_or(AdvertError::BadShape)?;
    let ram_gib = m["ram_gib"].as_u64().ok_or(AdvertError::BadShape)?;
    let rows = m["decode"].as_array().ok_or(AdvertError::BadShape)?;
    if rows.len() > MAX_MODELS {
        return Err(AdvertError::TooMany);
    }
    let mut decode = Vec::with_capacity(rows.len());
    for r in rows {
        let o = r.as_object().ok_or(AdvertError::BadShape)?;
        if o.len() != 2 {
            return Err(AdvertError::BadShape);
        }
        let s = o
            .get("swarm")
            .and_then(Value::as_str)
            .and_then(hex32)
            .ok_or(AdvertError::BadShape)?;
        let d = o
            .get("milli_tok_s")
            .and_then(Value::as_u64)
            .ok_or(AdvertError::BadShape)?;
        decode.push((s, d));
    }
    let f = FitSummary {
        card,
        bw_mb_s,
        ram_gib,
        decode,
    };
    f.check(advertised)?;
    Ok(f)
}

/// What kind of job is being routed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobWeight {
    /// Long answers or big contexts: send to the fastest measured node.
    Heavy,
    /// Short answers: send to the node whose speed is cheapest in memory bandwidth, keeping big nodes free.
    Light,
}

/// One ranked node.
#[derive(Debug, Clone, PartialEq)]
pub struct Ranked {
    pub node: [u8; 32],
    /// Measured decode speed for the swarm (tok/s), when reported.
    pub decode_tok_s: Option<f64>,
    /// Higher is better; `None` for nodes without fit facts (ranked after measured ones).
    pub score: Option<f64>,
}

/// Orders the adverts that list `swarm` for a job. Measured nodes below `floor_tok_s` go after every node that
/// meets it; nodes without fit facts go last (in advert order). Ties break on node key, so the order is stable.
pub fn rank(
    adverts: &[&Advert],
    swarm: &[u8; 32],
    job: JobWeight,
    floor_tok_s: f64,
) -> Vec<Ranked> {
    let floor = if floor_tok_s.is_finite() && floor_tok_s > 0.0 {
        floor_tok_s
    } else {
        0.0
    };
    let mut rows: Vec<(u8, Ranked)> = adverts
        .iter()
        .filter(|a| a.models.iter().any(|m| &m.swarm == swarm))
        .map(|a| {
            let fit = a.fit.as_ref();
            let tok = fit
                .and_then(|f| f.decode_for(swarm))
                .map(|v| v as f64 / 1000.0);
            let score = match (fit, tok) {
                (Some(_), Some(t)) if job == JobWeight::Heavy => Some(t),
                // Light: speed per GB/s of the node's bandwidth: a small node that is fast enough wins.
                (Some(f), Some(t)) => Some(t / (f.bw_mb_s as f64 / 1000.0).max(0.001)),
                _ => None,
            };
            let tier = match tok {
                Some(t) if t >= floor => 0,
                Some(_) => 1,
                None => 2,
            };
            (
                tier,
                Ranked {
                    node: a.node,
                    decode_tok_s: tok,
                    score,
                },
            )
        })
        .collect();
    rows.sort_by(|(ta, a), (tb, b)| {
        ta.cmp(tb)
            .then_with(|| b.score.unwrap_or(0.0).total_cmp(&a.score.unwrap_or(0.0)))
            .then_with(|| a.node.cmp(&b.node))
    });
    rows.into_iter().map(|(_, r)| r).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::advert::{self, ModelEntry};
    use crate::capability::{Capability, CapabilitySwitches, PeerScope};
    use crate::identity::NodeIdentity;

    fn sw() -> CapabilitySwitches {
        CapabilitySwitches {
            enabled: true,
            seed: true,
            share_nxn: true,
            share_diag: true,
            share_sites: true,
            share_skills: true,
            share_lessons: true,
            share_community: true,
            share_nxu: true,
            inference: Some(PeerScope::All),
            training: None,
            ogec_gate_ready: true,
        }
    }

    const BIG: [u8; 32] = [1u8; 32];
    const SMALL: [u8; 32] = [2u8; 32];

    fn models() -> Vec<ModelEntry> {
        [BIG, SMALL]
            .iter()
            .map(|s| ModelEntry {
                swarm: *s,
                caps: vec![Capability::ShareSlices, Capability::RunCubeStage],
            })
            .collect()
    }

    fn node(fit: Option<FitSummary>) -> Advert {
        let id = NodeIdentity::ephemeral().unwrap();
        let w = advert::build_full(
            &id,
            1,
            1_000,
            300,
            &[],
            &models(),
            &sw(),
            None,
            fit.as_ref(),
        )
        .unwrap();
        advert::verify(&w, 1_010).unwrap()
    }

    fn fit(bw: u64, big: u64, small: u64) -> FitSummary {
        FitSummary {
            card: [9u8; 32],
            bw_mb_s: bw,
            ram_gib: 16,
            decode: vec![(BIG, big), (SMALL, small)],
        }
    }

    #[test]
    fn fit_round_trips_through_a_signed_advert() {
        let f = fit(38_900, 8_300, 35_000);
        let a = node(Some(f.clone()));
        assert_eq!(a.fit, Some(f));
        assert_eq!(node(None).fit, None);
    }

    #[test]
    fn bad_fit_is_refused_when_building_and_reading() {
        let id = NodeIdentity::ephemeral().unwrap();
        // Row for a swarm the advert does not list.
        let mut f = fit(38_900, 1, 1);
        f.decode.push(([3u8; 32], 5));
        assert!(
            advert::build_full(&id, 1, 1_000, 300, &[], &models(), &sw(), None, Some(&f)).is_err()
        );
        // Out-of-range bandwidth and duplicate rows.
        assert!(parse(&fit(0, 1, 1).to_json(), &[BIG, SMALL]).is_err());
        let mut d = fit(1, 1, 1);
        d.decode.push((BIG, 2));
        assert!(parse(&d.to_json(), &[BIG, SMALL]).is_err());
        // Extra key.
        let mut v = fit(1, 1, 1).to_json();
        v["extra"] = json!(1);
        assert!(parse(&v, &[BIG, SMALL]).is_err());
        assert!(parse(&fit(1, 1, 1).to_json(), &[BIG, SMALL]).is_ok());
    }

    #[test]
    fn heavy_goes_fastest_light_goes_cheapest_unknown_last() {
        // PC-like node: fast on the big model; cloud-like node: slow on big, fine on small.
        let pc = node(Some(fit(45_000, 20_000, 120_000)));
        let cloud = node(Some(fit(38_900, 8_300, 106_800)));
        let bare = node(None);
        let ads = [&bare, &cloud, &pc];
        let heavy = rank(&ads, &BIG, JobWeight::Heavy, 10.0);
        assert_eq!(
            heavy[0].node, pc.node,
            "heavy job on the big model -> fastest node"
        );
        assert_eq!(heavy[1].node, cloud.node, "below the floor but measured");
        assert_eq!(
            heavy[2].node, bare.node,
            "no fit facts -> last, never dropped"
        );
        let light = rank(&ads, &SMALL, JobWeight::Light, 10.0);
        assert_eq!(
            light[0].node, cloud.node,
            "light job -> the node whose speed costs least bandwidth"
        );
        assert_eq!(light.len(), 3);
    }

    #[test]
    fn summary_file_loads_and_narrows_to_listed_swarms() {
        let dir = std::env::temp_dir().join(format!("rtm19-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("fit-summary.json");
        let f = fit(38_900, 8_300, 35_000);
        std::fs::write(&p, serde_json::to_vec(&f.to_json()).unwrap()).unwrap();
        let got = load_summary(&p).expect("loads");
        assert_eq!(got, f);
        let only_big = got.restricted_to(&[BIG]);
        assert_eq!(only_big.decode.len(), 1);
        assert_eq!(only_big.decode_for(&BIG), Some(8_300));
        // SECURITY: an extra key, a wrong range or an oversized file turns the feature off instead of failing.
        let mut v = f.to_json();
        v["extra"] = serde_json::json!(1);
        std::fs::write(&p, serde_json::to_vec(&v).unwrap()).unwrap();
        assert!(load_summary(&p).is_none());
        std::fs::write(&p, vec![b' '; (MAX_SUMMARY_FILE + 1) as usize]).unwrap();
        assert!(load_summary(&p).is_none());
        assert!(load_summary(&dir.join("missing.json")).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
