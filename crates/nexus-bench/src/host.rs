// =============================================================================
// File: crates/nexus-bench/src/host.rs
// Purpose: scores of a model on ONE provider's hardware, and the minimum-score peer filter (plan section 8.9, rows
//          NBS-43 and NBS-44; owner ask 2026-12-22). A provider that opts in signs a `nexus-bench-host-v1` card that
//          ties its node key, a model CID and its hardware class to its own signed results. `check_host` answers "may
//          this peer serve this model for a request that needs at least score X on benchmark Y?".
// Security controls: CWE-347 / NIST SI-7 (card and results signed, the card only by the node key it names), CWE-345
//          (a peer's own claim can be required to be confirmed by admitted peers; the newest known result counts, so
//          a card can't hide a worse later run), CWE-613 (cards expire), CWE-20 / CWE-400 (shape checks, caps),
//          CWE-636 (every doubt is a refusal with a fixed reason).
// Inputs / trust boundaries: cards and results come from untrusted peers and are verified before use; the
//          requirement and the admitted key list are the caller's own. Outputs: a decision. No network, no files.
// Dependencies: this crate's records and registry, ring, serde, nexus-share (canonical JSON, CID, Wilson bound).
// =============================================================================

//! Per-hardware host cards and the minimum-score peer filter.
//!
//! What a score can and can't say: accuracy on fixed items is checkable by any other peer on any hardware. Speed is
//! not: only the requester's own measurements prove it, so this filter never judges speed.

use std::collections::BTreeSet;

use ring::signature::Ed25519KeyPair;
use serde::{Deserialize, Serialize};

use nexus_pq_sign::hybrid::Policy;
use nexus_pq_sign::mldsa::PqSigningKey;
use nexus_share::canonical::canonical;
use nexus_share::cid::{Cid, CODEC_RAW};
use nexus_share::vote::wilson_lower;

use crate::decentral::{agree, unix_secs, Verified, SKEW_SECS};
use crate::record::{
    cid_ok, hex_ok, parse_canonical, sign_into, verify_result, verify_sig, SigFields,
    VerifiedResult,
};
use crate::registry::{id_ok, MetricKind, Registry};

/// Card format id and signature domain.
pub const HOST_FORMAT: &str = "nexus-bench-host-v1";
/// Longest life of a card: hardware, drivers and settings change.
pub const MAX_CARD_SECS: i64 = 30 * 86_400;
/// Most results one card may list.
pub const MAX_CARD_RESULTS: usize = 64;

/// `nexus-bench-host-v1`: "I serve this model on this hardware, and these are my own results for it".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostCard {
    pub format: String,
    /// The provider's node key (64 hex Ed25519); it must sign the card and every listed result.
    pub node_key: String,
    pub model_cid: String,
    /// Coarse hardware class, as in the results (`gpu-24g`); never a serial number or host name.
    pub hardware: String,
    /// CIDs of the provider's own `nexus-bench-result-v1` records, sorted, no repeats.
    pub results: Vec<String>,
    pub issued_at: String,
    pub expires_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig: Option<SigFields>,
}

impl HostCard {
    /// Checks every field.
    ///
    /// # Errors
    /// A short code naming the first bad field.
    pub fn check(&self) -> Result<(), String> {
        let e = |c: &str| Err(c.to_string());
        if self.format != HOST_FORMAT {
            return e("bad_format");
        }
        if !hex_ok(&self.node_key, 64) {
            return e("bad_node_key");
        }
        if !cid_ok(&self.model_cid) {
            return e("bad_model_cid");
        }
        if !id_ok(&self.hardware, 48) {
            return e("bad_hardware");
        }
        // SECURITY: bounded, one spelling per set (CWE-400, CWE-20).
        if self.results.is_empty()
            || self.results.len() > MAX_CARD_RESULTS
            || self.results.iter().any(|c| !cid_ok(c))
            || self.results.windows(2).any(|w| w[0] >= w[1])
        {
            return e("bad_results");
        }
        // SECURITY: a card is short-lived, so an old machine's scores fade out (CWE-613).
        match (unix_secs(&self.issued_at), unix_secs(&self.expires_at)) {
            (Some(a), Some(x)) if x > a && x - a <= MAX_CARD_SECS => Ok(()),
            _ => e("bad_expiry"),
        }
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
        self.sig = Some(sign_into(HOST_FORMAT, self, ed, pq)?);
        canonical(&serde_json::to_value(&*self).map_err(|_| "encode_failed")?).map_err(String::from)
    }
}

/// Parses and verifies a host card.
///
/// # Errors
/// `too_big`, `bad_json`, `not_canonical`, `unsigned`, check codes, signature codes, `wrong_signer`.
pub fn verify_host(bytes: &[u8], policy: Policy) -> Result<Verified<HostCard>, String> {
    let r: HostCard = parse_canonical(bytes)?;
    r.check()?;
    let sig = r.sig.clone().ok_or("unsigned")?;
    let key = verify_sig(HOST_FORMAT, &r, &sig, policy)?;
    // SECURITY: nobody can publish a card for another node (CWE-345).
    if key != r.node_key {
        return Err("wrong_signer".into());
    }
    Ok(Verified {
        record: r,
        key,
        cid: Cid::of(CODEC_RAW, bytes).to_string(),
    })
}

/// A verified result with the CID of its bytes, the form a card lists.
#[derive(Debug, Clone)]
pub struct HostResult {
    pub cid: String,
    pub result: VerifiedResult,
}

impl HostResult {
    /// Verifies result bytes.
    ///
    /// # Errors
    /// As [`verify_result`].
    pub fn verify(bytes: &[u8], policy: Policy) -> Result<HostResult, String> {
        Ok(HostResult {
            result: verify_result(bytes, policy)?,
            cid: Cid::of(CODEC_RAW, bytes).to_string(),
        })
    }
}

/// Confirmation by other peers.
#[derive(Debug, Clone, Copy)]
pub struct Confirm<'a> {
    /// How many different admitted keys must agree (at least 1).
    pub peers: usize,
    /// Keys whose results count. An empty list confirms nothing.
    pub admitted: &'a [String],
    /// Share of equal item scores that counts as agreement, in permille.
    pub tolerance_permille: u32,
}

/// What a request asks of a peer.
#[derive(Debug, Clone, Copy)]
pub struct MinScore<'a> {
    pub benchmark: &'a str,
    /// Worst acceptable raw value in millionths of the registry unit. For error metrics (WER, FID) lower is better,
    /// so it is the largest acceptable value.
    pub limit_micro: i64,
    pub min_items: u32,
    pub max_age_secs: i64,
    /// Judge the lower end of a 95 % Wilson interval, not the measured share. Needs 0/1 item scores.
    pub confident: bool,
    /// `None` accepts the peer's own signed claim.
    pub confirm: Option<Confirm<'a>>,
}

/// Why a peer passed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Met {
    pub result_cid: String,
    pub value_micro: i64,
    pub n_items: u32,
    pub hardware: String,
    pub confirmed_by: usize,
}

/// The lower 95 % Wilson bound in millionths, or `None` when the item scores are missing or not all 0 or 1.
fn lower_bound_micro(items: &[i64]) -> Option<i64> {
    if items.is_empty() || items.iter().any(|v| *v != 0 && *v != 1_000_000) {
        return None;
    }
    let ok = items.iter().filter(|v| **v != 0).count() as u64;
    Some((wilson_lower(ok, items.len() as u64 - ok) * 1e6) as i64)
}

/// Decides whether the card's node meets `req` for the card's model at `now` (seconds since 1970).
///
/// The node's NEWEST known result for (model, hardware, benchmark) decides, and the card must list it; at the same
/// second the worse one counts. `results` may hold any verified results, in any order.
///
/// # Errors
/// `unknown_benchmark`, `card_not_live`, `no_result`, `newest_result_not_listed`, `result_too_old`,
/// `too_few_items`, `no_interval`, `below_minimum`, `not_confirmed`.
///
/// Security: every error means "do not use this peer for this request" (CWE-636). Without `confirm` the score is
/// only the peer's word: it proves who said it, not that it is true (CWE-345).
pub fn check_host(
    reg: &Registry,
    card: &Verified<HostCard>,
    results: &[HostResult],
    req: &MinScore<'_>,
    now: i64,
) -> Result<Met, &'static str> {
    let c = &card.record;
    reg.get(req.benchmark).ok_or("unknown_benchmark")?;
    match (unix_secs(&c.issued_at), unix_secs(&c.expires_at)) {
        (Some(a), Some(x)) if a <= now.saturating_add(SKEW_SECS) && now < x => {}
        _ => return Err("card_not_live"),
    }
    judge(
        reg,
        results,
        &Who {
            key: &c.node_key,
            model_cid: &c.model_cid,
            hardware: Some(&c.hardware),
            listed: Some(&c.results),
        },
        req,
        now,
    )
}

/// Whose result is judged: a signer, a model, and optionally one hardware text and the list a card names.
struct Who<'a> {
    key: &'a str,
    model_cid: &'a str,
    hardware: Option<&'a str>,
    listed: Option<&'a [String]>,
}

/// The shared rule of [`check_host`] and [`local_score`]: the signer's newest result decides.
fn judge(
    reg: &Registry,
    results: &[HostResult],
    who: &Who<'_>,
    req: &MinScore<'_>,
    now: i64,
) -> Result<Met, &'static str> {
    let lower_is_better =
        reg.get(req.benchmark).ok_or("unknown_benchmark")?.metric == MetricKind::Error;
    // Larger = better for every metric.
    let good = |v: i64| if lower_is_better { -v } else { v };
    let (mine, at) = results
        .iter()
        .filter(|r| {
            let x = &r.result.record;
            r.result.producer_key == who.key
                && x.model_cid == who.model_cid
                && who.hardware.is_none_or(|h| x.hardware == h)
                && x.benchmark == req.benchmark
        })
        .filter_map(|r| Some((r, unix_secs(&r.result.record.created_at)?)))
        // SECURITY: newest first, then the worse value: a lucky older or same-second run can't win (CWE-345).
        // The CID last, so the choice never depends on the order of `results`.
        .max_by(|(r, at), (q, qt)| {
            let worse = |h: &HostResult| -good(h.result.record.value_micro);
            (at, worse(r), &r.cid).cmp(&(qt, worse(q), &q.cid))
        })
        .ok_or("no_result")?;
    let x = &mine.result.record;
    if who.listed.is_some_and(|l| !l.contains(&mine.cid)) {
        return Err("newest_result_not_listed");
    }
    // SECURITY: a result dated in the future would never age (CWE-613).
    if at > now.saturating_add(SKEW_SECS) || now.saturating_sub(at) > req.max_age_secs {
        return Err("result_too_old");
    }
    if x.n_items < req.min_items {
        return Err("too_few_items");
    }
    let judged = if req.confident {
        if lower_is_better {
            return Err("no_interval");
        }
        // The stated value must not beat its own items, so the lower of both counts.
        lower_bound_micro(&x.item_scores_micro)
            .ok_or("no_interval")?
            .min(x.value_micro)
    } else {
        x.value_micro
    };
    if good(judged) < good(req.limit_micro) {
        return Err("below_minimum");
    }
    let mut confirmed_by = 0;
    if let Some(k) = &req.confirm {
        let (mut yes, mut no) = (BTreeSet::new(), BTreeSet::new());
        for r in results {
            let y = &r.result.record;
            // SECURITY: only admitted keys other than the node itself, and only the very same test (CWE-345).
            if r.result.producer_key == who.key
                || !k.admitted.contains(&r.result.producer_key)
                || y.model_cid != x.model_cid
                || y.benchmark != x.benchmark
                || y.benchmark_version != x.benchmark_version
                || y.data_sha256 != x.data_sha256
                || y.config != x.config
            {
                continue;
            }
            if agree(
                &x.item_scores_micro,
                &y.item_scores_micro,
                k.tolerance_permille,
            ) {
                yes.insert(&r.result.producer_key);
            } else {
                no.insert(&r.result.producer_key);
            }
        }
        // SECURITY: a key that both agreed and disagreed counts against; a tie is not a confirmation (CWE-636).
        confirmed_by = yes.difference(&no).count();
        if confirmed_by < k.peers.max(1) || confirmed_by <= no.len() {
            return Err("not_confirmed");
        }
    }
    Ok(Met {
        result_cid: mine.cid.clone(),
        value_micro: x.value_micro,
        n_items: x.n_items,
        hardware: x.hardware.clone(),
        confirmed_by,
    })
}

/// The score of a model on THIS computer (NBS-47): the newest result that `own_key` signed for `model_cid`, judged
/// by the same rule as [`check_host`], without a card (a computer needs no card to believe its own records).
///
/// Parameters: `own_key` = this computer's result-signing key (64 hex); `hardware` = `Some(text)` to count only
/// results measured on that hardware text, `None` for any.
///
/// # Errors
/// As [`check_host`] without the card codes.
///
/// Security: only records signed by `own_key` count, so a record copied from another computer says nothing here
/// (CWE-345). The caller must pass verified results.
pub fn local_score(
    reg: &Registry,
    results: &[HostResult],
    own_key: &str,
    model_cid: &str,
    hardware: Option<&str>,
    req: &MinScore<'_>,
    now: i64,
) -> Result<Met, &'static str> {
    judge(
        reg,
        results,
        &Who {
            key: own_key,
            model_cid,
            hardware,
            listed: None,
        },
        req,
        now,
    )
}

/// Converts a verified NXDB `model.root` (64 lowercase hex chars = SHA-256 catalog root) into a
/// raw CIDv1 (`bafkrei...`) so an NXDB model folder has a stable content id without re-hashing its
/// layer partitions (NXDB-75).
///
/// # Errors
/// `bad_nxdb_root` when `root_hex` is not 64 hex characters.
pub fn nxdb_root_cid(root_hex: &str) -> Result<String, &'static str> {
    if root_hex.len() != 64 || !root_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("bad_nxdb_root");
    }
    let bytes = hex::decode(root_hex).map_err(|_| "bad_nxdb_root")?;
    let digest: [u8; 32] = bytes.try_into().map_err(|_| "bad_nxdb_root")?;
    Ok(Cid {
        codec: CODEC_RAW,
        digest,
    }
    .to_string())
}

/// An installed model that could serve a task.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Candidate {
    /// The name the runtime serves it under.
    pub name: String,
    pub model_cid: String,
    /// Size of the weights on disk.
    pub bytes: u64,
}

/// The chosen model and why it passed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Pick {
    pub name: String,
    pub model_cid: String,
    pub bytes: u64,
    pub met: Met,
}

/// Most candidates one call looks at.
pub const MAX_CANDIDATES: usize = 10_000;

/// Endings of the single weight files that count as an installed model. `nexus-bench host pick` and the runtime's own
/// pick both use this list, so the two cannot disagree about what is installed.
pub const WEIGHT_EXTENSIONS: [&str; 5] = ["gguf", "safetensors", "nexus", "nxm", "dbrt"];

/// True when the name of `path` ends like a weight file; upper and lower case count the same.
///
/// It reads the name only. The caller checks that the path is a plain file and not a link (CWE-59).
pub fn is_weight_file_name(path: &std::path::Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| WEIGHT_EXTENSIONS.iter().any(|w| e.eq_ignore_ascii_case(w)))
}

/// Picks the SMALLEST installed model whose own score on this computer meets `req` (NBS-47), so a task gets the
/// cheapest model that is good enough instead of a fixed name. Ties in size go to the name that sorts first.
///
/// Returns the pick (or `None`) and, for every candidate that did not pass, its name and the reason.
///
/// # Errors
/// `too_many_candidates`, `unknown_benchmark`.
///
/// Security: fails closed: a model with no own result, an old one, too few items or a score below the floor is
/// never picked (CWE-636); the answer does not depend on the order of the inputs.
pub fn pick_smallest(
    reg: &Registry,
    candidates: &[Candidate],
    results: &[HostResult],
    own_key: &str,
    hardware: Option<&str>,
    req: &MinScore<'_>,
    now: i64,
) -> Result<(Option<Pick>, Vec<(String, &'static str)>), &'static str> {
    if candidates.len() > MAX_CANDIDATES {
        return Err("too_many_candidates");
    }
    reg.get(req.benchmark).ok_or("unknown_benchmark")?;
    let mut order: Vec<&Candidate> = candidates.iter().collect();
    order.sort_by(|a, b| (a.bytes, &a.name, &a.model_cid).cmp(&(b.bytes, &b.name, &b.model_cid)));
    let (mut pick, mut refused) = (None, Vec::new());
    for c in order {
        match local_score(reg, results, own_key, &c.model_cid, hardware, req, now) {
            Ok(met) if pick.is_none() => {
                pick = Some(Pick {
                    name: c.name.clone(),
                    model_cid: c.model_cid.clone(),
                    bytes: c.bytes,
                    met,
                });
            }
            Ok(_) => {} // larger models that also pass are not listed as refused
            Err(why) => refused.push((c.name.clone(), why)),
        }
    }
    Ok((pick, refused))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{ResultRecord, RunConfig, RESULT_FORMAT};
    use ring::signature::KeyPair;

    const CID_A: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    const DAY: i64 = 86_400;

    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }
    fn hexkey(seed: u8) -> String {
        hex::encode(key(seed).public_key().as_ref())
    }
    fn now() -> i64 {
        unix_secs("2026-12-22T12:00:00Z").unwrap()
    }

    /// A signed 100-item gsm8k result with `ok` right answers.
    fn result(seed: u8, ok: usize, at: &str, f: &dyn Fn(&mut ResultRecord)) -> HostResult {
        let items: Vec<i64> = (0..100)
            .map(|i| if i < ok { 1_000_000 } else { 0 })
            .collect();
        let mut r = ResultRecord {
            format: RESULT_FORMAT.into(),
            model_cid: CID_A.into(),
            model_name: "m".into(),
            benchmark: "gsm8k".into(),
            benchmark_version: "1".into(),
            data_sha256: "a".repeat(64),
            config: RunConfig {
                shots: 0,
                chain_of_thought: true,
                tools: false,
                thinking: "off".into(),
                temperature_milli: 0,
                seed: 1,
                harness: "h".into(),
                harness_version: "1".into(),
            },
            value_micro: ok as i64 * 10_000,
            ci_low_micro: None,
            ci_high_micro: None,
            n_items: 100,
            item_scores_micro: items,
            hardware: "gpu-24g".into(),
            created_at: at.into(),
            usage: None,
            sig: None,
        };
        f(&mut r);
        HostResult::verify(&r.sign(&key(seed), None).unwrap(), Policy::default()).unwrap()
    }

    fn unsigned_card(seed: u8, rs: &[&HostResult]) -> HostCard {
        let mut results: Vec<String> = rs.iter().map(|r| r.cid.clone()).collect();
        results.sort();
        HostCard {
            format: HOST_FORMAT.into(),
            node_key: hexkey(seed),
            model_cid: CID_A.into(),
            hardware: "gpu-24g".into(),
            results,
            issued_at: "2026-12-22T00:00:00Z".into(),
            expires_at: "2026-12-29T00:00:00Z".into(),
            sig: None,
        }
    }
    fn card(seed: u8, rs: &[&HostResult]) -> Verified<HostCard> {
        let b = unsigned_card(seed, rs).sign(&key(seed), None).unwrap();
        verify_host(&b, Policy::default()).unwrap()
    }
    fn req(limit: i64) -> MinScore<'static> {
        MinScore {
            benchmark: "gsm8k",
            limit_micro: limit,
            min_items: 100,
            max_age_secs: 7 * DAY,
            confident: false,
            confirm: None,
        }
    }
    const AT: &str = "2026-12-21T00:00:00Z";

    #[test]
    fn minimum_is_inclusive_and_the_interval_is_stricter() {
        let reg = Registry::builtin();
        let r = result(1, 60, AT, &|_| {});
        let c = card(1, &[&r]);
        let rs = [r];
        let m = check_host(&reg, &c, &rs, &req(600_000), now()).unwrap();
        assert_eq!(
            (m.value_micro, m.n_items, m.confirmed_by),
            (600_000, 100, 0)
        );
        assert_eq!(
            check_host(&reg, &c, &rs, &req(600_001), now()),
            Err("below_minimum")
        );
        // 60 of 100 has a 95 % lower bound near 50 %, so it does not prove 55 %.
        let sure = |l| MinScore {
            confident: true,
            ..req(l)
        };
        assert_eq!(
            check_host(&reg, &c, &rs, &sure(550_000), now()),
            Err("below_minimum")
        );
        assert!(check_host(&reg, &c, &rs, &sure(490_000), now()).is_ok());
        assert_eq!(
            check_host(
                &reg,
                &c,
                &rs,
                &MinScore {
                    benchmark: "nope",
                    ..req(0)
                },
                now()
            ),
            Err("unknown_benchmark")
        );
        assert_eq!(
            check_host(
                &reg,
                &c,
                &rs,
                &MinScore {
                    min_items: 101,
                    ..req(0)
                },
                now()
            ),
            Err("too_few_items")
        );
    }

    #[test]
    fn a_stated_value_above_its_items_does_not_pass_the_interval() {
        let reg = Registry::builtin();
        let r = result(1, 10, AT, &|r| r.value_micro = 990_000);
        let c = card(1, &[&r]);
        let q = MinScore {
            confident: true,
            ..req(500_000)
        };
        assert_eq!(check_host(&reg, &c, &[r], &q, now()), Err("below_minimum"));
    }

    #[test]
    fn a_worse_newer_run_cannot_be_hidden() {
        let reg = Registry::builtin();
        let lucky = result(1, 90, "2026-12-20T00:00:00Z", &|_| {});
        let newer = result(1, 40, AT, &|_| {});
        let c = card(1, &[&lucky]);
        assert!(check_host(&reg, &c, std::slice::from_ref(&lucky), &req(800_000), now()).is_ok());
        let both = [lucky.clone(), newer.clone()];
        assert_eq!(
            check_host(&reg, &c, &both, &req(0), now()),
            Err("newest_result_not_listed")
        );
        let c2 = card(1, &[&lucky, &newer]);
        assert_eq!(
            check_host(&reg, &c2, &both, &req(800_000), now()),
            Err("below_minimum")
        );
        // Same second: the worse one counts, in any order.
        let twin = result(1, 20, "2026-12-20T00:00:00Z", &|_| {});
        let c3 = card(1, &[&lucky, &twin]);
        for rs in [[lucky.clone(), twin.clone()], [twin, lucky]] {
            assert_eq!(
                check_host(&reg, &c3, &rs, &req(800_000), now()),
                Err("below_minimum")
            );
        }
    }

    #[test]
    fn scores_belong_to_one_node_model_and_hardware() {
        let reg = Registry::builtin();
        let mine = result(1, 90, AT, &|_| {});
        let c = card(1, &[&mine]);
        for other in [
            result(2, 90, AT, &|_| {}),
            result(1, 90, AT, &|r| r.hardware = "cpu-avx2-32g".into()),
            result(1, 90, AT, &|r| r.model_cid = CID_A.replace("yku", "yka")),
            result(1, 90, AT, &|r| r.benchmark = "math-500".into()),
        ] {
            assert_eq!(
                check_host(&reg, &c, &[other], &req(0), now()),
                Err("no_result")
            );
        }
    }

    #[test]
    fn old_future_and_expired_evidence_is_refused() {
        let reg = Registry::builtin();
        for at in ["2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z"] {
            let r = result(1, 90, at, &|_| {});
            let c = card(1, &[&r]);
            assert_eq!(
                check_host(&reg, &c, &[r], &req(0), now()),
                Err("result_too_old")
            );
        }
        let r = result(1, 90, AT, &|_| {});
        let c = card(1, &[&r]);
        for t in ["2026-12-29T00:00:00Z", "2026-12-21T00:00:00Z"] {
            let t = unix_secs(t).unwrap();
            assert_eq!(
                check_host(&reg, &c, std::slice::from_ref(&r), &req(0), t),
                Err("card_not_live")
            );
        }
    }

    #[test]
    fn confirmation_needs_admitted_peers_with_the_same_test() {
        let reg = Registry::builtin();
        let mine = result(1, 90, AT, &|_| {});
        let c = card(1, &[&mine]);
        let admitted = [hexkey(1), hexkey(2), hexkey(3), hexkey(4)];
        let ask = |rs: &[HostResult], peers, admitted: &[String]| {
            let confirm = Some(Confirm {
                peers,
                admitted,
                tolerance_permille: 950,
            });
            check_host(
                &reg,
                &c,
                rs,
                &MinScore {
                    confirm,
                    ..req(800_000)
                },
                now(),
            )
            .map(|m| m.confirmed_by)
        };
        let cpu = |seed, ok| result(seed, ok, AT, &|r| r.hardware = "cpu".into());
        // Other hardware may confirm accuracy; 88 against 90 right is 98 % the same items.
        let two = [mine.clone(), cpu(2, 88)];
        assert_eq!(ask(&two, 1, &admitted), Ok(1));
        assert_eq!(ask(&two, 2, &admitted), Err("not_confirmed"));
        // Its own copy, an unknown key, no list, another item set and another setup confirm nothing.
        assert_eq!(
            ask(std::slice::from_ref(&mine), 1, &admitted),
            Err("not_confirmed")
        );
        assert_eq!(
            ask(&[mine.clone(), cpu(9, 90)], 1, &admitted),
            Err("not_confirmed")
        );
        assert_eq!(ask(&two, 1, &[]), Err("not_confirmed"));
        let data = result(2, 90, AT, &|r| r.data_sha256 = "b".repeat(64));
        let seed = result(2, 90, AT, &|r| r.config.seed = 2);
        for other in [data, seed] {
            assert_eq!(
                ask(&[mine.clone(), other], 1, &admitted),
                Err("not_confirmed")
            );
        }
        // One yes against one no is a tie; two against one passes; zero peers is read as one.
        let split = [mine.clone(), cpu(2, 90), cpu(3, 50)];
        assert_eq!(ask(&split, 1, &admitted), Err("not_confirmed"));
        assert_eq!(ask(&split[..1], 0, &admitted), Err("not_confirmed"));
        let more = [mine, cpu(2, 90), cpu(3, 50), cpu(4, 90)];
        assert_eq!(ask(&more, 1, &admitted), Ok(2));
    }

    #[test]
    fn error_metrics_are_lower_is_better() {
        let reg = Registry::builtin();
        let wer = reg
            .iter()
            .find(|b| b.metric == MetricKind::Error)
            .unwrap()
            .id
            .clone();
        let r = result(1, 5, AT, &|r| r.benchmark = wer.clone());
        let c = card(1, &[&r]);
        let q = |l| MinScore {
            benchmark: &wer,
            ..req(l)
        };
        let rs = [r];
        assert!(check_host(&reg, &c, &rs, &q(50_000), now()).is_ok());
        assert_eq!(
            check_host(&reg, &c, &rs, &q(49_999), now()),
            Err("below_minimum")
        );
        let sure = MinScore {
            confident: true,
            ..q(50_000)
        };
        assert_eq!(check_host(&reg, &c, &rs, &sure, now()), Err("no_interval"));
    }

    #[test]
    fn hostile_cards_are_refused() {
        let r = result(1, 90, AT, &|_| {});
        let bad = |f: &dyn Fn(&mut HostCard)| {
            let mut c = unsigned_card(1, &[&r]);
            f(&mut c);
            c.sign(&key(1), None).unwrap_err()
        };
        assert_eq!(bad(&|c| c.results.clear()), "bad_results");
        assert_eq!(
            bad(&|c| c.results.push(c.results[0].clone())),
            "bad_results"
        );
        assert_eq!(bad(&|c| c.hardware = "GPU 24".into()), "bad_hardware");
        assert_eq!(
            bad(&|c| c.expires_at = "2027-01-22T00:00:00Z".into()),
            "bad_expiry"
        );
        // A card for someone else's key, and a changed byte.
        let mut c = unsigned_card(1, &[&r]);
        let b = c.sign(&key(2), None).unwrap();
        assert_eq!(
            verify_host(&b, Policy::default()).unwrap_err(),
            "wrong_signer"
        );
        let b = c.sign(&key(1), None).unwrap();
        let t = String::from_utf8(b).unwrap().replace("gpu-24g", "gpu-48g");
        assert!(verify_host(t.as_bytes(), Policy::default()).is_err());
    }

    const CID_B: &str = "bafkreig447kwxkavdfeoeoxzk6p5qqokhn4iuckhydiqonaukb3j2jk5ry";
    const CID_C: &str = "bafkreicfoullkru5a7yyapm7ngejzcwwtn26vp2aan4qqlwy2f634cz3e4";

    #[test]
    fn weight_files_are_known_by_their_ending() {
        for name in [
            "a.gguf",
            "a.safetensors",
            "a.nexus",
            "a.nxm",
            "a.dbrt",
            "A.GGUF",
        ] {
            assert!(is_weight_file_name(std::path::Path::new(name)), "{name}");
        }
        for name in ["notes.txt", "gguf", ".gguf", "a.gguf.part", "a.nxu", "a"] {
            assert!(!is_weight_file_name(std::path::Path::new(name)), "{name}");
        }
    }

    fn cand(name: &str, cid: &str, bytes: u64) -> Candidate {
        Candidate {
            name: name.into(),
            model_cid: cid.into(),
            bytes,
        }
    }

    #[test]
    fn own_score_needs_no_card_and_ignores_other_signers() {
        let reg = Registry::builtin();
        let mine = result(1, 60, AT, &|_| {});
        let theirs = result(2, 90, AT, &|_| {});
        let rs = [mine.clone(), theirs];
        let m = local_score(&reg, &rs, &hexkey(1), CID_A, None, &req(600_000), now()).unwrap();
        assert_eq!(
            (m.value_micro, m.result_cid.as_str()),
            (600_000, mine.cid.as_str())
        );
        // SECURITY: the better record of another computer never counts as this computer's score (CWE-345).
        assert_eq!(
            local_score(&reg, &rs, &hexkey(1), CID_A, None, &req(700_000), now()),
            Err("below_minimum")
        );
        assert_eq!(
            local_score(&reg, &rs, &hexkey(3), CID_A, None, &req(1), now()),
            Err("no_result")
        );
        // the hardware text narrows, the other rules stay
        assert!(local_score(
            &reg,
            &rs,
            &hexkey(1),
            CID_A,
            Some("gpu-24g"),
            &req(1),
            now()
        )
        .is_ok());
        assert_eq!(
            local_score(&reg, &rs, &hexkey(1), CID_A, Some("cpu"), &req(1), now()),
            Err("no_result")
        );
        let old = [result(1, 99, "2026-12-01T00:00:00Z", &|_| {})];
        assert_eq!(
            local_score(&reg, &old, &hexkey(1), CID_A, None, &req(1), now()),
            Err("result_too_old")
        );
        let mut unknown = req(1);
        unknown.benchmark = "no-such-benchmark";
        assert_eq!(
            local_score(&reg, &rs, &hexkey(1), CID_A, None, &unknown, now()),
            Err("unknown_benchmark")
        );
    }

    #[test]
    fn the_smallest_model_that_meets_the_floor_is_picked() {
        let reg = Registry::builtin();
        let on = |cid: &'static str, ok: usize, at: &'static str| {
            result(1, ok, at, &move |r| r.model_cid = cid.into())
        };
        let rs = [
            on(CID_A, 40, AT), // small, weak
            on(CID_B, 70, AT), // middle
            on(CID_C, 90, AT), // large, strong
        ];
        let cands = [
            cand("large", CID_C, 9_000),
            cand("small", CID_A, 1_000),
            cand("middle", CID_B, 4_000),
            cand(
                "unscored",
                "bafkreihwsnuregceqh263vgdathcprnbvatyat6h6mu7ipjhhodcdbyhoy",
                500,
            ),
        ];
        let pick = |limit: i64| {
            pick_smallest(&reg, &cands, &rs, &hexkey(1), None, &req(limit), now()).unwrap()
        };
        let (p, refused) = pick(300_000);
        assert_eq!(p.unwrap().name, "small");
        assert_eq!(refused, vec![("unscored".to_string(), "no_result")]);
        let (p, refused) = pick(650_000);
        let p = p.unwrap();
        assert_eq!(
            (p.name.as_str(), p.bytes, p.met.value_micro),
            ("middle", 4_000, 700_000)
        );
        assert_eq!(
            refused,
            vec![
                ("unscored".to_string(), "no_result"),
                ("small".to_string(), "below_minimum")
            ]
        );
        assert_eq!(pick(900_000).0.unwrap().name, "large"); // inclusive
        let (p, refused) = pick(950_000);
        assert!(p.is_none() && refused.len() == 4);
        // the order of the inputs does not matter
        let mut back = cands.to_vec();
        back.reverse();
        let mut rs_back = rs.to_vec();
        rs_back.reverse();
        let (p, _) = pick_smallest(
            &reg,
            &back,
            &rs_back,
            &hexkey(1),
            None,
            &req(650_000),
            now(),
        )
        .unwrap();
        assert_eq!(p.unwrap().name, "middle");
        // same size: the name that sorts first
        let twins = [cand("b", CID_B, 5), cand("a", CID_C, 5)];
        let (p, _) = pick_smallest(&reg, &twins, &rs, &hexkey(1), None, &req(1), now()).unwrap();
        assert_eq!(p.unwrap().name, "a");
        // a newer worse run of the small model is the one that counts
        let mut rs2 = rs.to_vec();
        rs2.push(on(CID_B, 20, "2026-12-21T06:00:00Z"));
        let (p, _) =
            pick_smallest(&reg, &cands, &rs2, &hexkey(1), None, &req(650_000), now()).unwrap();
        assert_eq!(p.unwrap().name, "large");
        // bounds and unknown benchmark fail closed
        let many = vec![cand("x", CID_A, 1); MAX_CANDIDATES + 1];
        assert_eq!(
            pick_smallest(&reg, &many, &rs, &hexkey(1), None, &req(1), now()).err(),
            Some("too_many_candidates")
        );
        let mut unknown = req(1);
        unknown.benchmark = "no-such-benchmark";
        assert_eq!(
            pick_smallest(&reg, &cands, &rs, &hexkey(1), None, &unknown, now()).err(),
            Some("unknown_benchmark")
        );
    }
}
