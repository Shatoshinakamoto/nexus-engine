//! File: crates/nexus-runtime/src/lora_compare.rs
//!
//! Purpose: compares the adapters that two providers trained for the same LoRA job (plan row LTS-7, docs/roadmap/
//! AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md section 6.3) and signs what it found. The requester's own check
//! (`lora-accept`) sees whether an adapter helps on unseen rows; only a repeat on another machine shows whether it was
//! trained on the ordered rows and nothing else. `nexus-runtime lora-compare` runs it.
//!
//! Inputs: two `.nxu` files of other machines (UNTRUSTED), the own ledger with both results and the own verdicts.
//! Outputs: a signed `nexus-lora-replay-v1` record in the own ledger. No model is loaded and no network is used.
//!
//! Security (CWE and NIST references):
//!  - CWE-345 / NIST SI-7: each file must have the content id that its provider signed, pass the update format's own
//!    checks, and state the same base, targets, rank and alpha as the other one.
//!  - CWE-400: file sizes and ranks are capped by the update verifier; the work per matrix is rank times its sides.
//!  - CWE-754: a value that is not a finite number ends the comparison without a record.
//!  - NIST AU-10: agreement and disagreement are both signed; the ledger's rules decide what follows.
//!
//! Dependencies: `nxu` (format, low-rank norm), `nexus-distil` (records, rules of `replay`).

use std::path::Path;

use serde::Serialize;

use nexus_bench::decentral::unix_secs;
use nexus_distil::claim::{standing, Standing};
use nexus_distil::handover::key_hex;
use nexus_distil::keys;
use nexus_distil::ledger::Store;
use nexus_distil::record::{Body, Entry};
use nexus_distil::replay::{comparable, repeated, LoraReplay, Repeated, MAX_DISTANCE_MICRO};
use nexus_pq_sign::hybrid::Policy;
use nexus_share::cid::{Cid, CODEC_RAW};

use crate::native_io::decode;
use crate::nxu::{self, AdapterTensor, Manifest, VerifyPolicy};

/// Files of one comparison.
#[derive(Debug, Clone, Copy)]
pub struct Pair<'a> {
    /// CID of the result that is checked, and the adapter it names.
    pub first: (&'a str, &'a Path),
    /// CID of the other provider's result, and its adapter.
    pub second: (&'a str, &'a Path),
    pub ledger: &'a Path,
    pub keys: &'a Path,
    /// Also sign with ML-DSA-65.
    pub pq: bool,
}

/// How far two adapters are apart.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Distance {
    pub same_weights: bool,
    /// The weight matrix where the adapters differ most.
    pub worst_target: String,
    /// Distance there, relative to the larger of the two changes of that matrix, in millionths.
    pub worst_micro: u64,
    /// The same over all matrices together. Only shown; the largest one decides.
    pub overall_micro: u64,
    pub targets: usize,
}

/// What a comparison found.
#[derive(Debug, Clone, Serialize)]
pub struct CompareReport {
    pub replay_cid: String,
    pub agrees: bool,
    pub distance: Distance,
    pub limit_micro: u64,
    /// What all comparisons of this ledger say about each result now.
    pub first: Side,
    pub second: Side,
}

/// One of the two providers after the comparison.
#[derive(Debug, Clone, Serialize)]
pub struct Side {
    pub provider: String,
    pub result_cid: String,
    pub repeated: Repeated,
    pub standing: Standing,
}

fn need(ok: bool, code: &str) -> Result<(), String> {
    ok.then_some(()).ok_or_else(|| code.to_string())
}

/// Compares the two adapters and appends the signed result to the own ledger.
///
/// * `now` - the current UTC time as in records.
///
/// # Errors
/// The codes of `replay::comparable`, `already_compared`, `adapter_differs` (not the file the provider signed),
/// `other_settings` (the files state another base, targets, rank or alpha), refusal codes of the update format,
/// `not_finite`, and codes of keys and ledger. Nothing is signed then.
///
/// # Security
/// See the module header. The files' expiry is judged at the time of the signed result: a comparison may come later than
/// the adapter's own last day, and nothing is applied here.
pub fn compare(p: &Pair<'_>, now: &str) -> Result<CompareReport, String> {
    let policy = Policy::from_env();
    let (ed, pq) = keys::load(p.keys, p.pq)?;
    let own = key_hex(&ed);
    let mut store = Store::open(p.ledger, policy)?;
    let (first, second) = (p.first.0, p.second.0);
    let (a, b) = comparable(&store.ledger, first, second, &own)?;
    let done = store.ledger.all_held().any(|e| {
        let pair = [first, second];
        e.key == own
            && matches!(&e.body, Body::Replay(r)
                if pair.contains(&r.result_cid.as_str()) && pair.contains(&r.second_cid.as_str()))
    });
    need(!done, "already_compared")?;
    let keys = [a.key.clone(), b.key.clone()];
    let ((ma, ta), (mb, tb)) = (adapter(a, p.first.1)?, adapter(b, p.second.1)?);
    // The jobs are the same, so honest files can only differ in their weights, times and signatures.
    need(
        ma.base == mb.base
            && ma.rank == mb.rank
            && ma.alpha_milli == mb.alpha_milli
            && ma.targets == mb.targets,
        "other_settings",
    )?;
    let distance = distance(&ta, &tb)?;
    let agrees = distance.worst_micro <= MAX_DISTANCE_MICRO;
    let body = Body::Replay(LoraReplay {
        result_cid: first.into(),
        second_cid: second.into(),
        same_weights: distance.same_weights,
        distance_micro: distance.worst_micro,
        agrees,
    });
    let replay_cid = store.append(&body, now, &ed, pq.as_ref())?;
    let believed = [own.clone()].into();
    let side = |cid: &str, provider: &String| Side {
        provider: provider.clone(),
        result_cid: cid.into(),
        repeated: repeated(&store.ledger, cid, &own),
        standing: standing(&store.ledger, provider, &believed),
    };
    Ok(CompareReport {
        replay_cid,
        agrees,
        distance,
        limit_micro: MAX_DISTANCE_MICRO,
        first: side(first, &keys[0]),
        second: side(second, &keys[1]),
    })
}

/// Reads the adapter that `result` names.
fn adapter(result: &Entry, file: &Path) -> Result<(Manifest, Vec<AdapterTensor>), String> {
    let Body::Trained(r) = &result.body else {
        return Err("not_a_result".into());
    };
    let at = unix_secs(&result.chain.created_at).ok_or("bad_created_at")?;
    let policy = VerifyPolicy::at(at);
    let bytes = nxu::read_update_file(file, policy.max_update_bytes).map_err(|e| e.code())?;
    // SECURITY: the signed result names the exact bytes; anything else is not this provider's work (CWE-345).
    let cid = Cid::of(CODEC_RAW, &bytes).to_string();
    need(
        r.adapter_cid.as_deref() == Some(cid.as_str()),
        "adapter_differs",
    )?;
    let parsed = nxu::parse_and_authenticate(&bytes, &policy).map_err(|e| e.code())?;
    let tensors = nxu::update_tensors(&bytes, &parsed)?;
    Ok((parsed.manifest, tensors))
}

/// Distance of two adapters with the same rank and alpha, whose tensors are `<stem>.lora_A.weight` (`[r, in]`) and
/// `<stem>.lora_B.weight` (`[out, r]`).
///
/// The factors themselves say little (many pairs give the same change), so the changes `B·A` are compared:
/// `|B1·A1 - B2·A2| / max(|B1·A1|, |B2·A2|)`, computed without forming a full matrix.
///
/// # Errors
/// `other_settings` when names or shapes differ, `not_finite`.
pub fn distance(first: &[AdapterTensor], second: &[AdapterTensor]) -> Result<Distance, String> {
    let find = |all: &'_ [AdapterTensor], name: &str| all.iter().position(|t| t.name == name);
    need(first.len() == second.len(), "other_settings")?;
    let mut out = Distance {
        same_weights: true,
        worst_target: String::new(),
        worst_micro: 0,
        overall_micro: 0,
        targets: 0,
    };
    let (mut apart, mut size) = (0f64, 0f64);
    for a1 in first {
        let Some(stem) = a1.name.strip_suffix(".lora_A.weight") else {
            continue;
        };
        let b_name = format!("{stem}.lora_B.weight");
        let (Some(b1), Some(a2), Some(b2)) = (
            find(first, &b_name),
            find(second, &a1.name),
            find(second, &b_name),
        ) else {
            return Err("other_settings".into());
        };
        let (b1, a2, b2) = (&first[b1], &second[a2], &second[b2]);
        let (&[r, inp], &[out_dim, rb]) = (&a1.shape[..], &b1.shape[..]) else {
            return Err("other_settings".into());
        };
        need(
            r == rb && a1.shape == a2.shape && b1.shape == b2.shape,
            "other_settings",
        )?;
        let same = |x: &AdapterTensor, y: &AdapterTensor| x.dtype == y.dtype && x.data == y.data;
        out.same_weights &= same(a1, a2) && same(b1, b2);
        let [a1, b1, a2, b2] = [a1, b1, a2, b2].map(|t| decode(t.dtype, &t.data));
        // SECURITY: the norm of a damaged matrix reads as 0, which must not pass as "no distance" (CWE-754).
        let finite = |v: &Vec<f32>| v.iter().all(|x| x.is_finite());
        need([&a1, &b1, &a2, &b2].into_iter().all(finite), "not_finite")?;
        let norm =
            |a: &[f32], b: &[f32], r: usize| nxu::lora_delta_frobenius(a, b, r, inp, out_dim);
        let largest = norm(&a1, &b1, r).max(norm(&a2, &b2, r));
        // B1·A1 - B2·A2 is itself one low-rank change of twice the rank: [B1, -B2]·[A1; A2].
        let a = [a1, a2].concat();
        let b: Vec<f32> = b1
            .chunks_exact(r)
            .zip(b2.chunks_exact(r))
            .flat_map(|(x, y)| x.iter().copied().chain(y.iter().map(|v| -v)))
            .collect();
        let d = norm(&a, &b, 2 * r);
        let here = share(d, largest);
        if out.targets == 0 || here > out.worst_micro {
            (out.worst_micro, out.worst_target) = (here, format!("{stem}.weight"));
        }
        apart += d * d;
        size += largest * largest;
        out.targets += 1;
    }
    need(
        out.targets > 0 && out.targets * 2 == first.len(),
        "other_settings",
    )?;
    out.overall_micro = share(apart.sqrt(), size.sqrt());
    if out.same_weights {
        // The subtraction leaves a rounding rest even for equal weights.
        (out.worst_micro, out.overall_micro) = (0, 0);
    }
    Ok(out)
}

/// `d / size` in millionths, rounded up so that a small distance never reads as none; at most 2.
fn share(d: f64, size: f64) -> u64 {
    if size <= 0.0 {
        return 0;
    }
    ((d / size * 1e6).ceil() as u64).min(2_000_000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_io::Dt;

    /// Factors of one target; `f` gives each value from its place.
    fn target(
        stem: &str,
        r: usize,
        inp: usize,
        out: usize,
        f: impl Fn(usize) -> f32,
    ) -> Vec<AdapterTensor> {
        let t = |name: &str, shape: [usize; 2], at: usize| AdapterTensor {
            name: format!("{stem}.{name}.weight"),
            dtype: Dt::F32,
            shape: shape.into(),
            data: (0..shape[0] * shape[1])
                .flat_map(|i| f(at + i).to_le_bytes())
                .collect(),
        };
        vec![t("lora_A", [r, inp], 0), t("lora_B", [out, r], 1000)]
    }

    fn wave(i: usize) -> f32 {
        (i as f32 * 0.7).sin() * 0.01
    }

    #[test]
    fn the_distance_is_that_of_the_full_matrices() {
        let (r, inp, out) = (2, 5, 4);
        let x = target("m", r, inp, out, wave);
        let y = target("m", r, inp, out, |i| {
            wave(i) + if i % 3 == 0 { 0.002 } else { 0.0 }
        });
        let dense = |t: &[AdapterTensor]| -> Vec<f64> {
            let (a, b) = (decode(Dt::F32, &t[0].data), decode(Dt::F32, &t[1].data));
            (0..out * inp)
                .map(|i| {
                    (0..r)
                        .map(|k| f64::from(b[i / inp * r + k]) * f64::from(a[k * inp + i % inp]))
                        .sum()
                })
                .collect()
        };
        let norm = |v: &[f64]| v.iter().map(|x| x * x).sum::<f64>().sqrt();
        let (dx, dy) = (dense(&x), dense(&y));
        let diff: Vec<f64> = dx.iter().zip(&dy).map(|(a, b)| a - b).collect();
        let want = norm(&diff) / norm(&dx).max(norm(&dy)) * 1e6;
        let d = distance(&x, &y).unwrap();
        assert!((d.worst_micro as f64 - want).abs() <= 1.0, "{d:?} {want}");
        assert_eq!((d.worst_target.as_str(), d.targets), ("m.weight", 1));
        assert_eq!(d.worst_micro, d.overall_micro);
        // Either order gives the same answer.
        assert_eq!(distance(&y, &x).unwrap(), d);
        let same = distance(&x, &x).unwrap();
        assert!(same.same_weights && same.worst_micro == 0);
    }

    #[test]
    fn the_worst_matrix_decides_and_other_factors_of_one_change_agree() {
        let mut x = target("large", 2, 40, 40, |i| wave(i) * 10.0);
        let mut y = x.clone();
        x.extend(target("small", 2, 5, 4, wave));
        y.extend(target("small", 2, 5, 4, |i| -wave(i + 1)));
        let d = distance(&x, &y).unwrap();
        assert_eq!(d.worst_target, "small.weight");
        // SECURITY: a small matrix cannot hide behind the large ones.
        assert!(d.worst_micro > 100_000 && d.overall_micro < 10_000, "{d:?}");
        // The same change written with other factors: A doubled, B halved.
        let a = target("m", 2, 5, 4, wave);
        let b = target("m", 2, 5, 4, |i| wave(i) * if i < 1000 { 2.0 } else { 0.5 });
        let d = distance(&a, &b).unwrap();
        assert!(!d.same_weights && d.worst_micro <= 1, "{d:?}");
        // Opposite changes are as far apart as two changes of that size can be; no change at all is no distance.
        let c = target("m", 2, 5, 4, |i| {
            wave(i) * if i < 1000 { 1.0 } else { -1.0 }
        });
        assert!(distance(&a, &c).unwrap().worst_micro >= 1_999_999);
        let zero = target("m", 2, 5, 4, |_| 0.0);
        assert_eq!(distance(&zero, &zero).unwrap().worst_micro, 0);
        assert_eq!(distance(&a, &zero).unwrap().worst_micro, 1_000_000);
    }

    #[test]
    fn files_that_do_not_belong_together_are_refused() {
        let a = target("m", 2, 5, 4, wave);
        for other in [
            target("n", 2, 5, 4, wave),
            target("m", 1, 5, 4, wave),
            target("m", 2, 6, 4, wave),
            a[..1].to_vec(),
            Vec::new(),
        ] {
            assert_eq!(distance(&a, &other).unwrap_err(), "other_settings");
        }
        assert_eq!(distance(&[], &[]).unwrap_err(), "other_settings");
        let bad = target("m", 2, 5, 4, |i| if i == 3 { f32::NAN } else { wave(i) });
        assert_eq!(distance(&a, &bad).unwrap_err(), "not_finite");
    }
}
