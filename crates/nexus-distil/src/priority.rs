// =============================================================================
// File: crates/nexus-distil/src/priority.rs
// Purpose: which proven pair is trained first, and which pilot won (plan sections 3.4 and 3.5, row DST-3). The order
//          uses the expected climbing cost of ADR-052, the maths the gateway already uses to pick a tier: a small
//          model that starts passing tasks saves every climb to a bigger one.
// Inputs / trust boundaries: a ladder and demand share from the operator or gateway statistics, evidence computed by
//          `select`, pilot measurements from the local trainer.
// Security controls: CWE-20 (every number range-checked), CWE-682 (integer keys for ordering, so two machines never
//          disagree about a tie), NIST SI-10.
// Dependencies: serde.
// =============================================================================

//! Training order and pilot choice.

use serde::Serialize;

use crate::record::{gate, Run};

/// Fixed cost of looking a task up in the ladder index, in units of the cheapest rung (ADR-052 `IndexOverhead`).
pub const INDEX_OVERHEAD: f64 = 4.0;
/// Most rungs a ladder may have.
pub const MAX_RUNGS: usize = 16;
/// Largest cost of one rung.
const MAX_COST: f64 = 1e9;

/// One tier: what a call costs and how often it passes.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Rung {
    pub cost: f64,
    pub pass: f64,
}

/// The gateway's built-in four-rung prior (`DefaultLadderPriors`), half easy and half hard tasks.
pub fn default_ladder() -> Vec<Rung> {
    let rows = [
        (1.0, 0.90, 0.05),
        (4.0, 0.95, 0.15),
        (16.0, 0.97, 0.50),
        (64.0, 0.99, 0.90),
    ];
    rows.iter()
        .map(|&(cost, easy, hard)| Rung {
            cost,
            pass: (easy + hard) / 2.0,
        })
        .collect()
}

/// Expected cost of starting at rung `start` and climbing on every failure, with `pass` on the first rung.
fn climb(ladder: &[Rung], start: usize, pass: f64) -> f64 {
    let (mut total, mut reach, mut p) = (0.0, 1.0, pass);
    for (i, r) in ladder.iter().enumerate().skip(start) {
        total += (r.cost + INDEX_OVERHEAD) * reach;
        reach *= 1.0 - p;
        p = ladder.get(i + 1).map_or(1.0, |n| n.pass);
    }
    total
}

/// What the network saves per task when the student on `rung` rises from `pass` by `gain`, times `demand`, in
/// millionths of the cheapest call.
///
/// # Errors
/// `bad_ladder`, `bad_rung`, `bad_share` (pass, gain or demand outside 0..=1).
pub fn priority_micro(
    ladder: &[Rung],
    rung: usize,
    pass: f64,
    gain: f64,
    demand: f64,
) -> Result<i64, String> {
    let share = |v: f64| (0.0..=1.0).contains(&v);
    // SECURITY: NaN fails every range test, so no value can poison the order (CWE-20).
    if ladder.is_empty()
        || ladder.len() > MAX_RUNGS
        || ladder
            .iter()
            .any(|r| !(0.0..=MAX_COST).contains(&r.cost) || !share(r.pass))
    {
        return Err("bad_ladder".into());
    }
    if rung >= ladder.len() {
        return Err("bad_rung".into());
    }
    if !share(pass) || !share(gain) || !share(demand) {
        return Err("bad_share".into());
    }
    let after = (pass + gain).min(1.0);
    let saved = demand * (climb(ladder, rung, pass) - climb(ladder, rung, after));
    // Bounded by MAX_RUNGS * (MAX_COST + 4) * 1e6 < i64::MAX, so the cast is exact in range.
    Ok((saved * 1e6).round() as i64)
}

/// The pilot whose student improved most on the shared held-out rows. Runs that fail the gate never win, so the
/// answer can be "none of them".
///
/// # Errors
/// `pilots_differ` when the runs were not measured on the same held-out rows from the same start.
pub fn best_pilot(runs: &[Run]) -> Result<Option<usize>, String> {
    if let Some(first) = runs.first() {
        // SECURITY: a pilot measured on easier rows would win unfairly (CWE-345).
        if runs.iter().any(|r| {
            r.heldout_sha256 != first.heldout_sha256
                || r.student_base != first.student_base
                || r.loss_before_micro != first.loss_before_micro
        }) {
            return Err("pilots_differ".into());
        }
    }
    Ok(runs
        .iter()
        .enumerate()
        .filter(|(_, r)| gate(r.loss_before_micro, r.loss_after_micro, r.answers.as_ref()))
        .min_by(|(_, a), (_, b)| {
            // Same start, so the lowest loss is the largest gain; the teacher id breaks a tie the same way everywhere.
            (a.loss_after_micro, &a.teacher_base).cmp(&(b.loss_after_micro, &b.teacher_base))
        })
        .map(|(i, _)| i))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::tests::run;

    #[test]
    fn cost_matches_a_hand_calculation() {
        // Three rungs of the Go prior with only hard tasks: 5 + 0.95*12 + 0.95*0.675*68.
        let l: Vec<Rung> = [(1.0, 0.05), (8.0, 0.325), (64.0, 0.90)]
            .map(|(cost, pass)| Rung { cost, pass })
            .to_vec();
        let want = 5.0 + 0.95 * 12.0 + 0.95 * 0.675 * 68.0;
        assert!((climb(&l, 0, 0.05) - want).abs() < 1e-9);
        // The last rung has nowhere to climb.
        assert!((climb(&l, 2, 0.1) - 68.0).abs() < 1e-9);
        // Gain 0.2 at the bottom saves 0.2 of everything above it.
        let saved = 0.2 * (12.0 + 0.675 * 68.0);
        assert_eq!(
            priority_micro(&l, 0, 0.05, 0.2, 1.0).unwrap(),
            (saved * 1e6_f64).round() as i64
        );
    }

    #[test]
    fn small_models_and_busy_task_classes_come_first() {
        let l = default_ladder();
        let p = |rung, gain, demand| priority_micro(&l, rung, 0.4, gain, demand).unwrap();
        assert!(p(0, 0.1, 0.5) > p(0, 0.05, 0.5));
        assert!(p(0, 0.1, 0.5) > p(0, 0.1, 0.25));
        assert!(p(2, 0.1, 0.5) > 0);
        // Nothing sits above the top rung, so teaching it saves no climb.
        assert_eq!(p(3, 0.1, 0.5), 0);
        assert_eq!(p(0, 0.0, 1.0), 0);
    }

    #[test]
    fn bad_numbers_are_refused() {
        let l = default_ladder();
        for (r, p, g, d) in [
            (4, 0.5, 0.1, 1.0),
            (0, f64::NAN, 0.1, 1.0),
            (0, 0.5, -0.1, 1.0),
            (0, 0.5, 0.1, 1.1),
            (0, 0.5, f64::INFINITY, 1.0),
        ] {
            assert!(priority_micro(&l, r, p, g, d).is_err());
        }
        assert!(priority_micro(&[], 0, 0.5, 0.1, 1.0).is_err());
        let nan = [Rung {
            cost: f64::NAN,
            pass: 0.5,
        }];
        assert!(priority_micro(&nan, 0, 0.5, 0.1, 1.0).is_err());
    }

    #[test]
    fn the_best_student_wins_not_the_best_teacher() {
        let after = |teacher: &str, loss| Run {
            teacher_base: teacher.repeat(32),
            loss_after_micro: loss,
            ..run()
        };
        let start = run().loss_before_micro;
        let pilots = [
            after("aa", start - start / 20),
            after("bb", start / 2),
            after("cc", start + 1),
        ];
        assert_eq!(best_pilot(&pilots), Ok(Some(1)));
        // Under one percent of gain nobody wins.
        assert_eq!(best_pilot(&[after("aa", start - start / 200)]), Ok(None));
        assert_eq!(best_pilot(&[]), Ok(None));
        // Ties go to the lower teacher id in any order.
        assert_eq!(
            best_pilot(&[after("bb", start / 2), after("aa", start / 2)]),
            Ok(Some(1))
        );
        let mut other = after("bb", 1);
        other.heldout_sha256 = "ee".repeat(32);
        assert!(best_pilot(&[after("aa", start / 2), other]).is_err());
    }
}
