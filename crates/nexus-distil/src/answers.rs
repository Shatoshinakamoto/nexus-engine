// =============================================================================
// File: crates/nexus-distil/src/answers.rs
// Purpose: the answer check of a lesson (plan row DST-14). The student answers the same held-out rows before and after
//          training. This file says what the row-by-row outcome proves: the lesson made the answers worse, better, or
//          neither can be told from chance. It also says how many rows a lesson needs before a gain of a given size
//          can show at all. `record::gate` uses the first part, so every reader of a result record decides alike.
// Inputs / trust boundaries: counts from a result or check record (UNTRUSTED, any u32) and numbers a person typed.
// Outputs: yes or no, a verdict word, a row count. Nothing is read or written.
// Security controls: CWE-345 (the keep rule is integer-only, so a Rust reader, the Go reader and any auditor compute
//          the same answer from the signed counts), CWE-190 (128-bit products, no overflow for any u32 input), CWE-20
//          (the planning numbers are range-checked). No randomness.
// Dependencies: none beyond the crate's own `select` (one rule for "A is better than B" everywhere).
// =============================================================================

//! What paired answers prove, and how many rows it takes.

use crate::select::{proves, Rule};

/// 1.96 squared, in ten-thousandths: the 95 % bound that the choice of a teacher uses too.
const Z_SQUARED_E4: u128 = 38_416;
/// Normal quantiles of the planning formula: the 95 % bound, 80 % and 90 % power.
const Z_BOUND: f64 = 1.96;
const Z_POWER_80: f64 = 0.8416;
const Z_POWER_90: f64 = 1.2816;
/// Most rows `rows_needed` answers with; more than that is not a held-out set but a benchmark of its own.
pub const MAX_PLANNED_ROWS: u64 = 1_000_000;

/// Whether `a` rows against `b` rows is more than chance explains: the Wilson 95 % lower bound of `a / (a + b)` lies
/// above one half. For that bound this is the same as `(a - b)^2 > 1.96^2 * (a + b)` with `a > b`, which needs no
/// floating point.
///
/// Security: pure integers, so the answer is the same on every machine and in every language (CWE-345).
pub fn clearly_more(a: u64, b: u64) -> bool {
    a > b && {
        let d = u128::from(a - b);
        let right = Z_SQUARED_E4 * (u128::from(a) + u128::from(b));
        // A square too large for 128 bits is larger than anything on the right (CWE-190).
        (d * d).checked_mul(10_000).is_none_or(|left| left > right)
    }
}

/// What the same rows, answered before and after a lesson, say. `wins`: wrong before, right after. `losses`: right
/// before, wrong after. `rows`: all rows that were answered.
///
/// * `worse`: the lost answers are more than chance explains. The gate drops such a lesson.
/// * `better`: the won answers pass the rule that lets one model teach another (`select::proves` with the local
///   rule: at least 100 rows, at least 6 changed answers, a gain of at least 2 %, Wilson bound above one half).
/// * `no_clear_difference`: neither.
pub fn verdict(wins: u32, losses: u32, rows: u32) -> &'static str {
    let gain_micro = (i64::from(wins) - i64::from(losses)) * 1_000_000 / i64::from(rows.max(1));
    if clearly_more(losses.into(), wins.into()) {
        "worse"
    } else if proves(
        u64::from(wins),
        u64::from(losses),
        u64::from(rows),
        gain_micro,
        &Rule::LOCAL,
    ) {
        "better"
    } else {
        "no_clear_difference"
    }
}

/// Held-out rows a lesson needs so that a true gain shows as `better` with the given chance.
///
/// * `gain_permille` - the gain to detect, in answers per thousand (50 = 5 points), 20..=1000. Under 2 % the rule
///   never calls a lesson better, whatever the rows.
/// * `differ_permille` - share of rows whose answer changes at all, right to wrong or wrong to right; at least the
///   gain, at most 1000. More changed answers mean more noise and more rows.
/// * `power_percent` - 80 or 90: how often a true gain of that size is seen.
///
/// The count comes from the normal approximation of the paired test (McNemar), never below the rule's own floors.
/// It is a planning aid, not part of any record.
///
/// # Errors
/// `bad_gain`, `bad_differ`, `bad_power`, `too_many_rows`.
pub fn rows_needed(
    gain_permille: u32,
    differ_permille: u32,
    power_percent: u32,
) -> Result<u64, String> {
    // SECURITY: allow-listed ranges before any arithmetic (CWE-20); the float maths below then cannot divide by zero
    // or take the root of a negative number.
    if !(20..=1000).contains(&gain_permille) {
        return Err("bad_gain".into());
    }
    if !(gain_permille..=1000).contains(&differ_permille) {
        return Err("bad_differ".into());
    }
    let z_power = match power_percent {
        80 => Z_POWER_80,
        90 => Z_POWER_90,
        _ => return Err("bad_power".into()),
    };
    let (gain, differ) = (
        f64::from(gain_permille) / 1000.0,
        f64::from(differ_permille) / 1000.0,
    );
    let root = Z_BOUND * differ.sqrt() + z_power * (differ - gain * gain).max(0.0).sqrt();
    let by_power = (root * root / (gain * gain)).ceil();
    // The rule's floors: 100 rows, and 6 changed answers expected.
    let by_changes = (6.0 / differ).ceil();
    let rows = by_power.max(by_changes).max(Rule::LOCAL.min_items as f64);
    if !rows.is_finite() || rows > MAX_PLANNED_ROWS as f64 {
        return Err("too_many_rows".into());
    }
    // In range by the check above, so the cast is exact.
    Ok(rows as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_share::vote::wilson_lower;

    #[test]
    fn the_integer_rule_is_the_wilson_bound() {
        for decided in 1..=300u64 {
            for a in 0..=decided {
                let b = decided - a;
                assert_eq!(
                    clearly_more(a, b),
                    wilson_lower(a, b) > 0.5 + 1e-12,
                    "{a} against {b}"
                );
            }
        }
        // The largest counts a record can hold do not overflow.
        assert!(clearly_more(u64::MAX, 0));
        assert!(!clearly_more(u64::MAX - 1, u64::MAX));
        assert!(!clearly_more(u64::MAX, u64::MAX - 1));
        // 337 against 288 lies exactly on the bound: (49 * 100)^2 == 38416 * 625. Not above it, so not clear.
        assert!(!clearly_more(337, 288));
        assert!(clearly_more(338, 287));
    }

    #[test]
    fn one_answer_of_twenty_decides_nothing() {
        // The first real run: 12 right before, 11 after.
        assert_eq!(verdict(2, 3, 20), "no_clear_difference");
        assert_eq!(verdict(0, 1, 20), "no_clear_difference");
        // Three lost answers and none won can still be chance; four cannot.
        assert_eq!(verdict(0, 3, 20), "no_clear_difference");
        assert_eq!(verdict(0, 4, 20), "worse");
        assert_eq!(verdict(22, 38, 300), "worse");
        assert_eq!(verdict(23, 37, 300), "no_clear_difference");
    }

    #[test]
    fn better_needs_the_proof_a_teacher_needs() {
        assert_eq!(verdict(38, 22, 300), "better");
        // Clear by the bound, but on fewer than 100 rows.
        assert_eq!(verdict(8, 0, 60), "no_clear_difference");
        // Fewer than 6 changed answers.
        assert_eq!(verdict(5, 0, 100), "no_clear_difference");
        // A gain under 2 %: 1.8 % here, although the bound is passed.
        assert_eq!(verdict(9, 0, 500), "no_clear_difference");
        assert_eq!(verdict(10, 0, 500), "better");
        assert_eq!(verdict(0, 0, 0), "no_clear_difference");
    }

    #[test]
    fn rows_for_a_gain_follow_the_paired_test() {
        // Checked against a simulation of the rule (the test below, plan section 4.1): about 80 % of the lessons
        // with a true gain of that size come out as better at these row counts.
        assert_eq!(rows_needed(50, 250, 80), Ok(783));
        assert_eq!(rows_needed(50, 350, 80), Ok(1097));
        assert_eq!(rows_needed(80, 250, 80), Ok(305));
        assert_eq!(rows_needed(50, 250, 90), Ok(1047));
        // Never under the rule's 100 rows.
        assert_eq!(rows_needed(300, 300, 80), Ok(100));
        for (gain, differ, power, code) in [
            (19, 250, 80, "bad_gain"),
            (1001, 1000, 80, "bad_gain"),
            (50, 49, 80, "bad_differ"),
            (50, 1001, 80, "bad_differ"),
            (50, 250, 85, "bad_power"),
        ] {
            assert_eq!(rows_needed(gain, differ, power), Err(code.to_string()));
        }
    }

    /// A small fixed-seed generator for the simulation below (xorshift64*). Test only: nothing secret is drawn, so
    /// this is not a place for a CSPRNG, and a fixed seed keeps the test the same on every machine.
    struct Rng(u64);

    impl Rng {
        /// The next number in 0..1.
        fn unit(&mut self) -> f64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 11) as f64 / (1u64 << 53) as f64
        }
    }

    /// Share of `runs` simulated lessons for which `hit(wins, losses)` holds, when each of `rows` answers is won
    /// with probability `win` and lost with probability `loss`.
    fn share(
        rng: &mut Rng,
        runs: u32,
        rows: u32,
        win: f64,
        loss: f64,
        hit: impl Fn(u32, u32) -> bool,
    ) -> f64 {
        let mut hits = 0u32;
        for _ in 0..runs {
            let (mut w, mut l) = (0u32, 0u32);
            for _ in 0..rows {
                let x = rng.unit();
                if x < win {
                    w += 1;
                } else if x < win + loss {
                    l += 1;
                }
            }
            hits += u32::from(hit(w, l));
        }
        f64::from(hits) / f64::from(runs)
    }

    #[test]
    fn a_simulation_agrees_with_the_row_counts() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        // A true gain of 5 points with 25 % changed answers (15 % won, 10 % lost) on the 783 rows `rows_needed` names:
        // about four lessons of five are called better.
        let proven = share(&mut rng, 2000, 783, 0.15, 0.10, |w, l| {
            verdict(w, l, 783) == "better"
        });
        assert!((0.76..=0.84).contains(&proven), "{proven}");
        // The same lesson on 100 rows is proven in fewer than two runs of five.
        let few = share(&mut rng, 2000, 100, 0.15, 0.10, |w, l| {
            verdict(w, l, 100) == "better"
        });
        assert!(few < 0.35, "{few}");
        // A lesson that changes answers without helping (10 % won, 10 % lost), 20 rows checked. Row by row it is
        // dropped in fewer than 5 lessons of 100. Comparing the two totals, the rule before DST-14, dropped it
        // whenever one more answer was lost than won: more than 30 of 100.
        let dropped = share(&mut rng, 4000, 20, 0.10, 0.10, |w, l| {
            verdict(w, l, 20) == "worse"
        });
        assert!(dropped < 0.05, "{dropped}");
        let by_totals = share(&mut rng, 4000, 20, 0.10, 0.10, |w, l| l > w);
        assert!(by_totals > 0.30, "{by_totals}");
    }
}
