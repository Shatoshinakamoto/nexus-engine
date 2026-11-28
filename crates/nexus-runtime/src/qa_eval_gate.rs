// =============================================================================
// File: crates/nexus-runtime/src/qa_eval_gate.rs
// @security CWE-345 / NIST SP 800-53 CA-7 / SI-7: mandatory pre-release evaluation availability gate.
// Purpose: Evaluation gate for produced models (`UNX-QA-10`, P9): the same
//          suite run on the base and on the output per modality, with the
//          results in the production record; no produced model reaches
//          `available` without a report, and each report states what was
//          not measured.
// Inputs:  A produced model's modality, its base and its output, and the
//          suite that decides it.
// Outputs: An `EvaluationReport` (base score, output score, threshold,
//          what was not measured) and the availability gate.
// Trust boundary: The evaluation is a recorded measurement. A produced
//          model reaches `available` only with a report; the report
//          states what was not measured, so the gate never claims more
//          than was measured (`UNX-QA-10`, `UNX-QA-03`).
// Security controls:
//   - UNX-QA-10: the same suite is run on the base and on the output per
//     modality - held-out loss and task suites for text, a fixed prompt
//     set with reference outputs for image and video, error rate and a
//     listening check for speech - and the results go in the production
//     record.
//   - UNX-QA-10: no produced model reaches `available` without a report,
//     and each report states what was not measured.
// Dependencies: `serde`, `std::collections`.
// =============================================================================

//! `UNX-QA-10`: the evaluation gate for produced models. The same suite is
//! run on the **base** and on the **output** per modality - held-out loss
//! and task suites for text, a fixed prompt set with reference outputs
//! for image and video, error rate and a listening check for speech - and
//! the results go in the production record. **No produced model reaches
//! `available` without a report, and each report states what was not
//! measured.**

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// The suite id every `UNX-QA-10` report carries.
pub const QA10_SUITE_ID: &str = "qa-10-eval-suite";

/// How much worse than the base (relative) an output may score and still
/// pass: 5 %. A recommended default; all four primary metrics are
/// lower-is-better.
pub const REGRESSION_TOLERANCE: f64 = 0.05;

/// The modality a produced model is evaluated in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Modality {
    /// Text: held-out loss and task suites.
    Text,
    /// Image: a fixed prompt set with reference outputs.
    Image,
    /// Video: a fixed prompt set with reference outputs.
    Video,
    /// Speech: error rate and a listening check.
    Speech,
}

impl Modality {
    /// The stable string the report carries.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Image => "image",
            Self::Video => "video",
            Self::Speech => "speech",
        }
    }

    /// The primary metric the suite measures for this modality.
    pub fn primary_metric(self) -> &'static str {
        match self {
            Self::Text => "held-out-loss",
            Self::Image => "fid",
            Self::Video => "fvd",
            Self::Speech => "wer",
        }
    }
}

/// The availability a produced model can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Availability {
    /// The model may be used: it has a passing report.
    Available,
    /// The model is held back: it has no report, or a report that did not
    /// pass and was not accepted.
    Blocked,
}

impl Availability {
    /// The stable string the gate returns.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Available => "available",
            Self::Blocked => "blocked",
        }
    }
}

/// One `UNX-QA-10` evaluation report: the same suite run on the base and
/// on the output, the threshold, and what was not measured.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvaluationReport {
    /// The suite id (`qa-10-eval-suite`).
    pub suite_id: String,
    /// The modality.
    pub modality: Modality,
    /// The primary metric measured.
    pub primary_metric: String,
    /// The score the **base** got on the same suite.
    pub base_score: f64,
    /// The score the **output** got on the same suite.
    pub output_score: f64,
    /// Whether the output passed the threshold.
    pub passed_threshold: bool,
    /// Whether a below-threshold output was explicitly accepted.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_accepted_below_threshold: Option<bool>,
    /// What was **not** measured (the honest disclosure; never empty).
    pub not_measured: Vec<String>,
}

impl EvaluationReport {
    /// Validates a report: the suite is the `UNX-QA-10` suite, both the
    /// base and the output were run (the scores are finite), and the
    /// report states what was not measured.
    pub fn validate(&self) -> Result<(), String> {
        if self.suite_id != QA10_SUITE_ID {
            return Err(format!("qa10-suite-mismatch:{}", self.suite_id));
        }
        if !self.base_score.is_finite() || !self.output_score.is_finite() {
            return Err("qa10-scores-not-measured".to_string());
        }
        if self.not_measured.is_empty() {
            return Err("qa10-report-must-state-not-measured".to_string());
        }
        Ok(())
    }

    /// True when the output is no worse than the base by more than
    /// [`REGRESSION_TOLERANCE`] (relative). Every primary metric here
    /// (held-out loss, FID, FVD, WER) is lower-is-better.
    pub fn scores_within_tolerance(&self) -> bool {
        self.output_score <= self.base_score + REGRESSION_TOLERANCE * self.base_score.abs()
    }

    /// The availability this report authorizes: `available` only when the
    /// output passed the threshold, or a below-threshold output was
    /// explicitly accepted.
    pub fn authorize(&self) -> Availability {
        // SECURITY (W5-F15): the caller's `passed_threshold` is a claim, not evidence. It is honoured only when
        // the recorded scores agree with it, so a report that says "passed" over a clearly worse output is still
        // `blocked` unless a person accepted it (UNX-QA-10; CWE-345, NIST SI-10).
        if (self.passed_threshold && self.scores_within_tolerance())
            || self.user_accepted_below_threshold == Some(true)
        {
            Availability::Available
        } else {
            Availability::Blocked
        }
    }
}

/// Builds a `UNX-QA-10` report from the base and output scores of the
/// same suite. The report always states what was not measured.
pub fn build_report(
    modality: Modality,
    base_score: f64,
    output_score: f64,
    passed_threshold: bool,
    user_accepted_below_threshold: Option<bool>,
    not_measured: Vec<String>,
) -> Result<EvaluationReport, String> {
    let mut report = EvaluationReport {
        suite_id: QA10_SUITE_ID.to_string(),
        modality,
        primary_metric: modality.primary_metric().to_string(),
        base_score,
        output_score,
        passed_threshold,
        user_accepted_below_threshold,
        not_measured,
    };
    // The honest disclosure is never empty: if the caller left it empty,
    // the open-ended safety/robustness items are stated as not measured.
    if report.not_measured.is_empty() {
        report
            .not_measured
            .push("open-ended-human-safety-and-adversarial-robustness".to_string());
    }
    report.validate()?;
    Ok(report)
}

/// The availability gate (`UNX-QA-10`): **no produced model reaches
/// `available` without a report.** A model with no report is `blocked`;
/// a model with a report is `available` only when the report authorizes
/// it.
pub fn availability_gate(report: Option<&EvaluationReport>) -> Result<Availability, String> {
    let Some(report) = report else {
        return Err(
            "qa10-no-report:a produced model cannot reach available without a report".to_string(),
        );
    };
    report.validate()?;
    Ok(report.authorize())
}

/// The `UNX-QA-10` reports for the produced models, one per output
/// digest; bounded, in memory only.
#[derive(Debug, Clone, Default)]
pub struct QaEvalGate {
    reports: BTreeMap<String, EvaluationReport>,
}

impl QaEvalGate {
    /// The maximum stored reports.
    pub const MAX_REPORTS: usize = 256;

    /// Records one report for one produced model; a duplicate output
    /// digest is refused.
    pub fn record(&mut self, output_digest: &str, report: EvaluationReport) -> Result<(), String> {
        report.validate()?;
        if self.reports.len() >= Self::MAX_REPORTS {
            return Err(format!(
                "qa10-reports-cap-hit:{}>{}",
                self.reports.len(),
                Self::MAX_REPORTS
            ));
        }
        if self.reports.contains_key(output_digest) {
            return Err(format!("qa10-report-duplicate:{output_digest}"));
        }
        self.reports.insert(output_digest.to_string(), report);
        Ok(())
    }

    /// The report for one produced model.
    pub fn report_for(&self, output_digest: &str) -> Option<&EvaluationReport> {
        self.reports.get(output_digest)
    }

    /// The availability of one produced model: `blocked` without a
    /// report (the gate refuses), `available` only with an authorizing
    /// report.
    pub fn availability(&self, output_digest: &str) -> Result<Availability, String> {
        availability_gate(self.report_for(output_digest))
    }

    /// All the stored reports.
    pub fn all(&self) -> &BTreeMap<String, EvaluationReport> {
        &self.reports
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text_report(output: f64, passed: bool) -> EvaluationReport {
        build_report(
            Modality::Text,
            10.0,
            output,
            passed,
            None,
            vec!["adversarial-robustness".to_string()],
        )
        .unwrap()
    }

    #[test]
    fn the_same_suite_runs_on_the_base_and_the_output() {
        // The acceptance: the same suite is run on the base and on the
        // output per modality.
        let report = text_report(8.5, true);
        assert_eq!(report.suite_id, QA10_SUITE_ID);
        assert_eq!(report.modality, Modality::Text);
        assert_eq!(report.primary_metric, "held-out-loss");
        assert_eq!(report.base_score, 10.0);
        assert_eq!(report.output_score, 8.5);
        // The base and the output both carry a measured score.
        assert!(report.base_score.is_finite());
        assert!(report.output_score.is_finite());
    }

    #[test]
    fn every_modality_names_its_suite() {
        for (modality, metric) in [
            (Modality::Text, "held-out-loss"),
            (Modality::Image, "fid"),
            (Modality::Video, "fvd"),
            (Modality::Speech, "wer"),
        ] {
            let report =
                build_report(modality, 1.0, 0.9, true, None, vec!["x".to_string()]).unwrap();
            assert_eq!(report.primary_metric, metric);
            assert_eq!(report.suite_id, QA10_SUITE_ID);
        }
    }

    #[test]
    fn no_model_reaches_available_without_a_report() {
        // The acceptance: no produced model reaches `available` without a
        // report.
        let gate = QaEvalGate::default();
        let err = gate.availability("deadbeef").unwrap_err();
        assert!(err.starts_with("qa10-no-report:"), "{err}");
        assert!(err.contains("cannot reach available"));
        // The gate-level function refuses too.
        assert!(availability_gate(None).is_err());
    }

    #[test]
    fn a_passing_report_reaches_available() {
        let mut gate = QaEvalGate::default();
        let out = "a".repeat(64);
        gate.record(&out, text_report(8.5, true)).unwrap();
        assert_eq!(gate.availability(&out).unwrap(), Availability::Available);
        assert_eq!(
            availability_gate(gate.report_for(&out)).unwrap(),
            Availability::Available
        );
    }

    #[test]
    fn a_below_threshold_report_is_blocked_unless_accepted() {
        let mut gate = QaEvalGate::default();
        let out = "b".repeat(64);
        // Below threshold, not accepted: blocked.
        gate.record(&out, text_report(12.0, false)).unwrap();
        assert_eq!(gate.availability(&out).unwrap(), Availability::Blocked);
        // Below threshold, explicitly accepted: available.
        let out2 = "c".repeat(64);
        let accepted = build_report(
            Modality::Text,
            10.0,
            12.0,
            false,
            Some(true),
            vec!["adversarial-robustness".to_string()],
        )
        .unwrap();
        gate.record(&out2, accepted).unwrap();
        assert_eq!(gate.availability(&out2).unwrap(), Availability::Available);
    }

    #[test]
    fn each_report_states_what_was_not_measured() {
        // The acceptance: each report states what was not measured.
        let report = text_report(8.5, true);
        assert!(!report.not_measured.is_empty());
        assert!(report
            .not_measured
            .iter()
            .any(|n| n.contains("adversarial")));

        // A report with an empty disclosure is refused, and the builder
        // fills the honest default.
        let filled = build_report(Modality::Image, 1.0, 0.9, true, None, vec![]).unwrap();
        assert!(!filled.not_measured.is_empty());
        let mut empty = filled.clone();
        empty.not_measured.clear();
        assert_eq!(
            empty.validate().unwrap_err(),
            "qa10-report-must-state-not-measured"
        );
    }

    #[test]
    fn a_report_without_both_scores_is_refused() {
        let mut report = text_report(8.5, true);
        report.base_score = f64::NAN;
        assert_eq!(report.validate().unwrap_err(), "qa10-scores-not-measured");
    }

    #[test]
    fn the_store_keeps_one_report_per_model() {
        let mut gate = QaEvalGate::default();
        let out = "d".repeat(64);
        gate.record(&out, text_report(8.5, true)).unwrap();
        assert!(gate.report_for(&out).is_some());
        assert_eq!(
            gate.record(&out, text_report(8.5, true)).unwrap_err(),
            format!("qa10-report-duplicate:{out}")
        );
    }

    #[test]
    fn a_wrong_suite_is_refused() {
        let mut report = text_report(8.5, true);
        report.suite_id = "some-other-suite".to_string();
        assert_eq!(
            report.validate().unwrap_err(),
            "qa10-suite-mismatch:some-other-suite"
        );
    }

    #[test]
    fn a_claimed_pass_over_a_worse_output_is_blocked() {
        // W5-F15: lower is better; output 5.0 vs base 1.0 cannot be "passed".
        let worse =
            build_report(Modality::Text, 1.0, 5.0, true, None, vec!["x".to_string()]).unwrap();
        assert_eq!(
            availability_gate(Some(&worse)).unwrap(),
            Availability::Blocked
        );
        let better =
            build_report(Modality::Text, 1.0, 0.9, true, None, vec!["x".to_string()]).unwrap();
        assert_eq!(
            availability_gate(Some(&better)).unwrap(),
            Availability::Available
        );
        // A person may still accept a regression explicitly.
        let accepted = build_report(
            Modality::Text,
            1.0,
            5.0,
            false,
            Some(true),
            vec!["x".to_string()],
        )
        .unwrap();
        assert_eq!(
            availability_gate(Some(&accepted)).unwrap(),
            Availability::Available
        );
    }
}
