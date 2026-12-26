//! `UNX-QA-04`: speech measures on a public sample set, published with
//! hardware and settings.
//!
//! `UNX-RUN-06` published the metrics registry and the WER/CER scorer.
//! This module owns the **measurement protocol**:
//!
//! - the **public sample sets**: two well-known public speech corpora the
//!   measures are defined against, each with its id, licence, size and
//!   which metric it decides. A publication must name a declared set -
//!   numbers on a private set are not comparable and are refused;
//! - the **publication record**: the sample set id, the metric, the value,
//!   the hardware (the machine that produced the number) and the settings
//!   (engine version, model, language, decode flags), plus the run date.
//!   The validation refuses a record without hardware or settings - the
//!   row's acceptance is enforced by the record shape, not by discipline;
//! - the **bounded report store**: publications accumulate with their
//!   provenance, oldest first, capped.
//!
//! No measurement runs in the sandbox (no speech backend, no target
//! hardware): the reports list starts empty and the protocol states that
//! honestly. When the isolated engine runs, a publication is a validated
//! record away from being citable.

use serde::{Deserialize, Serialize};
use serde_json::json;

/// Most stored publication reports (`CWE-400`).
pub const MAX_REPORTS: usize = 64;
/// Most bytes one settings string may carry.
pub const MAX_SETTINGS_BYTES: usize = 1024;
/// Most bytes one hardware string may carry.
pub const MAX_HARDWARE_BYTES: usize = 512;

/// One public sample set the measures are defined against.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SampleSet {
    /// Stable id a publication must cite.
    pub id: &'static str,
    /// What the set contains, in plain words.
    pub contents: &'static str,
    /// The licence the set is distributed under.
    pub licence: &'static str,
    /// The metric(s) the set decides.
    pub metric: &'static str,
    /// The task family the set exercises.
    pub task: &'static str,
}

/// The declared public sample sets, in protocol order.
pub fn sample_sets() -> &'static [SampleSet] {
    static SETS: &[SampleSet] = &[
        SampleSet {
            id: "librispeech-test-clean",
            contents: "the LibriSpeech test-clean split: read English audiobooks, 2620 utterances, the standard WER reference set",
            licence: "CC-BY-4.0",
            metric: "WER / CER (scored by the runtime's Levenshtein scorer)",
            task: "speech-to-text",
        },
        SampleSet {
            id: "ljspeech-1.1",
            contents: "the LJSpeech-1.1 corpus: 13100 short English clips read from non-fiction and splits of text, the standard TTS reference set",
            licence: "CC-BY-4.0",
            metric: "RTF / TTFA measured; intelligibility scored by WER against the transcripts (round-trip STT)",
            task: "text-to-speech",
        },
    ];
    SETS
}

/// True when the id names a declared sample set.
pub fn is_declared_set(id: &str) -> bool {
    sample_sets().iter().any(|s| s.id == id)
}

/// One publication record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpeechReport {
    /// The declared sample set id (`librispeech-test-clean`, `ljspeech-1.1`).
    pub sample_set: String,
    /// The metric id (`WER`, `CER`, `RTF`, `TTFA`).
    pub metric: String,
    /// The measured value (WER/CER as a ratio; RTF a factor; TTFA ms).
    pub value: f64,
    /// The machine that produced the number (cpu model, accelerator, ram).
    pub hardware: String,
    /// The engine version, model, language and decode flags.
    pub settings: String,
    /// The run date, ISO 8601 (`YYYY-MM-DD`).
    pub run_date: String,
}

impl SpeechReport {
    /// Validates one record against the protocol: a declared set, a
    /// metric that matches the set's task, a value in the metric's range,
    /// and the hardware + settings the acceptance requires.
    pub fn validate(&self) -> Result<(), String> {
        if !is_declared_set(&self.sample_set) {
            return Err(format!("sample-set-undeclared:{}", self.sample_set));
        }
        let set = sample_sets()
            .iter()
            .find(|s| s.id == self.sample_set)
            .expect("checked above");
        let metric = self.metric.trim().to_ascii_uppercase();
        let allowed: &[&str] = if set.task == "speech-to-text" {
            &["WER", "CER"]
        } else {
            &["RTF", "TTFA", "WER"]
        };
        if !allowed.contains(&metric.as_str()) {
            return Err(format!(
                "metric-mismatch:{} not scored on {}",
                metric, self.sample_set
            ));
        }
        if !self.value.is_finite() || self.value < 0.0 {
            return Err("value-not-finite".to_string());
        }
        if metric == "WER" || metric == "CER" {
            // A WER above 10 is a transcription failure, not a measure.
            if self.value > 10.0 {
                return Err(format!("value-out-of-range:{}>10", self.value));
            }
        } else if metric == "TTFA" && self.value > 3_600_000.0 {
            return Err("value-out-of-range:ttfa-over-an-hour".to_string());
        }
        let hardware = self.hardware.trim();
        if hardware.is_empty() {
            return Err("hardware-required".to_string());
        }
        if hardware.len() > MAX_HARDWARE_BYTES {
            return Err(format!(
                "hardware-too-long:{}>{}",
                hardware.len(),
                MAX_HARDWARE_BYTES
            ));
        }
        if self.hardware.chars().any(|c| c.is_control()) {
            return Err("hardware-not-display-safe".to_string());
        }
        let settings = self.settings.trim();
        if settings.is_empty() {
            return Err("settings-required".to_string());
        }
        if settings.len() > MAX_SETTINGS_BYTES {
            return Err(format!(
                "settings-too-long:{}>{}",
                settings.len(),
                MAX_SETTINGS_BYTES
            ));
        }
        if self.settings.chars().any(|c| c.is_control()) {
            return Err("settings-not-display-safe".to_string());
        }
        // The date must be a plain ISO 8601 day.
        let date = self.run_date.trim();
        let parts: Vec<&str> = date.split('-').collect();
        if parts.len() != 3
            || parts[0].len() != 4
            || parts[1].len() != 2
            || parts[2].len() != 2
            || !parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(format!("run-date-invalid:{date}"));
        }
        Ok(())
    }
}

/// The bounded report store.
#[derive(Debug, Clone, Default)]
pub struct ReportStore {
    reports: Vec<SpeechReport>,
}

impl ReportStore {
    /// Records one publication after validation; the store is capped.
    pub fn record(&mut self, report: SpeechReport) -> Result<usize, String> {
        report.validate()?;
        if self.reports.len() >= MAX_REPORTS {
            return Err(format!(
                "reports-cap-hit:{}>{}",
                self.reports.len(),
                MAX_REPORTS
            ));
        }
        self.reports.push(report);
        Ok(self.reports.len())
    }

    /// The stored reports, oldest first.
    pub fn list(&self) -> &[SpeechReport] {
        &self.reports
    }

    /// The number of stored reports.
    pub fn len(&self) -> usize {
        self.reports.len()
    }

    /// True when nothing has been published yet (the honest default).
    pub fn is_empty(&self) -> bool {
        self.reports.is_empty()
    }
}

/// The protocol served on `GET /v1/nexus/speech/protocol`.
pub fn protocol_json() -> serde_json::Value {
    json!({
        "sample_sets": sample_sets(),
        "record_fields": {
            "sample_set": "a declared set id - private sets are refused (numbers must be comparable)",
            "metric": "WER | CER for speech-to-text; RTF | TTFA (or round-trip WER) for text-to-speech",
            "value": "the measured number, in the metric's range",
            "hardware": "required: the machine that produced the number",
            "settings": "required: engine version, model, language, decode flags",
            "run_date": "ISO 8601 day (YYYY-MM-DD)",
        },
        "scorer": "WER/CER computed by the runtime's bounded Levenshtein scorer (POST /v1/nexus/speech/score)",
        "status": "no measurement runs exist yet: the speech backend is user-installed and no target hardware has run the protocol; the reports list starts empty and every future record is validated to carry hardware and settings",
        "caps": {
            "max_reports": MAX_REPORTS,
            "max_settings_bytes": MAX_SETTINGS_BYTES,
            "max_hardware_bytes": MAX_HARDWARE_BYTES,
        },
    })
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_report() -> SpeechReport {
        SpeechReport {
            sample_set: "librispeech-test-clean".to_string(),
            metric: "WER".to_string(),
            value: 0.062,
            hardware: "AMD Ryzen 7 5800X, 32 GiB RAM, no accelerator".to_string(),
            settings: "whisper.cpp b4500, ggml-base.en-q5_1, language en, threads 8, beam 5"
                .to_string(),
            run_date: "2026-11-27".to_string(),
        }
    }

    #[test]
    fn a_valid_report_records_and_lists() {
        let mut store = ReportStore::default();
        assert!(store.is_empty());
        let len = store.record(valid_report()).expect("records");
        assert_eq!(len, 1);
        assert_eq!(store.list()[0].metric, "WER");
        assert_eq!(store.list()[0].value, 0.062);
        assert!(!store.is_empty());
    }

    #[test]
    fn the_acceptance_is_enforced_by_the_record_shape() {
        let mut store = ReportStore::default();
        // No hardware: refused - the acceptance is the shape, not discipline.
        let mut report = valid_report();
        report.hardware = "  ".to_string();
        assert_eq!(store.record(report).unwrap_err(), "hardware-required");
        // No settings: refused.
        let mut report = valid_report();
        report.settings = "".to_string();
        assert_eq!(store.record(report).unwrap_err(), "settings-required");
        // An undeclared sample set: refused (numbers must be comparable).
        let mut report = valid_report();
        report.sample_set = "my-private-reads".to_string();
        assert!(store
            .record(report)
            .unwrap_err()
            .contains("sample-set-undeclared:my-private-reads"));
        // A metric that does not match the set's task: refused.
        let mut report = valid_report();
        report.metric = "RTF".to_string();
        assert!(store
            .record(report)
            .unwrap_err()
            .contains("metric-mismatch:RTF not scored on librispeech-test-clean"));
        // An out-of-range WER: refused.
        let mut report = valid_report();
        report.value = 42.0;
        assert!(store
            .record(report)
            .unwrap_err()
            .contains("value-out-of-range:42"));
        // A malformed date: refused.
        let mut report = valid_report();
        report.run_date = "November 27".to_string();
        assert!(store
            .record(report)
            .unwrap_err()
            .contains("run-date-invalid:November 27"));
        // Control characters are refused in both free-text fields.
        let mut report = valid_report();
        report.hardware = "cpu\n\x07".to_string();
        assert!(store
            .record(report)
            .unwrap_err()
            .contains("hardware-not-display-safe"));
    }

    #[test]
    fn tts_sets_allow_the_measured_and_roundtrip_metrics() {
        let mut store = ReportStore::default();
        let mut report = valid_report();
        report.sample_set = "ljspeech-1.1".to_string();
        report.metric = "RTF".to_string();
        report.value = 0.31;
        store.record(report).expect("records");
        let mut report = valid_report();
        report.sample_set = "ljspeech-1.1".to_string();
        report.metric = "TTFA".to_string();
        report.value = 214.0;
        store.record(report).expect("records");
        assert_eq!(store.len(), 2);
    }

    #[test]
    fn the_store_is_capped_and_the_protocol_names_the_sets() {
        let mut store = ReportStore::default();
        for i in 0..MAX_REPORTS {
            let mut report = valid_report();
            report.value = 0.01 + i as f64 * 0.0001;
            store.record(report).expect("records");
        }
        assert_eq!(store.len(), MAX_REPORTS);
        let mut report = valid_report();
        report.value = 0.99;
        assert!(store
            .record(report)
            .unwrap_err()
            .starts_with("reports-cap-hit"));

        let protocol = protocol_json();
        let sets = protocol["sample_sets"].as_array().unwrap();
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0]["id"], "librispeech-test-clean");
        assert_eq!(sets[1]["id"], "ljspeech-1.1");
        assert!(sets[0]["metric"]
            .as_str()
            .unwrap()
            .contains("Levenshtein scorer"));
        assert!(protocol["status"]
            .as_str()
            .unwrap()
            .contains("starts empty"));
        assert!(protocol["record_fields"]["hardware"]
            .as_str()
            .unwrap()
            .contains("required"));
        assert!(is_declared_set("librispeech-test-clean"));
        assert!(!is_declared_set("made-up-set"));
    }
}
