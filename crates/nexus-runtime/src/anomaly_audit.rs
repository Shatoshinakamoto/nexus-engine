// =============================================================================
// File: crates/nexus-runtime/src/anomaly_audit.rs
// Purpose: Off-hours / holiday UTC credential-ASN pivot, admin burst, missing
//          MPA receipt, and bulk DLP egress risk evaluator (Google Dec 24-25
//          2026 Form 8-K incident pattern, RAND SL3-SL4).
// Security controls:
//   - CWE-778 / NIST SI-4: metadata-only scoring without logging secrets.
//   - CWE-400: caps inspected event batch at MAX_EVENTS (1024).
// Dependencies: `serde`, `thiserror` (workspace pins only; zero date crates).
// =============================================================================

//! Off-hours / holiday credential-pivot and bulk-egress anomaly evaluator.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum access events evaluated in one batch (`CWE-400`).
pub const MAX_EVENTS: usize = 1024;
/// Default bulk export threshold (`50 MiB`).
pub const DEFAULT_BULK_EXPORT_BYTES: u64 = 50 * 1024 * 1024;
/// Default admin burst count per window.
pub const DEFAULT_ADMIN_BURST_THRESHOLD: usize = 10;

/// Errors returned when input exceeds bounds.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum AnomalyAuditError {
    #[error("event batch exceeds {MAX_EVENTS} entries")]
    TooManyEvents,
}

/// One metadata-only access or export event (never store raw credentials).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessEvent {
    pub timestamp_unix: i64,
    pub actor_id: String,
    pub asset_class: String,
    #[serde(default)]
    pub asn: String,
    #[serde(default)]
    pub bytes_out: u64,
    #[serde(default)]
    pub is_admin_op: bool,
    #[serde(default)]
    pub mpa_receipt_id: String,
}

/// Request window and operator baselines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnomalyAuditRequest {
    #[serde(default)]
    pub known_asns: Vec<String>,
    #[serde(default)]
    pub holiday_dates_utc: Vec<String>,
    #[serde(default)]
    pub bulk_export_bytes: u64,
    #[serde(default)]
    pub admin_burst_threshold: usize,
    pub events: Vec<AccessEvent>,
}

/// One triggered anomaly signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnomalySignal {
    pub code: String,
    pub weight: u32,
    pub actor_id: String,
    pub summary: String,
}

/// Aggregate risk report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnomalyAuditReport {
    pub risk_score: u32,
    pub quarantine_recommended: bool,
    pub total_bytes_out: u64,
    pub signal_count: usize,
    pub signals: Vec<AnomalySignal>,
}

fn is_sensitive_asset(cls: &str) -> bool {
    matches!(
        cls.trim().to_ascii_lowercase().as_str(),
        "weights" | "code" | "adapter" | "trust_list"
    )
}

/// Howard Hinnant's civil-from-days algorithm converting UTC Unix days to YYYY-MM-DD.
fn utc_date_iso(ts_unix: i64) -> String {
    let z = ts_unix.div_euclid(86_400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

fn is_off_hours_or_holiday(ts_unix: i64, holidays: &BTreeSet<String>) -> bool {
    let date = utc_date_iso(ts_unix);
    if holidays.contains(&date) {
        return true;
    }
    // 1970-01-01 was Thursday (index 4 where Sun=0..Sat=6).
    let dow = (ts_unix.div_euclid(86_400) + 4).rem_euclid(7);
    if dow == 0 || dow == 6 {
        return true;
    }
    let hour = ts_unix.div_euclid(3_600).rem_euclid(24);
    !(6..22).contains(&hour)
}

/// Evaluates metadata-only events for credential-pivot and DLP anomalies.
pub fn evaluate_anomaly_window(
    req: &AnomalyAuditRequest,
) -> Result<AnomalyAuditReport, AnomalyAuditError> {
    if req.events.len() > MAX_EVENTS {
        return Err(AnomalyAuditError::TooManyEvents);
    }
    let bulk_cap = if req.bulk_export_bytes == 0 {
        DEFAULT_BULK_EXPORT_BYTES
    } else {
        req.bulk_export_bytes
    };
    let admin_cap = if req.admin_burst_threshold == 0 {
        DEFAULT_ADMIN_BURST_THRESHOLD
    } else {
        req.admin_burst_threshold
    };
    let known_asns: BTreeSet<String> = req
        .known_asns
        .iter()
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty())
        .collect();
    let holidays: BTreeSet<String> = req
        .holiday_dates_utc
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| s.len() == 10)
        .collect();

    let mut signals = Vec::new();
    let mut total_bytes_out = 0u64;
    let mut admin_counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut actor_export: BTreeMap<&str, u64> = BTreeMap::new();
    let mut saw_pivot = BTreeSet::new();
    let mut saw_no_mpa = BTreeSet::new();
    let mut saw_off_hours = BTreeSet::new();

    for ev in &req.events {
        total_bytes_out = total_bytes_out.saturating_add(ev.bytes_out);
        if ev.bytes_out > 0 {
            let entry = actor_export.entry(ev.actor_id.as_str()).or_insert(0);
            *entry = entry.saturating_add(ev.bytes_out);
        }
        if ev.is_admin_op {
            *admin_counts.entry(ev.actor_id.as_str()).or_insert(0) += 1;
        }
        let asn = ev.asn.trim().to_ascii_uppercase();
        let unknown_asn = !known_asns.is_empty() && !asn.is_empty() && !known_asns.contains(&asn);
        if unknown_asn
            && (ev.is_admin_op || is_sensitive_asset(&ev.asset_class))
            && saw_pivot.insert(ev.actor_id.as_str())
        {
            signals.push(AnomalySignal {
                code: "CREDENTIAL_ASN_PIVOT".to_string(),
                weight: 40,
                actor_id: ev.actor_id.clone(),
                summary: "sensitive or admin access from unrecognized ASN".to_string(),
            });
        }
        if is_sensitive_asset(&ev.asset_class)
            && ev.bytes_out >= bulk_cap / 4
            && ev.mpa_receipt_id.trim().is_empty()
            && saw_no_mpa.insert(ev.actor_id.as_str())
        {
            signals.push(AnomalySignal {
                code: "SENSITIVE_EXPORT_NO_MPA".to_string(),
                weight: 35,
                actor_id: ev.actor_id.clone(),
                summary: "sensitive code/weights export lacked MPA approval receipt".to_string(),
            });
        }
        if ev.timestamp_unix > 0
            && is_off_hours_or_holiday(ev.timestamp_unix, &holidays)
            && (ev.bytes_out >= bulk_cap / 4 || ev.is_admin_op)
            && saw_off_hours.insert(ev.actor_id.as_str())
        {
            signals.push(AnomalySignal {
                code: "OFF_HOURS_OR_HOLIDAY_ACTIVITY".to_string(),
                weight: 25,
                actor_id: ev.actor_id.clone(),
                summary: "bulk export or admin operation during off-hours or holiday UTC window"
                    .to_string(),
            });
        }
    }

    for (actor, total) in actor_export {
        if total >= bulk_cap {
            signals.push(AnomalySignal {
                code: "EGRESS_DLP_SPIKE".to_string(),
                weight: 30,
                actor_id: actor.to_string(),
                summary: "actor aggregate egress exceeded bulk export threshold".to_string(),
            });
        }
    }
    for (actor, cnt) in admin_counts {
        if cnt >= admin_cap {
            signals.push(AnomalySignal {
                code: "ADMIN_TOKEN_BURST".to_string(),
                weight: 25,
                actor_id: actor.to_string(),
                summary: "actor admin operation count exceeded burst threshold".to_string(),
            });
        }
    }

    let risk_score = signals
        .iter()
        .fold(0u32, |acc, s| acc.saturating_add(s.weight))
        .min(100);
    let signal_count = signals.len();
    Ok(AnomalyAuditReport {
        risk_score,
        quarantine_recommended: risk_score >= 60,
        total_bytes_out,
        signal_count,
        signals,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_dec25_holiday_pivot_and_clean_baseline() {
        // 2026-12-22 14:00:00Z (Tuesday business hours)
        assert_eq!(utc_date_iso(1_797_948_000), "2026-12-22");
        let clean = evaluate_anomaly_window(&AnomalyAuditRequest {
            known_asns: vec!["AS64500".into()],
            holiday_dates_utc: vec!["2026-12-25".into()],
            bulk_export_bytes: 0,
            admin_burst_threshold: 0,
            events: vec![AccessEvent {
                timestamp_unix: 1_797_948_000,
                actor_id: "eng-1".into(),
                asset_class: "code".into(),
                asn: "AS64500".into(),
                bytes_out: 1024,
                is_admin_op: false,
                mpa_receipt_id: "mpa-1".into(),
            }],
        })
        .unwrap();
        assert_eq!(clean.risk_score, 0);
        assert!(!clean.quarantine_recommended);

        // 2026-12-25 03:00:00Z (Christmas UTC holiday + off-hours)
        let dec25 = 1_797_948_000 + 2 * 86_400 + 13 * 3_600;
        assert_eq!(utc_date_iso(dec25), "2026-12-25");
        let alert = evaluate_anomaly_window(&AnomalyAuditRequest {
            known_asns: vec!["AS64500".into()],
            holiday_dates_utc: vec!["2026-12-25".into()],
            bulk_export_bytes: 1024,
            admin_burst_threshold: 5,
            events: vec![AccessEvent {
                timestamp_unix: dec25,
                actor_id: "eng-2".into(),
                asset_class: "code".into(),
                asn: "AS19999".into(),
                bytes_out: 4096,
                is_admin_op: true,
                mpa_receipt_id: String::new(),
            }],
        })
        .unwrap();
        assert!(alert.quarantine_recommended);
        assert!(alert.risk_score >= 90);
        assert!(alert.signal_count >= 4);
    }
}
