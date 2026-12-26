// =============================================================================
// File: crates/nexus-distil/src/service.rs
// Purpose: the LoRA training job record `nexus-lora-job-v1` (plan section 6, row LTS-1): what to train, on which
//          base, with which data, and which machines may do it. The rule for who may read the training data lives in
//          the record itself, so both sides check the same thing.
// Inputs / trust boundaries: jobs from peers (UNTRUSTED) and from the local person.
// Security controls: CWE-200 / CWE-359 (private data can only name the local machine; an open job takes public data
//          only), CWE-862 (`may_train` checks the provider's key), CWE-20 / CWE-400 (caps), NIST AC-3, AC-4, SC-8.
//          A provider that trains can read the data: this record limits who gets it, not what they do with it.
// Dependencies: serde, nexus-bench (time, minimum-score peer filter).
// =============================================================================

//! LoRA training jobs for this machine, trusted machines or the open network.

use serde::{Deserialize, Serialize};

use nexus_bench::decentral::unix_secs;
use nexus_bench::host::{Confirm, MinScore};
use nexus_bench::registry::id_ok;

use crate::record::{cid_ok, hex_ok, Mode, Settings};
use crate::select::AGREE_PERMILLE;

/// Most providers a trusted job may name.
pub const MAX_PROVIDERS: usize = 32;
/// Largest data set: 64 GiB.
const MAX_DATA: u64 = 64 << 30;
/// Largest memory or disk need in MiB (64 TiB), as in the benchmark job.
const MAX_MB: u64 = 64 * 1024 * 1024;
/// Longest training run a job may ask for (the training grant's limit).
const MAX_HOURS: u32 = 24;

/// Who may read the training data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    /// Stays on this machine.
    #[default]
    Private,
    /// May go to machines the person named.
    Trusted,
    /// Anyone may read it.
    Public,
}

/// Where the job may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Placement {
    #[default]
    Local,
    /// Only the providers named in the job.
    Trusted,
    /// Any admitted provider that opted in.
    Open,
}

/// The training data, described but not included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Data {
    pub sha256: String,
    pub bytes: u64,
    pub rows: u64,
    pub class: DataClass,
    /// The last rows of the data that the provider must not train on but judge the adapter by. A provider mode job needs
    /// them; the requester's own check later uses rows it never sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heldout_rows: Option<u64>,
}

/// What the machine needs, and what it must have proven.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Needs {
    pub ram_mb: u64,
    pub vram_mb: u64,
    pub disk_mb: u64,
    pub max_hours: u32,
    /// Benchmark score of the base model that the provider's own hardware must have reached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_score: Option<ScoreNeed>,
}

/// The signed form of `nexus_bench::host::MinScore`; `nexus_bench::host::check_host` judges it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoreNeed {
    pub benchmark: String,
    /// Worst accepted value, millionths of the benchmark's unit.
    pub limit_micro: i64,
    pub min_items: u32,
    pub max_age_days: u32,
    /// How many admitted peers must have measured the same; 0 accepts the provider's own word.
    pub confirmed_by: u32,
}

impl ScoreNeed {
    /// The filter's own form. `admitted` are the keys the reader trusts as measurers.
    pub fn as_filter<'a>(&'a self, admitted: &'a [String]) -> MinScore<'a> {
        MinScore {
            benchmark: &self.benchmark,
            limit_micro: self.limit_micro,
            min_items: self.min_items,
            max_age_secs: i64::from(self.max_age_days) * 86_400,
            // The interval check needs 0/1 items, which not every benchmark has.
            confident: false,
            confirm: (self.confirmed_by > 0).then_some(Confirm {
                peers: self.confirmed_by as usize,
                admitted,
                tolerance_permille: AGREE_PERMILLE,
            }),
        }
    }
}

/// `nexus-lora-job-v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoraJob {
    pub base_cid: String,
    /// For a distillation job: the plan that chose the teacher, and how it teaches. Absent for plain LoRA training.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distil: Option<DistilPart>,
    pub data: Data,
    pub placement: Placement,
    /// Ed25519 keys (hex) that may train a `trusted` job, sorted.
    pub providers: Vec<String>,
    pub settings: Settings,
    pub needs: Needs,
    /// Most credits the requester pays; 0 for a free job.
    pub price_cap: u64,
    pub expires_at: String,
}

/// The teacher part of a distillation job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DistilPart {
    pub plan_cid: String,
    pub mode: Mode,
}

/// The data class rule of plan section 6.2.
pub fn placement_ok(class: DataClass, placement: Placement) -> bool {
    match placement {
        Placement::Local => true,
        Placement::Trusted => class != DataClass::Private,
        Placement::Open => class == DataClass::Public,
    }
}

impl LoraJob {
    /// Checks every field.
    ///
    /// # Errors
    /// `data_may_not_leave` when the data class forbids the placement; otherwise a code naming the bad field.
    pub fn check(&self) -> Result<(), String> {
        let ensure = |ok: bool, code: &str| ok.then_some(()).ok_or_else(|| code.to_string());
        ensure(cid_ok(&self.base_cid), "bad_base_cid")?;
        ensure(
            self.distil.as_ref().is_none_or(|d| cid_ok(&d.plan_cid)),
            "bad_plan_cid",
        )?;
        let d = &self.data;
        ensure(
            hex_ok(&d.sha256)
                && (1..=MAX_DATA).contains(&d.bytes)
                && (1..=d.bytes).contains(&d.rows)
                // At least one row must be left to train on.
                && d.heldout_rows.is_none_or(|n| (1..d.rows).contains(&n)),
            "bad_data",
        )?;
        // SECURITY: the promise about who reads the data is part of what is signed and checked (CWE-200, AC-4).
        ensure(placement_ok(d.class, self.placement), "data_may_not_leave")?;
        let named = match self.placement {
            Placement::Trusted => (1..=MAX_PROVIDERS).contains(&self.providers.len()),
            _ => self.providers.is_empty(),
        };
        ensure(
            named
                && self.providers.iter().all(|k| hex_ok(k))
                && self.providers.windows(2).all(|w| w[0] < w[1]),
            "bad_providers",
        )?;
        ensure(
            self.settings.ok(self.distil.as_ref().map(|d| d.mode)),
            "bad_settings",
        )?;
        let n = &self.needs;
        ensure(
            n.ram_mb <= MAX_MB
                && n.vram_mb <= MAX_MB
                && n.disk_mb <= MAX_MB
                && (1..=MAX_HOURS).contains(&n.max_hours)
                && n.min_score.as_ref().is_none_or(|m| {
                    id_ok(&m.benchmark, 64)
                        && m.limit_micro.unsigned_abs() < 1 << 53
                        && (1..=3650).contains(&m.max_age_days)
                        && m.confirmed_by <= 100
                }),
            "bad_needs",
        )?;
        // SECURITY: strangers' own word about their hardware is not enough for the open network (CWE-345).
        ensure(
            self.placement != Placement::Open
                || n.min_score.as_ref().is_none_or(|m| m.confirmed_by > 0),
            "score_needs_confirmation",
        )?;
        ensure(self.price_cap < 1 << 53, "bad_price_cap")?;
        ensure(unix_secs(&self.expires_at).is_some(), "bad_expires_at")
    }

    /// Whether the machine with `provider_key` may train this job of `requester_key` at `now` (unix seconds).
    ///
    /// # Errors
    /// `job_expired`, `not_your_machine` (local job), `not_named` (trusted job).
    ///
    /// # Security
    /// Call it before asking for or handing out the data; both sides run the same rule (CWE-862).
    pub fn may_train(
        &self,
        requester_key: &str,
        provider_key: &str,
        now: i64,
    ) -> Result<(), String> {
        self.check()?;
        if unix_secs(&self.expires_at).is_none_or(|t| now >= t) {
            return Err("job_expired".into());
        }
        match self.placement {
            _ if provider_key == requester_key => Ok(()),
            Placement::Local => Err("not_your_machine".into()),
            Placement::Trusted if !self.providers.iter().any(|k| k == provider_key) => {
                Err("not_named".into())
            }
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::record::Text;
    use crate::select::tests::cid;

    pub(crate) fn job(class: DataClass, placement: Placement) -> LoraJob {
        LoraJob {
            base_cid: cid("base"),
            distil: None,
            data: Data {
                sha256: "ab".repeat(32),
                bytes: 1000,
                rows: 10,
                class,
                heldout_rows: None,
            },
            placement,
            providers: if placement == Placement::Trusted {
                vec!["11".repeat(32), "22".repeat(32)]
            } else {
                vec![]
            },
            settings: Settings {
                steps: 100,
                batch: 4,
                rank: 8,
                alpha_milli: 16_000,
                lr_nano: 100_000,
                max_seq: 512,
                seed: 1,
                top_k: 0,
                text: None,
            },
            needs: Needs {
                ram_mb: 8192,
                vram_mb: 0,
                disk_mb: 4096,
                max_hours: 2,
                min_score: None,
            },
            price_cap: 0,
            expires_at: "2026-12-23T00:00:00Z".into(),
        }
    }

    #[test]
    fn the_data_class_decides_where_a_job_may_go() {
        use DataClass::*;
        for (class, local, trusted, open) in [
            (Private, true, false, false),
            (Trusted, true, true, false),
            (Public, true, true, true),
        ] {
            for (p, ok) in [
                (Placement::Local, local),
                (Placement::Trusted, trusted),
                (Placement::Open, open),
            ] {
                let r = job(class, p).check();
                assert_eq!(r.is_ok(), ok, "{class:?} {p:?}");
                if !ok {
                    assert_eq!(r.unwrap_err(), "data_may_not_leave");
                }
            }
        }
        assert_eq!(DataClass::default(), Private);
        assert_eq!(Placement::default(), Placement::Local);
    }

    #[test]
    fn only_the_right_machine_may_train() {
        let (me, a, x) = ("99".repeat(32), "11".repeat(32), "33".repeat(32));
        let now = unix_secs("2026-12-22T12:00:00Z").unwrap();
        let j = job(DataClass::Private, Placement::Local);
        j.may_train(&me, &me, now).unwrap();
        assert_eq!(j.may_train(&me, &a, now).unwrap_err(), "not_your_machine");
        let j = job(DataClass::Trusted, Placement::Trusted);
        j.may_train(&me, &a, now).unwrap();
        assert_eq!(j.may_train(&me, &x, now).unwrap_err(), "not_named");
        let j = job(DataClass::Public, Placement::Open);
        j.may_train(&me, &x, now).unwrap();
        let late = unix_secs("2026-12-23T00:00:00Z").unwrap();
        assert_eq!(j.may_train(&me, &x, late).unwrap_err(), "job_expired");
        // An edited job (private data, open placement) hands nothing out.
        let j = job(DataClass::Private, Placement::Open);
        assert!(j.may_train(&me, &x, now).is_err());
    }

    #[test]
    fn bad_fields_are_refused() {
        let bad: [(&str, fn(&mut LoraJob)); 10] = [
            ("bad_providers", |j| j.providers.clear()),
            ("bad_providers", |j| j.providers.reverse()),
            ("bad_providers", |j| j.providers[0] = "AA".repeat(32)),
            ("bad_settings", |j| j.settings.top_k = 64),
            ("bad_settings", |j| j.settings.steps = 0),
            ("bad_needs", |j| j.needs.max_hours = 25),
            ("bad_data", |j| j.data.rows = 2000),
            ("bad_data", |j| j.data.heldout_rows = Some(0)),
            ("bad_data", |j| j.data.heldout_rows = Some(10)),
            ("bad_expires_at", |j| j.expires_at = "tomorrow".into()),
        ];
        for (code, edit) in bad {
            let mut j = job(DataClass::Trusted, Placement::Trusted);
            j.check().unwrap();
            edit(&mut j);
            assert_eq!(j.check().unwrap_err(), code);
        }
        // An open job may not take a stranger's own word for a score.
        let mut j = job(DataClass::Public, Placement::Open);
        let mut need = ScoreNeed {
            benchmark: "gsm8k".into(),
            limit_micro: 400_000,
            min_items: 100,
            max_age_days: 30,
            confirmed_by: 0,
        };
        j.needs.min_score = Some(need.clone());
        assert_eq!(j.check().unwrap_err(), "score_needs_confirmation");
        need.confirmed_by = 1;
        assert_eq!(need.as_filter(&[]).confirm.unwrap().peers, 1);
        j.needs.min_score = Some(need);
        j.check().unwrap();
        // A distillation job in logits mode needs the teacher's top-k.
        let mut j = job(DataClass::Public, Placement::Open);
        j.distil = Some(DistilPart {
            plan_cid: cid("plan"),
            mode: Mode::Logits,
        });
        assert_eq!(j.check().unwrap_err(), "bad_settings");
        j.settings.top_k = 64;
        j.settings.text = Some(Text::Teacher);
        j.check().unwrap();
    }
}
