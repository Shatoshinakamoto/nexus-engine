// =============================================================================
// File: crates/nexus-distil/src/publish.rs
// Purpose: turns an accepted adapter into a folder that `nexus-share pack --kind lora` can publish on the community hub
//          (plan row LTS-5): the adapter, a README made from the signed numbers, the licence text and the signed records.
//          Works for an own lesson (`nexus-distil-result-v1`) and for a LoRA job that another machine trained
//          (`nexus-lora-result-v1` with the requester's `nexus-lora-verdict-v1`). `nexus-distil share` runs it.
// Inputs / trust boundaries: the own ledger (records verified on open; those of other signers stay UNTRUSTED claims),
//          the adapter file, a licence text, and what the person typed. Outputs: a new local folder. Nothing is sent.
// Security controls:
//   - CWE-862: only the key that asked for the job, or that ran the lesson, can prepare its adapter; a provider cannot
//     publish what it trained on somebody else's data.
//   - CWE-200 / NIST AC-4: an adapter can give away its training text. Unless the job says the data was public, the person
//     has to say yes a second time. The job record (hash and size of the data, names of the machines) stays out.
//   - CWE-345 / NIST SI-7: the adapter's bytes must be the ones the signed result names; the copy is hashed, not the source
//     (CWE-367). Without an accepting verdict of the requester nothing is prepared.
//   - CWE-636: an unknown licence, or one whose terms do not allow sharing, stops the command.
//   - CWE-20 / CWE-74: typed names are allow-listed, and no text of another signer reaches the README.
//   - CWE-400: file sizes are capped. CWE-59: links are refused.
// Dependencies: nexus-share (content ids, adapter header reader), sha2.
// =============================================================================

//! Preparing an accepted adapter for the community hub.

use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write as _};
use std::path::Path;

use sha2::{Digest, Sha256};

use nexus_share::cid::{Cid, CODEC_RAW};
use nexus_share::lora::inspect_adapter;

use crate::claim::{result_fits, Loss};
use crate::effect::{Change, Effect};
use crate::ledger::{Ledger, Store};
use crate::licence::{decide, name_ok, own_adapter, Decision, Duty, Scope, Side};
use crate::record::{ensure, text_ok, Answers, Body, Entry, Plan, Settings};
use crate::replay::{repeated, Repeated};
use crate::service::DataClass;

/// Largest adapter file: the limit of the runtime's own adapter readers.
pub const MAX_ADAPTER: u64 = 1 << 30;
/// Largest licence text.
const MAX_LICENCE_FILE: u64 = 1 << 20;
/// Most measurements of other signers that go into one package; the hub takes 32 records in all.
const MAX_CHECKS: usize = 16;

/// What the person has to know before an adapter leaves this computer.
pub const LEAK_WARNING: &str =
    "Text that an adapter was trained on can sometimes be read back out of it. Anyone who \
    downloads this adapter may be able to do that, and a published file cannot be taken back.";

/// What the person typed.
#[derive(Debug, Clone, Copy, Default)]
pub struct Listing<'a> {
    /// Heading of the README and title on the hub.
    pub title: &'a str,
    /// Name of the base model as people know it, for example `Qwen/Qwen2.5-0.5B-Instruct`.
    pub base_name: &'a str,
    /// Licence of the base model. A plan already names it; then it may be left out.
    pub base_licence: Option<&'a str>,
    /// The second yes for training data that was not public.
    pub leak_ok: bool,
    /// The operator's yes to terms of the teacher that travel with the student.
    pub operator_ok: bool,
}

/// Where the training text came from, as far as the signed records say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The class that the requester signed in the job.
    Job(DataClass),
    /// An own lesson: its records do not say, so it counts as private.
    Unknown,
}

impl Origin {
    /// True when nobody signed that anyone may read the text.
    pub fn needs_yes(self) -> bool {
        // SECURITY: silence is not "public" (fail closed, CWE-636).
        self != Origin::Job(DataClass::Public)
    }

    /// One word for the output.
    pub fn word(self) -> &'static str {
        match self {
            Origin::Job(DataClass::Private) => "private",
            Origin::Job(DataClass::Trusted) => "trusted",
            Origin::Job(DataClass::Public) => "public",
            Origin::Unknown => "not_stated",
        }
    }
}

/// Everything the package says about one adapter, read from verified records.
#[derive(Debug, Clone)]
pub struct Facts {
    pub adapter_cid: String,
    pub title: String,
    pub base_name: String,
    /// Licence of the base model, which is also the adapter's.
    pub licence: String,
    pub duties: Vec<Duty>,
    pub origin: Origin,
    /// Name in the package and content id of every record that goes along, in reading order.
    pub records: Vec<(String, String)>,
    /// SHA-256 of the base file, when the records state it; the adapter must state the same.
    base_sha256: Option<String>,
    teacher: Option<String>,
    settings: Settings,
    loss: Loss,
    rows: u64,
    answers: Option<Answers>,
    /// True when another machine trained and the requester measured.
    service: bool,
    /// Other signers who measured the lesson again: how many agree and how many do not.
    checks: (usize, usize),
    /// The newest own benchmark comparison without and with the adapter.
    effect: Option<Effect>,
}

/// Letters, digits and the signs that model names use.
fn base_name_ok(s: &str) -> bool {
    text_ok(s, 200)
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || " ._/-:()+".contains(c))
}

/// A heading: any language, but nothing that starts markup or breaks a line (CWE-74).
fn title_ok(s: &str) -> bool {
    text_ok(s, 120) && !s.contains(['<', '>', '[', ']', '`', '|', '#', '\\', '*'])
}

/// The plan `cid`, when this ledger holds it.
fn plan_of<'a>(l: &'a Ledger, cid: &str) -> Result<&'a Plan, String> {
    match l.held(cid).map(|e| &e.body) {
        Some(Body::Plan(p)) => Ok(p),
        _ => Err("plan_unknown".into()),
    }
}

/// The licence decision for the adapter.
fn licence(plan: Option<&Plan>, l: &Listing<'_>) -> Result<(String, Decision), String> {
    let Some(p) = plan else {
        let base = l.base_licence.ok_or("base_licence_needed")?;
        return Ok((base.to_string(), own_adapter(base)));
    };
    ensure(
        l.base_licence
            .is_none_or(|x| x.eq_ignore_ascii_case(&p.student.licence)),
        "licence_differs",
    )?;
    // SECURITY: decided again from the two licences; the scope in an old record is not believed (CWE-345).
    let d = decide(
        Side::weights(&p.teacher.licence),
        Side::weights(&p.student.licence),
        l.operator_ok,
    );
    Ok((p.student.licence.clone(), d))
}

/// Collects what the records say about the adapter of result `cid`, and decides whether `own` may publish it.
///
/// * `own` - Ed25519 key of this machine's ledger, lowercase hex.
///
/// # Errors
/// `result_unknown`, `not_a_result`, `not_kept`, `not_your_job`, `no_verdict`, `not_accepted`, `repeat_disagrees`, `plan_unknown`, the
/// codes of [`result_fits`], `bad_title`, `bad_base_name`, `base_licence_needed`, `licence_differs`, `licence_<reason>` when the
/// terms do not allow sharing, `title_needs_llama`, `leak_needs_yes`.
pub fn facts(ledger: &Ledger, cid: &str, own: &str, l: &Listing<'_>) -> Result<Facts, String> {
    ensure(title_ok(l.title), "bad_title")?;
    ensure(base_name_ok(l.base_name), "bad_base_name")?;
    let result = ledger.held(cid).ok_or("result_unknown")?;
    let mut f = match &result.body {
        Body::Trained(_) => service_facts(ledger, result, own)?,
        Body::Result(_) => lesson_facts(ledger, result, own)?,
        _ => return Err("not_a_result".into()),
    };
    let plan = f.records.iter().find(|(name, _)| name == "plan.json");
    let plan = plan.map(|(_, c)| plan_of(ledger, c)).transpose()?;
    let (licence, d) = licence(plan, l)?;
    if d.scope != Scope::Shareable {
        return Err(format!("licence_{}", d.reason));
    }
    ensure(name_ok(&d.duties, l.title), "title_needs_llama")?;
    // SECURITY: asked last, so the person says yes to an adapter that could really be published (CWE-200, AC-4).
    ensure(l.leak_ok || !f.origin.needs_yes(), "leak_needs_yes")?;
    f.teacher = plan.map(|p| p.teacher.name.clone());
    let mine = ledger.all_held().filter(|e| e.key == own);
    f.effect = mine
        .filter_map(|e| match &e.body {
            Body::Effect(x) if x.result_cid == cid && x.adapter_cid == f.adapter_cid => {
                Some((e.chain.seq, x.clone()))
            }
            _ => None,
        })
        .max_by_key(|(seq, _)| *seq)
        .map(|(_, x)| x);
    f.title = l.title.into();
    f.base_name = l.base_name.into();
    f.licence = licence;
    f.duties = d.duties;
    Ok(f)
}

/// A LoRA job that another machine (or this one as its own provider) trained.
fn service_facts(ledger: &Ledger, result: &Entry, own: &str) -> Result<Facts, String> {
    let Body::Trained(r) = &result.body else {
        return Err("not_a_result".into());
    };
    let job = ledger.held(&r.job_cid).ok_or("job_unknown")?;
    // SECURITY: the data belongs to the one who asked, so nobody else publishes what it was trained into (CWE-862).
    ensure(job.key == own, "not_your_job")?;
    let claim = ledger.held(&r.claim_cid).ok_or("claim_unknown")?;
    result_fits(job, claim, result)?;
    let Body::Job(j) = &job.body else {
        return Err("not_a_job".into());
    };
    let mine: Vec<_> = ledger
        .all_held()
        .filter(|e| e.key == own)
        .filter_map(|e| match &e.body {
            Body::Verdict(v) if v.result_cid == result.cid => Some((e, v)),
            _ => None,
        })
        .collect();
    let (entry, v) = mine.first().ok_or("no_verdict")?;
    ensure(mine.iter().all(|(_, v)| v.accepted), "not_accepted")?;
    // SECURITY: a second machine got another adapter from the same data, so this one may hold something that was not
    // ordered. It is not given to others until a third machine agrees with it (CWE-636).
    let repeat = repeated(ledger, &result.cid, own);
    ensure(repeat != Repeated::Disputed, "repeat_disagrees")?;
    let mut records = Vec::new();
    if let Some(d) = &j.distil {
        records.push(("plan.json".to_string(), d.plan_cid.clone()));
    }
    // The job stays at home: it names the machines and holds a hash of the data, by which a guess could be confirmed.
    records.push(("result.json".into(), result.cid.clone()));
    records.push(("verdict.json".into(), entry.cid.clone()));
    Ok(Facts {
        // Both are there: a kept result has an adapter, an accepted verdict has numbers.
        adapter_cid: r.adapter_cid.clone().ok_or("not_kept")?,
        loss: v.loss.ok_or("not_accepted")?,
        rows: v.heldout_rows,
        answers: v.answers.clone(),
        settings: j.settings.clone(),
        origin: Origin::Job(j.data.class),
        records,
        base_sha256: None,
        teacher: None,
        service: true,
        checks: (0, 0),
        effect: None,
        title: String::new(),
        base_name: String::new(),
        licence: String::new(),
        duties: Vec::new(),
    })
}

/// A lesson that this machine ran itself.
fn lesson_facts(ledger: &Ledger, result: &Entry, own: &str) -> Result<Facts, String> {
    let Body::Result(o) = &result.body else {
        return Err("not_a_result".into());
    };
    ensure(result.key == own, "not_your_job")?;
    let run = &o.run;
    ensure(run.kept, "not_kept")?;
    let mut records = vec![
        ("plan.json".to_string(), o.plan_cid.clone()),
        ("result.json".into(), result.cid.clone()),
    ];
    let mut checks: Vec<_> = ledger
        .all_held()
        .filter_map(|e| match &e.body {
            Body::Check(c)
                if c.result_cid == result.cid
                    && e.key != own
                    && c.heldout_sha256 == run.heldout_sha256 =>
            {
                Some((c.agrees, e.cid.clone()))
            }
            _ => None,
        })
        .collect();
    // SECURITY: a disagreement goes first, so the cap can never hide one behind agreeing keys (CWE-345).
    checks.sort();
    let against = checks.iter().filter(|(agrees, _)| !agrees).count();
    let counts = (checks.len() - against, against);
    for (i, (_, cid)) in checks.into_iter().take(MAX_CHECKS).enumerate() {
        records.push((format!("check-{}.json", i + 1), cid));
    }
    Ok(Facts {
        adapter_cid: run.adapter_cid.clone().ok_or("not_kept")?,
        loss: Loss {
            before_micro: run.loss_before_micro,
            after_micro: run.loss_after_micro,
        },
        rows: run.heldout_rows,
        answers: run.answers.clone(),
        settings: run.settings.clone(),
        origin: Origin::Unknown,
        records,
        base_sha256: Some(run.student_base.clone()),
        teacher: None,
        service: false,
        checks: counts,
        effect: None,
        title: String::new(),
        base_name: String::new(),
        licence: String::new(),
        duties: Vec::new(),
    })
}

/// Millionths as a decimal with four places.
fn four(micro: i64) -> String {
    format!(
        "{}.{:04}",
        micro / 1_000_000,
        (micro % 1_000_000).abs() / 100
    )
}

/// What a duty asks for, in plain words.
fn duty_text(d: Duty, licence: &str) -> String {
    match d {
        Duty::KeepAttribution => "Keep the copyright and licence notices.".into(),
        Duty::NameStartsWithLlama => {
            "A model or adapter made with this one has a name that starts with \"Llama\".".into()
        }
        Duty::ShowQwenNotice => "Improved using Qwen.".into(),
        Duty::CarryUseRestrictions => {
            format!("The use restrictions of {licence} apply to this adapter too.")
        }
        Duty::PassTeacherTermsOn => {
            "The terms of the teacher model apply to this adapter too.".into()
        }
        Duty::SameLicence => format!("Share changed versions only under {licence}."),
        Duty::NonCommercialOnly => "No commercial use.".into(),
    }
}

impl Facts {
    /// The README of the package. Every number in it is in a signed record.
    ///
    /// # Security
    /// Holds only checked numbers, fixed sentences and names that this person typed or signed; nothing another signer
    /// wrote (CWE-74).
    pub fn readme(&self) -> String {
        let mut t = String::new();
        // The hub reads the base model from this block (nexus_share::lineage::card_parents).
        let _ = write!(
            t,
            "---\nlicense: {}\nbase_model: {}\nbase_model_relation: adapter\n---\n# {}\n\n\
             A LoRA adapter for {}. It works only with the exact model file it was trained on; the adapter file names it.\n",
            self.licence, self.base_name, self.title, self.base_name
        );
        if let Some(teacher) = &self.teacher {
            let _ = writeln!(t, "It was trained to answer like {}.", plain(teacher));
        }

        let l = self.loss;
        let _ = write!(
            t,
            "\n## What was measured\n\n| | Without | With this adapter |\n|---|---|---|\n\
             | Loss on {} rows that were not trained on (lower is better) | {} | {} |\n",
            self.rows,
            four(l.before_micro),
            four(l.after_micro)
        );
        if let Some(a) = &self.answers {
            let _ = writeln!(
                t,
                "| Right answers | {} of {} | {} of {} |",
                a.before, a.n, a.after, a.n
            );
        }
        t.push('\n');
        t.push_str(match self.answers.as_ref().map(Answers::verdict) {
            Some("better") => "The answers are clearly better.\n",
            Some("no_clear_difference") => {
                "The answers show no clear difference: the change is no larger than chance explains.\n"
            }
            Some(_) => "The totals alone do not say whether the answers are really different.\n",
            None => "Nobody counted right answers. A lower loss alone does not mean better answers.\n",
        });
        if self.service {
            t.push_str(
                "The person who ordered the training measured this and also publishes the adapter, so it is not an \
                 independent check.\n",
            );
        } else {
            let (yes, no) = self.checks;
            let _ = writeln!(
                t,
                "The machine that trained the adapter measured this. Other keys that measured it again: {yes} agree, \
                 {no} disagree. Keys are free to make, so look at whose they are."
            );
        }

        if let Some(x) = &self.effect {
            t.push_str(&benchmarks(x));
        }

        let s = &self.settings;
        let _ = write!(
            t,
            "\n## How it was trained\n\nRank {}, alpha {}, {} steps of {} row(s), learning rate {}, at most {} tokens a row, \
             seed {}.\n",
            s.rank,
            s.alpha_milli as f64 / 1000.0,
            s.steps,
            s.batch,
            s.lr_nano as f64 / 1e9,
            s.max_seq,
            s.seed
        );
        t.push_str("\n## Training data\n\nThe training text is not in this package. ");
        t.push_str(match self.origin {
            Origin::Job(DataClass::Public) => "Its owner marked it as public.\n",
            Origin::Unknown => "The records do not say where it came from.\n",
            Origin::Job(_) => "It was not public.\n",
        });
        t.push_str(
            "Text that an adapter was trained on can sometimes be read back out of it. Do not use this adapter to look for \
             anybody's data.\n",
        );

        let _ = write!(t, "\n## Licence\n\n{}, as the base model.\n", self.licence);
        for d in &self.duties {
            let _ = writeln!(t, "- {}", duty_text(*d, &self.licence));
        }
        if !self.records.is_empty() {
            t.push_str(
                "\n## Records\n\nThe files in `evidence/` are signed by the machines that trained and measured. They hold the \
                 numbers above.\n",
            );
        }
        t
    }

    /// The command that packs `folder`, as separate arguments. The person fills in name, version and key folder.
    pub fn pack_command(&self, folder: &Path) -> Vec<String> {
        let summary = format!(
            "LoRA adapter for {}. Loss on {} rows that were not trained on: {} before, {} after.",
            self.base_name,
            self.rows,
            four(self.loss.before_micro),
            four(self.loss.after_micro)
        );
        [
            "nexus-share",
            "pack",
            &folder.display().to_string(),
            "--kind",
            "lora",
            "--name",
            "NAME",
            "--version",
            "1.0.0",
            "--title",
            &self.title,
            "--summary",
            &summary,
            "--licence",
            &self.licence,
            "--key-dir",
            "KEY-FOLDER",
            "--out",
            "PACKAGE-FOLDER",
        ]
        .map(String::from)
        .to_vec()
    }
}

/// The part of the README about public benchmarks. Axis and benchmark names come from fixed lists.
fn benchmarks(x: &Effect) -> String {
    let mut t = String::from(
        "\n## Public benchmarks\n\nThe same questions, answered without and with this adapter.\n\n\
         | Skill | Benchmarks | Questions | Now better | Now worse | What that shows |\n|---|---|---|---|---|---|\n",
    );
    for (i, a) in [&x.taught].into_iter().chain(&x.others).enumerate() {
        let names: Vec<&str> = a.runs.iter().map(|r| r.benchmark.as_str()).collect();
        let _ = writeln!(
            t,
            "| {}{} | {} | {} | {} | {} | {} |",
            a.axis,
            if i == 0 { " (taught)" } else { "" },
            names.join(", "),
            a.items,
            a.wins,
            a.losses,
            match a.change {
                Change::Better => "better",
                Change::Worse => "worse",
                Change::NoClearDifference => "no clear difference",
            }
        );
    }
    t.push_str("\nSigned runs with the adapter:");
    for r in [&x.taught]
        .into_iter()
        .chain(&x.others)
        .flat_map(|a| &a.runs)
    {
        let _ = write!(t, " {}", r.after_result);
    }
    t.push_str(".\n");
    t
}

/// A name from an own record, without signs that start markup.
fn plain(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_alphanumeric() || " ._/-:()+".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Copies a regular file of at most `max` bytes into the new file `to` and returns the content id of the copied bytes.
fn copy_checked(from: &Path, to: &Path, max: u64) -> Result<String, String> {
    // SECURITY: a link could point at another file of this account (CWE-59).
    ensure(
        fs::symlink_metadata(from).is_ok_and(|m| m.is_file()),
        "file_unreadable",
    )?;
    // SECURITY: the cap holds also when the file grows while it is read (CWE-367, CWE-400).
    let mut src = File::open(from)
        .map_err(|_| "file_unreadable")?
        .take(max + 1);
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(to)
        .map_err(|_| "out_unwritable")?;
    let (mut h, mut n, mut buf) = (Sha256::new(), 0u64, vec![0u8; 1 << 16]);
    loop {
        let k = src.read(&mut buf).map_err(|_| "file_unreadable")?;
        if k == 0 {
            break;
        }
        n += k as u64;
        ensure(n <= max, "file_too_big")?;
        // SECURITY: the id is of the bytes that are written, not of a second look at the source (CWE-367).
        h.update(&buf[..k]);
        dst.write_all(&buf[..k]).map_err(|_| "out_unwritable")?;
    }
    dst.sync_all().map_err(|_| "out_unwritable")?;
    Ok(Cid {
        codec: CODEC_RAW,
        digest: h.finalize().into(),
    }
    .to_string())
}

/// Writes the new folder `out`: `adapter.nxu`, `README.md`, `LICENSE` and `evidence/`. Returns the paths in it.
///
/// * `licence_file` - text of the base model's licence; needed when the licence asks to keep its notices.
/// * `with_records` - false leaves `evidence/` out; then nobody can check the numbers of the README.
///
/// # Errors
/// `out_exists`, `out_unwritable`, `licence_file_needed`, `file_unreadable`, `file_too_big`, `adapter_differs`,
/// `other_base`, codes of the adapter reader. On an error the folder is removed again.
pub fn write(
    store: &Store,
    f: &Facts,
    adapter: &Path,
    licence_file: Option<&Path>,
    with_records: bool,
    out: &Path,
) -> Result<Vec<String>, String> {
    ensure(
        licence_file.is_some() || !f.duties.contains(&Duty::KeepAttribution),
        "licence_file_needed",
    )?;
    // SECURITY: a new folder only, so nothing of the person is overwritten or removed below (CWE-73).
    ensure(fs::symlink_metadata(out).is_err(), "out_exists")?;
    fs::create_dir(out).map_err(|_| "out_unwritable")?;
    let done = fill(store, f, adapter, licence_file, with_records, out);
    if done.is_err() {
        let _ = fs::remove_dir_all(out);
    }
    done
}

fn fill(
    store: &Store,
    f: &Facts,
    adapter: &Path,
    licence_file: Option<&Path>,
    with_records: bool,
    out: &Path,
) -> Result<Vec<String>, String> {
    let nxu = out.join("adapter.nxu");
    // SECURITY: exactly the bytes that the signed result names and that the requester measured (CWE-345, SI-7).
    ensure(
        copy_checked(adapter, &nxu, MAX_ADAPTER)? == f.adapter_cid,
        "adapter_differs",
    )?;
    let stated = inspect_adapter(&nxu)?.base.sha256;
    ensure(
        f.base_sha256.is_none() || f.base_sha256 == stated,
        "other_base",
    )?;
    let mut files = vec!["adapter.nxu".to_string()];
    if let Some(l) = licence_file {
        copy_checked(l, &out.join("LICENSE"), MAX_LICENCE_FILE)?;
        files.push("LICENSE".into());
    }
    let mut shown = f.clone();
    if with_records {
        fs::create_dir(out.join("evidence")).map_err(|_| "out_unwritable")?;
        for (name, cid) in &f.records {
            let rel = format!("evidence/{name}");
            fs::write(out.join(&rel), store.bytes(cid)?).map_err(|_| "out_unwritable")?;
            files.push(rel);
        }
    } else {
        shown.records.clear();
    }
    fs::write(out.join("README.md"), shown.readme()).map_err(|_| "out_unwritable")?;
    files.push("README.md".into());
    files.sort();
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claim::{LoraClaim, LoraResult, LoraVerdict};
    use crate::record::tests::{proven, run};
    use crate::record::{Check, Outcome};
    use crate::select::tests::{cid, key};
    use crate::service::tests::job;
    use crate::service::Placement;
    use nexus_pq_sign::hybrid::Policy;
    use ring::signature::KeyPair;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Hash of the base that the test adapter states.
    const BASE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const NOW: &str = "2026-12-22T12:00:00Z";
    /// Key of this machine, of the provider, and of somebody else.
    const ME: u8 = 9;
    const PROVIDER: u8 = 1;
    const OTHER: u8 = 2;

    struct World {
        dir: PathBuf,
        store: Store,
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn hex_key(k: u8) -> String {
        hex::encode(key(k).public_key().as_ref())
    }

    /// A small adapter in the real file format; no tensor data, which the header reader does not need.
    fn nxu() -> Vec<u8> {
        let m = serde_json::json!({"kind": "lora_delta", "alpha_milli": 16000,
            "base": {"arch": "qwen2", "params": 1000u64, "sha256": BASE}});
        let t = |shape: [u64; 2]| serde_json::json!({"dtype": "F32", "shape": shape, "data_offsets": [0, 0]});
        let h = serde_json::json!({
            "__metadata__": {"nxu": m.to_string()},
            "model.layers.0.self_attn.v_proj.lora_A.weight": t([8, 64]),
            "model.layers.0.self_attn.v_proj.lora_B.weight": t([16, 8]),
        })
        .to_string();
        let mut b = (h.len() as u64).to_le_bytes().to_vec();
        b.extend_from_slice(h.as_bytes());
        b
    }

    fn nxu_cid() -> String {
        Cid::of(CODEC_RAW, &nxu()).to_string()
    }

    impl World {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "nxdistil-publish-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::SeqCst)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("a.nxu"), nxu()).unwrap();
            fs::write(dir.join("licence.txt"), "Licence text\n").unwrap();
            let store = Store::open(&dir.join("ledger"), Policy::default()).unwrap();
            World { dir, store }
        }
        fn at(&self, name: &str) -> PathBuf {
            self.dir.join(name)
        }
        /// Signs `body` as the next record of `k`.
        fn add(&mut self, body: Body, k: u8) -> String {
            self.store.append(&body, NOW, &key(k), None).unwrap()
        }
        /// A job of `ME` that `PROVIDER` trained; returns the result's id.
        fn trained(&mut self, class: DataClass) -> String {
            let placement = match class {
                DataClass::Public => Placement::Open,
                _ => Placement::Trusted,
            };
            let mut j = job(class, placement);
            if class != DataClass::Public {
                j.providers = vec![hex_key(PROVIDER)];
            }
            let job_cid = self.add(Body::Job(j), ME);
            let claim_cid = self.add(
                Body::Claim(LoraClaim {
                    job_cid: job_cid.clone(),
                    data_key: cid("data key"),
                    valid_until: "2026-12-22T20:00:00Z".into(),
                    host_card: None,
                }),
                PROVIDER,
            );
            self.add(
                Body::Trained(LoraResult {
                    job_cid,
                    claim_cid,
                    loss: Some(loss(400_000)),
                    kept: true,
                    reason: "kept".into(),
                    adapter_cid: Some(nxu_cid()),
                    receipt_cid: Some(cid("receipt")),
                    data_wiped: true,
                    hardware: "PROVIDER-TEXT".into(),
                    wall_ms: 1000,
                }),
                PROVIDER,
            )
        }
        fn judge(&mut self, result: &str, accepted: bool, k: u8) -> String {
            self.add(
                Body::Verdict(LoraVerdict {
                    result_cid: result.into(),
                    heldout_rows: 24,
                    loss: Some(loss(if accepted { 661_600 } else { 1_925_400 })),
                    answers: Some(Answers {
                        n: 24,
                        before: 15,
                        after: 13,
                        wins: Some(2),
                        losses: Some(4),
                    }),
                    accepted,
                    reason: if accepted {
                        "accepted"
                    } else {
                        "loss_gain_too_small"
                    }
                    .into(),
                }),
                k,
            )
        }
        fn facts(&self, result: &str, l: &Listing<'_>) -> Result<Facts, String> {
            facts(&self.store.ledger, result, &hex_key(ME), l)
        }
    }

    fn loss(after_micro: i64) -> Loss {
        Loss {
            before_micro: 925_400,
            after_micro,
        }
    }

    fn listing() -> Listing<'static> {
        Listing {
            title: "Maths helper",
            base_name: "Qwen/Qwen2.5-0.5B-Instruct",
            base_licence: Some("Apache-2.0"),
            leak_ok: true,
            operator_ok: false,
        }
    }

    /// Every path and byte of a folder.
    fn all(dir: &Path) -> String {
        let mut out = String::new();
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                out.push_str(&all(&p));
            } else {
                out.push_str(&format!("{}\n", p.display()));
                out.push_str(&String::from_utf8_lossy(&fs::read(&p).unwrap()));
            }
        }
        out
    }

    #[test]
    fn an_accepted_adapter_becomes_a_package_that_the_hub_takes() {
        let mut w = World::new();
        let r = w.trained(DataClass::Trusted);
        w.judge(&r, true, ME);
        let f = w.facts(&r, &listing()).unwrap();
        let out = w.at("out");
        let files = write(
            &w.store,
            &f,
            &w.at("a.nxu"),
            Some(&w.at("licence.txt")),
            true,
            &out,
        )
        .unwrap();
        assert_eq!(
            files,
            [
                "LICENSE",
                "README.md",
                "adapter.nxu",
                "evidence/result.json",
                "evidence/verdict.json"
            ]
        );
        assert_eq!(fs::read(out.join("adapter.nxu")).unwrap(), nxu());
        let readme = fs::read_to_string(out.join("README.md")).unwrap();
        for part in [
            "| Loss on 24 rows that were not trained on (lower is better) | 0.9254 | 0.6616 |",
            "| Right answers | 15 of 24 | 13 of 24 |",
            "no clear difference",
            "not an independent check",
            "It was not public.",
            "can sometimes be read back out",
            "Apache-2.0, as the base model.",
        ] {
            assert!(readme.contains(part), "{part}\n{readme}");
        }
        let (parents, _) = nexus_share::lineage::card_parents(&readme);
        assert_eq!(parents, ["Qwen/Qwen2.5-0.5B-Instruct"]);

        // SECURITY: neither the job, nor the hash of the data, nor a text of the provider in the README (CWE-200, CWE-74).
        let everything = all(&out);
        assert!(
            !everything.contains(&"ab".repeat(32)) && !everything.contains("nexus-lora-job-v1")
        );
        assert!(!readme.contains("PROVIDER-TEXT"));

        // The hub's own packer takes the folder and reads base and rank from the adapter, with and without the records.
        let plain = w.at("plain");
        write(
            &w.store,
            &f,
            &w.at("a.nxu"),
            Some(&w.at("licence.txt")),
            false,
            &plain,
        )
        .unwrap();
        assert!(!fs::read_to_string(plain.join("README.md"))
            .unwrap()
            .contains("evidence/"));
        let cmd = f.pack_command(&plain);
        let after = |k: &str| cmd[cmd.iter().position(|x| x == k).unwrap() + 1].clone();
        let pack = |from: &Path, to: &str| {
            nexus_share::publish::stage(
                from,
                &w.at(to),
                &nexus_share::publish::PackOptions {
                    kind: nexus_share::kinds::Kind::Lora,
                    name: "maths-helper".into(),
                    version: after("--version"),
                    title: after("--title"),
                    summary: after("--summary"),
                    licence: after("--licence"),
                    categories: vec![],
                    tags: vec![],
                    readme: None,
                    publisher: None,
                    parent: None,
                    pointer_only: false,
                    source_urls: vec![],
                    mature: false,
                    apply_redaction: false,
                    created_at: String::new(),
                },
            )
            .unwrap()
        };
        let staged = pack(&plain, "staged");
        assert_eq!(staged.manifest.compat.unwrap()["base"]["sha256"], BASE);
        // The same folder with its signed records: the hub knows both formats and finds them about this adapter.
        let kept: Vec<_> = pack(&out, "staged-records").manifest.files;
        for rel in ["evidence/result.json", "evidence/verdict.json"] {
            assert!(kept.iter().any(|f| f.path == rel), "{rel}");
        }
    }

    #[test]
    fn data_that_was_not_public_needs_a_second_yes() {
        let mut w = World::new();
        let no = Listing {
            leak_ok: false,
            ..listing()
        };
        let r = w.trained(DataClass::Trusted);
        w.judge(&r, true, ME);
        assert_eq!(w.facts(&r, &no).unwrap_err(), "leak_needs_yes");
        assert_eq!(w.facts(&r, &listing()).unwrap().origin.word(), "trusted");
        let mut w = World::new();
        let r = w.trained(DataClass::Public);
        w.judge(&r, true, ME);
        assert_eq!(w.facts(&r, &no).unwrap().origin.word(), "public");
        // An own lesson does not say where its text came from, which is not a yes.
        assert!(Origin::Unknown.needs_yes() && Origin::Job(DataClass::Private).needs_yes());
    }

    #[test]
    fn only_the_requester_shares_and_only_what_it_accepted() {
        let mut w = World::new();
        let r = w.trained(DataClass::Public);
        assert_eq!(w.facts(&r, &listing()).unwrap_err(), "no_verdict");
        // Somebody else's verdict is not the requester's.
        w.judge(&r, true, OTHER);
        assert_eq!(w.facts(&r, &listing()).unwrap_err(), "no_verdict");
        w.judge(&r, true, ME);
        w.facts(&r, &listing()).unwrap();
        // SECURITY: the provider holds the adapter too, but the data was not its own (CWE-862).
        let as_provider = facts(&w.store.ledger, &r, &hex_key(PROVIDER), &listing());
        assert_eq!(as_provider.unwrap_err(), "not_your_job");
        // A refusal stands, also beside an acceptance.
        w.judge(&r, false, ME);
        assert_eq!(w.facts(&r, &listing()).unwrap_err(), "not_accepted");
        assert_eq!(
            w.facts(&cid("nothing"), &listing()).unwrap_err(),
            "result_unknown"
        );
    }

    #[test]
    fn licences_and_names_are_checked_before_anything_is_written() {
        let mut w = World::new();
        let r = w.trained(DataClass::Public);
        w.judge(&r, true, ME);
        let code = |l: Listing<'_>| w.facts(&r, &l).map(|_| ()).unwrap_err();
        let base = |id| Listing {
            base_licence: id,
            ..listing()
        };
        assert_eq!(code(base(None)), "base_licence_needed");
        assert_eq!(code(base(Some("my-own"))), "licence_base_licence_unknown");
        assert_eq!(code(base(Some("mnpl-0.1"))), "licence_no_host");
        assert_eq!(code(base(Some("llama3.2"))), "title_needs_llama");
        let llama = Listing {
            title: "Llama maths helper",
            ..base(Some("llama3.2"))
        };
        assert!(w.facts(&r, &llama).unwrap().readme().contains("\"Llama\""));
        // The adapter keeps the base's own terms, so a licence for non-commercial use may be shared under itself.
        let nc = w.facts(&r, &base(Some("cc-by-nc-4.0"))).unwrap();
        assert!(nc.readme().contains("No commercial use."));
        // SECURITY: typed names cannot add front matter, markup or lines (CWE-74).
        for bad in ["a\nb", "a|b", "<b>", "[x](y)", "", " a"] {
            assert_eq!(
                code(Listing {
                    title: bad,
                    ..listing()
                }),
                "bad_title"
            );
            assert_eq!(
                code(Listing {
                    base_name: bad,
                    ..listing()
                }),
                "bad_base_name"
            );
        }
    }

    #[test]
    fn other_bytes_links_and_old_folders_are_refused() {
        let mut w = World::new();
        let r = w.trained(DataClass::Public);
        w.judge(&r, true, ME);
        let f = w.facts(&r, &listing()).unwrap();
        let (good, text, out) = (w.at("a.nxu"), w.at("licence.txt"), w.at("out"));
        let go = |adapter: &Path, licence: Option<&Path>| {
            write(&w.store, &f, adapter, licence, true, &out).unwrap_err()
        };
        assert_eq!(go(&good, None), "licence_file_needed");
        let other = w.at("other.nxu");
        fs::write(&other, b"something else").unwrap();
        assert_eq!(go(&other, Some(&text)), "adapter_differs");
        #[cfg(unix)]
        {
            let l = w.at("link.nxu");
            std::os::unix::fs::symlink(&good, &l).unwrap();
            assert_eq!(go(&l, Some(&text)), "file_unreadable");
        }
        // A refusal leaves no half-made folder, and a folder that is there stays as it is.
        assert!(!out.exists());
        fs::create_dir(&out).unwrap();
        fs::write(out.join("mine.txt"), b"mine").unwrap();
        assert_eq!(go(&good, Some(&text)), "out_exists");
        assert_eq!(fs::read(out.join("mine.txt")).unwrap(), b"mine");
    }

    /// An own lesson: licences come from its plan, and every measurement of other signers goes along.
    #[test]
    fn an_own_lesson_carries_its_plan_and_the_checks_of_others() {
        let mut w = World::new();
        let plan = w.add(Body::Plan(proven().1), ME);
        let mut r = run();
        r.adapter_cid = Some(nxu_cid());
        let result = w.add(
            Body::Result(Outcome {
                plan_cid: plan,
                run: r.clone(),
            }),
            ME,
        );
        let check = |after: i64| {
            Body::Check(Check {
                result_cid: result.clone(),
                heldout_sha256: r.heldout_sha256.clone(),
                loss_before_micro: r.loss_before_micro,
                loss_after_micro: after,
                answers: None,
                agrees: after < r.loss_before_micro,
                hardware: "cpu".into(),
            })
        };
        w.add(check(1_500_000), PROVIDER);
        w.add(check(2_000_000), OTHER);
        // The own key cannot confirm itself.
        w.add(check(1_500_000), ME);
        let l = Listing {
            base_licence: None,
            ..listing()
        };
        let f = w.facts(&result, &l).unwrap();
        let names: Vec<_> = f.records.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            ["plan.json", "result.json", "check-1.json", "check-2.json"]
        );
        // The one that disagrees comes first.
        let first = w.store.ledger.held(&f.records[2].1).unwrap();
        assert_eq!(first.key, hex_key(OTHER));
        assert!(f.readme().contains("1 agree, 1 disagree"));
        assert_eq!(f.origin, Origin::Unknown);
        let no = Listing {
            leak_ok: false,
            ..l
        };
        assert_eq!(w.facts(&result, &no).unwrap_err(), "leak_needs_yes");
        // Another machine's lesson is not mine to publish.
        let theirs = facts(&w.store.ledger, &result, &hex_key(OTHER), &l);
        assert_eq!(theirs.unwrap_err(), "not_your_job");
        write(
            &w.store,
            &f,
            &w.at("a.nxu"),
            Some(&w.at("licence.txt")),
            true,
            &w.at("out"),
        )
        .unwrap();
        // SECURITY: an adapter for another base than the lesson's is refused (CWE-345).
        let mut wrong = f.clone();
        wrong.base_sha256 = Some("cc".repeat(32));
        let e = write(
            &w.store,
            &wrong,
            &w.at("a.nxu"),
            Some(&w.at("licence.txt")),
            true,
            &w.at("out2"),
        );
        assert_eq!(e.unwrap_err(), "other_base");
    }
}
