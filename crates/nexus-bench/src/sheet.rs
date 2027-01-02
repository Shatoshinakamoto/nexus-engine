// =============================================================================
// File: crates/nexus-bench/src/sheet.rs
// Purpose: writes verified benchmark records as an `.nxs` sheet (rows OMS-E2 and OMS-E9 of
//          docs/roadmap/OMASHEET-CONCEPTS-PLAN.md): one sheet per model and benchmark with a row per run, a summary
//          that calculates mean and standard error from those rows, target checks, and published numbers with the
//          date they were read. `nexus-sheet print FILE` recomputes every derived number from the raw ones.
// Inputs:  records whose signature and shape were already checked (`record::verify_*`); their texts (model names,
//          citations) still come from strangers. Targets come from the person's command line.
// Outputs: sheet text; the caller writes it to a new file.
// Security controls: CWE-94 / CWE-116 (record texts go through `nexus_sheet::edit::cell_text`, so a name can't become
//          a formula, a cell or a line), CWE-400 (group and target caps), CWE-20 (targets are parsed strictly), and
//          the finished sheet is parsed and calculated before it is handed out: a sheet with an error is never
//          written. NIST SI-10.
// Dependencies: nexus-sheet (format), crate::registry, crate::record, crate::score.
// =============================================================================

//! Benchmark results as a sheet that recomputes itself.

use crate::record::{ResultRecord, VerifiedImport, VerifiedResult};
use crate::registry::Registry;
use crate::score::{model_key_import, model_key_result};
use nexus_sheet::edit::cell_text;
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Most (model, benchmark) groups in one file: the format holds 64 sheets, three are for the overview.
pub const MAX_GROUPS: usize = 61;
/// Most `BENCHMARK=NUMBER` targets.
pub const MAX_TARGETS: usize = 64;

/// A number in millionths as an exact decimal text.
fn micro(v: i64) -> String {
    let a = v.unsigned_abs();
    let s = format!("{}.{:06}", a / 1_000_000, a % 1_000_000);
    let s = s.trim_end_matches('0').trim_end_matches('.');
    format!("{}{s}", if v < 0 { "-" } else { "" })
}

/// Reads `humaneval=0.8,wer-en=0.05`.
///
/// # Errors
/// `bad_target` for anything but `id=plain decimal`, `duplicate_target`, `too_many_targets`.
pub fn parse_targets(text: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for part in text.split(',') {
        let (id, n) = part.split_once('=').ok_or("bad_target")?;
        let digits = n.strip_prefix('-').unwrap_or(n);
        // SECURITY: a plain decimal only, so a target can't carry a formula or a unit (CWE-20).
        let plain = digits.len() <= 24
            && digits.starts_with(|c: char| c.is_ascii_digit())
            && digits.ends_with(|c: char| c.is_ascii_digit())
            && digits.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && digits.matches('.').count() <= 1;
        if !crate::registry::id_ok(id, 64) || !plain {
            return Err("bad_target".into());
        }
        if out.insert(id.to_string(), n.to_string()).is_some() {
            return Err("duplicate_target".into());
        }
        if out.len() > MAX_TARGETS {
            return Err("too_many_targets".into());
        }
    }
    Ok(out)
}

/// Builds the sheet text. `model` keeps one model key only.
///
/// # Errors
/// `nothing_to_write`, `too_many_groups` (name one model with `--model`), `unknown_target` (a target for a benchmark
/// without a run here), or `sheet_error` with the first problem when the finished sheet does not calculate.
pub fn build(
    reg: &Registry,
    results: &[VerifiedResult],
    imports: &[VerifiedImport],
    model: Option<&str>,
    targets: &BTreeMap<String, String>,
) -> Result<String, String> {
    // (model key, benchmark, version, data digest) -> runs. Another version or data set is never averaged in.
    type Key = (String, String, String, String);
    let mut groups: BTreeMap<Key, Vec<(&str, &ResultRecord)>> = BTreeMap::new();
    for r in results {
        let key = model_key_result(r);
        if model.is_some_and(|m| m != key) {
            continue;
        }
        let rec = &r.record;
        let id = (
            key,
            rec.benchmark.clone(),
            rec.benchmark_version.clone(),
            rec.data_sha256.clone(),
        );
        let runs = groups.entry(id).or_default();
        // The same record given twice (two folders) is one run.
        if !runs
            .iter()
            .any(|(k, x)| *k == r.producer_key && x.created_at == rec.created_at && *x == rec)
        {
            runs.push((&r.producer_key, rec));
        }
    }
    let published: Vec<&VerifiedImport> = imports
        .iter()
        .filter(|i| model.is_none_or(|m| m == model_key_import(i)))
        .collect();
    if groups.is_empty() && published.is_empty() {
        return Err("nothing_to_write".into());
    }
    if groups.len() > MAX_GROUPS {
        return Err("too_many_groups".into());
    }
    if let Some(id) = targets.keys().find(|t| !groups.keys().any(|k| k.1 == **t)) {
        return Err(format!("unknown_target:{id}"));
    }

    let mut s = String::from(
        "// Benchmark results written by `nexus-bench sheet` from signed records.\n\
         // `nexus-sheet print FILE` recalculates every mean, spread, speed and target check from the runs below.\n",
    );
    let mut summary = String::new();
    let mut goals = String::new();
    for (i, ((_, bench, version, _), runs)) in groups.iter_mut().enumerate() {
        runs.sort_by(|a, b| (&a.1.created_at, a.0).cmp(&(&b.1.created_at, b.0)));
        let n = i + 1;
        let name = cell_text(&runs[0].1.model_name);
        let b = reg.get(bench);
        let _ = write!(
            s,
            "\nsheet Runs{n}\n\nProducer : Text\nHardware : Text\nMeasured : Text\nResult   : Number\n\
             Items    : Number\nTokens   : Number tok\nWall     : Number s\nSpeed    : Number tok/s\n\n\
             | Producer | Hardware | Measured | Result | Items | Tokens | Wall | Speed |\n\
             | --- | --- | --- | --- | --- | --- | --- | --- |\n"
        );
        let mut timed = 0;
        for (key, r) in runs.iter() {
            // Speed is a formula only where the run carried its facts; other rows stay empty, not zero.
            let (tokens, wall, speed) = match &r.usage {
                Some(u) => {
                    timed += 1;
                    (
                        u.completion_tokens.to_string(),
                        micro((u.wall_ms * 1000) as i64),
                        format!(
                            "= {}tok / {}s",
                            u.completion_tokens,
                            micro((u.wall_ms * 1000) as i64)
                        ),
                    )
                }
                None => Default::default(),
            };
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {tokens} | {wall} | {speed} |",
                &key[..key.len().min(16)],
                cell_text(&r.hardware),
                r.created_at,
                micro(r.value_micro),
                r.n_items
            );
        }
        // Two runs or more: the mean with its standard error. One run has no spread, and none is made up.
        let est = |col: &str, k: usize| match k {
            0 => String::new(),
            1 => format!("= Runs{n}.{col}.mean()"),
            _ => format!("= Runs{n}.{col}.estimate()"),
        };
        let title = cell_text(b.map_or(bench.as_str(), |b| b.title.as_str()));
        let _ = writeln!(
            summary,
            "| Runs{n} | {name} | {title} | {} | {} | = Runs{n}.Result.count() | {} | {} |",
            cell_text(version),
            cell_text(b.map_or("", |b| b.unit.as_str())),
            est("Result", runs.len()),
            est("Speed", timed),
        );
        if let Some(t) = targets.get(bench) {
            // Lower is better exactly when the registry's ceiling lies under its floor (WER, FID).
            let better = if b.is_some_and(|b| b.ceiling < b.floor) {
                "lower"
            } else {
                "higher"
            };
            let _ = writeln!(
                goals,
                "| {name} | {title} | {} | {better} | {t} | * |",
                est("Result", runs.len())
            );
        }
    }
    if !summary.is_empty() {
        let _ = write!(
            s,
            "\nsheet Summary\n\nFrom : Text\nModel : Text\nBenchmark : Text\nVersion : Text\nUnit : Text\n\
             Score : Number\nSpeed : Number tok/s\n\n\
             | From | Model | Benchmark | Version | Unit | Runs | Score | Speed |\n\
             | --- | --- | --- | --- | --- | --- | --- | --- |\n{summary}"
        );
    }
    if !goals.is_empty() {
        let _ = write!(
            s,
            "\nsheet Targets\n\nModel : Text\nBenchmark : Text\nBetter : Text\nScore : Number\nTarget : Number\n\n\
             | Model | Benchmark | Score | Better | Target | Met |\n| --- | --- | --- | --- | --- | --- |\n{goals}\n\
             Met := if(Better == 'lower', Score <= Target, Score >= Target)\n"
        );
    }
    if !published.is_empty() {
        let _ = write!(
            s,
            "\n// Published by others and not run again here. `AsOf` is the day the number was read (OMS-E9).\n\
             sheet Published\n\nModel : Text\nBenchmark : Text\nAsOf : Text\nSource : Text\n\n\
             | Model | Benchmark | Result | AsOf | Source |\n| --- | --- | --- | --- | --- |\n"
        );
        for i in published {
            let r = &i.record;
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} |",
                cell_text(&r.model_id),
                cell_text(&r.benchmark),
                micro(r.value_micro),
                &r.source.retrieved_at[..10],
                cell_text(&r.citation())
            );
        }
    }
    // The file must hold up before anyone gets it: parse and calculate it once.
    let mut book = nexus_sheet::Book::parse(&s);
    if let Some(d) = book.calculate().first() {
        return Err(format!("sheet_error: {}", d.render("sheet")));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::record::{RunConfig, UsageFacts};

    fn result(bench: &str, who: char, day: u32, value: i64, usage: bool) -> VerifiedResult {
        VerifiedResult {
            producer_key: who.to_string().repeat(64),
            record: ResultRecord {
                format: "nexus-bench-result-v1".into(),
                model_cid: "bafy-test".into(),
                model_name: "= 1/0 | *evil*".into(),
                benchmark: bench.into(),
                benchmark_version: "1".into(),
                data_sha256: "0".repeat(64),
                config: RunConfig {
                    shots: 0,
                    chain_of_thought: false,
                    tools: false,
                    thinking: "off".into(),
                    temperature_milli: 0,
                    seed: 1,
                    harness: "t".into(),
                    harness_version: "1".into(),
                },
                value_micro: value,
                ci_low_micro: None,
                ci_high_micro: None,
                n_items: 100,
                item_scores_micro: vec![],
                hardware: "cpu-avx2-16g".into(),
                created_at: format!("2026-12-{day:02}T00:00:00Z"),
                usage: usage.then_some(UsageFacts {
                    wall_ms: 12_500,
                    prompt_tokens: 10,
                    completion_tokens: 256,
                    first_token_ms_p50: None,
                    peak_memory_mib: None,
                    run_state: None,
                    cached_prompt_tokens: None,
                    min_free_memory_mib: None,
                }),
                sig: None,
            },
        }
    }

    fn eval(s: &str, x: &str) -> String {
        let mut b = nexus_sheet::Book::parse(s);
        let v = b.eval(&nexus_sheet::expr::parse(x).unwrap(), None).unwrap();
        nexus_sheet::Style::Plain.write(&v)
    }

    #[test]
    fn repeats_become_a_mean_with_its_error_and_targets_are_checked() {
        let reg = Registry::builtin();
        let id = "humaneval-plus";
        let runs = [
            result(id, 'a', 1, 700_000, true),
            result(id, 'b', 2, 720_000, true),
            result(id, 'c', 3, 740_000, false),
            result(id, 'c', 3, 740_000, false), // the same file twice
        ];
        let targets = parse_targets(&format!("{id}=0.7")).unwrap();
        let s = build(&reg, &runs, &[], None, &targets).unwrap();
        assert_eq!(eval(&s, "Summary.Runs[0]"), "3");
        assert_eq!(eval(&s, "Summary.Score[0]"), "0.72 ± 0.012");
        assert_eq!(eval(&s, "Runs1.Speed[0]"), "20.48 tok/s");
        assert_eq!(eval(&s, "Targets.Met[0]"), "true");
        // The hostile model name is text: no formula ran, no extra cell or row appeared.
        assert!(!s.contains("| = 1/0"), "{s}");
        assert_eq!(eval(&s, "Summary.Model.count()"), "1");
    }

    #[test]
    fn bad_targets_and_empty_input_are_refused() {
        for bad in [
            "", "x", "x=", "x=1/0", "x=1tok", "X=1", "x=1,x=2", "x=1..2", "x==1",
        ] {
            assert!(parse_targets(bad).is_err(), "{bad}");
        }
        let none = BTreeMap::new();
        let reg = Registry::builtin();
        assert_eq!(
            build(&reg, &[], &[], None, &none),
            Err("nothing_to_write".into())
        );
        let one = [result("some-bench", 'a', 1, -5, false)];
        assert_eq!(
            build(&reg, &one, &[], None, &parse_targets("other=1").unwrap()),
            Err("unknown_target:other".into())
        );
        assert!(build(&reg, &one, &[], None, &none)
            .unwrap()
            .contains("| -0.000005 |"));
    }
}
