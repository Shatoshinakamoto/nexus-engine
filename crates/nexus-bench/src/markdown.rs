// =============================================================================
// File: crates/nexus-bench/src/markdown.rs
// Purpose: the automatic "Benchmark results" block for a model's Markdown description (plan row NBS-25, section 9):
//          universal / peak score, type scores with coverage, a benchmark table with provenance badges and
//          numbered citations, a comparison with the nearest models, and filling of the publisher's
//          `<!-- nexus-bench:start -->` / `<!-- nexus-bench:end -->` markers without touching any other README text.
// Inputs / trust boundaries: score reports built from verified records; names, citations and sources inside them
//          were written by model publishers, vendors and importers (UNTRUSTED text that ends up rendered as Markdown
//          and then HTML in the catalog preview and the IDE).
// Outputs: Markdown text.
// Security controls: CWE-79 / CWE-80 (every untrusted string is escaped so it cannot open HTML, links, images,
//          tables or code; links are emitted only for https URLs that passed the record checks, inside angle
//          brackets with `<`, `>` and spaces refused), CWE-400 (bounded rows and text), NIST SI-10, ASVS V5.3.
// Dependencies: none beyond the crate.
// =============================================================================

//! Benchmark results block in Markdown.

use crate::registry::Registry;
use crate::score::{Provenance, Report};

/// Marker lines a publisher puts in a README to receive the block.
pub const START: &str = "<!-- nexus-bench:start -->";
pub const END: &str = "<!-- nexus-bench:end -->";
/// Most benchmark rows and comparison rows shown.
pub const MAX_ROWS: usize = 60;
pub const MAX_COMPARE: usize = 8;

/// Escapes untrusted text for inline Markdown: backslash-escapes every Markdown punctuation character, turns `<` and
/// `>` into entities and line breaks into spaces, and caps the length.
pub fn esc(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars().take(max) {
        match c {
            // SECURITY: no raw HTML from untrusted text (CWE-79).
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '(' | ')' | '#' | '+' | '-' | '.'
            | '!' | '|' | '~' | '"' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

/// A safe autolink for an https URL that passed the record checks, else the escaped text.
fn link(url: &str) -> String {
    // SECURITY: only https, no characters that could close the autolink or start HTML (CWE-79).
    if nexus_share::manifest::https_url_ok(url)
        && !url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | '"' | '\''))
    {
        format!("<{url}>")
    } else {
        esc(url, 400)
    }
}

fn fmt_value(v: f64, unit: &str) -> String {
    if unit == "fraction" {
        format!("{:.1} %", v * 100.0)
    } else if v.abs() >= 100.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.3}")
    }
}

fn badge(p: Provenance) -> &'static str {
    p.badge()
}

/// The day an imported number was read, from its citation line (`ImportRecord::citation`).
/// SECURITY: ten characters of the shape `0000-00-00` or nothing, so no other text can come through (CWE-116).
fn as_of(citation: &str) -> Option<&str> {
    let i = citation.rfind(", retrieved ")? + ", retrieved ".len();
    let day = citation.get(i..i + 10)?;
    day.bytes()
        .enumerate()
        .all(|(i, c)| {
            if i == 4 || i == 7 {
                c == b'-'
            } else {
                c.is_ascii_digit()
            }
        })
        .then_some(day)
}

/// The block for one model. `nearest` are other models' reports to compare with (the caller picks them, for
/// example by [`nearest`]).
pub fn block(reg: &Registry, r: &Report, nearest: &[&Report]) -> String {
    let mut s = String::new();
    s.push_str("## Benchmark results (NEXUS network)\n\n");
    s.push_str(&format!(
        "_Generated automatically from signed records, scoring version {}. Numbers marked \"Imported\" were \
         published by others and are cited below; they were not re-run by the network._\n\n",
        esc(&r.scoring_version, 40)
    ));
    match (r.universal, r.peak) {
        (Some(u), Some(p)) => {
            let ci = r.universal_ci.map(|(l, h)| format!(" (95 % interval {l} to {h})")).unwrap_or_default();
            s.push_str(&format!(
                "**NEXUS Universal Score: {u}**{ci} · peak {p} · imported share {} %\n\n",
                (r.imported_milli + 5) / 10
            ));
        }
        _ => s.push_str(
            "**NEXUS Universal Score: not enough evidence yet** (every type score below is provisional).\n\n",
        ),
    }
    if !r.types.is_empty() {
        s.push_str("| Type | Score | 95 % interval | Coverage | Benchmarks | Status |\n|---|---|---|---|---|---|\n");
        for t in &r.types {
            s.push_str(&format!(
                "| {} | {} | {} to {} | {} % | {} | {} |\n",
                esc(&t.signature, 16),
                t.score,
                t.ci_low,
                t.ci_high,
                (t.coverage_milli + 5) / 10,
                t.benchmarks,
                if t.provisional { "provisional" } else { "firm" }
            ));
        }
        s.push('\n');
    }
    let mut notes: Vec<String> = Vec::new();
    if !r.benchmarks.is_empty() {
        s.push_str(
            "| Benchmark | Axis | Result | Gap closed | Evidence |\n|---|---|---|---|---|\n",
        );
        for b in r.benchmarks.iter().take(MAX_ROWS) {
            let (title, unit) = reg
                .get(&b.benchmark)
                .map(|x| (x.title.as_str(), x.unit.as_str()))
                .unwrap_or((b.benchmark.as_str(), ""));
            let mut ev = badge(b.provenance).to_string();
            if !b.provenance.is_network() {
                // OMS-E9: a published number always shows the day it was read, beside the number itself.
                if let Some(day) = as_of(&b.source) {
                    ev.push_str(&format!(", as of {day}"));
                }
                notes.push(b.source.clone());
                ev.push_str(&format!(" \\[{}\\]", notes.len()));
            }
            if !b.differs_from.is_empty() {
                ev.push_str(" · differs from another published number");
            }
            s.push_str(&format!(
                "| {} | {} | {} | {:.0} % | {} |\n",
                esc(title, 80),
                esc(&b.axis, 24),
                fmt_value(b.value, unit),
                b.g * 100.0,
                ev
            ));
        }
        if r.benchmarks.len() > MAX_ROWS {
            s.push_str(&format!(
                "\n_{} more benchmarks not shown._\n",
                r.benchmarks.len() - MAX_ROWS
            ));
        }
        s.push('\n');
    }
    // Speed and usage beside the scores, never in them (NBS-12, owner triangle rule).
    let used: Vec<_> = r
        .benchmarks
        .iter()
        .take(MAX_ROWS)
        .filter_map(|b| b.usage.as_ref().map(|u| (b, u)))
        .collect();
    if !used.is_empty() {
        s.push_str(
            "### Speed and usage (shown beside the scores, not part of them)\n\n\
             | Benchmark | Hardware | Tokens per second | Tokens per item | Tokens per solved item | Wall time |\n\
             |---|---|---|---|---|---|\n",
        );
        for (b, u) in used {
            let title = reg
                .get(&b.benchmark)
                .map_or(b.benchmark.as_str(), |x| x.title.as_str());
            s.push_str(&format!(
                "| {} | {} | {:.1}{} | {:.0} | {} | {:.0} s |\n",
                esc(title, 80),
                esc(&u.hardware, 48),
                u.tokens_per_second,
                if u.repeated_prompt {
                    " (cached prompt)"
                } else {
                    ""
                },
                u.tokens_per_item,
                u.tokens_per_solved
                    .map_or("-".into(), |t| format!("{t:.0}")),
                u.wall_seconds
            ));
        }
        s.push('\n');
        if let Some(v) = &r.value {
            // Value view (NBS-12): score against memory and speed, never part of the score.
            s.push_str(&format!(
                "Value: type score {} ({}){}{} on {}.\n\n",
                v.score,
                esc(&v.signature, 16),
                match (v.score_per_gib, v.peak_memory_mib) {
                    (Some(g), Some(m)) =>
                        format!(" = {g:.1} points per GiB of peak memory ({m} MiB)"),
                    _ => String::new(),
                },
                v.tokens_per_second.map_or(String::new(), |t| format!(
                    ", median {t:.1} tokens per second"
                )),
                esc(&v.hardware.join(", "), 96)
            ));
        }
    }
    if !nearest.is_empty() {
        s.push_str("### Compared with the nearest models\n\n| Model | Universal | Peak | Best type score |\n|---|---|---|---|\n");
        let row = |x: &Report| {
            let best = x.types.iter().max_by_key(|t| t.score);
            format!(
                "| {} | {} | {} | {} |\n",
                esc(x.names.first().map_or(x.model.as_str(), String::as_str), 80),
                x.universal
                    .map_or("not enough evidence".into(), |u| u.to_string()),
                x.peak.map_or("-".into(), |p| p.to_string()),
                best.map_or("-".into(), |t| format!(
                    "{} {}",
                    esc(&t.signature, 16),
                    t.score
                ))
            )
        };
        s.push_str(&row(r).replacen("| ", "| **this model:** ", 1));
        for x in nearest.iter().take(MAX_COMPARE) {
            s.push_str(&row(x));
        }
        s.push('\n');
    }
    if !notes.is_empty() {
        s.push_str("**Sources of imported numbers**\n\n");
        for (i, n) in notes.iter().enumerate() {
            // The citation's URL becomes a safe autolink; the rest is escaped text.
            let (text, url) = match n.rfind(", https://") {
                Some(p) => {
                    let rest = &n[p + 2..];
                    let end = rest.find(' ').unwrap_or(rest.len());
                    (format!("{}{}", &n[..p], &rest[end..]), &rest[..end])
                }
                None => (n.clone(), ""),
            };
            s.push_str(&format!("{}. {} {}\n", i + 1, esc(&text, 400), link(url)));
        }
        s.push('\n');
    }
    s
}

/// "Versus base" table for a fine-tune, LoRA adapter or quantisation (plan section 9): each type score and each
/// benchmark both reports share, this model against its base, with the difference. Only benchmarks present in
/// both are compared (no estimate fills a gap). The caller decides which report is the base (from the catalog's
/// lineage, CSH-6); nothing here trusts a publisher's claim of lineage.
///
/// # Security
/// Names and benchmark titles are escaped like the rest of the block (CWE-79); row count capped (CWE-400).
pub fn versus_base(reg: &Registry, r: &Report, base: &Report) -> String {
    let mut s = format!(
        "### Versus base model ({})

",
        esc(
            base.names
                .first()
                .map_or(base.model.as_str(), String::as_str),
            80
        )
    );
    let delta = |a: f64, b: f64, unit: &str| {
        let d = a - b;
        format!("{}{d:.1}{unit}", if d > 0.0 { "+" } else { "" })
    };
    let types: Vec<_> = r
        .types
        .iter()
        .filter_map(|t| {
            base.types
                .iter()
                .find(|b| b.signature == t.signature)
                .map(|b| (t, b))
        })
        .collect();
    if !types.is_empty() {
        s.push_str(
            "| Type | This model | Base | Difference |
|---|---|---|---|
",
        );
        for (t, b) in types.iter().take(MAX_ROWS) {
            s.push_str(&format!(
                "| {} | {}{} | {}{} | {} |
",
                esc(&t.signature, 16),
                t.score,
                if t.provisional { " (provisional)" } else { "" },
                b.score,
                if b.provisional { " (provisional)" } else { "" },
                delta(f64::from(t.score), f64::from(b.score), "")
            ));
        }
        s.push('\n');
    }
    let rows: Vec<_> = r
        .benchmarks
        .iter()
        .filter_map(|x| {
            base.benchmarks
                .iter()
                .find(|b| b.benchmark == x.benchmark)
                .map(|b| (x, b))
        })
        .collect();
    if rows.is_empty() {
        s.push_str(
            "_No benchmark was measured for both models yet._

",
        );
        return s;
    }
    s.push_str(
        "| Benchmark | This model | Base | Difference (points of gap closed) |
|---|---|---|---|
",
    );
    for (x, b) in rows.into_iter().take(MAX_ROWS) {
        let title = reg
            .get(&x.benchmark)
            .map_or(x.benchmark.as_str(), |t| t.title.as_str());
        s.push_str(&format!(
            "| {} | {:.0} % | {:.0} % | {} |
",
            esc(title, 80),
            x.g * 100.0,
            b.g * 100.0,
            delta(x.g * 100.0, b.g * 100.0, "")
        ));
    }
    s.push('\n');
    s
}

/// Picks up to `k` other reports that share `r`'s strongest type, closest first by that type's score.
pub fn nearest<'a>(r: &Report, all: &'a [Report], k: usize) -> Vec<&'a Report> {
    let Some(top) = r.types.iter().max_by_key(|t| t.score) else {
        return Vec::new();
    };
    let mut v: Vec<(u32, &Report)> = all
        .iter()
        .filter(|x| x.model != r.model)
        .filter_map(|x| {
            x.types
                .iter()
                .find(|t| t.signature == top.signature)
                .map(|t| (t.score.abs_diff(top.score), x))
        })
        .collect();
    v.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.model.cmp(&b.1.model)));
    v.into_iter()
        .take(k.min(MAX_COMPARE))
        .map(|(_, x)| x)
        .collect()
}

/// Replaces the text between the publisher's markers with `block`; everything else stays byte for byte.
///
/// # Errors
/// `no_markers` (none present), `bad_markers` (not exactly one start followed by one end).
pub fn fill_markers(readme: &str, block: &str) -> Result<String, String> {
    let starts = readme.matches(START).count();
    let ends = readme.matches(END).count();
    if starts == 0 && ends == 0 {
        return Err("no_markers".into());
    }
    let (Some(a), Some(b)) = (readme.find(START), readme.find(END)) else {
        return Err("bad_markers".into());
    };
    if starts != 1 || ends != 1 || b < a {
        return Err("bad_markers".into());
    }
    let head = &readme[..a + START.len()];
    let tail = &readme[b..];
    Ok(format!("{head}\n{}\n{tail}", block.trim_end()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::Profiles;
    use crate::score::{score_model, Observation, View};

    fn report(name: &str, src: &str, p: Provenance) -> Report {
        let reg = Registry::builtin();
        let prof = Profiles::builtin();
        let o = |b: &str, v: f64| Observation {
            benchmark: b.into(),
            value: v,
            ci: None,
            n_items: Some(500),
            items: vec![],
            provenance: p,
            source: src.into(),
            model_name: name.into(),
            usage: None,
        };
        let obs = vec![
            o("mmlu-pro", 0.7),
            o("gpqa-diamond", 0.6),
            o("aime", 0.5),
            o("livecodebench", 0.45),
            o("bfcl", 0.6),
            o("ifeval", 0.85),
            o("ruler", 0.7),
            o("bbeh", 0.4),
        ];
        score_model(&reg, &prof, name, &obs, View::AllEvidence, 0).unwrap()
    }

    #[test]
    fn as_of_is_a_date_or_nothing() {
        assert_eq!(
            as_of("A, \"T\", retrieved 2026-12-21, https://x.example (c)"),
            Some("2026-12-21")
        );
        for bad in [
            "",
            "result:ab",
            "x, retrieved <script>xx",
            "x, retrieved 2026",
            "x, retrieved é026-12-21",
        ] {
            assert_eq!(as_of(bad), None, "{bad}");
        }
    }

    #[test]
    fn hostile_names_and_citations_are_inert() {
        let reg = Registry::builtin();
        let evil = r#"Vendor <script>alert(1)</script> [x](javascript:alert(1)) ![i](https://t.example/p.png) | col, "Card", retrieved 2026-12-21, https://example.org/card (CC-BY-4.0; imported, self-reported)"#;
        let r = report("<img src=x onerror=alert(1)>", evil, Provenance::I2);
        let other = report("other `code` **bold**", "x", Provenance::N1);
        let md = block(&reg, &r, &[&other]);
        assert!(!md.contains("<script"), "{md}");
        assert!(!md.contains("<img"), "{md}");
        assert!(!md.contains("](javascript"), "{md}");
        assert!(!md.contains("!["), "{md}");
        assert!(md.contains("<https://example.org/card>"));
        assert!(md.contains("Imported, self-reported, as of 2026-12-21 \\[1\\]"));
        assert!(md.contains("NEXUS Universal Score: "));
        assert!(md.contains("this model"));
        // Every table row keeps its column count (no injected pipes).
        for line in md
            .lines()
            .filter(|l| l.starts_with("| ") && !l.starts_with("|---"))
        {
            let cells = line.matches(" | ").count();
            assert!(cells == 4 || cells == 3 || cells == 5, "{line}");
        }
    }

    #[test]
    fn usage_is_shown_beside_scores_and_never_changes_them() {
        let reg = Registry::builtin();
        let prof = Profiles::builtin();
        let facts = crate::record::UsageFacts {
            wall_ms: 120_000,
            prompt_tokens: 9_000,
            completion_tokens: 24_000,
            first_token_ms_p50: None,
            peak_memory_mib: Some(900),
            run_state: None,
            cached_prompt_tokens: None,
            min_free_memory_mib: None,
        };
        let mk = |usage: Option<crate::score::UsageView>| {
            let o = Observation {
                benchmark: "gsm8k".into(),
                value: 0.5,
                ci: None,
                n_items: Some(100),
                items: vec![],
                provenance: Provenance::N1,
                source: "result:ab".into(),
                model_name: "m".into(),
                usage,
            };
            score_model(&reg, &prof, "m", &[o], View::AllEvidence, 0).unwrap()
        };
        let u = crate::score::UsageView::new(&facts, "cpu|<b>x</b>", 100, Some(50.0)).unwrap();
        assert!((u.tokens_per_second - 200.0).abs() < 1e-9);
        assert!((u.tokens_per_solved.unwrap() - 480.0).abs() < 1e-9);
        let with = mk(Some(u));
        let without = mk(None);
        assert_eq!(with.types, without.types);
        assert_eq!(with.universal, without.universal);
        let md = block(&reg, &with, &[]);
        assert!(md.contains("Speed and usage"), "{md}");
        assert!(md.contains("| 200.0 | 240 | 480 | 120 s |"), "{md}");
        let v = with.value.as_ref().unwrap();
        assert_eq!(v.peak_memory_mib, Some(900));
        let want = (f64::from(v.score) / (900.0 / 1024.0) * 10.0).round() / 10.0;
        assert_eq!(v.score_per_gib, Some(want));
        assert!((v.tokens_per_second.unwrap() - 200.0).abs() < 1e-9);
        assert_eq!(v.tokens_per_solved, Some(480.0));
        assert!(
            md.contains("points per GiB of peak memory (900 MiB)"),
            "{md}"
        );
        assert!(
            md.contains("cpu|&lt;b&gt;x&lt;/b&gt;") || !md.contains("<b>"),
            "{md}"
        );
        assert!(without.value.is_none());
        assert!(!md.contains("<b>"), "{md}");
        assert!(!block(&reg, &without, &[]).contains("Speed and usage"));
        // Nothing solved: no tokens-per-solved figure.
        assert!(crate::score::UsageView::new(&facts, "cpu", 100, Some(0.0))
            .unwrap()
            .tokens_per_solved
            .is_none());
    }

    #[test]
    fn versus_base_compares_only_shared_benchmarks() {
        let reg = Registry::builtin();
        let me = report("tuned [x](https://evil.example)", "s", Provenance::N1);
        let mut base = report("base-model", "s", Provenance::N1);
        base.benchmarks.retain(|b| b.benchmark != "aime");
        for b in &mut base.benchmarks {
            b.g = (b.g - 0.1).max(0.0);
        }
        let t = versus_base(&reg, &me, &base);
        assert!(t.starts_with("### Versus base model (base\\-model)"), "{t}");
        assert!(t.contains("| Type | This model | Base | Difference |"));
        assert_eq!(t.matches("+10.0 |").count(), base.benchmarks.len(), "{t}");
        assert!(
            !t.contains("AIME"),
            "a benchmark the base lacks is not compared"
        );
        let mut none = base.clone();
        none.benchmarks.clear();
        none.types.clear();
        assert!(versus_base(&reg, &me, &none).contains("No benchmark was measured for both"));
    }

    #[test]
    fn markers_are_filled_and_nothing_else_changes() {
        let readme = format!("# Model\n\nIntro.\n\n{START}\nold\n{END}\n\nOutro.\n");
        let out = fill_markers(&readme, "NEW BLOCK\n").unwrap();
        assert_eq!(
            out,
            format!("# Model\n\nIntro.\n\n{START}\nNEW BLOCK\n{END}\n\nOutro.\n")
        );
        // Filling again gives the same text (idempotent).
        assert_eq!(fill_markers(&out, "NEW BLOCK\n").unwrap(), out);
        assert_eq!(fill_markers("# no markers", "x").unwrap_err(), "no_markers");
        assert_eq!(
            fill_markers(&format!("{END}\n{START}"), "x").unwrap_err(),
            "bad_markers"
        );
        assert_eq!(
            fill_markers(&format!("{START}{START}{END}"), "x").unwrap_err(),
            "bad_markers"
        );
        assert_eq!(fill_markers(START, "x").unwrap_err(), "bad_markers");
    }

    #[test]
    fn nearest_shares_the_strongest_type() {
        let a = report("a", "s", Provenance::N1);
        let b = report("b", "s", Provenance::I2);
        let all = vec![a.clone(), b.clone()];
        let n = nearest(&a, &all, 3);
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].model, "b");
    }

    #[test]
    fn escaping() {
        assert_eq!(
            esc("a|b<c>*d_[e](f)\n", 100),
            "a\\|b&lt;c&gt;\\*d\\_\\[e\\]\\(f\\) "
        );
        assert_eq!(esc("abcdef", 3), "abc");
    }
}
