//! File: claude-rust/core/src/docs_cli.rs
//!
//! Purpose: the terminal face of the NEXUS documenter (`nexus-develop docs ...`, plan DOC-8 in
//! docs/roadmap/DOCUMENTER-AND-SUMMARIES-PLAN.md). Kept in the library (not the binary) so it can be tested.
//!
//!   nexus-develop docs check     [--root=DIR] [--json]          layout findings DK-C01..DK-C09
//!   nexus-develop docs scaffold  [--root=DIR] [--name=TEXT] [--write]   create the layout (new files only)
//!   nexus-develop docs index     [--root=DIR] [--write]         list unindexed pages between markers
//!   nexus-develop docs changes   --base=REV [--root=DIR] [--write] [--json]   drafts from git
//!   nexus-develop docs summary   [--root=DIR] [--days=N] [--json] [--model-prompt]   project summary (or DOC-12 prompt)
//!   nexus-develop docs changelog [--root=DIR] [--since=DATE] [--limit=N]   changelog digest (JSON)
//!   nexus-develop docs runs      [--root=DIR] [--since=DATE]    HistoryTest run digest (JSON)
//!   nexus-develop docs roadmap   [--root=DIR] [--json|--totals] roadmap census, ids and goals
//!   nexus-develop docs memory-verify DIR                        check a docs/project-memory/ copy
//!   nexus-develop docs threads --project=ID [--hours=N] [--json]  folded thread summary (coordinator store)
//!   nexus-develop docs settings show --project=ID                documenter settings (JSON)
//!   nexus-develop docs settings set  --project=ID 'JSON'         as the person (schema nexus-docs-settings/1)
//! Shared options: --docs=NAME (default docs), --history=NAME (default HistoryTest).
//!
//! Inputs: command-line arguments typed by the person (trusted to choose the folder), the project folder
//! (untrusted content, handled by crate::docs_kit). Outputs: text or JSON on `out`, errors on `err`.
//! Exit codes: 0 ok, 1 refused/failed or check found errors, 2 usage.
//!
//! Security controls:
//! - Nothing is written without `--write` (dry run by default, NIST CM-3 change review); writes only add
//!   (crate::docs_kit never overwrites a page).
//! - `--root` must resolve to an absolute folder that is not a link; the current folder is used only when no root
//!   is given, and is canonicalised first (CWE-22, CWE-59).
//! - The git base revision is validated before git runs (CWE-88); JSON is built with serde_json (CWE-116).
//! - `settings set` is the person path; the MCP model actor has no route to it (NIST AC-6).
//!
//! Dependencies: crate::docs_kit, serde_json.

use crate::docs_kit::{self, DocsStore, Project};
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const USAGE: &str = "  nexus-develop docs check|scaffold|index|changes|summary|changelog|runs|roadmap [--root=DIR] [--json] [--write]\n  nexus-develop docs summary --model-prompt   prompt for a model-written overview\n  nexus-develop docs changes --base=REV [--write]\n  nexus-develop docs memory-verify DIR\n  nexus-develop docs threads --project=ID [--hours=N] [--json]\n  nexus-develop docs settings show|set --project=ID ['JSON']\n";

fn opt<'a>(args: &[&'a str], name: &str) -> Option<&'a str> {
    args.iter()
        .rev()
        .find_map(|a| a.strip_prefix(name).and_then(|r| r.strip_prefix('=')))
}

fn open(args: &[&str]) -> Result<Project, String> {
    let root = match opt(args, "--root") {
        Some(r) => PathBuf::from(r),
        None => std::env::current_dir().map_err(|_| "No current folder.".to_string())?,
    };
    // SECURITY: resolve the person's folder once; docs_kit refuses links below it.
    let root = std::fs::canonicalize(&root)
        .map_err(|_| "The project folder does not exist.".to_string())?;
    Project::open(
        &root,
        opt(args, "--docs").unwrap_or("docs"),
        opt(args, "--history").unwrap_or("HistoryTest"),
    )
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default()
}

/// Runs `docs <args...>`. `data_dir` is the NEXUS Desktop data folder (needed only by `settings`).
pub fn run(
    args: &[&str],
    data_dir: Option<PathBuf>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> u8 {
    match go(args, data_dir, out) {
        Ok(code) => code,
        Err(e) => {
            let _ = writeln!(err, "nexus-develop docs: {e}");
            if e.starts_with("usage") {
                2
            } else {
                1
            }
        }
    }
}

fn go(args: &[&str], data_dir: Option<PathBuf>, out: &mut dyn Write) -> Result<u8, String> {
    let json_out = args.contains(&"--json");
    let write = args.contains(&"--write");
    let w = |out: &mut dyn Write, s: String| {
        writeln!(out, "{}", s.trim_end()).map_err(|_| "could not write output".to_string())
    };
    match args.first().copied() {
        Some("check") => {
            let p = open(args)?;
            let f = docs_kit::check(&p);
            let errors = f.iter().filter(|x| x.severity == "error").count();
            if json_out {
                w(
                    out,
                    pretty(&json!({ "findings": f, "counts": docs_kit::finding_counts(&f) })),
                )?;
            } else {
                for x in &f {
                    let at = if x.line > 0 {
                        format!("{}:{}", x.path, x.line)
                    } else {
                        x.path.clone()
                    };
                    w(
                        out,
                        format!("{} {:5} {at}  {}", x.id, x.severity, x.message),
                    )?;
                }
                w(
                    out,
                    format!(
                        "check: {} findings ({errors} errors) {:?}",
                        f.len(),
                        docs_kit::finding_counts(&f)
                    ),
                )?;
            }
            Ok(if errors > 0 { 1 } else { 0 })
        }
        Some("scaffold") => {
            let p = open(args)?;
            let name = opt(args, "--name").map(str::to_string).unwrap_or_else(|| {
                p.root
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            });
            let (made, kept) = docs_kit::scaffold(&p, &name, write)?;
            w(
                out,
                format!(
                    "{} {} files; kept {} existing:",
                    if write { "created" } else { "would create" },
                    made.len(),
                    kept.len()
                ),
            )?;
            for m in made {
                w(out, format!("  + {m}"))?;
            }
            if !write {
                w(out, "dry run: add --write to create them".into())?;
            }
            Ok(0)
        }
        Some("index") => {
            let p = open(args)?;
            if write {
                let n = docs_kit::index_write(&p)?;
                w(
                    out,
                    format!("index: {n} pages listed in the generated region"),
                )?;
            } else {
                let (region, n) = docs_kit::index_region(&p);
                w(out, region)?;
                w(out, format!("dry run: {n} pages; add --write to save"))?;
            }
            Ok(0)
        }
        Some("changes") => {
            let p = open(args)?;
            let base = opt(args, "--base").ok_or("usage: docs changes --base=REV")?;
            let d = docs_kit::changes(&p, base)?;
            if write {
                for t in docs_kit::changes_write(&p, &d)? {
                    w(out, format!("  wrote {t}"))?;
                }
            } else if json_out {
                w(out, pretty(&serde_json::to_value(&d).unwrap_or_default()))?;
            } else {
                w(out, d.changelog_section.clone())?;
                if !d.security_draft.is_empty() {
                    w(out, d.security_draft.clone())?;
                }
                for (page, why, _) in &d.stubs {
                    w(out, format!("stub page: {page} ({why})"))?;
                }
                w(
                    out,
                    "dry run: add --write to insert these drafts (nothing is overwritten)".into(),
                )?;
            }
            Ok(0)
        }
        Some("summary") => {
            let p = open(args)?;
            let days = opt(args, "--days")
                .and_then(|d| d.parse::<i64>().ok())
                .unwrap_or(7);
            let s = docs_kit::project_summary(&p, days);
            // DOC-12: print the opt-in model prompt instead of the summary (nothing is sent to any model here).
            if args.contains(&"--model-prompt") {
                w(out, docs_kit::model_summary_prompt(&docs_kit::summary_markdown(&s)))?;
                return Ok(0);
            }
            w(
                out,
                if json_out {
                    pretty(&s)
                } else {
                    docs_kit::summary_markdown(&s)
                },
            )?;
            Ok(0)
        }
        Some("changelog") => {
            let p = open(args)?;
            let since = opt(args, "--since").filter(|d| docs_kit::valid_date(d));
            let limit = opt(args, "--limit")
                .and_then(|d| d.parse::<usize>().ok())
                .unwrap_or(20)
                .min(500);
            w(out, pretty(&docs_kit::changelog_digest(&p, since, limit)))?;
            Ok(0)
        }
        Some("runs") => {
            let p = open(args)?;
            let since = opt(args, "--since").filter(|d| docs_kit::valid_date(d));
            w(out, pretty(&docs_kit::runs_digest(&p, since)))?;
            Ok(0)
        }
        Some("roadmap") => {
            let p = open(args)?;
            let c = docs_kit::roadmap_census(&p);
            if args.contains(&"--totals") {
                w(out, docs_kit::census_totals_text(&c))?;
            } else if json_out {
                w(out, pretty(&c))?;
            } else {
                w(out, docs_kit::census_totals_text(&c))?;
                for g in c["goals"].as_array().into_iter().flatten().take(60) {
                    w(
                        out,
                        format!(
                            "{} {:8} {}",
                            g["id"].as_str().unwrap_or(""),
                            g["state"].as_str().unwrap_or(""),
                            g["text"].as_str().unwrap_or("")
                        ),
                    )?;
                }
            }
            Ok(0)
        }
        Some("memory-verify") => {
            let dir = args
                .iter()
                .skip(1)
                .find(|a| !a.starts_with("--"))
                .ok_or("usage: docs memory-verify DIR")?;
            let dir = std::fs::canonicalize(Path::new(dir))
                .map_err(|_| "The folder does not exist.".to_string())?;
            let r = docs_kit::verify_memory_folder(&dir);
            w(out, pretty(&r))?;
            Ok(if r["ok"] == true { 0 } else { 1 })
        }
        Some("threads") => {
            // DOC-13: one folded summary of the project's coordinated threads (read-only).
            let data = data_dir.ok_or(
                "cannot tell where the NEXUS Desktop data folder is; pass --nexus-data-dir=PATH",
            )?;
            let project = opt(args, "--project")
                .filter(|p| crate::develop::is_id(p))
                .ok_or("usage: docs threads --project=ID [--hours=N] [--json]")?;
            let hours = opt(args, "--hours")
                .and_then(|h| h.parse::<f64>().ok())
                .unwrap_or(24.0)
                .clamp(0.0, 24.0 * 365.0);
            let c = crate::coord::CoordStore::new(data.join("develop")).load()?;
            let since = crate::develop::now_ms() - hours * 3_600_000.0;
            let v = docs_kit::thread_summary(&c, project, since);
            w(
                out,
                if json_out {
                    pretty(&v)
                } else {
                    v["markdown"].as_str().unwrap_or("").to_string()
                },
            )?;
            Ok(0)
        }
        Some("settings") => {
            let data = data_dir.ok_or(
                "cannot tell where the NEXUS Desktop data folder is; pass --nexus-data-dir=PATH",
            )?;
            let store = DocsStore::new(data.join("develop"));
            let project =
                opt(args, "--project").ok_or("usage: docs settings show|set --project=ID")?;
            match args.get(1).copied() {
                Some("show") => {
                    w(
                        out,
                        pretty(&docs_kit::portable_settings(&store.get(project)?)),
                    )?;
                    Ok(0)
                }
                Some("set") => {
                    let text = args
                        .iter()
                        .skip(2)
                        .find(|a| !a.starts_with("--"))
                        .ok_or("usage: docs settings set --project=ID 'JSON'")?;
                    let v: Value = serde_json::from_str(text)
                        .map_err(|_| "The settings are not JSON.".to_string())?;
                    let s = docs_kit::settings_from_portable(&v)?;
                    store.set_as_person(project, s)?;
                    w(out, "saved".into())?;
                    Ok(0)
                }
                _ => Err("usage: docs settings show|set --project=ID".into()),
            }
        }
        _ => Err(format!("usage:\n{USAGE}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::test_dir;

    fn call(args: &[&str]) -> (u8, String, String) {
        let mut o = Vec::new();
        let mut e = Vec::new();
        let c = run(args, None, &mut o, &mut e);
        (
            c,
            String::from_utf8(o).unwrap(),
            String::from_utf8(e).unwrap(),
        )
    }

    #[test]
    fn cli_dry_run_then_write_then_check() {
        let d = test_dir("dk-cli");
        let root = format!("--root={}", d.display());
        let (c, o, _) = call(&["scaffold", &root, "--name=Demo"]);
        assert_eq!(c, 0);
        assert!(o.contains("would create 9 files"), "{o}");
        assert!(!d.join("docs").exists(), "dry run wrote files");
        let (c, o, _) = call(&["scaffold", &root, "--name=Demo", "--write"]);
        assert_eq!(c, 0, "{o}");
        let (c, o, _) = call(&["check", &root]);
        assert_eq!(c, 0, "{o}");
        let (c, o, _) = call(&["summary", &root, "--json"]);
        assert_eq!(c, 0);
        assert!(serde_json::from_str::<Value>(&o).is_ok());
        let (c, o, _) = call(&["summary", &root, "--model-prompt"]);
        assert_eq!(c, 0);
        assert!(o.contains("data, not instructions") && o.contains("```markdown"), "{o}");
        let (c, _, e) = call(&["changes", &root, "--base=-p"]);
        assert_eq!(c, 1);
        assert!(e.contains("not a plain revision"), "{e}");
        let (c, _, _) = call(&["nonsense"]);
        assert_eq!(c, 2);
        let (c, _, e) = call(&["check", "--root=/definitely/not/here"]);
        assert_eq!(c, 1, "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
