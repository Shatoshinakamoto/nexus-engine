//! File: crates/nexus-detect/src/bin/nexus-catalog.rs
//!
//! Purpose: `nexus-catalog`, the command line of the `NTI-22` / `NTI-61` tool, MCP-server and app catalog:
//! `import-selfhosted` (awesome-selfhosted-data YAML), `import-markdown` (an awesome-style Markdown list, licences
//! read from a fetched licence cache) and `search` (rank and filter a catalog JSON-lines file by words, kind and
//! allowed licences). Library: `nexus_detect::catalog`.
//! Inputs: local list folders/files and a catalog file (untrusted). Outputs: JSON lines on stdout or a file.
//! Security: no network and nothing executed (an entry has no install command); every list goes through the list
//! licence gate (NoDerivatives / NonCommercial lists refused); sizes capped; errors carry no paths (CWE-209).
//! Exit codes: 0 ok, 1 refused or failed input, 2 usage error.
//! Dependencies: nexus_detect::catalog, serde_json (workspace).

use nexus_detect::catalog::{self, CatalogEntry, MarkdownList, Query};
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage:
  nexus-catalog import-selfhosted <awesome-selfhosted-data dir> --commit <sha> [--out <file>]
  nexus-catalog import-markdown <list.md> --list <owner/name> --list-licence <SPDX> --commit <sha> --path <file in repo>
                                --kind <mcp-server|list|tool> [--licences <cache dir>] [--out <file>]
  nexus-catalog search <catalog.jsonl> <words...> [--kind <k>] [--allow <SPDX,SPDX>] [--limit <n>]
  nexus-catalog stats <catalog.jsonl>";

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Commit ids must be plain hex (they end up in every entry's source reference).
fn hex(s: &str) -> bool {
    (7..=64).contains(&s.len()) && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn write_out(entries: &[CatalogEntry], out: Option<String>) -> Result<(), String> {
    let mut buf = Vec::new();
    for e in entries {
        serde_json::to_writer(&mut buf, e).map_err(|e| e.to_string())?;
        buf.push(b'\n');
    }
    match out {
        Some(p) => std::fs::write(p, buf).map_err(|e| format!("cannot write output: {}", e.kind())),
        None => std::io::stdout().write_all(&buf).map_err(|e| e.to_string()),
    }?;
    eprintln!("entries={}", entries.len());
    Ok(())
}

fn load(path: &str) -> Result<Vec<CatalogEntry>, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot read catalog: {}", e.kind()))?;
    if meta.len() > 256 * 1024 * 1024 {
        return Err("catalog too large".into());
    }
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("cannot read catalog: {}", e.kind()))?;
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).map_err(|e| format!("bad catalog line: {e}")))
        .collect()
}

fn run(args: &[String]) -> Result<(), (u8, String)> {
    let usage = || (2u8, USAGE.to_string());
    let cmd = args.first().ok_or_else(usage)?;
    match cmd.as_str() {
        "import-selfhosted" => {
            let dir = args.get(1).ok_or_else(usage)?;
            let commit = flag(args, "--commit")
                .filter(|c| hex(c))
                .ok_or_else(usage)?;
            let ids = catalog::selfhosted_licence_ids(Path::new(dir));
            let e = catalog::import_selfhosted(Path::new(dir), &commit, &ids)
                .map_err(|e| (1, e.to_string()))?;
            write_out(&e, flag(args, "--out")).map_err(|e| (1, e))
        }
        "import-markdown" => {
            let file = args.get(1).ok_or_else(usage)?;
            let list = flag(args, "--list").ok_or_else(usage)?;
            let list_licence = flag(args, "--list-licence").ok_or_else(usage)?;
            let commit = flag(args, "--commit")
                .filter(|c| hex(c))
                .ok_or_else(usage)?;
            let path = flag(args, "--path").ok_or_else(usage)?;
            let kind = flag(args, "--kind")
                .filter(|k| matches!(k.as_str(), "mcp-server" | "list" | "tool"))
                .ok_or_else(usage)?;
            let cache = flag(args, "--licences");
            let meta = std::fs::metadata(file)
                .map_err(|e| (1, format!("cannot read list: {}", e.kind())))?;
            if meta.len() > catalog::MAX_LIST_BYTES {
                return Err((1, "list too large".into()));
            }
            let text = std::fs::read_to_string(file)
                .map_err(|e| (1, format!("cannot read list: {}", e.kind())))?;
            let o = MarkdownList {
                list: &list,
                list_licence: &list_licence,
                commit: &commit,
                path: &path,
                kind: &kind,
                licence_cache: cache.as_deref().map(Path::new),
            };
            let e = catalog::import_markdown(&text, &o).map_err(|e| (1, e.to_string()))?;
            write_out(&e, flag(args, "--out")).map_err(|e| (1, e))
        }
        "search" => {
            let file = args.get(1).ok_or_else(usage)?;
            let mut words = Vec::new();
            let mut i = 2;
            while i < args.len() {
                if args[i].starts_with("--") {
                    i += 2;
                } else {
                    words.push(args[i].clone());
                    i += 1;
                }
            }
            let entries = load(file).map_err(|e| (1, e))?;
            let allow: Option<Vec<String>> =
                flag(args, "--allow").map(|a| a.split(',').map(|s| s.trim().to_string()).collect());
            let kind = flag(args, "--kind");
            let limit = flag(args, "--limit")
                .and_then(|l| l.parse().ok())
                .unwrap_or(10usize)
                .min(1000);
            let text = words.join(" ");
            let q = Query {
                text: &text,
                kind: kind.as_deref(),
                allow_licences: allow.as_deref(),
                limit,
            };
            for e in catalog::search(&entries, &q) {
                println!(
                    "{}\t{}\t{}\t{}",
                    e.name,
                    e.licence,
                    e.url,
                    e.description.chars().take(100).collect::<String>()
                );
            }
            Ok(())
        }
        "stats" => {
            let entries = load(args.get(1).ok_or_else(usage)?).map_err(|e| (1, e))?;
            let mut by: std::collections::BTreeMap<String, usize> = Default::default();
            let mut ev: std::collections::BTreeMap<String, usize> = Default::default();
            for e in &entries {
                *by.entry(e.licence.clone()).or_default() += 1;
                *ev.entry(e.licence_evidence.clone()).or_default() += 1;
            }
            let missing = entries
                .iter()
                .filter(|e| {
                    e.licence.is_empty() || e.source.list.is_empty() || e.source.commit.is_empty()
                })
                .count();
            let review = entries.iter().filter(|e| e.licence_review).count();
            let json = serde_json::json!({"entries": entries.len(), "missing_licence_or_source": missing, "licence_review": review,
                "by_evidence": ev, "top_licences": by.iter().filter(|(_, n)| **n >= 5).collect::<std::collections::BTreeMap<_, _>>()});
            println!(
                "{}",
                serde_json::to_string_pretty(&json).unwrap_or_default()
            );
            Ok(())
        }
        _ => Err(usage()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("{msg}");
            ExitCode::from(code)
        }
    }
}
