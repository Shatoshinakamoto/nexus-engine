//! File: claude-rust/core/src/model_get.rs
//! Purpose: `nexus get` (plan row NTI-129, the counterpart of LM Studio's documented `lms get`): search for a model
//!          or name one, pick a download option, confirm in the terminal, and download it into the NEXUS library
//!          (`~/.cache/nexus/models/<source>/<owner>/<name>/`, Hugging Face under `hf/`) with the same checks as
//!          Models › Discover: the shared source side (crate::model_resolve) and the shared download manager
//!          (crate::hub_downloads: exact sizes, SHA-256 before a file is kept, resumable partial files).
//! Inputs: command-line words from the person (untrusted text): free words, `owner/model[@quant]`, a source prefix
//!         (`hf:`, `modelscope:`, `ollama:`, `docker:`, `civitai:`) or an https address of a supported source;
//!         flags `--source`, `--quant`, `--revision`, `--list`, `--mature`, `--yes`, `--library`; source answers
//!         (untrusted JSON).
//! Outputs: text on stdout/stderr; downloaded files in the NEXUS library. Exit codes: 0 done (or listed),
//!          1 refused or failed, 2 usage error.
//! Security controls:
//!  - Targets are parsed by the same allow-list parsers as Discover (repository pattern, per-source address
//!    parsers, revision/tag checks); everything else is refused (CWE-20, CWE-22, CWE-918).
//!  - Every source request goes through crate::model_resolve (per-source host allow-list, no redirects, size
//!    caps) and every file through crate::hub_downloads (host allow-list per hop, SHA-256, exact size).
//!  - Nothing is downloaded before the person answers `y` to a summary naming the source, repository, option,
//!    every file, its size and the folder; without a terminal, `--yes` is required (fail closed, NIST AC-3).
//!  - Pickle options are refused; mature (18+) Civitai models are hidden unless `--mature` is given, and what
//!    crate::source_civitai locks for child safety and real people is never shown; Ollama is pulled by name only and
//!    ollama.com is never searched (its terms); gated repositories are refused (no credentials are handled).
//!  - Output shows names and sizes; source text is cut and stripped of control characters (CWE-117, CWE-150).
//!
//! Dependencies: tokio (current-thread runtime), crate::catalog_search (ReqwestFetcher), crate::hub_downloads,
//! crate::model_resolve, crate::source_* parsers.

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use crate::hub::{self, HubQuery, RepoId, SearchOpts};
use crate::hub_downloads::{Downloads, JobState, RangeSource};
use crate::model_resolve::{ResolveError, Resolver, TIMEOUT};
use crate::model_sources::SourceId;

/// Rows shown for a word search.
const SEARCH_ROWS: usize = 10;
/// Largest search answer read.
const SEARCH_MAX_BYTES: usize = 4 << 20;

/// What the person asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// Free words, searched on `source`.
    Search { source: SourceId, words: String },
    /// One repository; `pick` names the option (quant label, file path, tag or version), if any.
    Repo {
        source: SourceId,
        repo: RepoId,
        rev: String,
        pick: Option<String>,
    },
}

/// Reads `--source` values.
pub fn parse_source(s: &str) -> Option<SourceId> {
    Some(match s.to_ascii_lowercase().as_str() {
        "hf" | "huggingface" | "hugging-face" => SourceId::HuggingFace,
        "modelscope" | "ms" => SourceId::ModelScope,
        "ollama" => SourceId::Ollama,
        "docker" | "dockerhub" | "docker-hub" => SourceId::DockerHub,
        "civitai" => SourceId::Civitai,
        _ => return None,
    })
}

fn default_rev(source: SourceId) -> &'static str {
    match source {
        SourceId::ModelScope => crate::source_modelscope::DEFAULT_REVISION,
        SourceId::Ollama => crate::source_ollama::DEFAULT_TAG,
        _ => "main",
    }
}

fn checked_rev(rev: &str) -> Result<String, String> {
    hub::check_revision(rev).ok_or_else(|| format!("unknown revision {:?}", clean(rev, 60)))
}

/// Parses the person's target.
/// @param text the target word(s); @param source_flag `--source`; @param rev_flag `--revision`.
/// @returns the target, or a reason (CWE-20: every form goes through an allow-list parser).
pub fn parse_target(text: &str, source_flag: Option<SourceId>, rev_flag: Option<&str>) -> Result<Target, String> {
    let t = text.trim();
    if t.is_empty() || t.chars().count() > 512 || t.chars().any(char::is_control) {
        return Err(
            "give a model name, owner/model, or an address (at most 512 characters, no control characters)".into(),
        );
    }
    let lower = t.to_ascii_lowercase();
    let is_url = lower.starts_with("https://") || lower.starts_with("http://");
    // A prefix names the source: `ollama:qwen2.5:0.5b`, `modelscope:owner/model`, ...
    let (prefixed, rest) = match t.split_once(':') {
        Some((p, r)) if !is_url && !r.starts_with("//") => match parse_source(p) {
            Some(s) => (Some(s), r.trim()),
            None => (None, t),
        },
        _ => (None, t),
    };
    if prefixed.is_some() && source_flag.is_some() && prefixed != source_flag {
        return Err("the prefix and --source name different sources".into());
    }
    if is_url {
        if lower.starts_with("http://") {
            return Err("only https addresses are accepted".into());
        }
        let host = url::Url::parse(t)
            .ok()
            .and_then(|u| u.host_str().map(str::to_ascii_lowercase))
            .unwrap_or_default();
        let source = match host.as_str() {
            "huggingface.co" | "www.huggingface.co" => SourceId::HuggingFace,
            "modelscope.cn" | "www.modelscope.cn" => SourceId::ModelScope,
            "ollama.com" | "www.ollama.com" => SourceId::Ollama,
            "hub.docker.com" => SourceId::DockerHub,
            "civitai.com" | "www.civitai.com" => SourceId::Civitai,
            _ => return Err("that address is not on a supported model source".into()),
        };
        return repo_target(source, t, rev_flag);
    }
    let source = prefixed.or(source_flag).unwrap_or(SourceId::HuggingFace);
    // `owner/model@Q4_K_M` picks an option by name (LM Studio's `lms get owner/model@q4_k_m`).
    let (base, pick) = match rest.rsplit_once('@') {
        Some((b, q)) if !b.is_empty() && !q.is_empty() && !q.contains(['/', ' ']) => (b, Some(q.to_string())),
        _ => (rest, None),
    };
    if base.contains(char::is_whitespace)
        || (!base.contains('/') && source != SourceId::Ollama && source != SourceId::Civitai)
    {
        if source == SourceId::Ollama {
            return Err(crate::source_ollama::NO_SEARCH.into());
        }
        return Ok(Target::Search {
            source,
            words: base.to_string(),
        });
    }
    match repo_target(source, base, rev_flag)? {
        Target::Repo {
            source,
            repo,
            rev,
            pick: p,
        } => Ok(Target::Repo {
            source,
            repo,
            rev,
            pick: pick.or(p),
        }),
        other => Ok(other),
    }
}

/// One repository (or file address) on a known source.
fn repo_target(source: SourceId, text: &str, rev_flag: Option<&str>) -> Result<Target, String> {
    let bad = || format!("{:?} is not a {} model name", clean(text, 80), source.label());
    let rev_or = |d: &str| checked_rev(rev_flag.unwrap_or(d));
    match source {
        SourceId::HuggingFace => match hub::parse_query(text)? {
            HubQuery::Repo(repo) => Ok(Target::Repo {
                source,
                repo,
                rev: rev_or("main")?,
                pick: None,
            }),
            HubQuery::File { repo, revision, path } => Ok(Target::Repo {
                source,
                repo,
                rev: rev_or(&revision)?,
                pick: Some(path),
            }),
            HubQuery::Keyword(w) => Ok(Target::Search { source, words: w }),
        },
        SourceId::ModelScope => {
            let repo = crate::source_modelscope::parse_address(text)
                .or_else(|| RepoId::parse(text))
                .ok_or_else(bad)?;
            Ok(Target::Repo {
                source,
                repo,
                rev: rev_or(default_rev(source))?,
                pick: None,
            })
        }
        SourceId::Ollama => {
            let (repo, tag) = crate::source_ollama::parse_name(text).ok_or_else(bad)?;
            Ok(Target::Repo {
                source,
                repo,
                rev: checked_rev(&tag)?,
                pick: None,
            })
        }
        SourceId::DockerHub => {
            let (repo, tag) = crate::source_docker::parse_address(text)
                .or_else(|| {
                    let (p, tag) = match text.rsplit_once(':') {
                        Some((p, t)) => (p, Some(crate::source_docker::check_tag(t)?.to_string())),
                        None => (text, None),
                    };
                    Some((RepoId::parse(p)?, tag))
                })
                .ok_or_else(bad)?;
            if !crate::source_docker::in_namespace(&repo) {
                return Err("NEXUS offers Docker Hub models from the ai/ namespace only".into());
            }
            Ok(Target::Repo {
                source,
                repo,
                rev: "main".into(),
                pick: tag,
            })
        }
        SourceId::Civitai => {
            let t = if text.chars().all(|c| c.is_ascii_digit()) {
                format!("civitai/{text}")
            } else {
                text.to_string()
            };
            let (repo, version) = crate::source_civitai::parse_address(&t).ok_or_else(bad)?;
            Ok(Target::Repo {
                source,
                repo,
                rev: "main".into(),
                pick: version.map(|v| v.to_string()),
            })
        }
        // Not a catalog: only the Studio list of the desktop app names files there (UIX-25).
        SourceId::GitHub => Err(bad()),
    }
}

/// Picks one option. `pick` matches an id or label exactly (case-insensitive), then a file path, then a unique
/// label that contains it; without `pick`, the recommended option, else the smallest loadable one.
pub fn choose<'a>(variants: &'a [Value], pick: Option<&str>) -> Result<&'a Value, String> {
    let loadable = || variants.iter().filter(|v| v["loadable"] == true);
    let Some(p) = pick else {
        return loadable()
            .find(|v| v["recommended"] == true)
            .or_else(|| loadable().next())
            .ok_or_else(|| "this repository has no option NEXUS can download".to_string());
    };
    let up = p.to_ascii_uppercase();
    let s = |v: &Value, k: &str| v[k].as_str().unwrap_or("").to_ascii_uppercase();
    if let Some(v) = variants.iter().find(|v| s(v, "id") == up || s(v, "label") == up) {
        return Ok(v);
    }
    if let Some(v) = variants.iter().find(|v| {
        v["files"]
            .as_array()
            .is_some_and(|fs| fs.iter().any(|f| f["path"].as_str() == Some(p)))
    }) {
        return Ok(v);
    }
    let hits: Vec<&Value> = variants
        .iter()
        .filter(|v| s(v, "label").contains(&up) || s(v, "id").contains(&up))
        .collect();
    match hits.len() {
        1 => Ok(hits[0]),
        0 => Err(format!(
            "no option matches {:?}; options: {}",
            clean(p, 60),
            labels(variants)
        )),
        _ => Err(format!(
            "{:?} matches several options: {}",
            clean(p, 60),
            hits.iter()
                .map(|v| clean(v["label"].as_str().unwrap_or(""), 40))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

fn labels(variants: &[Value]) -> String {
    variants
        .iter()
        .map(|v| clean(v["label"].as_str().unwrap_or(""), 40))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Text from a source, safe for a terminal: control characters dropped, cut to `max` characters (CWE-150).
pub fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

/// Human size.
pub fn size_text(n: u64) -> String {
    let gb = n as f64 / 1e9;
    if gb >= 1.0 {
        format!("{gb:.2} GB")
    } else {
        format!("{:.1} MB", n as f64 / 1e6)
    }
}

/// The search request and row parser for `source`.
async fn search(r: &Resolver<'_>, source: SourceId, words: &str) -> Result<Vec<Value>, ResolveError> {
    let o = SearchOpts {
        limit: SEARCH_ROWS,
        ..Default::default()
    };
    let url = match source {
        SourceId::HuggingFace => hub::search_url_with(words, &o),
        SourceId::ModelScope => crate::source_modelscope::search_url(words, &o),
        SourceId::DockerHub => crate::source_docker::search_url(words, &o),
        SourceId::Civitai => crate::source_civitai::search_url(words, &o, r.mature),
        SourceId::Ollama => return Err(ResolveError::bad(crate::source_ollama::NO_SEARCH)),
        SourceId::GitHub => return Err(ResolveError::bad("GitHub is not a model catalog.")),
    };
    let v = r.json(source, url, SEARCH_MAX_BYTES).await?;
    Ok(match source {
        SourceId::HuggingFace => hub::normalize_search(&v),
        SourceId::ModelScope => crate::source_modelscope::normalize_search(&v),
        SourceId::DockerHub => crate::source_docker::normalize_search(&v),
        SourceId::Civitai => crate::source_civitai::normalize_search(&v, r.mature).0,
        SourceId::Ollama | SourceId::GitHub => vec![],
    }
    .into_iter()
    .take(SEARCH_ROWS)
    .collect())
}

/// Options for one run.
#[derive(Clone, Debug, Default)]
pub struct GetOpts {
    pub target: String,
    pub source: Option<SourceId>,
    pub quant: Option<String>,
    pub revision: Option<String>,
    pub list: bool,
    pub yes: bool,
    /// `--mature`: show mature (18+) Civitai models for this run (D10 switchable default; the child-safety lock
    /// holds either way).
    pub mature: bool,
    /// `--library DIR` (or NEXUS_LIBRARY_DIR): the model library folder, e.g. on another drive (PC finding
    /// 2026-12-13). Checked like the desktop setting (absolute, no `..`, no hidden characters; CWE-22).
    pub library: Option<String>,
}

const USAGE: &str = "nexus get: search for a model and download it into the NEXUS library (like `lms get`)\n\
\n\
usage: nexus get TARGET [--source hf|modelscope|ollama|docker|civitai] [--quant NAME] [--revision REV] [--list] [--mature] [--yes] [--library DIR]\n\
\n\
TARGET is one of:\n\
\x20 words                     search (Hugging Face unless --source), then pick a row\n\
\x20 owner/model[@quant]       a Hugging Face repository; @Q4_K_M picks that option\n\
\x20 modelscope:owner/model    ollama:name[:tag]    docker:ai/name[:tag]    civitai:<model id>\n\
\x20 https://...               an address on huggingface.co, modelscope.cn, ollama.com, hub.docker.com or civitai.com\n\
\n\
--list    show the options (size, fit on this PC) and stop\n\
--mature  include mature (18+) Civitai models (off by default; content sexualising minors is never shown)\n\
--yes     download without asking (needed when there is no terminal)\n\
--library DIR  the model library folder (absolute; default NEXUS_LIBRARY_DIR, else ~/.cache/nexus/models)\n\
\n\
Files go to <library>/<source>/<owner>/<name>/ (Hugging Face: hf/) and are kept only when their\n\
size and SHA-256 match what the source lists. Pickle files are never downloaded. Exit: 0 ok, 1 refused/failed, 2 usage.\n";

/// Parses the arguments after `get`.
pub fn parse_args(args: &[String]) -> Result<Option<GetOpts>, String> {
    let mut o = GetOpts::default();
    let mut words: Vec<String> = vec![];
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = |name: &str| it.next().cloned().ok_or_else(|| format!("{name} needs a value"));
        match a.as_str() {
            "-h" | "--help" => return Ok(None),
            "--source" => o.source = Some(parse_source(&val("--source")?).ok_or("unknown --source")?),
            "--quant" => o.quant = Some(val("--quant")?),
            "--revision" => o.revision = Some(val("--revision")?),
            "--list" => o.list = true,
            "-y" | "--yes" => o.yes = true,
            "--mature" => o.mature = true,
            "--library" => o.library = Some(val("--library")?),
            s if s.starts_with("--") => return Err(format!("unknown flag {}", clean(s, 40))),
            s => words.push(s.to_string()),
        }
    }
    if words.is_empty() {
        return Err("give a TARGET (see nexus get --help)".into());
    }
    o.target = words.join(" ");
    Ok(Some(o))
}

/// Entry point for `nexus get`. @param home the person's home folder (the library is under it).
pub fn cli_main(args: &[String], home: &Path) -> u8 {
    let o = match parse_args(args) {
        Ok(Some(o)) => o,
        Ok(None) => {
            print!("{USAGE}");
            return 0;
        }
        Err(e) => {
            eprintln!("nexus get: {e}");
            return 2;
        }
    };
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(rt) => rt,
        Err(_) => {
            eprintln!("nexus get: could not start");
            return 1;
        }
    };
    let fetcher = match crate::catalog_search::ReqwestFetcher::new() {
        Ok(f) => f,
        Err(_) => {
            eprintln!("nexus get: the network client could not start");
            return 1;
        }
    };
    let transport: Arc<dyn RangeSource> = match crate::hub_downloads::ReqwestSource::new() {
        Ok(s) => Arc::new(s),
        Err(_) => {
            eprintln!("nexus get: the download client could not start");
            return 1;
        }
    };
    // SECURITY: a chosen library folder is checked like the desktop setting (CWE-22, CWE-73); a bad one stops.
    let chosen = o.library.clone().or_else(|| std::env::var("NEXUS_LIBRARY_DIR").ok());
    let library = match crate::config::check_model_library_dir(chosen.map(serde_json::Value::String).as_ref()) {
        Ok(Some(dir)) => PathBuf::from(dir),
        Ok(None) => home.join(".cache").join("nexus").join("models"),
        Err(e) => {
            eprintln!("nexus get: {}", e.replace("modelLibraryDir", "library folder"));
            return 2;
        }
    };
    let root = library.join("hf");
    // NTI-126: a Hugging Face mirror from HF_ENDPOINT (the Hugging Face tools' convention); a bad value is refused
    // and the real Hub is used (fail closed).
    match crate::model_sources::init_hf_mirror_from_env() {
        Ok(Some(base)) => eprintln!("nexus get: Hugging Face through the mirror {base}"),
        Ok(None) => {}
        Err(e) => eprintln!("nexus get: {e}"),
    }
    let stdin = std::io::stdin();
    let terminal = stdin.is_terminal();
    let mut ask = |q: &str| -> Option<String> {
        if !terminal {
            return None;
        }
        print!("{q}");
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        stdin.lock().read_line(&mut line).ok()?;
        Some(line.trim().to_string())
    };
    rt.block_on(run(&o, &fetcher, transport, root, &mut ask))
}

/// The whole flow, with the terminal question as a closure (tests answer it).
pub async fn run(
    o: &GetOpts,
    fetcher: &dyn crate::catalog_search::Fetcher,
    transport: Arc<dyn RangeSource>,
    root: PathBuf,
    ask: &mut dyn FnMut(&str) -> Option<String>,
) -> u8 {
    let fail = |m: &str| {
        eprintln!("nexus get: {m}");
        1u8
    };
    let r = Resolver {
        fetcher,
        transport: Arc::clone(&transport),
        mature: o.mature,
    };
    let mut target = match parse_target(&o.target, o.source, o.revision.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("nexus get: {e}");
            return 2;
        }
    };
    if let Target::Search { source, words } = &target {
        let rows = match search(&r, *source, words).await {
            Ok(rows) => rows,
            Err(e) => return fail(&e.message),
        };
        if rows.is_empty() {
            return fail(&format!("{} found nothing for {:?}", source.label(), clean(words, 80)));
        }
        println!("{} results for {:?}:", source.label(), clean(words, 80));
        for (i, row) in rows.iter().enumerate() {
            println!(
                "{:>3}. {}  {}",
                i + 1,
                clean(row["id"].as_str().unwrap_or(""), 100),
                clean(row["license"].as_str().unwrap_or(""), 30)
            );
        }
        let Some(answer) = ask("Pick a number (Enter to stop): ") else {
            println!("Run `nexus get <id>` with one of these.");
            return 0;
        };
        let Some(row) = answer
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=rows.len()).contains(n))
            .map(|n| &rows[n - 1])
        else {
            return 0;
        };
        let id = row["id"].as_str().unwrap_or("");
        target = match repo_target(*source, id, o.revision.as_deref()) {
            Ok(t) => t,
            Err(e) => return fail(&e),
        };
    }
    let Target::Repo {
        source,
        repo,
        rev,
        pick,
    } = target
    else {
        return fail("nothing to download");
    };
    let variants = match r.variants(source, &repo, &rev).await {
        Ok(v) => v,
        Err(e) => return fail(&e.message),
    };
    if o.list {
        println!("{} on {} ({}):", repo.id(), source.label(), rev);
        for v in &variants {
            println!(
                "  {:<28} {:>10}  {}{}{}",
                clean(v["label"].as_str().unwrap_or(""), 28),
                size_text(v["sizeBytes"].as_u64().unwrap_or(0)),
                clean(v["fit"]["badge"].as_str().unwrap_or(""), 20),
                if v["recommended"] == true {
                    "  (recommended)"
                } else {
                    ""
                },
                if v["loadable"] == true {
                    ""
                } else {
                    "  (pickle: never downloaded)"
                },
            );
        }
        return 0;
    }
    let pick = o.quant.clone().or(pick);
    let v = match choose(&variants, pick.as_deref()) {
        Ok(v) => v,
        Err(e) => return fail(&e),
    };
    let vid = v["id"].as_str().unwrap_or("").to_string();
    let files = match r.job_files(source, &repo, v, &vid).await {
        Ok(f) => f,
        Err(e) => return fail(&e.message),
    };
    let label = clean(v["label"].as_str().unwrap_or(""), 60);
    let mgr = Downloads::new(
        root,
        None,
        transport,
        Arc::new(crate::models::free_bytes),
        crate::limits::MIN_FREE_BYTES_FOR_PULL,
    );
    let folder = mgr.job_dir_for(source, &repo);
    let total: u64 = files.iter().map(|f| f.size).sum();
    println!("Download {} ({label}) from {}?", repo.id(), source.label());
    for f in &files {
        println!(
            "  {}  {}  sha256 {}",
            clean(&f.path, 120),
            size_text(f.size),
            f.sha256
                .as_deref()
                .map(|h| &h[..h.len().min(16)])
                .unwrap_or("from the Hub at download")
        );
    }
    println!(
        "  {} file(s), {} in total, saved to {}",
        files.len(),
        size_text(total),
        folder.display()
    );
    // SECURITY: nothing is downloaded without the person's yes; no terminal and no --yes = refuse (NIST AC-3).
    if !o.yes {
        match ask("Download? [y/N] ") {
            Some(a) if a.eq_ignore_ascii_case("y") || a.eq_ignore_ascii_case("yes") => {}
            Some(_) => {
                println!("Nothing was downloaded.");
                return 1;
            }
            None => return fail("no terminal to ask; pass --yes to download without asking"),
        }
    }
    let id = match mgr.add_from(source, repo.clone(), rev, label.clone(), files) {
        Ok(id) => id,
        Err(e) => return fail(&e),
    };
    let worker = tokio::spawn(Arc::clone(&mgr).work());
    let mut last = 0u64;
    loop {
        tokio::time::sleep(Duration::from_millis(400)).await;
        let Some(j) = mgr.get(&id) else {
            return fail("the download disappeared");
        };
        if j.done_bytes / (64 << 20) != last / (64 << 20) || matches!(j.state, JobState::Done) {
            eprintln!("  {} / {}", size_text(j.done_bytes), size_text(j.total_bytes()));
            last = j.done_bytes;
        }
        match j.state {
            JobState::Done => {
                let _ = worker.await;
                println!("Done: {} ({label}) in {}", repo.id(), folder.display());
                for f in &j.files {
                    println!(
                        "  {}  sha256 {}",
                        clean(&f.path, 120),
                        f.done_sha256.as_deref().unwrap_or("-")
                    );
                }
                return 0;
            }
            JobState::Failed | JobState::Cancelled => {
                let _ = worker.await;
                return fail(&format!(
                    "download failed: {}",
                    clean(j.error.as_deref().unwrap_or("unknown error"), 300)
                ));
            }
            _ => {}
        }
        if worker.is_finished() && !matches!(j.state, JobState::Queued | JobState::Running) {
            return fail("the download stopped");
        }
    }
}

/// Network-free use: the time limit for one answer (for docs/tests).
pub const ANSWER_TIMEOUT: Duration = TIMEOUT;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn repo(t: &Target) -> (SourceId, String, String, Option<String>) {
        match t {
            Target::Repo {
                source,
                repo,
                rev,
                pick,
            } => (*source, repo.id(), rev.clone(), pick.clone()),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn nti129_targets_parse_like_discover() {
        let t = parse_target("Qwen/Qwen2.5-0.5B-Instruct-GGUF@q4_k_m", None, None).unwrap();
        assert_eq!(
            repo(&t),
            (
                SourceId::HuggingFace,
                "Qwen/Qwen2.5-0.5B-Instruct-GGUF".into(),
                "main".into(),
                Some("q4_k_m".into())
            )
        );
        let t = parse_target("https://huggingface.co/a/b/blob/main/x-q8_0.gguf", None, None).unwrap();
        assert_eq!(repo(&t).3.as_deref(), Some("x-q8_0.gguf"));
        assert_eq!(
            parse_target("qwen coder", None, None).unwrap(),
            Target::Search {
                source: SourceId::HuggingFace,
                words: "qwen coder".into()
            }
        );
        assert_eq!(
            parse_target("qwen", Some(SourceId::ModelScope), None).unwrap(),
            Target::Search {
                source: SourceId::ModelScope,
                words: "qwen".into()
            }
        );
        let t = parse_target("ollama:qwen2.5:0.5b", None, None).unwrap();
        assert_eq!(repo(&t).0, SourceId::Ollama);
        assert_eq!(repo(&t).2, "0.5b");
        let t = parse_target("docker:ai/smollm2:360M-Q4_K_M", None, None).unwrap();
        assert_eq!(
            repo(&t),
            (
                SourceId::DockerHub,
                "ai/smollm2".into(),
                "main".into(),
                Some("360M-Q4_K_M".into())
            )
        );
        assert!(
            parse_target("docker:someone/x", None, None).is_err(),
            "ai/ namespace only"
        );
        let t = parse_target("civitai:83761", None, None).unwrap();
        assert_eq!(repo(&t).1, "civitai/83761");
        let t = parse_target("modelscope:Qwen/Qwen2.5-0.5B", None, None).unwrap();
        assert_eq!(repo(&t).2, crate::source_modelscope::DEFAULT_REVISION);
        assert!(parse_target("ollama:two words", None, None).is_err());
        assert!(
            parse_target("modelscope:x/y", Some(SourceId::Ollama), None).is_err(),
            "prefix vs --source"
        );
    }

    #[test]
    fn nti129_refuses_bad_targets() {
        for bad in [
            "",
            "http://huggingface.co/a/b",
            "https://evil.example/a/b",
            "https://huggingface.co.evil.example/a/b",
            "a/b\u{1b}[2J",
            "ollama:qwen coder",
        ] {
            assert!(parse_target(bad, None, None).is_err(), "{bad:?}");
        }
        assert!(parse_target("a/b", None, Some("../x")).is_err(), "bad revision");
        // Two slashes are not a repository: they stay search words, never a path.
        assert!(matches!(parse_target("a/../b", None, None), Ok(Target::Search { .. })));
    }

    #[test]
    fn nti129_choose_picks_by_label_path_or_recommended() {
        let vs = vec![
            json!({"id": "gguf:Q4_K_M", "label": "Q4_K_M", "loadable": true, "recommended": false, "files": [{"path": "m-Q4_K_M.gguf"}]}),
            json!({"id": "gguf:Q8_0", "label": "Q8_0", "loadable": true, "recommended": true, "files": [{"path": "m-Q8_0.gguf"}]}),
            json!({"id": "gguf:Q4_0", "label": "Q4_0", "loadable": true, "recommended": false, "files": [{"path": "m-Q4_0.gguf"}]}),
            json!({"id": "pickle", "label": "pytorch_model.bin", "loadable": false, "recommended": false, "files": []}),
        ];
        assert_eq!(choose(&vs, None).unwrap()["label"], "Q8_0");
        assert_eq!(choose(&vs, Some("q4_k_m")).unwrap()["label"], "Q4_K_M");
        assert_eq!(choose(&vs, Some("m-Q4_0.gguf")).unwrap()["label"], "Q4_0");
        assert!(choose(&vs, Some("Q4")).unwrap_err().contains("several"));
        assert!(choose(&vs, Some("Q2_K")).unwrap_err().contains("no option"));
        let none = vec![vs[3].clone()];
        assert!(choose(&none, None).is_err(), "pickle only = nothing to download");
    }

    #[test]
    fn nti129_args_and_clean_text() {
        assert!(parse_args(&["--help".into()]).unwrap().is_none());
        let o = parse_args(&["a/b".into(), "--quant".into(), "Q8_0".into(), "--yes".into()])
            .unwrap()
            .unwrap();
        assert_eq!(
            (o.target.as_str(), o.quant.as_deref(), o.yes),
            ("a/b", Some("Q8_0"), true)
        );
        assert!(parse_args(&[]).is_err());
        assert!(parse_args(&["a/b".into(), "--source".into(), "lmstudio".into()]).is_err());
        assert!(parse_args(&["a/b".into(), "--evil".into()]).is_err());
        let l = parse_args(&["a/b".into(), "--library".into(), "/mnt/a/models".into()]).unwrap().unwrap();
        assert_eq!(l.library.as_deref(), Some("/mnt/a/models"));
        assert!(parse_args(&["a/b".into(), "--library".into()]).is_err());
        // A relative or `..` library folder stops before any request (exit 2).
        assert_eq!(cli_main(&["a/b".into(), "--library".into(), "rel/x".into()], Path::new("/home/me")), 2);
        assert_eq!(cli_main(&["a/b".into(), "--library".into(), "/a/../b".into()], Path::new("/home/me")), 2);
        assert_eq!(clean("a\u{1b}[31mb\nc", 10), "a[31mbc");
    }

    /// Without a terminal and without --yes nothing is downloaded (fail closed), and the fake source is asked
    /// only for the repository tree.
    #[tokio::test]
    async fn nti129_no_terminal_without_yes_downloads_nothing() {
        use crate::approvals::BoxFuture;
        use crate::catalog_search::{FetchError, FetchReply, Fetcher};
        struct Tree;
        impl Fetcher for Tree {
            fn get(&self, url: String, _t: Duration, _m: usize) -> BoxFuture<Result<FetchReply, FetchError>> {
                Box::pin(async move {
                    assert!(
                        url.starts_with("https://huggingface.co/api/models/a/b/tree/main"),
                        "{url}"
                    );
                    Ok(FetchReply {
                        status: 200,
                        text: json!([{"type": "file", "path": "b-Q4_K_M.gguf", "size": 10,
                                       "lfs": {"oid": "ab".repeat(32), "size": 10}}])
                        .to_string(),
                    })
                })
            }
        }
        struct NoNet;
        impl RangeSource for NoNet {
            fn open(
                &self,
                _u: String,
                _s: u64,
            ) -> crate::hub_downloads::BoxFut<
                'static,
                Result<crate::hub_downloads::Opened, crate::hub_downloads::DlError>,
            > {
                panic!("nothing may be downloaded")
            }
        }
        let dir = crate::fsutil::test_dir("nti129-get");
        let o = GetOpts {
            target: "a/b".into(),
            ..Default::default()
        };
        let mut ask = |_q: &str| None;
        let code = run(&o, &Tree, Arc::new(NoNet), dir.join("hf"), &mut ask).await;
        assert_eq!(code, 1);
        assert!(!dir.join("hf").join("a").exists());
        let mut no = |_q: &str| Some("n".to_string());
        assert_eq!(run(&o, &Tree, Arc::new(NoNet), dir.join("hf"), &mut no).await, 1);
    }
}
