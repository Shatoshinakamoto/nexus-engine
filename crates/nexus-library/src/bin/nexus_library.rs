//! File: crates/nexus-library/src/bin/nexus_library.rs
//!
//! Purpose: the `nexus-library` command (KNOW-22, docs/commands/nexus-library.md): list sources and their
//! terms, search a source, preview an item, download picked files, teach them into a catdb, run an automatic
//! rule, list or forget library items, and send a read-only query to a published public database server.
//!
//! Inputs: command-line arguments and (for `get`/`learn` of search results) a JSON item written by
//! `search --json`. Outputs: text or JSON on stdout, fixed error codes on stderr, exit 0 / 1 / 2.
//!
//! Security: runs as the normal user, never needs root. No secrets are read or written. Errors print fixed
//! codes only (CWE-209). Every network rule of the library applies (see crate docs); the CLI cannot widen them.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use nexus_library::auto::{self, AutoRule};
use nexus_library::client::{Library, LibraryConfig, ResultRow};
use nexus_library::{Item, LibraryError};

#[derive(Parser)]
#[command(
    name = "nexus-library",
    version,
    about = "Search, preview, download and learn public books, papers and datasets, with their licences and terms."
)]
struct Cli {
    /// Library folder (default: $NEXUS_LIBRARY_DIR, else ~/.nexus/library).
    #[arg(long, global = true)]
    root: Option<PathBuf>,
    /// Use the system HTTPS proxy.
    #[arg(long, global = true)]
    system_proxy: bool,
    /// Extra root CA file (PEM) for a TLS-inspecting proxy.
    #[arg(long, global = true)]
    ca_file: Option<String>,
    /// Project Gutenberg mirror link template with {id} and {file}.
    #[arg(long, global = true)]
    gutenberg_mirror: Option<String>,
    /// My use is non-commercial: allow teaching from non-commercial (NC) licences.
    #[arg(long, global = true)]
    non_commercial: bool,
    /// I accept share-alike duties: allow teaching and sharing share-alike (SA, GPL, ODbL) items.
    #[arg(long, global = true)]
    accept_share_alike: bool,
    /// Print JSON.
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// List sources, how they are reached, their pacing and terms pages.
    Sources,
    /// Search one source.
    Search {
        source: String,
        #[arg(required = true, num_args = 1..)]
        words: Vec<String>,
        #[arg(long, default_value_t = 1)]
        page: u32,
        #[arg(long, default_value_t = 10)]
        per_page: u32,
        /// Language code (Gutenberg).
        #[arg(long)]
        lang: Option<String>,
    },
    /// List an item's files (Internet Archive, Hugging Face) or show a saved search result.
    Preview {
        /// Source id, or `-` with --item.
        source: String,
        /// Item id.
        id: String,
        /// JSON item or result row from `search --json` (a file, or `-` for stdin).
        #[arg(long)]
        item: Option<String>,
    },
    /// Download files of an item into the library.
    Get {
        source: String,
        id: String,
        /// File names to fetch (default: all listed files).
        #[arg(long = "file")]
        files: Vec<String>,
    },
    /// Teach a downloaded item into a category database.
    Learn {
        source: String,
        id: String,
        /// catdb file.
        #[arg(long)]
        catdb: PathBuf,
        /// Category path such as books/programming.
        #[arg(long)]
        category: String,
    },
    /// Run an automatic rule (JSON file) once.
    Auto {
        rule: PathBuf,
        /// Show the plan only; download nothing.
        #[arg(long)]
        dry_run: bool,
        /// After downloading, teach every downloaded item into this catdb file (needs --category).
        #[arg(long, requires = "category")]
        catdb: Option<PathBuf>,
        /// Category path for --catdb, such as books/programming.
        #[arg(long, requires = "catdb")]
        category: Option<String>,
    },
    /// List library items.
    List,
    /// Remove an item record (and sweep unreferenced files).
    Forget { source: String, id: String },
    /// Read-only query to a published public database server.
    Sql {
        #[arg(long)]
        service: String,
        #[arg(long)]
        database: String,
        #[arg(long)]
        query: String,
        #[arg(long, default_value = "")]
        server: String,
        #[arg(long, default_value_t = 100)]
        max_rows: usize,
    },
}

fn default_root() -> PathBuf {
    if let Some(d) = std::env::var_os("NEXUS_LIBRARY_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(d);
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".nexus").join("library")
}

fn read_item(arg: &str) -> Result<Item, LibraryError> {
    let text = if arg == "-" {
        let mut s = String::new();
        // SECURITY: stdin read capped at 4 MiB (CWE-400).
        std::io::Read::read_to_string(
            &mut std::io::Read::take(std::io::stdin(), 4 * 1024 * 1024),
            &mut s,
        )
        .map_err(|_| LibraryError("bad_item"))?;
        s
    } else {
        let meta = std::fs::metadata(arg).map_err(|_| LibraryError("bad_item"))?;
        if meta.len() > 4 * 1024 * 1024 {
            return Err(LibraryError("bad_item"));
        }
        std::fs::read_to_string(arg).map_err(|_| LibraryError("bad_item"))?
    };
    if let Ok(r) = serde_json::from_str::<ResultRow>(&text) {
        return Ok(r.item);
    }
    serde_json::from_str::<Item>(&text).map_err(|_| LibraryError("bad_item"))
}

fn print_row(r: &ResultRow) {
    let u = &r.uses;
    let yes = |b: bool| if b { "yes" } else { "no" };
    println!(
        "- [{}] {} ({})",
        r.item.id,
        r.item.title,
        r.item
            .year
            .map(|y| y.to_string())
            .unwrap_or_else(|| "n.d.".into())
    );
    println!(
        "    licence {} | download {} | keep {} | share {} | teach/train {}",
        u.licence.id,
        yes(u.download),
        yes(u.keep),
        yes(u.share),
        yes(u.train)
    );
    if !r.item.landing_url.is_empty() {
        println!("    {}", r.item.landing_url);
    }
    for why in &u.reasons {
        println!("    note: {why}");
    }
    for f in r.item.files.iter().take(5) {
        println!(
            "    file: {} ({}{})",
            f.name,
            f.format,
            f.size.map(|s| format!(", {s} bytes")).unwrap_or_default()
        );
    }
}

async fn run(cli: Cli) -> Result<(), LibraryError> {
    let mut cfg = LibraryConfig::new(cli.root.clone().unwrap_or_else(default_root));
    cfg.use_system_proxy = cli.system_proxy;
    cfg.extra_root_ca_file = cli.ca_file.clone();
    cfg.gutenberg_mirror = cli.gutenberg_mirror.clone();
    cfg.policy.non_commercial = cli.non_commercial;
    cfg.policy.accept_share_alike = cli.accept_share_alike;
    let lib = Library::open(cfg)?;
    let out =
        |v: serde_json::Value| println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
    match cli.cmd {
        Cmd::Sources => {
            if cli.json {
                out(serde_json::to_value(&lib.terms).unwrap_or_default());
            } else {
                for s in &lib.terms.sources {
                    println!(
                        "{:<22} {:<16} every {:>4.1} s, max {:>2}/min ({}) automatic: {}",
                        s.id,
                        s.access,
                        s.rate.min_interval_ms as f64 / 1000.0,
                        s.rate.per_minute,
                        s.rate_source,
                        if s.automated { "yes" } else { "no" }
                    );
                    println!("    terms: {} (checked {})", s.terms_url, s.checked);
                }
                for p in &lib.terms.public_sql {
                    println!(
                        "{:<22} public SQL, user {}, automatic: {}",
                        p.id,
                        p.user,
                        if p.automated { "yes" } else { "no" }
                    );
                    println!("    terms: {} (checked {})", p.terms_url, p.checked);
                }
            }
        }
        Cmd::Search {
            source,
            words,
            page,
            per_page,
            lang,
        } => {
            let o = lib
                .search(&source, &words.join(" "), page, per_page, lang.as_deref())
                .await?;
            if cli.json {
                out(serde_json::to_value(&o).unwrap_or_default());
            } else {
                println!(
                    "{} results from {} (terms: {}). {}",
                    o.results.len(),
                    o.source,
                    o.terms_url,
                    o.rate_note
                );
                for r in &o.results {
                    print_row(r);
                }
            }
        }
        Cmd::Preview { source, id, item } => {
            // A saved result (--item) is shown offline; otherwise the source's own record is fetched.
            let r = match item {
                Some(p) => {
                    let it = read_item(&p)?;
                    let uses = nexus_library::licence::decide(
                        &it,
                        lib.terms
                            .source(&it.source)
                            .ok_or(LibraryError("unknown_source"))?,
                        &lib.config.policy,
                    );
                    nexus_library::client::ResultRow { item: it, uses }
                }
                None => lib.lookup(&source, &id).await?,
            };
            if cli.json {
                out(serde_json::to_value(&r).unwrap_or_default());
            } else {
                print_row(&r);
                println!("    {} files listed", r.item.files.len());
            }
        }
        Cmd::Get { source, id, files } => {
            // SECURITY: always start from the source's own record, never from a caller-made item (CWE-345).
            let it = lib.lookup(&source, &id).await?.item;
            let rec = lib.download(&it, &files, "hand-picked").await?;
            if cli.json {
                out(serde_json::to_value(&rec).unwrap_or_default());
            } else {
                for f in &rec.files {
                    println!(
                        "{} {} bytes sha256 {} checksum {}",
                        f.name,
                        f.bytes,
                        f.sha256,
                        if f.checksum_verified {
                            "verified"
                        } else {
                            "not published"
                        }
                    );
                }
                // Files the source refused during "download all" are listed, not hidden.
                for s in &rec.skipped {
                    println!("{} skipped: {}", s.name, s.reason);
                }
            }
        }
        Cmd::Learn {
            source,
            id,
            catdb,
            category,
        } => {
            let mut rec = lib.store.load(&source, &id)?;
            lib.refresh_uses(&mut rec)?;
            let mut db =
                nexus_catdb::db::CatDb::open(&catdb).map_err(|_| LibraryError("catdb_error"))?;
            let conv = nexus_catdb::docs::ExternalConverter::from_env().map(|c| c.into_hook());
            let r = nexus_library::learn::learn(
                &lib.store,
                &mut rec,
                &mut db,
                &category,
                conv.as_ref(),
            )?;
            if cli.json {
                out(serde_json::to_value(&r).unwrap_or_default());
            } else {
                println!(
                    "taught {} files, {} new passages into {}",
                    r.taught_files.len(),
                    r.new_passages,
                    r.category
                );
                for (f, why) in &r.skipped {
                    println!("skipped {f}: {why}");
                }
            }
            if r.taught_files.is_empty() {
                return Err(LibraryError("nothing_to_teach"));
            }
        }
        Cmd::Auto {
            rule,
            dry_run,
            catdb,
            category,
        } => {
            // SECURITY: a rule file is small; refuse anything over 64 KiB (CWE-400).
            let meta = std::fs::metadata(&rule).map_err(|_| LibraryError("bad_rule"))?;
            if meta.len() > 64 * 1024 {
                return Err(LibraryError("bad_rule"));
            }
            let text = std::fs::read_to_string(&rule).map_err(|_| LibraryError("bad_rule"))?;
            let rule: AutoRule =
                serde_json::from_str(&text).map_err(|_| LibraryError("bad_rule"))?;
            let r = auto::run(&lib, &rule, dry_run).await?;
            if cli.json {
                out(serde_json::to_value(&r).unwrap_or_default());
            } else {
                for p in &r.planned {
                    println!(
                        "{} {}:{} {} - {}",
                        if p.take { "take" } else { "skip" },
                        p.source,
                        p.id,
                        p.title,
                        p.reason
                    );
                }
                println!(
                    "downloaded {}, failed {}",
                    r.downloaded.len(),
                    r.failed.len()
                );
                for (k, e) in &r.failed {
                    println!("failed {k}: {e}");
                }
                for (s, e) in &r.search_errors {
                    println!("search {s}: {e}");
                }
            }
            // One button "find and train": teach what was downloaded, each item under its own licence check.
            if let (Some(catdb), Some(category), false) = (catdb, category, dry_run) {
                let mut db = nexus_catdb::db::CatDb::open(&catdb)
                    .map_err(|_| LibraryError("catdb_error"))?;
                let conv = nexus_catdb::docs::ExternalConverter::from_env().map(|c| c.into_hook());
                for key in &r.downloaded {
                    let Some((source, id)) = key.split_once(':') else {
                        continue;
                    };
                    let mut rec = lib.store.load(source, id)?;
                    lib.refresh_uses(&mut rec)?;
                    match nexus_library::learn::learn(
                        &lib.store,
                        &mut rec,
                        &mut db,
                        &category,
                        conv.as_ref(),
                    ) {
                        Ok(l) => println!(
                            "learn {key}: {} files, {} new passages",
                            l.taught_files.len(),
                            l.new_passages
                        ),
                        Err(e) => println!("learn {key}: {e}"),
                    }
                }
            }
        }
        Cmd::List => {
            let items = lib.store.list();
            if cli.json {
                out(serde_json::to_value(&items).unwrap_or_default());
            } else {
                for r in &items {
                    println!(
                        "{}:{} {} | licence {} | {} files | taught {:?}",
                        r.item.source,
                        r.item.id,
                        r.item.title,
                        r.uses.licence.id,
                        r.files.len(),
                        r.taught
                    );
                }
            }
        }
        Cmd::Forget { source, id } => {
            lib.store.forget(&source, &id)?;
            println!(
                "forgotten; {} unreferenced files removed",
                lib.store.sweep()
            );
        }
        Cmd::Sql {
            service,
            database,
            query,
            server,
            max_rows,
        } => {
            let req = nexus_library::public_sql::SqlRequest {
                service,
                server,
                database,
                sql: query,
                max_rows,
                automated: false,
            };
            let terms = lib.terms.clone();
            let a =
                tokio::task::spawn_blocking(move || nexus_library::public_sql::query(&terms, &req))
                    .await
                    .map_err(|_| LibraryError("sql_backend"))??;
            if cli.json {
                out(serde_json::to_value(&a).unwrap_or_default());
            } else {
                print!("{}", nexus_library::public_sql::to_csv(&a));
                eprintln!(
                    "{} rows{} from {} (plain connection, public data; licence {}; terms {})",
                    a.rows.len(),
                    if a.truncated { " (cut)" } else { "" },
                    a.host,
                    a.licence,
                    a.terms_url
                );
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("nexus-library: {e}");
            ExitCode::from(1)
        }
    }
}
