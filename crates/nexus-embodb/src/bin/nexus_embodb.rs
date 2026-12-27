//! File: crates/nexus-embodb/src/bin/nexus_embodb.rs
//!
//! Purpose: the `nexus-embodb` command line (docs/commands/nexus-embodb.md): the embodied MCP server
//! (`mcp`), code graph commands (`code-index`, `code-outline`, `code-find`, `code-bench`), task ledger
//! commands (`task-status`, `task-add`, `task-verify`), atlas stats, voice scores (`vox-info`, `vox-render`)
//! and signed packs (`pack-key`, `pack-export`, `pack-verify`, `pack-import`, EMB-14).
//!
//! Inputs: command-line flags chosen by the owner; MCP messages on stdin (`mcp`, one JSON object per line).
//! Outputs: JSON on stdout; a fixed error code on stderr. Exit codes: 0 ok, 1 error, 2 usage.
//!
//! Security controls: runs as the normal user (no root); no network; MCP lines capped at 4 MiB (CWE-400);
//! write tools only with `--allow-write`; database files created 0600 by the library.
//!
//! Dependencies: clap, serde_json, nexus-embodb.
// Style lints allowed crate-wide (decided 2026-12-19 when CI clippy became blocking):
// - needless_range_loop: kernel and tensor loops index several arrays with one counter; iterator zips read worse.
// - neg_cmp_op_on_partial_ord: `!(a > b)` is used on purpose so NaN takes the safe branch.
// - result_large_err / large_enum_variant: error and route enums are built once per request, not in hot loops.
#![allow(
    clippy::needless_range_loop,
    clippy::neg_cmp_op_on_partial_ord,
    clippy::result_large_err,
    clippy::large_enum_variant
)]

use std::io::{BufRead, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use nexus_embodb::atlas::Atlas;
use nexus_embodb::codegraph::CodeGraph;
use nexus_embodb::ledger::Ledger;
use nexus_embodb::mcp::{Server, MAX_LINE_BYTES};
use nexus_embodb::pack;
use nexus_embodb::saga_fs::FileSaga;
use nexus_embodb::skills::SkillLibrary;
use nexus_embodb::EmbError;
use serde_json::{json, Value};

#[derive(Parser)]
#[command(
    name = "nexus-embodb",
    about = "NEXUS embodied databases: screen atlas, task ledger, code graph, MCP server"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Serve the MCP tools over stdio for the configured faculties.
    Mcp {
        /// Screen atlas file (created 0600 when missing).
        #[arg(long)]
        atlas: Option<PathBuf>,
        /// Task ledger file (created 0600 when missing).
        #[arg(long)]
        tasks: Option<PathBuf>,
        /// Competence ledger file.
        #[arg(long)]
        competence: Option<PathBuf>,
        /// Associative trails file.
        #[arg(long)]
        trails: Option<PathBuf>,
        /// Voice bank file, for vox_check against a voice.
        #[arg(long)]
        voices: Option<PathBuf>,
        /// Skill library file (needs --atlas).
        #[arg(long)]
        skills: Option<PathBuf>,
        /// Project root for the code graph (indexed at start).
        #[arg(long)]
        code_root: Option<PathBuf>,
        /// Keep the code index in this file instead of memory.
        #[arg(long)]
        code_db: Option<PathBuf>,
        /// Fact vault database: offers `vault_list` / `vault_check` (names and policies, never values).
        #[arg(long)]
        vault: Option<PathBuf>,
        /// Folder of the vault key (`embodb-vault.key`); required with --vault.
        #[arg(long)]
        vault_key_dir: Option<PathBuf>,
        /// Saga journal file.
        #[arg(long)]
        saga: Option<PathBuf>,
        /// File-acting journal; needs --journal-root. Offers journal_status, and with --allow-write the
        /// journal_* action and undo tools. Approvals for irreversible steps are given only with `journal-approve`.
        #[arg(long)]
        journal: Option<PathBuf>,
        /// Folder the journal tools may change (give the narrowest folder that covers the task).
        #[arg(long)]
        journal_root: Option<PathBuf>,
        /// Prospective memory triggers file.
        #[arg(long)]
        prospective: Option<PathBuf>,
        /// Per-control affordance manual file.
        #[arg(long)]
        affordance: Option<PathBuf>,
        /// Overlay rehearsal database.
        #[arg(long)]
        rehearsal: Option<PathBuf>,
        /// Scoped preference ledger file.
        #[arg(long)]
        preferences: Option<PathBuf>,
        /// Signed action receipt log file.
        #[arg(long)]
        receipts: Option<PathBuf>,
        /// Effector ladder metrics file.
        #[arg(long)]
        effector: Option<PathBuf>,
        /// Confined root folder for Document Twin.
        #[arg(long)]
        doctwin_root: Option<PathBuf>,
        /// Keep Document Twin index in this file instead of memory.
        #[arg(long)]
        doctwin_db: Option<PathBuf>,
        /// Demonstration capture database.
        #[arg(long)]
        demo_capture: Option<PathBuf>,
        /// World device atlas file.
        #[arg(long)]
        world_atlas: Option<PathBuf>,
        /// Parametric vocal gesture bank file.
        #[arg(long)]
        vocal_gestures: Option<PathBuf>,
        /// Machine body schema file.
        #[arg(long)]
        body_schema: Option<PathBuf>,
        /// Learned per-edge settle waits file.
        #[arg(long)]
        waits: Option<PathBuf>,
        /// Sandboxed curiosity explorer file.
        #[arg(long)]
        curiosity: Option<PathBuf>,
        /// Done-criteria proof rules file.
        #[arg(long)]
        done_criteria: Option<PathBuf>,
        /// Turn-taking pause cadence file.
        #[arg(long)]
        turn_taking: Option<PathBuf>,
        /// Offer the write tools (observe/record/label, task add/start/finish, code replace/undo).
        #[arg(long)]
        allow_write: bool,
    },
    /// Index a project root and print counts.
    CodeIndex {
        #[arg(long)]
        root: PathBuf,
    },
    /// Print the outline of one file (relative to --root).
    CodeOutline {
        #[arg(long)]
        root: PathBuf,
        path: String,
    },
    /// Find symbols by exact name.
    CodeFind {
        #[arg(long)]
        root: PathBuf,
        name: String,
    },
    /// Measure bytes read per symbol vs whole-file reads over a root.
    CodeBench {
        #[arg(long)]
        root: PathBuf,
    },
    /// Print atlas counts.
    AtlasStats {
        #[arg(long)]
        atlas: PathBuf,
    },
    /// Print the plan as a checklist with counts.
    TaskStatus {
        #[arg(long)]
        tasks: PathBuf,
    },
    /// Add a step to the plan.
    TaskAdd {
        #[arg(long)]
        tasks: PathBuf,
        #[arg(long)]
        title: String,
        #[arg(long)]
        parent: Option<i64>,
        /// Ids this step waits for (repeatable).
        #[arg(long)]
        needs: Vec<i64>,
        #[arg(long, default_value_t = 3)]
        max_attempts: i64,
    },
    /// Validate a `.nxvox` score and print its timeline, syllables and fit to a range.
    VoxInfo {
        #[arg(long)]
        score: PathBuf,
    },
    /// Render a `.nxvox` score as a guide-tone WAV. Refuses to overwrite an existing file.
    VoxRender {
        #[arg(long)]
        score: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 22050)]
        sample_rate: u32,
    },
    /// Check the plan's event hash chain.
    TaskVerify {
        #[arg(long)]
        tasks: PathBuf,
    },
    /// Store or replace a vault field. The value is read from stdin (first line), never from an argument,
    /// so it is not visible in the process list or shell history. State the rules of an existing field in full.
    VaultPut {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
        /// Field name, e.g. address.home.street (lower-case segments).
        #[arg(long)]
        name: String,
        /// Allowed target, repeatable: app:<id>, site:<host> or site:*.<domain>.
        #[arg(long = "allow", required = true)]
        allow: Vec<String>,
        /// Every use needs the person's approval.
        #[arg(long)]
        ask_first: bool,
        /// Most uses per 24 hours (1..=1000).
        #[arg(long, default_value_t = 20)]
        max_per_day: u32,
        /// For a field that exists: agree that it stops asking first or may be used more often per day than before.
        #[arg(long)]
        loosen: bool,
    },
    /// Give a stored field new rules without typing its value again; also makes a field usable that an older
    /// version stored (`rules_not_sealed`). The rules are the ones you state here, not the ones in the file; both are
    /// printed. A field that asked first, or had a lower daily limit, needs `--loosen` to lose that.
    VaultRules {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
        /// Field name, as `vault-list` shows it.
        #[arg(long)]
        name: String,
        /// Allowed target, repeatable: app:<id>, site:<host> or site:*.<domain>. Replaces the old list.
        #[arg(long = "allow", required = true)]
        allow: Vec<String>,
        /// Every use needs the person's approval.
        #[arg(long)]
        ask_first: bool,
        /// Most uses per 24 hours (1..=1000).
        #[arg(long, default_value_t = 20)]
        max_per_day: u32,
        /// The field may stop asking first, or be used more often per day than before.
        #[arg(long)]
        loosen: bool,
    },
    /// List vault fields: names, policies and uses today; never values.
    VaultList {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
    },
    /// Remove a vault field.
    VaultForget {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
        #[arg(long)]
        name: String,
    },
    /// Check a template file's {vault:<name>} handles for a target (no values printed).
    VaultCheck {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
        #[arg(long)]
        template: PathBuf,
        #[arg(long)]
        target: String,
    },
    /// Scan a text file (transcript, log, pack) for stored vault values; prints only the names of fields
    /// whose value appears, never the values.
    VaultScan {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
        /// Regular file to scan, at most 64 KiB (same cap as templates).
        #[arg(long)]
        file: PathBuf,
    },
    /// Executor side: fill a template file for a target and print the result. PRINTS SECRET VALUES; for the
    /// person's own scripts and executors, never for a model's tool loop.
    VaultFill {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        key_dir: PathBuf,
        #[arg(long)]
        template: PathBuf,
        #[arg(long)]
        target: String,
        /// The person approved this fill (needed for ask-first fields).
        #[arg(long)]
        approved: bool,
    },
    /// Print this machine's pack signing public key (creates the key, 0600, on first use).
    PackKey {
        /// Folder that holds `embodb-signing.key`.
        #[arg(long)]
        key_dir: PathBuf,
    },
    /// Export a signed pack of the atlas and skills of the given apps. Never overwrites.
    PackExport {
        #[arg(long)]
        key_dir: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// App id to include (repeat).
        #[arg(long = "app", required = true)]
        apps: Vec<String>,
        #[arg(long)]
        atlas: Option<PathBuf>,
        #[arg(long)]
        skills: Option<PathBuf>,
        /// Also share the state labels you typed (off by default).
        #[arg(long)]
        include_labels: bool,
        /// Pack v2: signed app version fingerprint, `app=label=kind:value` (repeat), kind `sha256-main-binary` or
        /// `package-id`.
        #[arg(long = "app-fp")]
        app_fps: Vec<String>,
        /// Pack v2: recipes segment JSON file (no values).
        #[arg(long)]
        recipes: Option<PathBuf>,
        /// Pack v2: sounds segment JSON file.
        #[arg(long)]
        sounds: Option<PathBuf>,
        /// Pack v2: vocal gestures segment JSON file.
        #[arg(long)]
        vocal: Option<PathBuf>,
    },
    /// Verify a pack's signature, publisher, segments and Merkle root without importing.
    PackVerify {
        #[arg(long = "in")]
        input: PathBuf,
        /// Trusted publisher key, 64 hex (repeat).
        #[arg(long = "trust")]
        trust: Vec<String>,
        /// Folder of this machine's key (its own packs are always trusted).
        #[arg(long)]
        key_dir: Option<PathBuf>,
    },
    /// Verify and import a pack into the local atlas and skills.
    PackImport {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long = "trust")]
        trust: Vec<String>,
        #[arg(long)]
        key_dir: Option<PathBuf>,
        #[arg(long)]
        atlas: Option<PathBuf>,
        #[arg(long)]
        skills: Option<PathBuf>,
        /// Import only these segments (`atlas`, `skills`; repeat).
        #[arg(long = "only")]
        only: Vec<String>,
    },
    /// Explain a ledger task in one query.
    Explain {
        #[arg(long)]
        tasks: PathBuf,
        #[arg(long)]
        task_id: i64,
        #[arg(long)]
        competence: Option<PathBuf>,
        #[arg(long)]
        skills: Option<PathBuf>,
        #[arg(long)]
        preferences: Option<PathBuf>,
        #[arg(long)]
        affordance: Option<PathBuf>,
        #[arg(long)]
        saga: Option<PathBuf>,
        #[arg(long)]
        receipts: Option<PathBuf>,
        #[arg(long)]
        app: Option<String>,
        #[arg(long)]
        session: Option<String>,
        #[arg(long)]
        pref_scope: Option<String>,
    },
    /// Outline structural handles of a CSV/TSV/JSON/INI/Markdown document.
    DocOutline {
        #[arg(long)]
        root: PathBuf,
        path: String,
    },
    /// Read one document handle by ID.
    DocRead {
        #[arg(long)]
        root: PathBuf,
        handle: String,
    },
    /// File journal: list a saga's steps and the approvals waiting for the person.
    JournalStatus {
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        root: PathBuf,
        /// Saga id; without it only pending approvals are listed.
        #[arg(long)]
        saga: Option<i64>,
    },
    /// The person approves one pending irreversible step (shown by journal-status). Never offered as a model tool.
    JournalApprove {
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        step: i64,
    },
    /// Undo a journal saga, or every step of the last N minutes, newest first; stops at a step changed since.
    JournalUndo {
        #[arg(long)]
        journal: PathBuf,
        #[arg(long)]
        root: PathBuf,
        #[arg(long, conflicts_with = "since_minutes")]
        saga: Option<i64>,
        /// Undo everything done in the last N minutes (1..=10080).
        #[arg(long)]
        since_minutes: Option<i64>,
    },
    /// Scripted organise/edit/settings run in an EMPTY scratch folder, then undo.
    JournalBench {
        /// Empty folder for the generated test tree (only generated test data is ever written there).
        #[arg(long)]
        scratch: PathBuf,
        #[arg(long, default_value_t = 300)]
        actions: usize,
        #[arg(long, default_value_t = 18)]
        seed: u64,
    },
    /// List recorded saga journal actions.
    SagaList {
        #[arg(long)]
        saga: PathBuf,
        #[arg(long)]
        session: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Recommend effector ladder order for a task family.
    EffectorRecommend {
        #[arg(long)]
        effector: PathBuf,
        #[arg(long)]
        family: String,
    },
    /// List parametric vocal gesture programs.
    VocalList {
        #[arg(long)]
        vocal_gestures: PathBuf,
    },
}

/// Prints a result to standard output.
fn print_json(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

/// Opens the vault database with the key from `key_dir` (created owner-only on first use).
fn open_vault(
    db: &std::path::Path,
    key_dir: &std::path::Path,
) -> Result<nexus_embodb::vault::Vault, EmbError> {
    nexus_embodb::vault::Vault::open(db, &nexus_embodb::vault::load_or_create_key(key_dir)?)
}

/// Reads a template file (at most 64 KiB, regular file).
fn read_template(p: &std::path::Path) -> Result<String, EmbError> {
    let m = std::fs::symlink_metadata(p).map_err(|_| EmbError("io"))?;
    if !m.file_type().is_file() || m.len() > 65_536 {
        return Err(EmbError("bad_template"));
    }
    std::fs::read_to_string(p).map_err(|_| EmbError("bad_template"))
}

fn run(cli: Cli) -> Result<Value, EmbError> {
    Ok(match cli.cmd {
        Cmd::Mcp {
            atlas,
            tasks,
            skills,
            competence,
            trails,
            voices,
            code_root,
            code_db,
            vault,
            vault_key_dir,
            saga,
            prospective,
            affordance,
            rehearsal,
            preferences,
            receipts,
            effector,
            doctwin_root,
            doctwin_db,
            demo_capture,
            world_atlas,
            vocal_gestures,
            body_schema,
            waits,
            curiosity,
            done_criteria,
            turn_taking,
            allow_write,
            journal,
            journal_root,
        } => {
            let journal = match (journal, journal_root) {
                (Some(db), Some(root)) => Some(FileSaga::open(Some(&db), root)?),
                (None, None) => None,
                _ => return Err(EmbError("journal_needs_root")),
            };
            let vault = match (vault, vault_key_dir) {
                (Some(db), Some(kd)) => Some(nexus_embodb::vault::Vault::open(
                    db,
                    &nexus_embodb::vault::load_or_create_key(&kd)?,
                )?),
                (None, None) => None,
                _ => return Err(EmbError("vault_needs_key_dir")),
            };
            let code = match code_root {
                Some(r) => {
                    let g = CodeGraph::open(r, code_db.as_deref())?;
                    g.index()?;
                    Some(g)
                }
                None => None,
            };
            let doctwin = match (doctwin_root, doctwin_db) {
                (Some(r), Some(db)) => {
                    let dt = nexus_embodb::doctwin::DocTwin::open(db, r)?;
                    dt.index()?;
                    Some(dt)
                }
                (Some(r), None) => {
                    let dt = nexus_embodb::doctwin::DocTwin::memory(r)?;
                    dt.index()?;
                    Some(dt)
                }
                (None, _) => None,
            };
            let mut srv = Server {
                atlas: atlas.map(Atlas::open).transpose()?,
                ledger: tasks.map(Ledger::open).transpose()?,
                code,
                skills: skills.map(SkillLibrary::open).transpose()?,
                competence: competence
                    .map(nexus_embodb::competence::Competence::open)
                    .transpose()?,
                trails: trails.map(nexus_embodb::trails::Trails::open).transpose()?,
                voices: voices
                    .map(nexus_embodb::voice::VoiceBank::open)
                    .transpose()?,
                vault,
                journal,
                saga: saga
                    .map(nexus_embodb::saga::SagaJournal::open)
                    .transpose()?,
                prospective: prospective
                    .map(nexus_embodb::prospective::ProspectiveMemory::open)
                    .transpose()?,
                affordance: affordance
                    .map(nexus_embodb::affordance::AffordanceManual::open)
                    .transpose()?,
                rehearsal: rehearsal
                    .map(nexus_embodb::rehearsal::RehearsalStore::open)
                    .transpose()?,
                preferences: preferences
                    .map(nexus_embodb::preferences::Preferences::open)
                    .transpose()?,
                receipts: receipts
                    .map(nexus_embodb::receipts::ReceiptLog::open)
                    .transpose()?,
                effector: effector
                    .map(nexus_embodb::effector::EffectorLadder::open)
                    .transpose()?,
                doctwin,
                demo_capture: demo_capture
                    .map(nexus_embodb::demo_capture::DemoCapture::open)
                    .transpose()?,
                world_atlas: world_atlas
                    .map(nexus_embodb::world_atlas::WorldAtlas::open)
                    .transpose()?,
                vocal_gestures: vocal_gestures
                    .map(nexus_embodb::vocal_gestures::VocalGestureBank::open)
                    .transpose()?,
                body_schema: body_schema
                    .map(nexus_embodb::body_schema::BodySchema::open)
                    .transpose()?,
                waits: waits.map(nexus_embodb::waits::WaitBook::open).transpose()?,
                curiosity: curiosity
                    .map(nexus_embodb::curiosity::CuriosityExplorer::open)
                    .transpose()?,
                done_criteria: done_criteria
                    .map(nexus_embodb::done_criteria::DoneCriteria::open)
                    .transpose()?,
                turn_taking: turn_taking
                    .map(nexus_embodb::turn_taking::TurnTakingMemory::open)
                    .transpose()?,
                allow_write,
            };
            serve(&mut srv)?;
            return Ok(Value::Null);
        }
        Cmd::CodeIndex { root } => json!(CodeGraph::open(root, None)?.index()?),
        Cmd::CodeOutline { root, path } => {
            let g = CodeGraph::open(root, None)?;
            g.index()?;
            json!(g.outline(&path)?)
        }
        Cmd::CodeFind { root, name } => {
            let g = CodeGraph::open(root, None)?;
            g.index()?;
            json!(g.find(&name, 100)?)
        }
        Cmd::CodeBench { root } => {
            let g = CodeGraph::open(root, None)?;
            let t = std::time::Instant::now();
            let s = g.index()?;
            let ms = t.elapsed().as_millis() as u64;
            json!({"index": s, "index_ms": ms, "bench": g.bench()?})
        }
        Cmd::AtlasStats { atlas } => json!(Atlas::open(atlas)?.stats()?),
        Cmd::TaskStatus { tasks } => {
            let l = Ledger::open(tasks)?;
            json!({"checklist": l.render_checklist()?, "progress": l.progress()?})
        }
        Cmd::TaskAdd {
            tasks,
            title,
            parent,
            needs,
            max_attempts,
        } => {
            let l = Ledger::open(tasks)?;
            let id = l.add(parent, &title, None, max_attempts)?;
            for n in needs {
                l.add_dep(id, n)?;
            }
            json!({"id": id})
        }
        Cmd::VoxInfo { score } => {
            let sc = read_score(&score)?;
            let (notes, syl) = sc.timeline()?;
            json!({"notes": notes.len(), "seconds": notes.last().map_or(0.0, |n| n.start_s + n.dur_s), "syllables": syl,
                   "human_range_fit": nexus_embodb::voice::fit_range(&sc, nexus_embodb::voice::HUMAN_LOW_HZ, nexus_embodb::voice::HUMAN_HIGH_HZ)?})
        }
        Cmd::VoxRender {
            score,
            out,
            sample_rate,
        } => {
            let sc = read_score(&score)?;
            let wav = nexus_embodb::voice::wav_bytes(&sc.render_guide(sample_rate)?, sample_rate)?;
            // SECURITY: create_new never overwrites or follows an existing file or link (CWE-59).
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out)
                .map_err(|_| EmbError("io"))?;
            f.write_all(&wav).map_err(|_| EmbError("io"))?;
            json!({"bytes": wav.len()})
        }
        Cmd::TaskVerify { tasks } => json!({"events": Ledger::open(tasks)?.verify_chain()?}),
        Cmd::VaultPut {
            vault,
            key_dir,
            name,
            allow,
            ask_first,
            max_per_day,
            loosen,
        } => {
            let v = open_vault(&vault, &key_dir)?;
            let mut line = String::new();
            std::io::stdin()
                .read_line(&mut line)
                .map_err(|_| EmbError("io"))?;
            let value = line.trim_end_matches(['\r', '\n']);
            let change = v.replace(
                &name,
                value,
                &nexus_embodb::vault::Policy {
                    allow,
                    ask_first,
                    max_per_day,
                },
                loosen,
            )?;
            match change {
                None => json!({"stored": name}),
                Some(c) if c.applied => json!({"stored": name, "rules": c}),
                // SECURITY: nothing was stored. The person sees both sets of rules, never a value (CWE-532).
                Some(c) => {
                    print_json(&json!({"field": name, "rules": c}));
                    return Err(EmbError("rules_would_loosen"));
                }
            }
        }
        Cmd::VaultRules {
            vault,
            key_dir,
            name,
            allow,
            ask_first,
            max_per_day,
            loosen,
        } => {
            let change = open_vault(&vault, &key_dir)?.set_policy(
                &name,
                &nexus_embodb::vault::Policy {
                    allow,
                    ask_first,
                    max_per_day,
                },
                loosen,
            )?;
            // SECURITY: the person sees the old and the new rules in full, also when nothing was changed. Never a value.
            let shown = json!({"field": name, "rules": change});
            if !change.applied {
                print_json(&shown);
                return Err(EmbError("rules_would_loosen"));
            }
            shown
        }
        Cmd::VaultList { vault, key_dir } => {
            json!({"fields": open_vault(&vault, &key_dir)?.list()?})
        }
        Cmd::VaultForget {
            vault,
            key_dir,
            name,
        } => {
            json!({"forgotten": open_vault(&vault, &key_dir)?.forget(&name)?})
        }
        Cmd::VaultCheck {
            vault,
            key_dir,
            template,
            target,
        } => {
            let t = read_template(&template)?;
            json!(open_vault(&vault, &key_dir)?.check(&t, &target)?)
        }
        Cmd::VaultScan {
            vault,
            key_dir,
            file,
        } => {
            // SECURITY: names only; the scan result never carries a value (CWE-532).
            let t = read_template(&file)?;
            let found = open_vault(&vault, &key_dir)?.leak_scan(&t)?;
            let shown = json!({
                "leaked_fields": found.leaked,
                "unchecked_fields": found.unchecked,
                "too_short_fields": found.too_short,
            });
            // SECURITY: a script that looks only at the exit code must not take a text for clean when a value stands in
            // it, or when a field could not be looked for (CWE-636).
            let problem = match (found.leaked.is_empty(), found.unchecked.is_empty()) {
                (false, _) => Some("fields_leaked"),
                (true, false) => Some("fields_not_checked"),
                (true, true) => None,
            };
            if let Some(code) = problem {
                print_json(&shown);
                return Err(EmbError(code));
            }
            shown
        }
        Cmd::VaultFill {
            vault,
            key_dir,
            template,
            target,
            approved,
        } => {
            let t = read_template(&template)?;
            json!({"filled": open_vault(&vault, &key_dir)?.fill(&t, &target, approved)?})
        }
        Cmd::PackKey { key_dir } => {
            // NTI-106: both halves of this machine's hybrid publisher identity.
            json!({
                "public_key": pack::public_key_hex(&pack::load_or_create_key(&key_dir)?),
                "pq_alg": nexus_pq_sign::mldsa::ALG,
                "pq_key_id": pack::load_or_create_pq_key(&key_dir)?.key_id(),
            })
        }
        Cmd::PackExport {
            key_dir,
            out,
            apps,
            atlas,
            skills,
            include_labels,
            app_fps,
            recipes,
            sounds,
            vocal,
        } => {
            let key = pack::load_or_create_key(&key_dir)?;
            // NTI-106: packs are always hybrid-signed (Ed25519 + ML-DSA-65, envelope v2).
            let pq = pack::load_or_create_pq_key(&key_dir)?;
            let a = atlas.map(Atlas::open).transpose()?;
            let l = skills.map(SkillLibrary::open).transpose()?;
            let v2 =
                !app_fps.is_empty() || recipes.is_some() || sounds.is_some() || vocal.is_some();
            let p = if v2 {
                use nexus_embodb::pack_v2 as v2m;
                // Segment files: regular files, 64 MiB cap (same as packs), strict JSON.
                fn seg<T: serde::de::DeserializeOwned>(
                    p: Option<PathBuf>,
                ) -> Result<Option<T>, EmbError> {
                    p.map(|p| {
                        let m = std::fs::symlink_metadata(&p).map_err(|_| EmbError("io"))?;
                        if !m.file_type().is_file() || m.len() > pack::MAX_PACK_BYTES {
                            return Err(EmbError("io"));
                        }
                        let t = std::fs::read_to_string(&p).map_err(|_| EmbError("io"))?;
                        serde_json::from_str(&t).map_err(|_| EmbError("bad_pack"))
                    })
                    .transpose()
                }
                let fps = app_fps
                    .iter()
                    .map(|f| {
                        let mut it = f.splitn(3, '=');
                        let (app, label, kv) = (it.next(), it.next(), it.next());
                        let (kind, value) = kv
                            .and_then(|kv| kv.split_once(':'))
                            .ok_or(EmbError("bad_arguments"))?;
                        Ok(v2m::AppFp {
                            app: app.unwrap_or_default().into(),
                            version_label: label.unwrap_or_default().into(),
                            kind: kind.into(),
                            value: value.into(),
                        })
                    })
                    .collect::<Result<Vec<_>, EmbError>>()?;
                // Build the v1 segments first (same rules: only what this machine learned), then sign as v2.
                let base = if a.is_some() || l.is_some() {
                    pack::export(a.as_ref(), l.as_ref(), &apps, include_labels, &key, None)?
                        .segments
                } else {
                    Default::default()
                };
                let content = v2m::V2Content {
                    app_fps: fps,
                    recipes: seg(recipes)?,
                    sounds: seg(sounds)?,
                    vocal: seg(vocal)?,
                };
                v2m::export(
                    &apps,
                    base,
                    &content,
                    &key,
                    Some(&pq),
                    nexus_embodb::store::now_ms(),
                )?
            } else {
                pack::export(
                    a.as_ref(),
                    l.as_ref(),
                    &apps,
                    include_labels,
                    &key,
                    Some(&pq),
                )?
            };
            pack::write_file(&out, &p)?;
            let h: Value = serde_json::from_str(&p.head).unwrap_or(Value::Null);
            // A pack that holds less than the person made says so.
            let stay = match &l {
                Some(l) => pack::skills_left_out(a.as_ref(), l, &apps)?,
                None => Vec::new(),
            };
            let names = match &a {
                Some(a) if include_labels => a.labels_not_own(&apps)?,
                _ => 0,
            };
            if !stay.is_empty() {
                eprintln!(
                    "nexus-embodb: {} skill(s) stay here: {}. Each has a step that sends, pays or deletes, touches a \
                     screen of an app that this pack is not for (name that app with --app too, if you want to share \
                     both), or opens an app while --atlas is missing",
                    stay.len(),
                    stay.join(", ")
                );
            }
            if names > 0 {
                eprintln!(
                    "nexus-embodb: {names} screen name(s) stay here: they came from other machines, or it is not known who \
                     gave them. Name a screen again (tool atlas_label) to share your own name"
                );
            }
            json!({
                "public_key": p.public_key,
                "pq_key_id": p.pq_public_key.as_deref().map(nexus_pq_sign::mldsa::key_id_hex),
                "merkle_root": h["merkle_root"],
                "segments": h["segments"],
                "skills_left_out": stay,
                "names_left_out": names,
            })
        }
        Cmd::PackVerify {
            input,
            trust,
            key_dir,
        } => {
            let own = key_dir
                .map(|d| pack::load_or_create_key(&d).map(|k| pack::public_key_hex(&k)))
                .transpose()?;
            let p = pack::read_file(&input)?;
            let h = pack::verify_head(&p, &trust, own.as_deref())?;
            for (n, t) in &p.segments {
                pack::verify_segment(&h, n, t)?;
            }
            let v2 = nexus_embodb::pack_v2::check_segments(&p)?;
            json!({"format": h.format, "app_fps": h.app_fps, "v2": v2, "publisher": p.public_key, "apps": h.apps, "created_at": h.created_at,
                   "segments": h.segments, "present": p.segments.keys().collect::<Vec<_>>(), "merkle_root": h.merkle_root})
        }
        Cmd::PackImport {
            input,
            trust,
            key_dir,
            atlas,
            skills,
            only,
        } => {
            let own = key_dir
                .map(|d| pack::load_or_create_key(&d).map(|k| pack::public_key_hex(&k)))
                .transpose()?;
            let p = pack::read_file(&input)?;
            let a = atlas.map(Atlas::open).transpose()?;
            let l = skills.map(SkillLibrary::open).transpose()?;
            let only = (!only.is_empty()).then_some(only);
            json!(pack::import(
                &p,
                &trust,
                own.as_deref(),
                a.as_ref(),
                l.as_ref(),
                only.as_deref()
            )?)
        }
        Cmd::Explain {
            tasks,
            task_id,
            competence,
            skills,
            preferences,
            affordance,
            saga,
            receipts,
            app,
            session,
            pref_scope,
        } => {
            let l = Ledger::open(tasks)?;
            let comp = competence
                .map(nexus_embodb::competence::Competence::open)
                .transpose()?;
            let sk = skills.map(SkillLibrary::open).transpose()?;
            let pref = preferences
                .map(nexus_embodb::preferences::Preferences::open)
                .transpose()?;
            let aff = affordance
                .map(nexus_embodb::affordance::AffordanceManual::open)
                .transpose()?;
            let sg = saga
                .map(nexus_embodb::saga::SagaJournal::open)
                .transpose()?;
            let rc = receipts
                .map(nexus_embodb::receipts::ReceiptLog::open)
                .transpose()?;
            let ctx = nexus_embodb::explain::ExplainContext {
                app: app.as_deref(),
                session: session.as_deref(),
                pref_scope: pref_scope.as_deref(),
            };
            json!(nexus_embodb::explain::explain_task(
                &l,
                task_id,
                ctx,
                comp.as_ref(),
                sk.as_ref(),
                pref.as_ref(),
                aff.as_ref(),
                sg.as_ref(),
                rc.as_ref()
            )?)
        }
        Cmd::DocOutline { root, path } => {
            let dt = nexus_embodb::doctwin::DocTwin::memory(root)?;
            dt.index()?;
            json!(dt.outline(&path)?)
        }
        Cmd::DocRead { root, handle } => {
            let dt = nexus_embodb::doctwin::DocTwin::memory(root)?;
            dt.index()?;
            json!(dt.read_handle(&handle)?)
        }
        Cmd::JournalStatus {
            journal,
            root,
            saga,
        } => {
            let g = FileSaga::open(Some(&journal), root)?;
            let steps = match saga {
                Some(id) => json!(g.steps(id)?),
                None => Value::Null,
            };
            json!({"steps": steps, "pending_approvals": g.pending()?})
        }
        Cmd::JournalApprove {
            journal,
            root,
            step,
        } => json!({"approved": FileSaga::open(Some(&journal), root)?.approve(step)?}),
        Cmd::JournalUndo {
            journal,
            root,
            saga,
            since_minutes,
        } => {
            let g = FileSaga::open(Some(&journal), root)?;
            match (saga, since_minutes) {
                (Some(id), None) => json!(g.undo(id)?),
                (None, Some(m)) if (1..=10_080).contains(&m) => {
                    json!(g.undo_since(nexus_embodb::store::now_ms() - m * 60_000)?)
                }
                _ => return Err(EmbError("bad_arguments")),
            }
        }
        Cmd::JournalBench {
            scratch,
            actions,
            seed,
        } => json!(nexus_embodb::saga_fs::bench(&scratch, actions, seed)?),
        Cmd::SagaList {
            saga,
            session,
            limit,
        } => {
            let sg = nexus_embodb::saga::SagaJournal::open(saga)?;
            json!({"steps": sg.list(session.as_deref(), limit)?})
        }
        Cmd::EffectorRecommend { effector, family } => {
            let ef = nexus_embodb::effector::EffectorLadder::open(effector)?;
            json!(ef.recommend(&family, nexus_embodb::effector::DEFAULT_MIN_SUCCESS)?)
        }
        Cmd::VocalList { vocal_gestures } => {
            let vg = nexus_embodb::vocal_gestures::VocalGestureBank::open(vocal_gestures)?;
            json!({"gestures": vg.list()?})
        }
    })
}

/// Reads a score file with a 4 MiB cap (CWE-400).
fn read_score(p: &std::path::Path) -> Result<nexus_embodb::voice::Score, EmbError> {
    let mut buf = String::new();
    std::fs::File::open(p)
        .map_err(|_| EmbError("io"))?
        .take(4 << 20)
        .read_to_string(&mut buf)
        .map_err(|_| EmbError("io"))?;
    nexus_embodb::voice::Score::parse(&buf)
}

/// Reads one JSON-RPC message per line from stdin and answers on stdout.
fn serve(srv: &mut Server) -> Result<(), EmbError> {
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    let mut out = std::io::stdout().lock();
    loop {
        let mut buf = Vec::new();
        // SECURITY: bounded read per message (CWE-400).
        let n = (&mut reader)
            .take(MAX_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut buf)
            .map_err(|_| EmbError("io"))?;
        if n == 0 {
            return Ok(());
        }
        let answer = if buf.len() > MAX_LINE_BYTES {
            // Drain the rest of the oversized line.
            loop {
                let mut skip = Vec::new();
                let m = (&mut reader)
                    .take(64 * 1024)
                    .read_until(b'\n', &mut skip)
                    .map_err(|_| EmbError("io"))?;
                if m == 0 || skip.ends_with(b"\n") {
                    break;
                }
            }
            Some(
                json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "message too large"}}),
            )
        } else if buf.iter().all(|b| b.is_ascii_whitespace()) {
            None
        } else {
            match serde_json::from_slice::<Value>(&buf) {
                Ok(msg) => srv.handle(&msg),
                Err(_) => Some(
                    json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}}),
                ),
            }
        };
        if let Some(a) = answer {
            let mut line = serde_json::to_vec(&a).map_err(|_| EmbError("encode"))?;
            line.push(b'\n');
            out.write_all(&line)
                .and_then(|_| out.flush())
                .map_err(|_| EmbError("io"))?;
        }
    }
}

/// Stack for the worker thread that parses arguments and runs the command. Windows gives the main thread 1 MiB;
/// in debug builds the large command enum and the `run` dispatch frame overflow it (EMB-PC-11, 0xC00000FD on
/// `--help`). 16 MiB is ample and only reserved address space until touched.
const MAIN_STACK: usize = 16 * 1024 * 1024;

fn main() -> ExitCode {
    match std::thread::Builder::new()
        .name("nexus-embodb".into())
        .stack_size(MAIN_STACK)
        .spawn(real_main)
        .map(|h| h.join())
    {
        Ok(Ok(code)) => code,
        _ => {
            eprintln!("error: internal");
            ExitCode::from(1)
        }
    }
}

fn real_main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(Value::Null) => ExitCode::SUCCESS,
        Ok(v) => {
            print_json(&v);
            ExitCode::SUCCESS
        }
        Err(e) => {
            // SECURITY: fixed error code only, no paths or internals (CWE-209).
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
