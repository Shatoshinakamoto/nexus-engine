//! File: claude-rust/core/src/bin/nexus-settings.rs
//!
//! Purpose: `nexus-settings`, the terminal face of NEXUS settings export, import and share codes (thread "Add
//! project settings export and share codes", 2026-12-07; docs/commands/nexus-settings.md):
//!   nexus-settings export [options] [-o FILE]          write a plain bundle file (full or redacted)
//!   nexus-settings code [FILE] [options]                print an offline code (NXS:...), no network needed
//!   nexus-settings share [FILE] [options]               store encrypted settings, print a 16-hex share code
//!   nexus-settings import WHAT [--apply] [options]      preview (default) or apply a file, code or share code
//!   nexus-settings revoke CODE --revoke-token T         delete a share before it expires
//!   nexus-settings bench FILE...                        sizes of every codec on bundle files (JSON)
//!   nexus-settings layers FILE [--max N]                EXPERIMENTAL: size after each forced DEFLATE layer
//!
//! Inputs: the NEXUS Desktop data folder (`--nexus-data-dir=PATH`, default the user's), files and codes the
//! person names (UNTRUSTED when they come from someone else), the passphrase from the environment variable
//! NEXUS_SETTINGS_PASSPHRASE or one line on stdin (`--passphrase-stdin`), never from the command line.
//! Outputs: files, codes and plans on stdout; messages on stderr. Exit codes: 0 ok, 1 refused/failed, 2 usage.
//!
//! Security:
//!  - Import shows the plan and changes nothing unless `--apply` is given: the person running the command is the
//!    person who confirms (NIST AC-3; CWE-862). Applied changes go through every store's own validator.
//!  - Passphrases and revoke tokens never come from argv (visible in process lists and shell history, CWE-214)
//!    and are never printed (CWE-532).
//!  - Secrets are only read from the key store when `--include-secrets` is given, and only leave encrypted.
//!  - Output files are created new (no overwrite unless `--force`) with owner-only permissions (CWE-732).
//!  - Errors are one short line, no stack traces (CWE-209).
//!
//! Dependencies: claude_rust_core (settings_bundle, settings_pack, settings_share, develop, coord, config,
//! vault, secrets, keystore), tokio (relay requests), serde_json.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use claude_rust_core::coord::CoordStore;
use claude_rust_core::develop::DevelopStore;
use claude_rust_core::fsutil::{read_bytes_capped, read_text_capped, write_file_atomic};
use claude_rust_core::keystore::{KeyStore, OsKeyStore};
use claude_rust_core::paths::{data_dir_from_args, ensure_layout, layout, BUNDLE_ID};
use claude_rust_core::secrets::SecretStore;
use claude_rust_core::settings_bundle::{self as sb, ExportOptions, Profile, Sources};
use claude_rust_core::settings_pack::{self as sp, Kdf, ShareToken};
use claude_rust_core::settings_plan;
use claude_rust_core::settings_share::{self as ss, FolderStore};
use claude_rust_core::vault::Vault;
use serde_json::{json, Value};

const PASS_ENV: &str = "NEXUS_SETTINGS_PASSPHRASE";
const RELAYS_ENV: &str = "NEXUS_SHARE_RELAYS";
/// Optional API key for relays that run in `keys` mode (environment only, never argv: CWE-214).
const RELAY_KEY_ENV: &str = "NEXUS_SHARE_RELAY_KEY";

fn usage() -> &'static str {
    "nexus-settings: export, import and share NEXUS project settings\n\
\n\
usage:\n\
  nexus-settings export [--profile full|redacted] [--sections a,b] [--project NAME] [--include-secrets]\n\
                        [--memory-dir DIR] [--extra-terms FILE] [-o FILE] [--force]\n\
  nexus-settings code [FILE] [--encrypt] [--qr] [--layers N] [export options]\n\
  nexus-settings share [FILE] [--bits 64|128] [--expires 7d] [--uses N] [--store DIR] [--relay URL]\n\
                       [--passphrase] [export options]\n\
  nexus-settings import FILE|CODE|SHARE-CODE [--apply] [-o FILE] [--store DIR] [--relay URL] [--lan] [--memory-dir DIR]\n\
  nexus-settings serve --lan [--store DIR] [--port 47731]   (offer the share folder on the local network)\n\
  nexus-settings revoke SHARE-CODE [--store DIR] [--relay URL]   (revoke token on stdin)\n\
  nexus-settings bench FILE... [--dict FILE]   (--dict: measure a candidate dictionary)\n\
  nexus-settings layers FILE [--max N]      (experimental)\n\
\n\
sections: desktopConfig, routing, projects, connections, localConnectors, memory, secrets\n\
passphrase: environment variable NEXUS_SETTINGS_PASSPHRASE, or --passphrase-stdin\n\
relays: --relay URL (repeatable) or NEXUS_SHARE_RELAYS=url1,url2; key for keys-mode relays: NEXUS_SHARE_RELAY_KEY\n\
common: --nexus-data-dir=PATH  (default: this user's NEXUS Desktop data folder)\n"
}

/// Parsed command line: positional words and `--flag [value]` options (repeatable).
struct Args {
    pos: Vec<String>,
    opts: BTreeMap<String, Vec<String>>,
}

/// Flags that take no value.
const SWITCHES: [&str; 11] = [
    "--include-secrets",
    "--force",
    "--apply",
    "--encrypt",
    "--passphrase",
    "--passphrase-stdin",
    "--json",
    "--overwrite",
    "--once",
    "--qr",
    "--lan",
];

fn parse(args: &[String]) -> Result<Args, String> {
    let mut a = Args {
        pos: Vec::new(),
        opts: BTreeMap::new(),
    };
    let mut i = 0;
    while i < args.len() {
        let s = &args[i];
        if s.starts_with("--nexus-data-dir=") {
            i += 1;
            continue;
        }
        if s.starts_with("--") || s == "-o" {
            let key = if s == "-o" {
                "--out".to_string()
            } else {
                s.clone()
            };
            if SWITCHES.contains(&key.as_str()) {
                a.opts.entry(key).or_default().push(String::new());
                i += 1;
            } else {
                let v = args.get(i + 1).ok_or(format!("{key} needs a value"))?;
                a.opts.entry(key).or_default().push(v.clone());
                i += 2;
            }
        } else {
            a.pos.push(s.clone());
            i += 1;
        }
    }
    Ok(a)
}

impl Args {
    fn has(&self, k: &str) -> bool {
        self.opts.contains_key(k)
    }
    fn one(&self, k: &str) -> Option<&str> {
        self.opts.get(k).and_then(|v| v.last()).map(String::as_str)
    }
    fn all(&self, k: &str) -> Vec<String> {
        self.opts.get(k).cloned().unwrap_or_default()
    }
}

fn default_data_dir() -> Option<PathBuf> {
    let env = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let base = if cfg!(windows) {
        env("APPDATA")
    } else if cfg!(target_os = "macos") {
        env("HOME").map(|h| h.join("Library").join("Application Support"))
    } else {
        env("XDG_DATA_HOME")
            .filter(|p| p.is_absolute())
            .or_else(|| env("HOME").map(|h| h.join(".local").join("share")))
    }?;
    base.is_absolute().then(|| base.join(BUNDLE_ID))
}

fn now_ms() -> f64 {
    claude_rust_core::audit_log::now_ms()
}

fn now_secs() -> u64 {
    (now_ms() / 1000.0) as u64
}

/// The passphrase: environment variable, or one line from stdin with --passphrase-stdin.
/// SECURITY: never from argv (CWE-214).
fn passphrase(a: &Args, required: bool) -> Result<Option<String>, String> {
    if a.has("--passphrase-stdin") {
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|_| "could not read stdin")?;
        let p = line.trim_end_matches(['\r', '\n']).to_string();
        return Ok(Some(p).filter(|p| !p.is_empty()));
    }
    match std::env::var(PASS_ENV) {
        Ok(p) if !p.is_empty() => Ok(Some(p)),
        _ if required => Err(format!(
            "a passphrase is needed: set {PASS_ENV} or use --passphrase-stdin"
        )),
        _ => Ok(None),
    }
}

fn key_store() -> Arc<dyn KeyStore> {
    Arc::new(OsKeyStore::new(BUNDLE_ID))
}

/// Reads this computer's stores for an export. A store that cannot be read is skipped with a note on stderr.
fn sources(root: &Path, a: &Args, want_secrets: bool) -> Result<Sources, String> {
    let l = layout(root);
    let mut s = Sources::default();
    if let Ok(Some(t)) = read_text_capped(&l.config, 1024 * 1024) {
        match claude_rust_core::config::parse_config_json(&t) {
            Ok(c) => {
                s.desktop_config =
                    serde_json::from_str(&claude_rust_core::config_store::serialise(&c)).ok()
            }
            Err(_) => eprintln!("note: the desktop settings file is not valid; left out"),
        }
    }
    let dev = root.join("develop");
    match DevelopStore::new(dev.clone()).load() {
        Ok(b) => s.board = Some(b),
        Err(_) => {
            eprintln!("note: the Develop board could not be read; projects and routing left out")
        }
    }
    if let Ok(c) = CoordStore::new(dev.clone()).load() {
        s.coord = Some(c);
    }
    if let Some(b) = &s.board {
        s.documenter = sb::load_documenter(&dev, b);
    }
    let vault = Vault::new(l.vault_dir.clone(), key_store());
    for (slot, field) in [("connections", 0), ("local-connectors", 1)] {
        match vault.read_shell(slot) {
            Ok(v) if !v.is_null() => {
                if field == 0 {
                    s.connections = Some(v)
                } else {
                    s.local_connectors = Some(v)
                }
            }
            Ok(_) => {}
            Err(_) => eprintln!("note: {slot} could not be read from the key store; left out"),
        }
    }
    if let Some(dir) = a.one("--memory-dir") {
        s.memory_files = read_memory_dir(Path::new(dir))?;
    }
    if want_secrets {
        let store = SecretStore::new(l.secrets.clone(), key_store(), Arc::new(now_ms));
        let names = store.list().map_err(|e| e.message)?;
        for m in names {
            if let Some(v) = store.get(&m.name).map_err(|e| e.message)? {
                s.secrets.insert(m.name.clone(), v);
            }
        }
    }
    Ok(s)
}

/// Reads a docs/project-memory folder (layout of scripts/sync_project_memory.py).
fn read_memory_dir(dir: &Path) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    let mut add = |rel: String| -> Result<(), String> {
        if sb::is_memory_path(&rel) {
            let p = dir.join(&rel);
            if let Ok(Some(t)) = read_text_capped(&p, sb::MAX_MEMORY_FILE_BYTES) {
                out.push((rel, t));
            }
        }
        Ok(())
    };
    for f in [
        "README.md",
        "PROJECT-INSTRUCTIONS.md",
        "STANDING-RULES.md",
        "manifest.json",
    ] {
        add(f.to_string())?;
    }
    let mem = dir.join("memory");
    let mut names: Vec<String> = std::fs::read_dir(&mem)
        .map_err(|_| format!("{} has no memory/ folder", dir.display()))?
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
        .map(|e| e.file_name().to_string_lossy().to_string())
        .collect();
    names.sort();
    for n in names.into_iter().take(sb::MAX_MEMORY_FILES) {
        add(format!("memory/{n}"))?;
    }
    Ok(out)
}

fn export_options(a: &Args) -> Result<ExportOptions, String> {
    let mut o = ExportOptions::redacted_default(
        &claude_rust_core::js::iso_string(now_ms()),
        concat!("nexus-settings ", env!("CARGO_PKG_VERSION")),
    );
    if let Some(p) = a.one("--profile") {
        o.profile = Profile::parse(p).ok_or("--profile is full or redacted")?;
    }
    if let Some(list) = a.one("--sections") {
        o.sections = list
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if let Some(bad) = o
            .sections
            .iter()
            .find(|s| !sb::SECTIONS.contains(&s.as_str()))
        {
            return Err(format!("unknown section {bad}"));
        }
    }
    if a.has("--include-secrets") {
        o.sections.insert("secrets".into());
    }
    if o.sections.contains("secrets") {
        o.passphrase = passphrase(a, true)?;
    }
    o.project = a.one("--project").map(String::from);
    if let Some(f) = a.one("--extra-terms") {
        let t = read_text_capped(Path::new(f), 1024 * 1024)
            .ok()
            .flatten()
            .ok_or("--extra-terms file cannot be read")?;
        o.extra_terms = t
            .lines()
            .map(|l| l.trim().to_lowercase())
            .filter(|l| !l.is_empty())
            .collect::<BTreeSet<_>>();
    }
    Ok(o)
}

/// The bundle for code/share: from FILE when given, else exported now.
fn bundle_for(root: &Path, a: &Args) -> Result<Value, String> {
    if let Some(f) = a.pos.get(1) {
        let bytes = read_bytes_capped(Path::new(f), sb::MAX_BUNDLE_BYTES)
            .ok()
            .flatten()
            .ok_or("the file cannot be read")?;
        let v = sb::read_any(&bytes, passphrase(a, false)?.as_deref(), None)?;
        return sb::check(&v);
    }
    let o = export_options(a)?;
    sb::build(&sources(root, a, o.sections.contains("secrets"))?, &o)
}

fn write_out(a: &Args, text: &str) -> Result<(), String> {
    match a.one("--out") {
        Some(p) => {
            let path = Path::new(p);
            if path.exists() && !a.has("--force") {
                return Err(format!("{p} exists; use --force to replace it"));
            }
            write_file_atomic(path, text.as_bytes()).map_err(|_| format!("cannot write {p}"))?;
            eprintln!("wrote {p} ({} bytes)", text.len());
            Ok(())
        }
        None => {
            print!("{text}");
            Ok(())
        }
    }
}

fn parse_duration(s: &str) -> Result<u64, String> {
    let (n, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = n.parse().map_err(|_| "--expires is like 30m, 12h or 7d")?;
    let secs = match unit {
        "m" => n * 60,
        "h" | "" => n * 3600,
        "d" => n * 86400,
        _ => return Err("--expires is like 30m, 12h or 7d".into()),
    };
    ss::check_expiry(secs)
}

/// Relays from `--relay` and NEXUS_SHARE_RELAYS, each with the optional NEXUS_SHARE_RELAY_KEY.
fn relays(a: &Args) -> Result<Vec<ss::Relay>, String> {
    let mut list = a.all("--relay");
    if let Ok(env) = std::env::var(RELAYS_ENV) {
        list.extend(
            env.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
        );
    }
    // SECURITY: the key comes from the environment only, so it never shows in process lists (CWE-214).
    let key = std::env::var(RELAY_KEY_ENV).ok();
    list.iter()
        .map(|r| ss::Relay::new(r, key.clone()))
        .collect()
}

fn folder(root: &Path, a: &Args) -> FolderStore {
    FolderStore::new(
        a.one("--store")
            .map(PathBuf::from)
            .unwrap_or_else(|| ss::default_folder(root)),
    )
}

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "could not start the network runtime".into())
}

fn cmd_code(root: &Path, a: &Args) -> Result<(), String> {
    let b = bundle_for(root, a)?;
    let compact = sb::to_compact(&b)?;
    let t0 = Instant::now();
    let packed = match a.one("--layers") {
        Some(n) => {
            let n: u8 = n.parse().map_err(|_| "--layers is 1..64")?;
            let (p, sizes) = sp::pack_layers(&compact, n)?;
            eprintln!("EXPERIMENTAL forced layers: packed size after each layer {sizes:?}");
            p
        }
        None => sp::pack(&compact)?,
    };
    let bytes = if a.has("--encrypt") {
        let p = passphrase(a, true)?;
        sp::seal_envelope(&packed, Kdf::Passphrase, None, p.as_deref())?
    } else {
        packed
    };
    let code = sp::to_code(&bytes);
    eprintln!(
        "{} bytes of settings -> {} bytes packed -> {} characters ({} ms){}",
        compact.len(),
        bytes.len(),
        code.len(),
        t0.elapsed().as_millis(),
        if code.len() <= 1024 {
            ""
        } else {
            "; longer than 1024: share it as a file or a share code"
        }
    );
    if a.has("--qr") {
        match sp::qr_rows(&code) {
            // To stderr, so stdout stays the plain code for pipes and -o.
            Some(rows) => eprint!("{}", terminal_qr(&rows)),
            None => eprintln!(
                "too long for a QR code (over {} characters)",
                sp::MAX_QR_CHARS
            ),
        }
    }
    write_out(a, &format!("{code}\n"))
}

/// Draws a QR matrix with Unicode half blocks (two rows per line), dark modules as spaces on a light quiet zone
/// so it scans from a dark terminal too.
fn terminal_qr(rows: &[String]) -> String {
    let n = rows.len();
    let dark = |x: isize, y: isize| -> bool {
        x >= 0
            && y >= 0
            && (x as usize) < n
            && (y as usize) < n
            && rows[y as usize].as_bytes()[x as usize] == b'1'
    };
    let mut out = String::new();
    let q = 2isize;
    let mut y = -q;
    while y < n as isize + q {
        for x in -q..n as isize + q {
            out.push(match (dark(x, y), dark(x, y + 1)) {
                (false, false) => '\u{2588}',
                (true, false) => '\u{2584}',
                (false, true) => '\u{2580}',
                (true, true) => ' ',
            });
        }
        out.push('\n');
        y += 2;
    }
    out
}

fn cmd_share(root: &Path, a: &Args) -> Result<(), String> {
    let b = bundle_for(root, a)?;
    let has_secrets = !b["secrets"].is_null();
    let bits: u32 = a
        .one("--bits")
        .unwrap_or("64")
        .parse()
        .map_err(|_| "--bits is 64 or 128")?;
    let use_pass = a.has("--passphrase") || has_secrets;
    // SECURITY: a share that carries secrets always needs a passphrase as well as the code, so a leaked or
    // guessed 64-bit code alone never reveals keys (CWE-521, NIST IA-5).
    let pass = if use_pass { passphrase(a, true)? } else { None };
    let expires_in = parse_duration(a.one("--expires").unwrap_or("7d"))?;
    let max_uses: u32 = if a.has("--once") {
        1
    } else {
        a.one("--uses")
            .unwrap_or("0")
            .parse()
            .map_err(|_| "--uses is a number")?
    };
    let packed = sp::pack(&sb::to_compact(&b)?)?;
    let token = ShareToken::random(bits)?;
    let kdf = if use_pass {
        Kdf::TokenAndPassphrase
    } else {
        Kdf::Token
    };
    let env = sp::seal_envelope(&packed, kdf, Some(token.bytes()), pass.as_deref())?;
    let (revoke, revoke_hash) = ss::new_revoke_token()?;
    let now = now_secs();
    let expires_at = now + expires_in;
    let id = token.lookup_id();
    let relays = relays(a)?;
    let mut stored = Vec::new();
    if relays.is_empty() || a.has("--store") {
        folder(root, a).put(&id, &env, expires_at, max_uses, &revoke_hash, now)?;
        stored.push("folder".to_string());
    }
    if !relays.is_empty() {
        let rt = runtime()?;
        for r in &relays {
            rt.block_on(ss::relay_put(
                r,
                &id,
                &env,
                expires_at,
                max_uses,
                &revoke_hash,
            ))?;
            stored.push(r.base.clone());
        }
    }
    let rec = ss::receipt(&token, revoke, expires_at, max_uses);
    eprintln!(
        "stored {} bytes encrypted in: {}; expires {}; uses: {}; {}",
        env.len(),
        stored.join(", "),
        claude_rust_core::js::iso_string(expires_at as f64 * 1000.0),
        if max_uses == 0 {
            "until expiry".into()
        } else {
            max_uses.to_string()
        },
        if use_pass {
            "the passphrase is needed too"
        } else {
            "the code alone opens it"
        }
    );
    let out = json!({ "code": rec.code, "bits": bits, "revokeToken": rec.revoke_token,
                      "expiresAt": rec.expires_at, "passphraseNeeded": use_pass, "stores": stored });
    // The revoke token is on stdout only (for the creator), never on stderr logs.
    write_out(
        a,
        &format!(
            "{}\n",
            serde_json::to_string_pretty(&out).unwrap_or_default()
        ),
    )
}

/// Loads what the person named: a share code, an offline code, or a file.
fn load_incoming(root: &Path, a: &Args, what: &str) -> Result<Value, String> {
    if let Ok(token) = ShareToken::parse(what) {
        let id = token.lookup_id();
        let mut env = folder(root, a).get(&id, now_secs())?;
        if env.is_none() {
            let rt = runtime()?;
            for r in relays(a)? {
                if let Some(e) = rt.block_on(ss::relay_get(&r, &id))? {
                    env = Some(e);
                    break;
                }
            }
        }
        if env.is_none() && a.has("--lan") {
            // Ask the local network (computers running `nexus-settings serve --lan` or offering from the desktop).
            let target = match a.one("--lan-target") {
                Some(t) => Some(t.parse().map_err(|_| "--lan-target is ADDRESS:PORT")?),
                None => None,
            };
            env = runtime()?.block_on(claude_rust_core::settings_lan::find(
                &id,
                target,
                Duration::from_millis(1500),
            ))?;
        }
        let env = env.ok_or(
            "no share with that code in the share folder, the relays or (with --lan) the local network (expired, used up, revoked, or another store)",
        )?;
        let pass = match sp::envelope_kdf(&env) {
            Some(k) if k.needs_passphrase() => passphrase(a, true)?,
            _ => None,
        };
        return sb::read_any(&env, pass.as_deref(), Some(&token));
    }
    let bytes = if what.len() > 4 && what[..4].eq_ignore_ascii_case(sp::CODE_PREFIX) {
        what.as_bytes().to_vec()
    } else if what == "-" {
        let mut v = Vec::new();
        io::stdin()
            .take(sp::MAX_CODE_CHARS as u64)
            .read_to_end(&mut v)
            .map_err(|_| "could not read stdin")?;
        v
    } else {
        read_bytes_capped(Path::new(what), sp::MAX_CODE_CHARS)
            .ok()
            .flatten()
            .ok_or("not a share code, an NXS: code or a readable file")?
    };
    let pass = {
        let t = std::str::from_utf8(&bytes).unwrap_or("").trim();
        let raw = if t.len() > 4 && t[..4].eq_ignore_ascii_case(sp::CODE_PREFIX) {
            sp::from_code(t).unwrap_or_default()
        } else {
            bytes.clone()
        };
        match sp::envelope_kdf(&raw) {
            Some(k) if k.needs_passphrase() => passphrase(a, true)?,
            _ => None,
        }
    };
    sb::read_any(&bytes, pass.as_deref(), None)
}

fn cmd_import(root: &Path, a: &Args) -> Result<(), String> {
    let what = a
        .pos
        .get(1)
        .ok_or("import needs a file, an NXS: code or a share code")?;
    let b = sb::check(&load_incoming(root, a, what)?)?;
    // `-o FILE` keeps a copy of what was fetched, so a single-use share code can be previewed and then applied
    // from the file. Secrets stay inside their passphrase envelope in that copy (CWE-312).
    if a.one("--out").is_some() {
        write_out(a, &sb::to_file_text(&b))?;
    }
    let want_secrets = !b["secrets"].is_null();
    let mut current = sources(root, a, false).unwrap_or_default();
    if want_secrets {
        // Names only (never values), so the plan can say which saved keys the file would replace.
        let store = SecretStore::new(layout(root).secrets.clone(), key_store(), Arc::new(now_ms));
        match store.list() {
            Ok(l) => current
                .secrets
                .extend(l.into_iter().map(|m| (m.name, String::new()))),
            Err(_) => println!("note: your saved keys could not be read, so a key this file replaces is not marked"),
        }
    }
    for line in settings_plan::plan(&b, &current, settings_plan::Texts::Whole) {
        println!("{line}");
    }
    if !a.has("--apply") {
        println!("\nNothing changed. Run again with --apply to make these changes.");
        if ShareToken::parse(what).is_ok() && a.one("--out").is_none() {
            println!(
                "Each fetch of a share code uses it once. To preview and apply a single-use code, add -o FILE \
                 now and then run: nexus-settings import FILE --apply"
            );
        }
        return Ok(());
    }
    // Everything that can refuse the file does so here, before the first store is written: a store that cannot be
    // read, a store's own check, a wrong passphrase and desktop settings that cannot be used.
    let l = layout(root);
    let dev = root.join("develop");
    let vault = Vault::new(l.vault_dir.clone(), key_store());
    let has = |s: &str| b["sections"].get(s).is_some();
    if has("projects") || has("routing") {
        DevelopStore::new(dev.clone()).load().map_err(|e| format!("the Develop board cannot be read: {e}"))?;
        CoordStore::new(dev.clone()).load().map_err(|e| format!("the coordinator's file cannot be read: {e}"))?;
    }
    for (section, slot) in [("connections", "connections"), ("localConnectors", "local-connectors")] {
        if has(section) {
            vault.read_shell(slot).map_err(|e| format!("{slot} cannot be read: {}", e.message))?;
        }
    }
    settings_plan::dry_run(&b, &current)?;
    let secrets = if want_secrets {
        SecretStore::new(l.secrets.clone(), key_store(), Arc::new(now_ms))
            .list()
            .map_err(|e| e.message)?;
        sb::open_secrets(&b, &passphrase(a, true)?.unwrap_or_default())?
    } else {
        BTreeMap::new()
    };
    // A computer where the app was never opened has no data folder yet.
    ensure_layout(&l).map_err(|_| "the data folder cannot be created")?;
    let mut done = Vec::new();
    // The desktop settings go first: they are the one part with a check of the whole file.
    if has("desktopConfig") {
        let cs = claude_rust_core::config_store::ConfigStore::open(
            l.config.clone(),
            l.config_history.clone(),
            Arc::new(now_ms),
        )
        .map_err(|_| "the desktop settings file cannot be opened")?;
        let cur: Value = serde_json::from_str(&cs.export_json()).unwrap_or(json!({}));
        let next = sb::next_config(&cur, &b).0;
        match claude_rust_core::config::validate_config(&next) {
            Ok(_) => {
                cs.save(&next).map_err(|e| e.message)?;
                done.push("merged desktop settings".into());
            }
            // The plan above says the same.
            Err(e) => done.push(format!("skipped desktop settings: {e}")),
        }
    }
    let store = DevelopStore::new(dev.clone());
    let (ids, _) = store.update(|board, now| {
        done.extend(sb::apply_board(board, &b, now)?);
        Ok(sb::project_ids(board))
    })?;
    if b["sections"]["projects"]
        .as_array()
        .is_some_and(|p| p.iter().any(|x| x.get("coordinator").is_some()))
    {
        let (lines, _) =
            CoordStore::new(dev.clone()).update(|c, now| sb::apply_coord(c, &b, &ids, now))?;
        done.extend(lines);
    }
    done.extend(sb::apply_documenter(&dev, &b, &ids)?);
    if b["sections"].get("connections").is_some() {
        let cur = vault.read_shell("connections").map_err(|e| e.message)?;
        let (v, lines) = sb::merge_connections(&cur, &b);
        vault
            .write_shell("connections", &v)
            .map_err(|e| e.message)?;
        done.extend(lines);
    }
    if b["sections"].get("localConnectors").is_some() {
        let cur = vault
            .read_shell("local-connectors")
            .map_err(|e| e.message)?;
        let (v, lines) = sb::merge_local_connectors(&cur, &b);
        vault
            .write_shell("local-connectors", &v)
            .map_err(|e| e.message)?;
        done.extend(lines);
    }
    let mem = sb::memory_files(&b);
    if !mem.is_empty() {
        match a.one("--memory-dir") {
            Some(dir) => {
                for (rel, text) in &mem {
                    let p = Path::new(dir).join(rel);
                    if p.exists() && !a.has("--overwrite") {
                        done.push(format!("kept existing {rel} (use --overwrite to replace)"));
                        continue;
                    }
                    if let Some(parent) = p.parent() {
                        std::fs::create_dir_all(parent)
                            .map_err(|_| "cannot create the memory folder")?;
                    }
                    write_file_atomic(&p, text.as_bytes())
                        .map_err(|_| format!("cannot write {rel}"))?;
                }
                done.push(format!("wrote {} memory file(s) under {dir}", mem.len()));
            }
            None => done.push("memory files not written: give --memory-dir DIR".into()),
        }
    }
    if want_secrets {
        let store = SecretStore::new(l.secrets.clone(), key_store(), Arc::new(now_ms));
        for (k, v) in &secrets {
            store
                .set(Some(&json!(k)), Some(&json!(v)))
                .map_err(|e| e.message)?;
        }
        done.push(format!(
            "stored {} secret(s) in the key store",
            secrets.len()
        ));
    }
    println!();
    for d in done {
        println!("done: {d}");
    }
    Ok(())
}

fn cmd_revoke(root: &Path, a: &Args) -> Result<(), String> {
    let token = ShareToken::parse(a.pos.get(1).ok_or("revoke needs the share code")?)?;
    eprintln!("revoke token (from the share command's output):");
    let mut t = String::new();
    io::stdin()
        .lock()
        .read_line(&mut t)
        .map_err(|_| "could not read stdin")?;
    let id = token.lookup_id();
    let mut any = folder(root, a).revoke(&id, &t)?;
    let rs = relays(a)?;
    if !rs.is_empty() {
        let rt = runtime()?;
        for r in rs {
            any |= rt.block_on(ss::relay_revoke(&r, &id, &t))?;
        }
    }
    if !any {
        return Err("no such share (already expired, used up or revoked)".into());
    }
    println!("revoked");
    Ok(())
}

fn cmd_bench(a: &Args) -> Result<(), String> {
    // --dict FILE: also measure a candidate dictionary (to decide on a future v2; codes always use frozen ones).
    let trial = match a.one("--dict") {
        Some(f) => Some(
            read_bytes_capped(Path::new(f), 1 << 20)
                .ok()
                .flatten()
                .ok_or("cannot read the --dict file (max 1 MiB)")?,
        ),
        None => None,
    };
    let mut rows = Vec::new();
    for f in a.pos.iter().skip(1) {
        let bytes = read_bytes_capped(Path::new(f), sb::MAX_BUNDLE_BYTES)
            .ok()
            .flatten()
            .ok_or(format!("cannot read {f}"))?;
        let v: Value = serde_json::from_slice(&bytes).map_err(|_| format!("{f} is not JSON"))?;
        let compact = sb::to_compact(&v)?;
        let t0 = Instant::now();
        let cands = sp::candidates(&compact)?;
        let search_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let packed = sp::pack(&compact)?;
        let t1 = Instant::now();
        let back = sp::unpack(&packed)?;
        let unpack_ms = t1.elapsed().as_secs_f64() * 1000.0;
        let (_, layer_sizes) = sp::pack_layers(&compact, 64)?;
        let pick = |n: usize| layer_sizes.get(n - 1).copied();
        rows.push(json!({
            "file": Path::new(f).file_name().map(|n| n.to_string_lossy().to_string()),
            "compactBytes": compact.len(),
            "candidates": cands.iter().map(|c| json!({ "codec": c.codec.name(), "passes": c.passes, "bytes": c.bytes })).collect::<Vec<_>>(),
            "best": { "codec": cands[0].codec.name(), "bytes": packed.len(),
                      "offlineCodeChars": sp::to_code(&packed).len(),
                      "encryptedCodeChars": sp::CODE_PREFIX.len() + (packed.len() + 53) * 8 / 5 + 1 },
            "byteExact": back == compact,
            "searchMs": (search_ms * 10.0).round() / 10.0,
            "unpackMs": (unpack_ms * 10.0).round() / 10.0,
            "forcedLayers": { "1": pick(1), "2": pick(2), "3": pick(3), "4": pick(4), "8": pick(8), "16": pick(16), "32": pick(32), "64": pick(64) },
            "fits1024Chars": sp::to_code(&packed).len() <= 1024,
            "fits16Chars": sp::to_code(&packed).len() <= 16,
            "trialDict": trial.as_ref().map(|d| {
                let (deflate, cm, ok) = sp::dict_trial(&compact, d);
                json!({ "dictBytes": d.len(), "deflateDictBytes": deflate, "contextMixBytes": cm, "byteExact": ok })
            }),
        }));
    }
    println!(
        "{}",
        serde_json::to_string_pretty(&rows).unwrap_or_default()
    );
    Ok(())
}

fn cmd_layers(a: &Args) -> Result<(), String> {
    let f = a.pos.get(1).ok_or("layers needs a bundle file")?;
    let max: u8 = a
        .one("--max")
        .unwrap_or("16")
        .parse()
        .map_err(|_| "--max is 1..64")?;
    let bytes = read_bytes_capped(Path::new(f), sb::MAX_BUNDLE_BYTES)
        .ok()
        .flatten()
        .ok_or("cannot read the file")?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| "not JSON")?;
    let compact = sb::to_compact(&v)?;
    let t0 = Instant::now();
    let (packed, sizes) = sp::pack_layers(&compact, max)?;
    let ms = t0.elapsed().as_millis();
    let exact = sp::unpack(&packed)? == compact;
    println!(
        "EXPERIMENTAL N-layer wrapper on {} bytes (all layers decode byte-exact: {exact}, {ms} ms)",
        compact.len()
    );
    for (i, s) in sizes.iter().enumerate() {
        println!(
            "  {:>2} layer(s): {:>7} bytes = {:>7} code characters",
            i + 1,
            s,
            sp::CODE_PREFIX.len() + s * 8 / 5 + 1
        );
    }
    let best = sp::pack(&compact)?;
    println!(
        "  normal pack (best candidate): {} bytes = {} characters",
        best.len(),
        sp::to_code(&best).len()
    );
    Ok(())
}

/// `serve --lan`: offers this computer's share folder on the local network until Ctrl-C.
/// Security: only on explicit request; ciphertext only; local addresses only (crate::settings_lan).
fn cmd_serve(root: &Path, a: &Args) -> Result<(), String> {
    if !a.has("--lan") {
        return Err("serve needs --lan (offer the share folder on the local network)".into());
    }
    let port: u16 = a
        .one("--port")
        .unwrap_or("47731")
        .parse()
        .map_err(|_| "--port is 1..65535")?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "could not start the network runtime")?;
    rt.block_on(async {
        let srv = claude_rust_core::settings_lan::serve(folder(root, a), port, port == claude_rust_core::settings_lan::LAN_PORT).await?;
        eprintln!(
            "offering shares from the share folder on the local network (query port {}, fetch port {}); Ctrl-C stops",
            srv.udp_port, srv.tcp_port
        );
        let _ = tokio::signal::ctrl_c().await;
        srv.stop();
        eprintln!("stopped");
        Ok::<(), String>(())
    })
}

fn run(root: &Path, a: &Args) -> Result<(), String> {
    match a.pos.first().map(String::as_str) {
        Some("export") => {
            let o = export_options(a)?;
            let b = sb::build(&sources(root, a, o.sections.contains("secrets"))?, &o)?;
            for n in b["notes"].as_array().into_iter().flatten() {
                eprintln!("note: {}", n.as_str().unwrap_or(""));
            }
            eprintln!("redactions: {}", b["redactions"]);
            write_out(a, &sb::to_file_text(&b))
        }
        Some("code") => cmd_code(root, a),
        Some("share") => cmd_share(root, a),
        Some("import") => cmd_import(root, a),
        Some("revoke") => cmd_revoke(root, a),
        Some("serve") => cmd_serve(root, a),
        Some("bench") => cmd_bench(a),
        Some("layers") => cmd_layers(a),
        _ => Err("unknown command".into()),
    }
}

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    if raw.is_empty() || raw.iter().any(|a| a == "-h" || a == "--help") {
        print!("{}", usage());
        return if raw.is_empty() {
            ExitCode::from(2)
        } else {
            ExitCode::SUCCESS
        };
    }
    // The same form as `nexus-develop --version`.
    if raw.len() == 1 && (raw[0] == "--version" || raw[0] == "-V") {
        println!("nexus-settings {} ({})", env!("CARGO_PKG_VERSION"), claude_rust_core::BUILD_ID);
        return ExitCode::SUCCESS;
    }
    let a = match parse(&raw) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("nexus-settings: {e}");
            return ExitCode::from(2);
        }
    };
    let Some(root) = data_dir_from_args(raw.iter().map(String::as_str)).or_else(default_data_dir)
    else {
        eprintln!("nexus-settings: cannot tell where the NEXUS Desktop data folder is; pass --nexus-data-dir=PATH");
        return ExitCode::from(2);
    };
    match run(&root, &a) {
        Ok(()) => {
            let _ = io::stdout().flush();
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("nexus-settings: {e}");
            ExitCode::from(1)
        }
    }
}
