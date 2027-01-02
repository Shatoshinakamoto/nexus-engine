// =============================================================================
// File: claude-rust/core/src/share_cli.rs
// Purpose: `nexus share ...`, the community sharing hub's front door in the main NEXUS CLI (community sharing hub
//          plan row CSH-11, docs/commands/nexus-share-cli.md). Network actions go to the local runtime's routes
//          (`/v1/nexus/swarm/share/{status,seed,fetch}`, CSH-11, `{installed,use,stop,remove}`, CSH-46/48,
//          `proof`, CSH-28, and `changes`, CSH-47; publishers, votes, keeping and reports are planned in
//          share_people_cli.rs); every packaging, signing, search and fit action is handed to the
//          `nexus-share` tool (crate nexus-share in the engine workspace), found next to this program or on PATH, with
//          the arguments passed as a list (no shell).
// Inputs / trust boundaries: command-line arguments (local user); the runtime's answers (local process, bounded);
//          a manifest file the user names (sent as text; the runtime verifies it).
// Outputs: the runtime's JSON answers or the nexus-share tool's output; exit codes 0 ok, 1 refused/failed, 2 usage.
//          `use` waits until the runtime has finished and prints only the result. `updates` and `changes` print text for
//          a person (share_updates.rs), and JSON with `--json`.
// Security controls:
//   - CWE-78 / OWASP A03: the helper tool is started with an argument list, never through a shell.
//   - CWE-319 / CWE-522 / CWE-918: the bearer key (NEXUS_API_KEY, never a flag, never printed) is sent only to a
//     runtime on this computer (`local_http::LocalClient`); any other address is refused before a request is made.
//   - CWE-400: manifest files are capped at 256 KiB before reading the rest; answers are capped at 1 MiB; requests
//     time out, and `use` stops waiting after 30 minutes.
//   - CWE-22: seed takes a plain package folder name, checked here and again by the runtime.
//   - CWE-74: an item address is put into a URL only after the exact address form was checked.
//   - CWE-150: a refusal text of the runtime is printed without control and direction characters, and shortened,
//     because it can repeat names out of a stranger's file.
// Dependencies: reqwest + tokio (workspace, already used by the CLI), serde_json, url.
// =============================================================================

//! `nexus share`: community packages from the main NEXUS CLI.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::describe::quote;
use crate::share_people_cli as people;
use crate::share_updates::{changes_text, newer_versions, updates_text};

/// Largest manifest file sent (nexus-share `MAX_MANIFEST`).
const MAX_MANIFEST: u64 = 256 * 1024;
/// Largest runtime answer read.
const MAX_ANSWER: usize = 1 << 20;
/// Default local runtime address: the runtime's own port. The proxy on 11435 has no `/swarm/share/` route.
pub(crate) const DEFAULT_RUNTIME: &str = "http://127.0.0.1:11436";
/// Longest `--model` text (a model file name or a served model name).
const MAX_MODEL: usize = 255;
/// How often `use` asks whether the runtime has finished. The first questions come sooner (a quarter of a second, then
/// twice as long each time), because everything but an adapter is ready at once.
const POLL: Duration = Duration::from_secs(2);
/// How long `use` waits before it gives up. The runtime goes on.
const MAX_WAIT: Duration = Duration::from_secs(30 * 60);
/// How long one POST may take. Stopping an adapter can mean checking the one that was in use before it again, and for
/// that a large model file is read. The runtime finishes also when nobody waits any more.
const POST_WAIT: Duration = Duration::from_secs(120);
/// Longest refusal text printed.
const MAX_REFUSAL: usize = 2000;
/// How many questions in a row may stay without an answer while `use` waits (the runtime can be busy).
const MAX_MISSES: u32 = 3;

/// Help text.
pub fn usage() -> &'static str {
    "usage: nexus share <command> [options]\n\
     \n\
     Network (through the local NEXUS runtime; needs share_community on in swarm.json):\n\
     \x20 status                         seeding store use, packages ready to seed, installed packages, last fetch\n\
     \x20 seed NAME                      seed the package folder swarm/share/packages/NAME\n\
     \x20 fetch MANIFEST.json|CID        fetch a package from community seeders by its signed manifest, or by the\n\
     \x20                                address of an item that is listed on this computer\n\
     \n\
     Installed items (also through the runtime):\n\
     \x20 installed                      installed items, what uses them, and the last use request\n\
     \x20 proof CID                      what the signed test records of an item say: scores, training, who checked\n\
     \x20 updates                        installed items whose publisher has listed a newer version\n\
     \x20 changes CID [NEWER_CID]        what the newer version of an item changes, file by file and line by line\n\
     \x20   --json                       for updates and changes: JSON instead of text\n\
     \x20 use MANIFEST.json|CID          use an installed item: an adapter with a model, a quorum, a skill or a model\n\
     \x20   --model ID                   for an adapter: the file name of your model (qwen2.5-0.5b-q4.gguf)\n\
     \x20 stop CID                       stop using an item; its files stay installed\n\
     \x20   --model NAME                 for an adapter: stop only for this model\n\
     \x20 remove CID                     stop using an item and delete its installed copy\n\
     \n\
     People and availability (also through the runtime):\n\
     \x20 publishers                     the publishers you trust, and what is new from them\n\
     \x20 publisher KEY [--mature]       what this computer knows about one publisher\n\
     \x20 trust KEY [--name NAME]        trust a publisher: search filter and notices, no check is skipped\n\
     \x20 forget KEY | seen KEY          stop trusting a publisher; mark what is new as seen\n\
     \x20 hardware CID                   scores of an item on computers like yours\n\
     \x20 tried CID [--ask-hub]          what you used an item with, and what others say\n\
     \x20 works CID | broken CID         PUBLIC: say that an item worked here, or did not\n\
     \x20   --with sha256:HEX --note TEXT  the model file you used it with, and one line of text\n\
     \x20 kept | needed                  items you keep available; items that too few people keep\n\
     \x20 keep CID --days N [--announce] keep an item available for 1 to 30 days; PUBLIC with --announce\n\
     \x20 unkeep CID | keepers CID       take the promise back; how many others keep the item\n\
     \x20 report CID --reason REASON [--note TEXT]  report a listing to the moderators of your hub\n\
     \x20   --yes                        for works, broken, report and --announce: send it. Without it you only see\n\
     \x20                                what would be sent\n\
     \n\
     For every command above:\n\
     \x20   --runtime URL                runtime address on this computer (default http://127.0.0.1:11436)\n\
     \x20   environment: NEXUS_API_KEY   the runtime's management key (never stored or printed)\n\
     \n\
     Local (handed to the nexus-share tool): pack, verify, install, inspect-lora, profile, fit, cid, index-add,\n\
     index-merge, search, show, snapshot, preview, lease, availability, vote, votes, away, recruit.\n\
     `nexus share help-tool` shows its help.\n"
}

/// Runs `nexus share` with `args` (after `share`). Returns the exit code.
pub fn cli_main(args: &[String]) -> u8 {
    let Some(cmd) = args.first().map(String::as_str) else {
        eprint!("{}", usage());
        return 2;
    };
    match cmd {
        "-h" | "--help" | "help" => {
            print!("{}", usage());
            0
        }
        _ if ITEM_COMMANDS.contains(&cmd) || people::COMMANDS.contains(&cmd) => {
            match network(cmd, &args[1..]) {
                Ok(text) => {
                    println!("{text}");
                    0
                }
                Err((code, e)) => {
                    eprintln!("nexus share: {e}");
                    code
                }
            }
        }
        "help-tool" => run_tool(&["--help".to_string()]),
        _ if TOOL_COMMANDS.contains(&cmd) => run_tool(args),
        _ => {
            eprintln!("nexus share: unknown command {cmd:?}");
            eprint!("{}", usage());
            2
        }
    }
}

/// Commands about items, sent to the runtime from here; the ones about people are in [`people::COMMANDS`].
const ITEM_COMMANDS: &[&str] = &[
    "status",
    "seed",
    "fetch",
    "installed",
    "proof",
    "updates",
    "changes",
    "use",
    "stop",
    "remove",
];

/// Commands handed to the nexus-share tool unchanged.
const TOOL_COMMANDS: &[&str] = &[
    "pack",
    "verify",
    "install",
    "inspect-lora",
    "profile",
    "fit",
    "cid",
    "index-add",
    "index-merge",
    "search",
    "show",
    "snapshot",
    "preview",
    "lease",
    "availability",
    "vote",
    "votes",
    "away",
    "recruit",
];

/// The nexus-share tool: beside this program first, else on PATH.
fn tool_path() -> PathBuf {
    let name = if cfg!(windows) {
        "nexus-share.exe"
    } else {
        "nexus-share"
    };
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.join(name)))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from(name))
}

/// Starts the nexus-share tool with `args`, sharing this terminal.
///
/// # Security
/// Argument list, no shell (CWE-78).
fn run_tool(args: &[String]) -> u8 {
    match std::process::Command::new(tool_path()).args(args).status() {
        Ok(s) => s.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(1),
        Err(_) => {
            eprintln!(
                "nexus share: the nexus-share tool was not found (build it with `cargo build -p nexus-share` in the engine)"
            );
            1
        }
    }
}

pub(crate) type CliErr = (u8, String);

/// True for a plain package folder name (same rule as the runtime route).
pub fn plain_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 100
        && !n.starts_with('.')
        && n.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Checks the runtime URL: `http` or `https` on this computer, no user info.
///
/// # Security
/// The same rule as the client that sends the request ([`crate::local_http::is_local`]), checked before anything else,
/// so the management key never leaves this computer (CWE-319, CWE-522, CWE-918).
pub fn runtime_url(s: &str) -> Result<url::Url, String> {
    let u = url::Url::parse(s).map_err(|_| "--runtime is not a URL".to_string())?;
    if !u.username().is_empty() || u.password().is_some() {
        return Err("--runtime must not carry a user name or password".into());
    }
    if !crate::local_http::is_local(&u) {
        return Err("--runtime must be an http or https address on this computer".into());
    }
    Ok(u)
}

/// Reads a manifest file, refusing more than 256 KiB.
pub fn read_manifest(p: &Path) -> Result<String, String> {
    let f = std::fs::File::open(p).map_err(|_| format!("cannot read {}", p.display()))?;
    let mut s = String::new();
    // SECURITY: bounded read (CWE-400).
    f.take(MAX_MANIFEST + 1)
        .read_to_string(&mut s)
        .map_err(|_| "the manifest is not UTF-8 text".to_string())?;
    if s.len() as u64 > MAX_MANIFEST {
        return Err("the manifest is larger than 256 KiB".into());
    }
    Ok(s)
}

/// True for the address of a manifest as `nexus-share cid` prints it: CIDv1, raw codec, SHA-256, in base32.
///
/// # Security
/// Exactly 59 characters of a fixed alphabet, so an address can be put into a URL as it is (CWE-20, CWE-74).
pub fn is_address(s: &str) -> bool {
    s.len() == 59
        && s.strip_prefix("bafkrei").is_some_and(|r| {
            r.bytes()
                .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
        })
}

/// The arguments of a network command, read and checked.
struct Args<'a> {
    /// Runtime address without a slash at the end.
    base: String,
    /// `--model`, for `use` and `stop` only.
    model: Option<String>,
    /// `--json`, for `updates` and `changes` only.
    json: bool,
    /// Everything that is not an option, in order.
    pos: Vec<&'a str>,
}

/// Reads the options of a network command.
///
/// # Errors
/// Exit code 2 with a sentence for an unknown option, a missing value, a runtime address that
/// [`runtime_url`] refuses, or a model name that is empty, too long or has control characters.
fn read_args<'a>(cmd: &str, rest: &'a [String]) -> Result<Args<'a>, CliErr> {
    let mut runtime = DEFAULT_RUNTIME.to_string();
    let mut model = None;
    let mut json = false;
    let mut pos: Vec<&str> = Vec::new();
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        let mut value = || {
            it.next()
                .cloned()
                .ok_or_else(|| (2, format!("{a} needs a value")))
        };
        match a.as_str() {
            "--runtime" => runtime = value()?,
            "--model" if matches!(cmd, "use" | "stop") => model = Some(value()?),
            "--json" if matches!(cmd, "updates" | "changes") => json = true,
            s if s.starts_with("--") => return Err((2, format!("unknown option {s}"))),
            s => pos.push(s),
        }
    }
    runtime_url(&runtime).map_err(|e| (2, e))?;
    if let Some(m) = &model {
        // SECURITY: a bounded name without control characters; the runtime looks it up in its own list (CWE-20).
        if m.trim().is_empty() || m.len() > MAX_MODEL || m.chars().any(char::is_control) {
            return Err((
                2,
                "--model must be a model name of at most 255 characters".into(),
            ));
        }
    }
    Ok(Args {
        base: runtime.trim_end_matches('/').to_string(),
        model,
        json,
        pos,
    })
}

/// Checks an item address given on the command line.
fn address(s: &str) -> Result<&str, CliErr> {
    if is_address(s) {
        return Ok(s);
    }
    Err((
        2,
        "CID must be the address of an item (bafkrei...); `nexus share installed` and `nexus share search` show it".into(),
    ))
}

/// Builds the request (URL, body, method) for a network command of one request. `use`, `fetch`, `updates` and `changes`
/// have plans of their own: [`plan_item`] and [`plan_changes`].
pub fn plan(
    cmd: &str,
    rest: &[String],
) -> Result<(String, Option<serde_json::Value>, String), CliErr> {
    let Args {
        base, model, pos, ..
    } = read_args(cmd, rest)?;
    match (cmd, pos.as_slice()) {
        ("installed", []) => Ok((
            format!("{base}/v1/nexus/swarm/share/installed"),
            None,
            "GET".into(),
        )),
        // CSH-28: also for an item that is only listed. SECURITY: the address has a fixed form, so it can stand in the
        // URL as it is (CWE-74).
        ("proof", [cid]) => Ok((
            format!("{base}/v1/nexus/swarm/share/proof?cid={}", address(cid)?),
            None,
            "GET".into(),
        )),
        ("stop", [cid]) => {
            let mut body = serde_json::json!({"cid": address(cid)?});
            if let Some(m) = model {
                body["model"] = m.into();
            }
            Ok((
                format!("{base}/v1/nexus/swarm/share/stop"),
                Some(body),
                "POST".into(),
            ))
        }
        ("remove", [cid]) => Ok((
            format!("{base}/v1/nexus/swarm/share/remove"),
            Some(serde_json::json!({"cid": address(cid)?})),
            "POST".into(),
        )),
        ("status", []) => Ok((
            format!("{base}/v1/nexus/swarm/share/status"),
            None,
            "GET".into(),
        )),
        ("seed", [name]) => {
            if !plain_name(name) {
                return Err((
                    2,
                    "NAME must be a plain folder name in swarm/share/packages".into(),
                ));
            }
            Ok((
                format!("{base}/v1/nexus/swarm/share/seed"),
                Some(serde_json::json!({"package": name})),
                "POST".into(),
            ))
        }
        _ => Err((
            2,
            format!("wrong arguments for {cmd}; see `nexus share --help`"),
        )),
    }
}

/// The item that `use` or `fetch` was given.
#[derive(Debug, PartialEq)]
pub enum Item {
    /// The text of a manifest file.
    Listing(String),
    /// The address of a listed or installed item; the runtime gives its manifest.
    Address(String),
}

/// Reads the arguments of `use` and `fetch`: the runtime address, the item and (for `use`) the model.
///
/// # Errors
/// Exit code 2 for wrong arguments, 1 for a manifest file that cannot be read.
pub fn plan_item(cmd: &str, rest: &[String]) -> Result<(String, Item, Option<String>), CliErr> {
    let Args {
        base, model, pos, ..
    } = read_args(cmd, rest)?;
    let [item] = pos.as_slice() else {
        return Err((
            2,
            format!("wrong arguments for {cmd}; see `nexus share --help`"),
        ));
    };
    let item = if is_address(item) {
        Item::Address((*item).to_string())
    } else {
        Item::Listing(read_manifest(Path::new(item)).map_err(|e| (1, e))?)
    };
    Ok((base, item, model))
}

/// What `updates` and `changes` were asked.
#[derive(Debug, PartialEq)]
pub struct Compare {
    /// Runtime address without a slash at the end.
    pub base: String,
    /// `changes`: the item, and its newer version when the person named one. `None` for `updates`.
    pub item: Option<(String, Option<String>)>,
    pub json: bool,
}

/// Reads the arguments of `updates` and `changes`.
///
/// # Errors
/// Exit code 2 for wrong arguments.
pub fn plan_changes(cmd: &str, rest: &[String]) -> Result<Compare, CliErr> {
    let Args {
        base, json, pos, ..
    } = read_args(cmd, rest)?;
    let item = match (cmd, pos.as_slice()) {
        ("updates", []) => None,
        ("changes", [old]) => Some((address(old)?.to_string(), None)),
        ("changes", [old, new]) => {
            Some((address(old)?.to_string(), Some(address(new)?.to_string())))
        }
        _ => {
            return Err((
                2,
                format!("wrong arguments for {cmd}; see `nexus share --help`"),
            ))
        }
    };
    Ok(Compare { base, item, json })
}

/// The connection to the local runtime.
struct Runtime {
    client: crate::local_http::LocalClient,
    /// The management key, or none.
    key: Option<String>,
}

impl Runtime {
    /// Builds the client.
    ///
    /// # Security
    /// The shared local client: this computer only, no proxy, no redirects, so the key goes to the checked address
    /// only (CWE-200, CWE-522, CWE-601, CWE-918). Every request has a time limit (CWE-400).
    fn new(key: Option<String>) -> Result<Self, CliErr> {
        let client = crate::local_http::LocalClient::new(|b| {
            b.timeout(Duration::from_secs(30))
                .user_agent("NEXUS-share-cli")
        })
        .map_err(|_| (1, "the network client could not start".to_string()))?;
        Ok(Runtime { client, key })
    }

    /// Sends one request and gives the answer text of a 200 or 202.
    ///
    /// # Errors
    /// Exit code 1 with a sentence for no answer, an answer over 1 MiB, a refused key or any other status.
    async fn call(
        &self,
        method: &str,
        url: &str,
        body: Option<&serde_json::Value>,
    ) -> Result<String, CliErr> {
        let mut req = if method == "GET" {
            self.client.get(url)
        } else {
            self.client.post(url).map(|r| r.timeout(POST_WAIT))
        }
        .map_err(|e| (2, e.to_string()))?;
        if let Some(k) = &self.key {
            req = req.bearer_auth(k);
        }
        if let Some(b) = body {
            req = req
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(b.to_string());
        }
        let mut r = req
            .send()
            .await
            .map_err(|_| (1, "the NEXUS runtime did not answer".to_string()))?;
        let status = r.status().as_u16();
        let mut buf: Vec<u8> = Vec::new();
        while let Some(c) = r
            .chunk()
            .await
            .map_err(|_| (1, "the answer was cut off".to_string()))?
        {
            // SECURITY: bounded answer (CWE-400).
            if buf.len() + c.len() > MAX_ANSWER {
                return Err((1, "the answer is too large".to_string()));
            }
            buf.extend_from_slice(&c);
        }
        let text = String::from_utf8_lossy(&buf).to_string();
        match status {
            200 | 202 => Ok(text),
            401 | 403 => Err((
                1,
                "the runtime refused the key (set NEXUS_API_KEY to its management key)".into(),
            )),
            // SECURITY: no terminal control sequences out of an answer (CWE-150).
            _ => Err((
                1,
                format!(
                    "the runtime answered {status}: {}",
                    quote(&text, MAX_REFUSAL)
                ),
            )),
        }
    }
}

/// One text field of a runtime answer.
fn answer_text(answer: &str, field: &str) -> Result<String, CliErr> {
    serde_json::from_str::<serde_json::Value>(answer)
        .ok()
        .and_then(|v| v.get(field)?.as_str().map(str::to_string))
        .ok_or((1, format!("the runtime's answer has no {field}")))
}

/// How the request to use item `cid` ended, read from an answer of the `installed` route: `None` while it runs.
fn outcome(answer: &str, cid: &str) -> Option<Result<String, CliErr>> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(answer) else {
        return Some(Err((1, "the runtime's answer could not be read".into())));
    };
    let last = &v["last"];
    if last["cid"].as_str() != Some(cid) {
        return Some(Err((
            1,
            "the runtime was restarted or works on another item by now; `nexus share installed` shows what is in use"
                .into(),
        )));
    }
    match last["state"].as_str() {
        Some("running") => None,
        Some("done") => Some(Ok(last["result"].to_string())),
        _ => {
            // SECURITY: a code from the runtime, but it can name a layer of a stranger's file (CWE-150).
            let why = quote(last["error"].as_str().unwrap_or("use_failed"), MAX_REFUSAL);
            Some(Err((1, format!("the item is not used: {why}"))))
        }
    }
}

/// The signed manifest of the item: the text of the file, or what the runtime has for the address.
///
/// # Errors
/// Exit code 1 when the runtime does not know the address.
async fn manifest_of(runtime: &Runtime, routes: &str, item: Item) -> Result<String, CliErr> {
    match item {
        Item::Listing(text) => Ok(text),
        // SECURITY: the address form was checked by `plan_item`, so it needs no encoding (CWE-74).
        Item::Address(cid) => {
            let answer = runtime
                .call("GET", &format!("{routes}/manifest?cid={cid}"), None)
                .await?;
            answer_text(&answer, "manifest")
        }
    }
}

/// Fetches a package from community seeders. The runtime checks the manifest and answers at once; `status` shows the
/// result.
async fn fetch_item(runtime: &Runtime, base: &str, item: Item) -> Result<String, CliErr> {
    let routes = format!("{base}/v1/nexus/swarm/share");
    let manifest = manifest_of(runtime, &routes, item).await?;
    let body = serde_json::json!({"manifest": manifest});
    runtime
        .call("POST", &format!("{routes}/fetch"), Some(&body))
        .await
}

/// Asks for newer versions (`updates`), or for what one of them changes (`changes`), and gives the text to print.
///
/// # Errors
/// Exit code 1 with a sentence when the item has no newer version, or with the runtime's reason.
async fn compare(runtime: &Runtime, c: Compare) -> Result<String, CliErr> {
    let routes = format!("{}/v1/nexus/swarm/share", c.base);
    let unread = || (1, "the runtime's answer could not be read".to_string());
    let read = |t: String| serde_json::from_str::<serde_json::Value>(&t).map_err(|_| unread());
    let newer = async || {
        let answer = runtime
            .call("GET", &format!("{routes}/installed"), None)
            .await?;
        Ok::<_, CliErr>(newer_versions(&read(answer)?))
    };
    let Some((old, new)) = c.item else {
        let items = newer().await?;
        return Ok(if c.json {
            serde_json::Value::Array(items).to_string()
        } else {
            updates_text(&items)
        });
    };
    let new = match new {
        Some(n) => n,
        // `newer_versions` keeps addresses of the exact form only (CWE-74).
        None => newer()
            .await?
            .iter()
            .find(|i| i["cid"].as_str() == Some(old.as_str()))
            .and_then(|i| i["update"]["cid"].as_str().map(str::to_string))
            .ok_or((
                1,
                "no newer version of this item is listed, or the item is not installed; `nexus share updates` shows all"
                    .to_string(),
            ))?,
    };
    let answer = runtime
        .call(
            "GET",
            &format!("{routes}/changes?from={old}&to={new}"),
            None,
        )
        .await?;
    if c.json {
        return Ok(answer);
    }
    changes_text(&read(answer)?).ok_or_else(unread)
}

/// Uses an installed item: gets its manifest when an address was given, asks the runtime, and waits for the end.
///
/// `poll` and `limit` are [`POLL`] and [`MAX_WAIT`] outside of tests.
///
/// # Errors
/// Exit code 1 with the runtime's reason, or with a sentence once `limit` is over (the runtime goes on).
async fn use_item(
    runtime: &Runtime,
    base: &str,
    item: Item,
    model: Option<String>,
    poll: Duration,
    limit: Duration,
) -> Result<String, CliErr> {
    let routes = format!("{base}/v1/nexus/swarm/share");
    let manifest = manifest_of(runtime, &routes, item).await?;
    let mut body = serde_json::json!({"manifest": manifest});
    if let Some(m) = model {
        body["model"] = m.into();
    }
    let started = runtime
        .call("POST", &format!("{routes}/use"), Some(&body))
        .await?;
    let cid = answer_text(&started, "cid")?;
    eprintln!("nexus share: working; an adapter for a large model can take some minutes");
    let begun = std::time::Instant::now();
    let mut misses = 0;
    let mut wait = poll / 8;
    loop {
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(poll);
        match runtime
            .call("GET", &format!("{routes}/installed"), None)
            .await
        {
            Ok(answer) => {
                misses = 0;
                if let Some(end) = outcome(&answer, &cid) {
                    return end;
                }
            }
            Err(e) => {
                misses += 1;
                if misses >= MAX_MISSES {
                    return Err(e);
                }
            }
        }
        if begun.elapsed() >= limit {
            return Err((
                1,
                format!(
                    "not finished after {} minutes. The runtime goes on; `nexus share installed` shows how it ended",
                    limit.as_secs() / 60
                ),
            ));
        }
    }
}

/// Runs one network command and gives the text to print.
fn network(cmd: &str, rest: &[String]) -> Result<String, CliErr> {
    let key = std::env::var("NEXUS_API_KEY")
        .ok()
        .filter(|k| !k.is_empty());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| (1, "could not start".to_string()))?;
    match cmd {
        "use" => {
            let (base, item, model) = plan_item(cmd, rest)?;
            rt.block_on(use_item(
                &Runtime::new(key)?,
                &base,
                item,
                model,
                POLL,
                MAX_WAIT,
            ))
        }
        "fetch" => {
            let (base, item, _) = plan_item(cmd, rest)?;
            rt.block_on(fetch_item(&Runtime::new(key)?, &base, item))
        }
        "updates" | "changes" => {
            let c = plan_changes(cmd, rest)?;
            rt.block_on(compare(&Runtime::new(key)?, c))
        }
        _ if people::COMMANDS.contains(&cmd) => {
            let r = people::plan(cmd, rest)?;
            rt.block_on(Runtime::new(key)?.call(r.method, &r.url, r.body.as_ref()))
        }
        _ => {
            let (url, body, method) = plan(cmd, rest)?;
            rt.block_on(Runtime::new(key)?.call(&method, &url, body.as_ref()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_url_rules() {
        assert!(runtime_url("http://127.0.0.1:11436").is_ok());
        assert!(runtime_url("http://localhost:11436").is_ok());
        assert!(runtime_url("http://[::1]:11436").is_ok());
        assert!(runtime_url("https://127.0.0.1:11436").is_ok());
        // SECURITY: the key stays on this computer, whatever the scheme (CWE-522, CWE-918).
        assert!(runtime_url("https://node.example:443").is_err());
        assert!(runtime_url("http://localhost.node.example:11436").is_err());
        assert!(runtime_url("http://192.168.1.5:11436").is_err());
        assert!(runtime_url("http://user:pw@127.0.0.1:1").is_err());
        assert!(runtime_url("ftp://127.0.0.1").is_err());
    }

    #[test]
    fn plans_routes_and_refuses_bad_input() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let (u, b, m) = plan("status", &[]).unwrap();
        assert_eq!(
            (u.as_str(), b, m.as_str()),
            (
                "http://127.0.0.1:11436/v1/nexus/swarm/share/status",
                None,
                "GET"
            )
        );
        let (u, b, _) = plan("seed", &s(&["my-lora"])).unwrap();
        assert!(u.ends_with("/share/seed"));
        assert_eq!(b.unwrap()["package"], "my-lora");
        assert_eq!(plan("seed", &s(&["../x"])).unwrap_err().0, 2);
        assert_eq!(
            plan("seed", &s(&["a", "--runtime", "http://10.0.0.1:1"]))
                .unwrap_err()
                .0,
            2
        );
        assert_eq!(
            plan_item("fetch", &s(&["/no/such/manifest.json"]))
                .unwrap_err()
                .0,
            1
        );
        assert_eq!(plan("status", &s(&["--bogus"])).unwrap_err().0, 2);
        let d = std::env::temp_dir().join(format!("nexus_share_cli_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("m.json"), "{\"a\":1}").unwrap();
        let (_, item, _) = plan_item("fetch", &s(&[d.join("m.json").to_str().unwrap()])).unwrap();
        assert_eq!(item, Item::Listing("{\"a\":1}".to_string()));
        std::fs::write(d.join("big.json"), vec![b'x'; 300 * 1024]).unwrap();
        assert!(read_manifest(&d.join("big.json")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// An address in the exact form that `nexus-share cid` prints.
    const CID: &str = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

    fn strings(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    /// CSH-46/48: what goes to which route, and what never leaves this program.
    #[test]
    fn installed_items_plans_and_refusals() {
        let plan = |cmd: &str, rest: &[&str]| super::plan(cmd, &strings(rest));
        let share = "http://127.0.0.1:11436/v1/nexus/swarm/share";
        assert_eq!(
            plan("installed", &[]).unwrap(),
            (format!("{share}/installed"), None, "GET".to_string())
        );
        assert_eq!(
            plan("stop", &[CID]).unwrap(),
            (
                format!("{share}/stop"),
                Some(serde_json::json!({"cid": CID})),
                "POST".to_string()
            )
        );
        // CSH-28: reading the records of an item asks and changes nothing.
        assert_eq!(
            plan("proof", &[CID]).unwrap(),
            (format!("{share}/proof?cid={CID}"), None, "GET".to_string())
        );
        assert_eq!(
            plan("stop", &["--model", "qwen2.5-0.5b", CID]).unwrap().1,
            Some(serde_json::json!({"cid": CID, "model": "qwen2.5-0.5b"}))
        );
        assert_eq!(
            plan("remove", &[CID, "--runtime", "http://localhost:9/"]).unwrap(),
            (
                "http://localhost:9/v1/nexus/swarm/share/remove".to_string(),
                Some(serde_json::json!({"cid": CID})),
                "POST".to_string()
            )
        );
        // SECURITY: anything that is not exactly one address is a usage error, before a request is made.
        let long = format!("{CID}a");
        let upper = CID.to_uppercase();
        let path = format!("bafkrei{}", "/".repeat(52));
        for bad in [
            "",
            "sql-adapter",
            "../x",
            &CID[..58],
            &long,
            &upper,
            &path,
            "bafkrei1",
        ] {
            assert_eq!(plan("stop", &[bad]).unwrap_err().0, 2, "{bad}");
            assert_eq!(plan("remove", &[bad]).unwrap_err().0, 2, "{bad}");
            assert_eq!(plan("proof", &[bad]).unwrap_err().0, 2, "{bad}");
        }
        for (cmd, rest) in [
            ("installed", vec!["x"]),
            ("stop", vec![]),
            ("stop", vec![CID, CID]),
            ("stop", vec![CID, "--model"]),
            ("stop", vec![CID, "--model", ""]),
            ("stop", vec![CID, "--model", "a\nb"]),
            ("remove", vec![]),
            ("remove", vec![CID, "--model", "m"]),
            ("remove", vec![CID, "--force"]),
            ("proof", vec![]),
            ("proof", vec![CID, CID]),
            ("proof", vec![CID, "--model", "m"]),
            ("remove", vec![CID, "--runtime", "http://10.0.0.1:1"]),
            ("status", vec!["--model", "m"]),
        ] {
            assert_eq!(plan(cmd, &rest).unwrap_err().0, 2, "{cmd} {rest:?}");
        }
        let many = "m".repeat(256);
        assert_eq!(plan("stop", &[CID, "--model", &many]).unwrap_err().0, 2);
    }

    #[test]
    fn use_takes_an_address_or_a_manifest_file() {
        let base = "http://127.0.0.1:11436".to_string();
        assert_eq!(
            plan_item("use", &strings(&[CID, "--model", "a.gguf"])).unwrap(),
            (
                base.clone(),
                Item::Address(CID.to_string()),
                Some("a.gguf".to_string())
            )
        );
        let d = std::env::temp_dir().join(format!("nexus_share_use_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let file = d.join("manifest.json");
        std::fs::write(&file, "{\"a\":1}").unwrap();
        assert_eq!(
            plan_item("use", &strings(&[file.to_str().unwrap()])).unwrap(),
            (base, Item::Listing("{\"a\":1}".to_string()), None)
        );
        std::fs::write(&file, vec![b'x'; 300 * 1024]).unwrap();
        assert_eq!(
            plan_item("use", &strings(&[file.to_str().unwrap()]))
                .unwrap_err()
                .0,
            1
        );
        let _ = std::fs::remove_dir_all(&d);
        for (rest, code) in [
            (vec![], 2),
            (vec![CID, "x"], 2),
            (vec![CID, "--model"], 2),
            (vec![CID, "--yes"], 2),
            (vec!["/no/such/manifest.json"], 1),
        ] {
            assert_eq!(
                plan_item("use", &strings(&rest)).unwrap_err().0,
                code,
                "{rest:?}"
            );
        }
    }

    #[test]
    fn the_end_of_a_use_request_is_read_from_the_installed_list() {
        let last = |v: serde_json::Value| {
            serde_json::json!({"ok": true, "items": [], "last": v}).to_string()
        };
        assert_eq!(
            outcome(
                &last(serde_json::json!({"cid": CID, "state": "running"})),
                CID
            ),
            None
        );
        let done = last(
            serde_json::json!({"cid": CID, "state": "done", "result": {"kind": "quorum", "quorum": "hub-x"}}),
        );
        assert_eq!(
            outcome(&done, CID),
            Some(Ok("{\"kind\":\"quorum\",\"quorum\":\"hub-x\"}".to_string()))
        );
        let failed = last(
            serde_json::json!({"cid": CID, "state": "failed", "error": "layer_missing:blk.0\u{1b}[31m\u{202e}"}),
        );
        assert_eq!(
            outcome(&failed, CID),
            Some(Err((
                1,
                "the item is not used: layer_missing:blk.0 [31m".to_string()
            )))
        );
        // Another item's request, none at all, no JSON: never taken for this item's result.
        for other in [
            last(serde_json::json!({"cid": "bafkreiother", "state": "done", "result": {}})),
            last(serde_json::Value::Null),
            "{}".to_string(),
            "not json".to_string(),
        ] {
            assert!(matches!(outcome(&other, CID), Some(Err((1, _)))), "{other}");
        }
    }

    /// CSH-47: `updates` takes no item, `changes` one or two addresses, and only these two know `--json`.
    #[test]
    fn updates_and_changes_plans_and_refusals() {
        const NEWER: &str = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";
        let base = DEFAULT_RUNTIME.to_string();
        let of = |cmd: &str, rest: &[&str]| plan_changes(cmd, &strings(rest));
        let want = |item, json| Compare {
            base: base.clone(),
            item,
            json,
        };
        let (old, new) = (CID.to_string(), NEWER.to_string());
        assert_eq!(of("updates", &[]).unwrap(), want(None, false));
        assert_eq!(of("updates", &["--json"]).unwrap(), want(None, true));
        assert_eq!(
            of("changes", &[CID]).unwrap(),
            want(Some((old.clone(), None)), false)
        );
        assert_eq!(
            of("changes", &["--json", CID, NEWER]).unwrap(),
            want(Some((old, Some(new))), true)
        );
        for (cmd, rest) in [
            ("updates", vec![CID]),
            ("changes", vec![]),
            ("changes", vec!["sql-helper"]),
            ("changes", vec![CID, "../x"]),
            ("changes", vec![CID, NEWER, CID]),
            ("changes", vec![CID, "--model", "m"]),
            ("changes", vec![CID, "--runtime", "http://10.0.0.1:1"]),
        ] {
            assert_eq!(of(cmd, &rest).unwrap_err().0, 2, "{cmd} {rest:?}");
        }
        for cmd in ["installed", "status", "proof", "stop", "remove"] {
            assert_eq!(
                plan(cmd, &strings(&["--json"])).unwrap_err().1,
                "unknown option --json"
            );
        }
    }

    /// CSH-47 against a local socket: the newer version is found by itself, and `fetch` takes its address.
    #[tokio::test]
    async fn a_newer_version_is_found_compared_and_fetched_by_address() {
        const NEWER: &str = "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy";
        let installed = || {
            let row = serde_json::json!({"cid": CID, "kind": "skill", "name": "a", "title": "A", "version": "1.0.0",
                "update": {"cid": NEWER, "version": "1.1.0", "installed": false}});
            (
                200,
                serde_json::json!({"ok": true, "items": [row]}).to_string(),
            )
        };
        let changes = serde_json::json!({"ok": true, "name": "a", "from": {"cid": CID, "version": "1.0.0"},
            "to": {"cid": NEWER, "version": "1.1.0", "installed": false}, "notes": [], "files": [], "same": 1});
        let (base, served) = canned(vec![
            installed(),
            installed(),
            (200, changes.to_string()),
            (200, changes.to_string()),
            installed(),
            (200, "{\"manifest\":\"{}\"}".to_string()),
            (202, "{\"ok\":true}".to_string()),
        ]);
        let runtime = Runtime::new(Some("test-key".to_string())).unwrap();
        let ask = |item: Option<(&str, Option<&str>)>, json| Compare {
            base: base.clone(),
            item: item.map(|(o, n)| (o.to_string(), n.map(str::to_string))),
            json,
        };
        let text = compare(&runtime, ask(None, false)).await.unwrap();
        assert!(text.starts_with("a 1.0.0 -> 1.1.0  (A, skill)\n"), "{text}");
        let text = compare(&runtime, ask(Some((CID, None)), false))
            .await
            .unwrap();
        assert!(
            text.starts_with("a: from version 1.0.0 to 1.1.0") && text.contains("No file changes."),
            "{text}"
        );
        // With both addresses the list is not needed, and `--json` gives the runtime's own answer.
        let raw = compare(&runtime, ask(Some((CID, Some(NEWER))), true))
            .await
            .unwrap();
        assert_eq!(raw, changes.to_string());
        // The newest version has no newer one.
        let none = compare(&runtime, ask(Some((NEWER, None)), false)).await;
        assert!(none
            .unwrap_err()
            .1
            .starts_with("no newer version of this item is listed"));
        let got = fetch_item(&runtime, &base, Item::Address(NEWER.to_string())).await;
        assert_eq!(got, Ok("{\"ok\":true}".to_string()));
        let asked = served.join().unwrap();
        let share = "/v1/nexus/swarm/share";
        let want = [
            format!("GET {share}/installed "),
            format!("GET {share}/installed "),
            format!("GET {share}/changes?from={CID}&to={NEWER} "),
            format!("GET {share}/changes?from={CID}&to={NEWER} "),
            format!("GET {share}/installed "),
            format!("GET {share}/manifest?cid={NEWER} "),
            format!("POST {share}/fetch "),
        ];
        for (a, w) in asked.iter().zip(&want) {
            assert!(a.starts_with(w), "{a} is not {w}");
        }
        assert!(
            asked[6].ends_with(" | {\"manifest\":\"{}\"}"),
            "{}",
            asked[6]
        );
    }

    /// Answers one canned text per connection, in order, and gives back what it was asked.
    fn canned(answers: Vec<(u16, String)>) -> (String, std::thread::JoinHandle<Vec<String>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let served = std::thread::spawn(move || {
            let mut asked = Vec::new();
            for (status, text) in answers {
                // A test that fails early must end, so the wait for a connection has a limit.
                let until = std::time::Instant::now() + Duration::from_secs(20);
                let mut c = loop {
                    match listener.accept() {
                        Ok((c, _)) => break c,
                        Err(_) if std::time::Instant::now() < until => {
                            std::thread::sleep(Duration::from_millis(2))
                        }
                        Err(e) => panic!("fewer requests than expected ({asked:?}): {e}"),
                    }
                };
                c.set_nonblocking(false).unwrap();
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = c.read(&mut buf).unwrap();
                    got.extend_from_slice(&buf[..n]);
                    let all = String::from_utf8_lossy(&got).to_string();
                    let Some((head, body)) = all.split_once("\r\n\r\n") else {
                        assert!(n > 0, "the request was cut off");
                        continue;
                    };
                    let length = head
                        .lines()
                        .filter_map(|l| l.split_once(':'))
                        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                        .map_or(0, |(_, v)| v.trim().parse::<usize>().unwrap());
                    if body.len() >= length {
                        let key = head
                            .lines()
                            .find(|l| l.to_ascii_lowercase().starts_with("authorization:"))
                            .unwrap_or("no key");
                        asked.push(format!("{} | {key} | {body}", head.lines().next().unwrap()));
                        break;
                    }
                }
                std::io::Write::write_all(
                    &mut c,
                    format!(
                        "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{text}",
                        text.len()
                    )
                    .as_bytes(),
                )
                .unwrap();
            }
            asked
        });
        (base, served)
    }

    /// The whole flow against a local socket: the manifest by address, the request, the wait, the result.
    #[tokio::test]
    async fn use_resolves_the_address_and_waits_for_the_result() {
        let last =
            |v: serde_json::Value| (200, serde_json::json!({"ok": true, "last": v}).to_string());
        let (base, served) = canned(vec![
            (
                200,
                "{\"ok\":true,\"manifest\":\"{\\\"kind\\\":\\\"lora\\\"}\"}".to_string(),
            ),
            (
                202,
                serde_json::json!({"ok": true, "started": true, "cid": CID}).to_string(),
            ),
            last(serde_json::json!({"cid": CID, "state": "running"})),
            // One missed answer is no reason to give up.
            (500, "{}".to_string()),
            last(
                serde_json::json!({"cid": CID, "state": "done", "result": {"kind": "lora", "model": "m"}}),
            ),
        ]);
        let runtime = Runtime::new(Some("test-key".to_string())).unwrap();
        let quick = Duration::from_millis(5);
        let got = use_item(
            &runtime,
            &base,
            Item::Address(CID.to_string()),
            Some("m.gguf".to_string()),
            quick,
            MAX_WAIT,
        )
        .await;
        assert_eq!(got, Ok("{\"kind\":\"lora\",\"model\":\"m\"}".to_string()));
        let asked = served.join().unwrap();
        assert!(
            asked[0].starts_with(&format!("GET /v1/nexus/swarm/share/manifest?cid={CID} ")),
            "{asked:?}"
        );
        assert!(
            asked[1].starts_with("POST /v1/nexus/swarm/share/use "),
            "{asked:?}"
        );
        let sent: serde_json::Value =
            serde_json::from_str(asked[1].rsplit(" | ").next().unwrap()).unwrap();
        assert_eq!(
            sent,
            serde_json::json!({"manifest": "{\"kind\":\"lora\"}", "model": "m.gguf"})
        );
        assert!(asked[2..]
            .iter()
            .all(|a| a.starts_with("GET /v1/nexus/swarm/share/installed ")));
        assert!(asked.iter().all(|a| a
            .to_ascii_lowercase()
            .contains("authorization: bearer test-key")));
    }

    #[tokio::test]
    async fn use_reports_a_refusal_and_stops_waiting() {
        let quick = Duration::from_millis(5);
        let runtime = Runtime::new(None).unwrap();
        // Refused at once.
        let (base, served) = canned(vec![(
            409,
            "{\"ok\":false,\"error\":\"withdrawn\"}".to_string(),
        )]);
        let got = use_item(
            &runtime,
            &base,
            Item::Listing("{}".to_string()),
            None,
            quick,
            MAX_WAIT,
        )
        .await;
        assert_eq!(
            got,
            Err((
                1,
                "the runtime answered 409: {\"ok\":false,\"error\":\"withdrawn\"}".to_string()
            ))
        );
        assert!(served.join().unwrap()[0].ends_with("| no key | {\"manifest\":\"{}\"}"));
        let started = || (202, serde_json::json!({"ok": true, "cid": CID}).to_string());
        // Still running when the time is over.
        let running = serde_json::json!({"last": {"cid": CID, "state": "running"}}).to_string();
        let (base, served) = canned(vec![started(), (200, running)]);
        let got = use_item(
            &runtime,
            &base,
            Item::Listing("{}".to_string()),
            None,
            quick,
            Duration::ZERO,
        )
        .await;
        assert!(got.unwrap_err().1.contains("The runtime goes on"));
        served.join().unwrap();
        // No answer three times in a row.
        let gone = || (500, "gone".to_string());
        let (base, served) = canned(vec![started(), gone(), gone(), gone()]);
        let got = use_item(
            &runtime,
            &base,
            Item::Listing("{}".to_string()),
            None,
            quick,
            MAX_WAIT,
        )
        .await;
        assert_eq!(got, Err((1, "the runtime answered 500: gone".to_string())));
        served.join().unwrap();
    }

    #[test]
    fn unknown_commands_are_usage_errors() {
        assert_eq!(cli_main(&["bogus".to_string()]), 2);
        assert_eq!(cli_main(&[]), 2);
        assert_eq!(cli_main(&["--help".to_string()]), 0);
    }
}
