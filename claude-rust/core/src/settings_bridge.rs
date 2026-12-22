//! File: claude-rust/core/src/settings_bridge.rs
//!
//! Purpose: the NEXUS Desktop side of settings export, import and share codes (Settings › Export & share; feature
//! page docs/features/settings-export-and-share.md). Bridge methods:
//!   settings.bundleExport  {profile, sections, project?, passphrase?}        -> plain file text + offline code
//!   settings.bundleShare   {profile, sections, project?, bits, expiresSecs, maxUses, passphrase?}
//!                                                                           -> 16/32-hex share code + revoke token
//!   settings.bundlePreview {input, passphrase?}   input = share code, NXS: code or file text -> plan + handle
//!   settings.bundleApply   {handle, passphrase?}  native confirmation with the plan, then applied as the person
//!   settings.shareRevoke   {code, revokeToken}
//!
//! Inputs: requests from the window (UNTRUSTED: checked here), this computer's stores, share stores and relays.
//! Outputs: JSON answers; changes to the stores only after the person allowed them in a native dialog.
//!
//! Security:
//!  - Exporting secrets and applying any import both ask in a native dialog that lists what happens (NIST AC-3;
//!    CWE-862). The window cannot apply an import by itself: the plan is shown by the shell, not the window. Every
//!    change is a line in that plan (crate::settings_plan); a long plan is asked in parts, never cut (CWE-451).
//!  - Secret values never go to the window; they only leave inside a passphrase envelope (CWE-312, CWE-522).
//!    The revoke token is returned once to the window that created the share (the person keeps it).
//!  - Previewed bundles are kept in memory for 10 minutes under a random handle (at most 8), so the applied
//!    content is exactly the previewed content (CWE-367 TOCTOU) and a share's use is not counted twice.
//!  - Relays: NEXUS_SHARE_RELAYS and, when Connections are on, saved P2P-AI gateways (crate::settings_share
//!    checks https and refuses redirects).
//!
//! Dependencies: crate::settings_bundle, crate::settings_pack, crate::settings_share, crate::develop,
//! crate::coord, crate::vault, crate::secrets, crate::approvals.

use super::*;
use crate::coord::CoordStore;
use crate::describe::ApprovalRequest;
use crate::develop::DevelopStore;
use crate::settings_bundle::{self as sb, ExportOptions, Profile, Sources};
use crate::settings_pack::{self as sp, Kdf, ShareToken};
use crate::settings_plan::{self, Texts};
use crate::settings_share::{self as ss, FolderStore};
use std::collections::{BTreeMap, HashMap};
use std::sync::{LazyLock, Mutex};

/// Previewed imports: handle -> (checked bundle, time ms).
/// The running "Offer my shares on this network" responder (crate::settings_lan), if the person switched it on.
/// Not saved: it is off again after every app start (NIST CM-7).
static LAN: LazyLock<tokio::sync::Mutex<Option<crate::settings_lan::LanServer>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(None));

static PENDING: LazyLock<Mutex<HashMap<String, (Value, f64)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
const PENDING_MS: f64 = 10.0 * 60.0 * 1000.0;
const PENDING_MAX: usize = 8;

fn bad(msg: impl Into<String>) -> Value {
    json!({ "ok": false, "error": msg.into(), "code": "E_BAD_REQUEST" })
}

fn s_of(p: &Value, k: &str) -> Option<String> {
    field(p, k).and_then(Value::as_str).map(str::to_string)
}

impl Bridge {
    fn data_root(&self) -> PathBuf {
        self.deps
            .develop_dir
            .parent()
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| self.deps.develop_dir.clone())
    }

    fn share_folder(&self) -> FolderStore {
        FolderStore::new(ss::default_folder(&self.data_root()))
    }

    /// Relays: NEXUS_SHARE_RELAYS, plus saved P2P-AI gateways when Connections are on.
    ///
    /// Keys: NEXUS_SHARE_RELAY_KEY for the environment relays; a saved gateway uses its own key from the OS key
    /// store (the same key the connection already sends to that address, so nothing new leaves this computer).
    async fn share_relays(&self) -> Vec<ss::Relay> {
        let env_key = std::env::var("NEXUS_SHARE_RELAY_KEY").ok();
        let mut out: Vec<ss::Relay> = std::env::var("NEXUS_SHARE_RELAYS")
            .unwrap_or_default()
            .split(',')
            .filter_map(|r| ss::Relay::new(r, env_key.clone()).ok())
            .collect();
        if let Ok(st) = self.connections_state().await {
            if st.enabled {
                for c in st.items.iter().filter(|c| c.kind.as_str() == "p2p-ai") {
                    let key = match &c.secret {
                        Some(name) => {
                            let secrets = Arc::clone(&self.deps.secrets);
                            let n = name.clone();
                            // SECURITY: a missing or unreadable key means no key, never a crash (fail closed:
                            // a keys-mode relay then answers 401 and the share is not stored there).
                            blocking(move || secrets.get(&n)).await.ok().flatten()
                        }
                        None => None,
                    };
                    if let Ok(r) = ss::Relay::new(&c.base_url, key) {
                        out.push(r);
                    }
                }
            }
        }
        out.dedup_by(|a, b| a.base == b.base);
        out
    }

    /// Reads every store for an export (blocking work off the async thread).
    async fn settings_sources(&self, with_secrets: bool) -> Result<Sources, BridgeError> {
        let cfg: Value =
            serde_json::from_str(&self.deps.config.export_json()).unwrap_or(Value::Null);
        let dev = self.deps.develop_dir.clone();
        let vault = Arc::clone(&self.deps.vault);
        let secrets = Arc::clone(&self.deps.secrets);
        blocking(move || {
            let mut s = Sources {
                desktop_config: Some(cfg),
                board: DevelopStore::new(dev.clone()).load().ok(),
                coord: CoordStore::new(dev.clone()).load().ok(),
                ..Sources::default()
            };
            if let Some(b) = &s.board {
                s.documenter = sb::load_documenter(&dev, b);
            }
            s.connections = vault
                .read_shell("connections")
                .ok()
                .filter(|v| !v.is_null());
            s.local_connectors = vault
                .read_shell("local-connectors")
                .ok()
                .filter(|v| !v.is_null());
            if with_secrets {
                for m in secrets.list()? {
                    if let Some(v) = secrets.get(&m.name)? {
                        s.secrets.insert(m.name.clone(), v);
                    }
                }
            } else {
                // Names only, so an import plan can say which keys it would replace.
                for m in secrets.list().unwrap_or_default() {
                    s.secrets.insert(m.name.clone(), String::new());
                }
            }
            Ok(s)
        })
        .await
    }

    fn export_opts(&self, p: &Value) -> Result<ExportOptions, String> {
        let now = (self.deps.now)();
        let mut o = ExportOptions::redacted_default(
            &crate::js::iso_string(now),
            &format!("NEXUS Desktop {}", env!("CARGO_PKG_VERSION")),
        );
        if let Some(pr) = s_of(p, "profile") {
            o.profile = Profile::parse(&pr).ok_or("Choose full or redacted.")?;
        }
        if let Some(list) = field(p, "sections").and_then(Value::as_array) {
            o.sections = list
                .iter()
                .filter_map(Value::as_str)
                .filter(|s| sb::SECTIONS.contains(s))
                .map(String::from)
                .collect();
        }
        o.project = s_of(p, "project").filter(|s| !s.is_empty());
        o.passphrase = s_of(p, "passphrase").filter(|s| !s.is_empty());
        Ok(o)
    }

    /// Asks before secrets leave the key store (even encrypted).
    async fn confirm_secret_export(
        &self,
        names: &[String],
        how: &str,
    ) -> Result<bool, BridgeError> {
        let req = ApprovalRequest {
            action: "settings.exportSecrets".into(),
            target: format!("{} key(s)", names.len()),
            title: format!("Put {} saved key(s) into the {how}?", names.len()),
            detail: vec![
                format!("Keys: {}", names.join(", ")),
                "They are encrypted with your passphrase (AES-256-GCM, PBKDF2 600,000 rounds).".into(),
                "Anyone with the file or code AND the passphrase can use these keys. Share the passphrase another way.".into(),
            ],
            body: json!({ "names": names, "how": how }),
            allow_label: Some("Include keys".into()),
        };
        Ok(self.deps.approvals.request(&req).await?.decision == Decision::Allowed)
    }

    async fn build_bundle(
        &self,
        p: &Value,
        how: &str,
    ) -> Result<Result<Value, Value>, BridgeError> {
        let o = match self.export_opts(p) {
            Ok(o) => o,
            Err(e) => return Ok(Err(bad(e))),
        };
        let with_secrets = o.sections.contains("secrets");
        let src = self.settings_sources(with_secrets).await?;
        if with_secrets {
            if o.passphrase.as_deref().map_or(0, |x| x.chars().count()) < 12 {
                return Ok(Err(bad(
                    "Keys are only exported with a passphrase of at least 12 characters.",
                )));
            }
            let names: Vec<String> = src.secrets.keys().cloned().collect();
            if !self.confirm_secret_export(&names, how).await? {
                return Ok(Err(
                    json!({ "ok": false, "declined": true, "error": "Nothing was exported." }),
                ));
            }
        }
        Ok(sb::build(&src, &o).map_err(bad))
    }

    /// `settings.bundleExport`.
    pub(super) async fn settings_bundle_export(&self, p: &Value) -> Result<Value, BridgeError> {
        let b = match self.build_bundle(p, "settings file").await? {
            Ok(b) => b,
            Err(v) => return Ok(v),
        };
        let compact = match sb::to_compact(&b) {
            Ok(c) => c,
            Err(e) => return Ok(bad(e)),
        };
        let packed =
            blocking(move || sp::pack(&compact).map_err(|e| BridgeError::bad_request(e))).await?;
        let code = sp::to_code(&packed);
        Ok(json!({
            "ok": true,
            "text": sb::to_file_text(&b),
            "qr": sp::qr_rows(&code),
            "code": code,
            "codeChars": code.len(),
            "packedBytes": packed.len(),
            "redactions": b["redactions"],
            "notes": b["notes"],
        }))
    }

    /// `settings.bundleShare`.
    pub(super) async fn settings_bundle_share(&self, p: &Value) -> Result<Value, BridgeError> {
        let bits = field(p, "bits").and_then(Value::as_u64).unwrap_or(64) as u32;
        let expires = field(p, "expiresSecs")
            .and_then(Value::as_u64)
            .unwrap_or(ss::DEFAULT_EXPIRY_SECS);
        let expires = match ss::check_expiry(expires) {
            Ok(e) => e,
            Err(e) => return Ok(bad(e)),
        };
        let max_uses = field(p, "maxUses")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            .min(1000) as u32;
        let b = match self.build_bundle(p, "share").await? {
            Ok(b) => b,
            Err(v) => return Ok(v),
        };
        let pass = s_of(p, "passphrase").filter(|s| !s.is_empty());
        // SECURITY: secrets in a share always need the passphrase too (a 64-bit code alone must not open keys).
        let use_pass = pass.is_some() || !b["secrets"].is_null();
        if use_pass && pass.as_deref().map_or(0, |x| x.chars().count()) < 12 {
            return Ok(bad("Use a passphrase of at least 12 characters."));
        }
        let token = match ShareToken::random(bits) {
            Ok(t) => t,
            Err(e) => return Ok(bad(e)),
        };
        let compact = match sb::to_compact(&b) {
            Ok(c) => c,
            Err(e) => return Ok(bad(e)),
        };
        let tk = token.clone();
        let env = blocking(move || {
            let packed = sp::pack(&compact).map_err(BridgeError::bad_request)?;
            let kdf = if use_pass {
                Kdf::TokenAndPassphrase
            } else {
                Kdf::Token
            };
            sp::seal_envelope(&packed, kdf, Some(tk.bytes()), pass.as_deref())
                .map_err(BridgeError::bad_request)
        })
        .await?;
        let (revoke, revoke_hash) = ss::new_revoke_token().map_err(BridgeError::bad_request)?;
        let now = ((self.deps.now)() / 1000.0) as u64;
        let expires_at = now + expires;
        let id = token.lookup_id();
        let mut stores = Vec::new();
        let folder = self.share_folder();
        let (e2, h2, id2) = (env.clone(), revoke_hash.clone(), id.clone());
        let put = blocking(move || {
            folder
                .put(&id2, &e2, expires_at, max_uses, &h2, now)
                .map_err(BridgeError::bad_request)
        })
        .await;
        if put.is_ok() {
            stores.push("this computer".to_string());
        }
        for r in self.share_relays().await {
            if ss::relay_put(&r, &id, &env, expires_at, max_uses, &revoke_hash)
                .await
                .is_ok()
            {
                stores.push(r.base);
            }
        }
        if stores.is_empty() {
            return Ok(bad("The share could not be stored anywhere."));
        }
        Ok(json!({
            "ok": true, "code": token.display(), "qr": sp::qr_rows(&token.display()), "bits": bits, "revokeToken": revoke,
            "expiresAt": expires_at, "maxUses": max_uses, "passphraseNeeded": use_pass, "stores": stores,
        }))
    }

    /// `settings.bundlePreview`.
    pub(super) async fn settings_bundle_preview(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(input) = s_of(p, "input")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            return Ok(bad(
                "Paste a share code, a settings code or a settings file.",
            ));
        };
        if input.len() > sp::MAX_CODE_CHARS {
            return Ok(bad("That is too long to be NEXUS settings."));
        }
        let pass = s_of(p, "passphrase").filter(|s| !s.is_empty());
        let read = if let Ok(token) = ShareToken::parse(&input) {
            let id = token.lookup_id();
            let folder = self.share_folder();
            let now = ((self.deps.now)() / 1000.0) as u64;
            let id2 = id.clone();
            let mut env =
                blocking(move || folder.get(&id2, now).map_err(BridgeError::bad_request)).await?;
            if env.is_none() {
                for r in self.share_relays().await {
                    if let Ok(Some(e)) = ss::relay_get(&r, &id).await {
                        env = Some(e);
                        break;
                    }
                }
            }
            // Then the local network, when Connections are on (the person's network switch; crate::settings_lan).
            if env.is_none() && self.connections_state().await.is_ok_and(|st| st.enabled) {
                env = crate::settings_lan::find(&id, None, std::time::Duration::from_millis(1500))
                    .await
                    .ok()
                    .flatten();
            }
            let Some(env) = env else {
                return Ok(bad(
                    "No settings found for that code. It may have expired, been used up or revoked, or be stored on a relay or computer this one cannot reach.",
                ));
            };
            if sp::envelope_kdf(&env).is_some_and(|k| k.needs_passphrase()) && pass.is_none() {
                return Ok(
                    json!({ "ok": false, "needsPassphrase": true, "error": "This share also needs its passphrase." }),
                );
            }
            sb::read_any(&env, pass.as_deref(), Some(&token))
        } else {
            let raw = if input.len() > 4 && input[..4].eq_ignore_ascii_case(sp::CODE_PREFIX) {
                sp::from_code(&input).unwrap_or_default()
            } else {
                Vec::new()
            };
            if sp::envelope_kdf(&raw).is_some_and(|k| k.needs_passphrase()) && pass.is_none() {
                return Ok(
                    json!({ "ok": false, "needsPassphrase": true, "error": "This code needs its passphrase." }),
                );
            }
            sb::read_any(input.as_bytes(), pass.as_deref(), None)
        };
        let bundle = match read.and_then(|v| sb::check(&v)) {
            Ok(b) => b,
            Err(e) => return Ok(bad(e)),
        };
        let current = self.settings_sources(false).await?;
        // The preview shows every text in full; the confirmation later shows the start of long ones.
        let plan = settings_plan::plan(&bundle, &current, Texts::Whole);
        let handle: String = crate::rng::random_bytes::<12>()
            .map_err(BridgeError::bad_request)?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let now = (self.deps.now)();
        {
            let mut m = PENDING.lock().unwrap_or_else(|e| e.into_inner());
            m.retain(|_, (_, t)| now - *t < PENDING_MS);
            if m.len() >= PENDING_MAX {
                if let Some(oldest) = m
                    .iter()
                    .min_by(|a, b| a.1 .1.total_cmp(&b.1 .1))
                    .map(|(k, _)| k.clone())
                {
                    m.remove(&oldest);
                }
            }
            m.insert(handle.clone(), (bundle.clone(), now));
        }
        Ok(
            json!({ "ok": true, "handle": handle, "plan": plan, "hasSecrets": !bundle["secrets"].is_null() }),
        )
    }

    /// Reads every store that the file has something for; an error names the first one that cannot be read.
    async fn import_stores_readable(&self, bundle: &Value) -> Result<(), BridgeError> {
        let has = |s: &str| bundle["sections"].get(s).is_some();
        let (board, conns, local) = (
            has("projects") || has("routing"),
            has("connections"),
            has("localConnectors"),
        );
        let dev = self.deps.develop_dir.clone();
        let vault = Arc::clone(&self.deps.vault);
        blocking(move || {
            let unread = |what: &str| BridgeError::bad_request(format!("{what} on this computer cannot be read, so nothing was imported."));
            if board {
                DevelopStore::new(dev.clone()).load().map_err(|_| unread("The Develop board"))?;
                CoordStore::new(dev).load().map_err(|_| unread("The coordinator's file"))?;
            }
            if conns {
                vault.read_shell("connections").map_err(|_| unread("The list of connections"))?;
            }
            if local {
                vault.read_shell("local-connectors").map_err(|_| unread("The list of local connectors"))?;
            }
            Ok(())
        })
        .await
    }

    /// `settings.bundleApply`.
    pub(super) async fn settings_bundle_apply(&self, p: &Value) -> Result<Value, BridgeError> {
        let Some(handle) = s_of(p, "handle") else {
            return Ok(bad("Preview the settings first."));
        };
        let bundle = {
            let m = PENDING.lock().unwrap_or_else(|e| e.into_inner());
            match m.get(&handle) {
                Some((b, t)) if (self.deps.now)() - *t < PENDING_MS => b.clone(),
                _ => return Ok(bad("That preview has expired; paste the code again.")),
            }
        };
        let secrets = if bundle["secrets"].is_null() {
            BTreeMap::new()
        } else {
            let Some(pass) = s_of(p, "passphrase").filter(|s| !s.is_empty()) else {
                return Ok(
                    json!({ "ok": false, "needsPassphrase": true, "error": "The keys in this file need the passphrase." }),
                );
            };
            match sb::open_secrets(&bundle, &pass) {
                Ok(s) => s,
                Err(e) => return Ok(bad(e)),
            }
        };
        // A store that cannot be read would look empty in the plan, and its part of the import would fail half way.
        if let Err(e) = self.import_stores_readable(&bundle).await {
            return Ok(bad(e.message));
        }
        let current = self.settings_sources(false).await?;
        // A file that a store's own check refuses is refused before the person is asked and before anything is
        // written, so an import is never left half done.
        if let Err(e) = settings_plan::dry_run(&bundle, &current) {
            return Ok(bad(e));
        }
        // Desktop settings that cannot be used are named in the plan and left out; the rest is imported.
        let config = bundle["sections"].get("desktopConfig").and_then(|_| {
            let mine = current.desktop_config.clone().unwrap_or(json!({}));
            crate::config::validate_config(&sb::next_config(&mine, &bundle).0).ok()
        });
        if let Some(problem) = match &config {
            Some(next) => self.new_engine_state_problem(next).await?,
            None => None,
        } {
            return Ok(bad(format!("Nothing was imported. {problem}")));
        }
        // What the person agrees to, in full; compared again after the last answer.
        let agreed = settings_plan::plan(&bundle, &current, Texts::Whole);
        let plan: Vec<String> = settings_plan::plan(&bundle, &current, Texts::Start)
            .iter()
            .map(|l| settings_plan::question_line(l))
            .collect();
        // SECURITY: every line is shown. A plan that does not fit one dialog is asked in parts, and all of them must
        // be allowed before the first change (CWE-451, CWE-862, NIST AC-3).
        let parts = match settings_plan::confirm_parts(&plan) {
            Ok(p) => p,
            Err(e) => return Ok(bad(e)),
        };
        let sha256 = crate::audit::sha256_hex_bytes(
            sb::to_compact(&bundle).unwrap_or_default().as_slice(),
        );
        let n = parts.len();
        for (i, lines) in parts.into_iter().enumerate() {
            let part = i + 1;
            let mut detail = Vec::with_capacity(lines.len() + 1);
            if n > 1 {
                detail.push(format!(
                    "Part {part} of {n}. Nothing is changed until you allow every part."
                ));
            }
            detail.extend(lines);
            let of = if n > 1 { format!(", part {part} of {n}") } else { String::new() };
            let req = ApprovalRequest {
                action: "settings.import".into(),
                target: format!("{} settings{of}", bundle["profile"].as_str().unwrap_or("")),
                title: if n > 1 {
                    format!("Import these settings? (part {part} of {n})")
                } else {
                    "Import these settings?".into()
                },
                detail,
                body: json!({ "sha256": sha256, "part": part, "parts": n }),
                allow_label: Some(if part == n { "Import".into() } else { "Next part".into() }),
            };
            if self.deps.approvals.request(&req).await?.decision != Decision::Allowed {
                return Ok(json!({ "ok": false, "declined": true, "error": "Nothing was changed." }));
            }
        }
        // The desktop settings have their own question for sensitive changes. It is asked now, before the first write.
        let config = match config {
            Some(next) => match self.ready_config(next, "config.importJson").await? {
                Ok(ready) => Some(ready),
                // Nothing to save, or refused: only a refusal ends the import.
                Err(r) if r["ok"] == true => None,
                Err(mut r) => {
                    r["error"] = json!(format!("Nothing was imported. {}", r["error"].as_str().unwrap_or("")));
                    return Ok(r);
                }
            },
            None => None,
        };
        // SECURITY: the questions can stay open for minutes, and threads may write notes or settings meanwhile. The
        // person agreed to one list of changes; if it is not the list any more, nothing is written (CWE-367).
        let now = self.settings_sources(false).await?;
        if settings_plan::plan(&bundle, &now, Texts::Whole) != agreed {
            return Ok(bad(
                "Something this file changes was changed on this computer while the question was open, so nothing was imported. Preview the file again.",
            ));
        }
        PENDING
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&handle);

        let mut done: Vec<String> = Vec::new();
        if let Some(ready) = config {
            let r = self.store_config(ready).await?;
            if r["ok"] != true {
                return Ok(bad(format!("Nothing was imported. {}", r["error"].as_str().unwrap_or(""))));
            }
            done.push("merged desktop settings".into());
        }
        if let Err(e) = self.write_import(&bundle, secrets, &mut done).await {
            // Every check passed a moment ago, so this is a disk or key store that failed. Say what is already saved
            // instead of leaving the person to guess.
            let saved = if done.is_empty() { "nothing".to_string() } else { done.join("; ") };
            return Ok(bad(format!("The import stopped half way: {} Already saved: {saved}.", e.message)));
        }
        Ok(json!({ "ok": true, "done": done }))
    }

    /// Writes the board, coordinator, documenter, connection and key parts of an allowed import.
    /// @param done gets one line per change as soon as it is saved, also when a later store fails.
    async fn write_import(
        &self,
        bundle: &Value,
        secrets: BTreeMap<String, String>,
        done: &mut Vec<String>,
    ) -> Result<(), BridgeError> {
        let dev = self.deps.develop_dir.clone();
        let b2 = bundle.clone();
        let lines = blocking(move || {
            let store = DevelopStore::new(dev.clone());
            let ((lines, ids), _) = store
                .update(|board, now| {
                    let l = sb::apply_board(board, &b2, now)?;
                    Ok((l, sb::project_ids(board)))
                })
                .map_err(BridgeError::bad_request)?;
            let mut lines = lines;
            if b2["sections"]["projects"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x.get("coordinator").is_some()))
            {
                let (l2, _) = CoordStore::new(dev.clone())
                    .update(|c, now| sb::apply_coord(c, &b2, &ids, now))
                    .map_err(BridgeError::bad_request)?;
                lines.extend(l2);
            }
            lines.extend(sb::apply_documenter(&dev, &b2, &ids).map_err(BridgeError::bad_request)?);
            Ok(lines)
        })
        .await?;
        done.extend(lines);
        let vault = Arc::clone(&self.deps.vault);
        let b3 = bundle.clone();
        let lines = blocking(move || {
            let mut out = Vec::new();
            if b3["sections"].get("connections").is_some() {
                let cur = vault.read_shell("connections")?;
                let (v, l) = sb::merge_connections(&cur, &b3);
                vault.write_shell("connections", &v)?;
                out.extend(l);
            }
            if b3["sections"].get("localConnectors").is_some() {
                let cur = vault.read_shell("local-connectors")?;
                let (v, l) = sb::merge_local_connectors(&cur, &b3);
                vault.write_shell("local-connectors", &v)?;
                out.extend(l);
            }
            Ok(out)
        })
        .await?;
        done.extend(lines);
        if !secrets.is_empty() {
            let store = Arc::clone(&self.deps.secrets);
            let n = secrets.len();
            blocking(move || {
                for (k, v) in &secrets {
                    store.set(Some(&json!(k)), Some(&json!(v)))?;
                }
                Ok(())
            })
            .await?;
            done.push(format!("saved {n} key(s)"));
        }
        let mem = sb::memory_files(bundle);
        if !mem.is_empty() {
            done.push(format!(
                "{} project memory file(s) not written by the app; use nexus-settings import --memory-dir",
                mem.len()
            ));
        }
        Ok(())
    }

    /// `settings.shareRevoke`.
    /// `settings.lanServe`: `{on: true|false}` starts or stops offering this computer's share folder on the local
    /// network; `{}` only reports the state. Person-only (the window); needs Connections on.
    ///
    /// Security: off by default and after every restart; only ciphertext, only to local addresses
    /// (crate::settings_lan); the Connections switch is the person's network consent (NIST AC-3, CM-7).
    pub(super) async fn settings_lan_serve(&self, p: &Value) -> Result<Value, BridgeError> {
        let mut lan = LAN.lock().await;
        match p.get("on").and_then(Value::as_bool) {
            Some(true) if lan.is_none() => {
                if !self.connections_state().await.is_ok_and(|st| st.enabled) {
                    return Ok(json!({ "ok": false, "error": "Connections are off. Switch them on first.", "code": "E_PRIVACY_LOCK" }));
                }
                match crate::settings_lan::serve(self.share_folder(), crate::settings_lan::LAN_PORT, true).await {
                    Ok(srv) => *lan = Some(srv),
                    Err(e) => return Ok(bad(e)),
                }
            }
            Some(false) => {
                if let Some(srv) = lan.take() {
                    srv.stop();
                }
            }
            _ => {}
        }
        Ok(json!({ "ok": true, "on": lan.is_some() }))
    }

    pub(super) async fn settings_share_revoke(&self, p: &Value) -> Result<Value, BridgeError> {
        let token = match s_of(p, "code").map(|c| ShareToken::parse(&c)) {
            Some(Ok(t)) => t,
            _ => return Ok(bad("Enter the share code.")),
        };
        let Some(rt) = s_of(p, "revokeToken").filter(|t| t.trim().len() == 32) else {
            return Ok(bad(
                "Enter the revoke token you got when you made the share.",
            ));
        };
        let id = token.lookup_id();
        let folder = self.share_folder();
        let (id2, rt2) = (id.clone(), rt.clone());
        let mut any = matches!(
            blocking(move || Ok(folder.revoke(&id2, &rt2))).await?,
            Ok(true)
        );
        for r in self.share_relays().await {
            any |= matches!(ss::relay_revoke(&r, &id, &rt).await, Ok(true));
        }
        Ok(if any {
            json!({ "ok": true })
        } else {
            bad("No share with that code and token.")
        })
    }
}


/// Stops the home-network share listener if it runs. Called when Connections are switched off.
/// Security: keeps the Connections privacy switch a hard off for every network listener (NIST AC-4).
pub(crate) async fn stop_lan() {
    if let Some(srv) = LAN.lock().await.take() {
        srv.stop();
    }
}
