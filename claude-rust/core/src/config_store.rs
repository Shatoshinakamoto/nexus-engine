//! File: claude-rust/core/src/config_store.rs
//!
//! Purpose: loads and saves `claude-desktop.json` (plan section 4.7): validated on every load and write with the
//! shared validator (crate::config), written atomically, with the last 10 saved versions kept in
//! `config-history/`. Port of claude-electron `src/main/config-store.ts` (same file format and messages).
//! Inputs: the file on disk (may be edited by hand, damaged, or written by a newer app version) and validated
//!         configs from the bridge, which asks for confirmation first when a change is sensitive.
//! Outputs: the current DesktopConfig and change notifications.
//! Security:
//!  - Allow-list validation on load and save (CWE-20, ASVS V5.1); unknown keys are dropped and secrets are not
//!    part of the schema (CWE-798).
//!  - A file written by a newer version opens read only and is never overwritten, so a downgrade cannot destroy
//!    settings (CWE-345; plan section 4.7). A damaged file is moved aside, not deleted.
//!  - 64 KiB cap before parsing (CWE-400); atomic write with mode 0600 (CWE-367, CWE-276).
//!  - Saves run one at a time (mutex), so two saves can never interleave their history copy and write.
//!
//! Dependencies: crate::config, crate::fsutil, crate::js (JSON.stringify formatting), crate::errors.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};

use serde_json::Value;

use crate::audit_log::NowFn;
use crate::config::{
    default_config, validate_config, DesktopConfig, CONFIG_VERSION, MAX_CONFIG_BYTES,
};
use crate::errors::{BridgeError, ErrorCode};
use crate::fsutil::{read_text_capped, write_file_atomic};
use crate::js::{iso_file_stamp, json_f64, number_to_string, to_js_json_pretty};
use crate::limits::CONFIG_HISTORY_KEEP;

/// Called after every successful save with the new and previous settings.
pub type ChangeFn = Box<dyn Fn(&DesktopConfig, &DesktopConfig) + Send + Sync>;

/// The settings store.
pub struct ConfigStore {
    path: PathBuf,
    history_dir: PathBuf,
    now: NowFn,
    current: RwLock<DesktopConfig>,
    /// Why the settings cannot be saved right now (newer file version), or None.
    pub read_only_reason: Option<String>,
    /// Written once to the log at start-up, and to the diagnostics: the file had to be replaced by defaults, or an
    /// entry of it has no effect.
    pub startup_warning: Option<String>,
    listeners: Mutex<Vec<ChangeFn>>,
    /// Serialises saves (history copy, write, swap).
    save_lock: Mutex<()>,
}

/// `JSON.stringify(c, null, 2) + "\n"`: the on-disk and export format.
pub fn serialise(c: &DesktopConfig) -> String {
    format!("{}\n", to_js_json_pretty(&c.to_value()))
}

impl ConfigStore {
    /// Opens the store, creating the file with defaults on first run.
    /// @throws std::io::Error only when the defaults cannot be written (the data folder is not writable).
    pub fn open(
        path: PathBuf,
        history_dir: PathBuf,
        now: NowFn,
    ) -> std::io::Result<Arc<ConfigStore>> {
        let mut store = ConfigStore {
            path,
            history_dir,
            now,
            current: RwLock::new(default_config()),
            read_only_reason: None,
            startup_warning: None,
            listeners: Mutex::new(Vec::new()),
            save_lock: Mutex::new(()),
        };
        store.load()?;
        Ok(Arc::new(store))
    }

    fn load(&mut self) -> std::io::Result<()> {
        let text = match read_text_capped(&self.path, MAX_CONFIG_BYTES) {
            Ok(t) => t,
            Err(_) => return self.move_aside("it is larger than 64 KiB or not a regular file"),
        };
        let Some(text) = text else {
            write_file_atomic(&self.path, serialise(&default_config()).as_bytes())?;
            return Ok(());
        };
        let parsed: Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => return self.move_aside("it is not valid JSON"),
        };
        if let Some(Value::Number(n)) = parsed.get("version") {
            let version = json_f64(n);
            if version > CONFIG_VERSION as f64 {
                // SECURITY: never overwrite settings written by a newer version (plan section 4.7, CWE-345).
                self.read_only_reason = Some(format!(
                    "Settings were saved by a newer NEXUS Desktop (format {}). They are left untouched and the app runs with defaults; update the app to use them.",
                    number_to_string(version)
                ));
                return Ok(());
            }
        }
        match validate_config(&parsed) {
            Ok(c) => {
                // A mistyped "Ask me first" entry holds nothing; the start-up log and the diagnostics name it.
                let unknown = crate::config::unknown_approval_tools(&parsed, &c);
                if !unknown.is_empty() {
                    let names: Vec<String> = unknown.iter().take(8).map(|t| crate::describe::quote(t, 80)).collect();
                    self.startup_warning = Some(format!(
                        "\"Ask me first\" (mcp.approvalTools) names {} tool(s) that are not in mcp.allowedTools, so nothing is held for: {}{}. Check the spelling, or switch it on in Tools › Gateway.",
                        unknown.len(),
                        names.join(", "),
                        if unknown.len() > names.len() { ", …" } else { "" }
                    ));
                }
                *self.current.write().unwrap_or_else(|e| e.into_inner()) = c;
                Ok(())
            }
            Err(why) => self.move_aside(&why),
        }
    }

    /// Keeps a damaged file under a new name and starts from defaults.
    fn move_aside(&mut self, why: &str) -> std::io::Result<()> {
        let aside = invalid_name(&self.path, (self.now)());
        // The file may have vanished; defaults are used either way.
        let _ = fs::rename(&self.path, &aside);
        self.startup_warning = Some(format!(
            "The settings file could not be used ({why}). It was kept as {} and defaults were loaded.",
            aside.display()
        ));
        write_file_atomic(&self.path, serialise(&default_config()).as_bytes())
    }

    /// A copy of the current settings.
    pub fn get(&self) -> DesktopConfig {
        self.current
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Registers a listener called after every successful save.
    pub fn on_change(&self, listener: ChangeFn) {
        self.listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(listener);
    }

    /// Validates and saves (blocking). The caller has already asked for confirmation when the change is sensitive.
    /// @throws BridgeError E_BAD_REQUEST (validation), E_NOT_ALLOWED (read-only file) or E_INTERNAL (disk).
    pub fn save(&self, next: &Value) -> Result<DesktopConfig, BridgeError> {
        let _guard = self.save_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(reason) = &self.read_only_reason {
            return Err(BridgeError::new(ErrorCode::NotAllowed, reason.clone()));
        }
        let config = validate_config(next).map_err(BridgeError::bad_request)?;
        self.keep_history();
        write_file_atomic(&self.path, serialise(&config).as_bytes())
            .map_err(|_| BridgeError::internal())?;
        let prev = std::mem::replace(
            &mut *self.current.write().unwrap_or_else(|e| e.into_inner()),
            config.clone(),
        );
        for listener in self
            .listeners
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
        {
            listener(&config, &prev);
        }
        Ok(config)
    }

    /// Copies the file being replaced into config-history/ and keeps the newest CONFIG_HISTORY_KEEP copies.
    /// History is a convenience; a failure here never blocks saving.
    fn keep_history(&self) {
        let stamp = iso_file_stamp((self.now)());
        let _ = copy_private(&self.path, &self.history_dir.join(format!("{stamp}.json")));
        let Ok(dir) = fs::read_dir(&self.history_dir) else {
            return;
        };
        let mut files: Vec<String> = dir
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|f| is_history_name(f))
            .collect();
        files.sort();
        let excess = files.len().saturating_sub(CONFIG_HISTORY_KEEP);
        for old in &files[..excess] {
            let _ = fs::remove_file(self.history_dir.join(old));
        }
    }

    /// Text for the export button. Secrets are never part of the config, so nothing has to be removed.
    pub fn export_json(&self) -> String {
        serialise(&self.get())
    }
}

/// `claude-desktop.json` → `claude-desktop.invalid-<ms>.json`.
fn invalid_name(path: &Path, now: f64) -> PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let stem = name.strip_suffix(".json").unwrap_or(&name);
    path.with_file_name(format!("{stem}.invalid-{}.json", number_to_string(now)))
}

/// `^\d{4}-.*\.json$`: a history copy written by [`ConfigStore::keep_history`].
fn is_history_name(f: &str) -> bool {
    let b = f.as_bytes();
    b.len() >= 10 && b[..4].iter().all(u8::is_ascii_digit) && b[4] == b'-' && f.ends_with(".json")
}

/// Copies a file into a new owner-only file (`fs::copy` would keep the source's mode, which is already 0600, but
/// an explicit atomic write also refuses links at the target).
fn copy_private(from: &Path, to: &Path) -> std::io::Result<()> {
    let data = crate::fsutil::read_bytes_capped(from, MAX_CONFIG_BYTES)?
        .ok_or_else(|| std::io::Error::other("missing"))?;
    write_file_atomic(to, &data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::test_dir;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn clock() -> NowFn {
        let t = Arc::new(AtomicU64::new(1_795_435_483_000));
        Arc::new(move || t.fetch_add(1000, Ordering::SeqCst) as f64)
    }

    #[test]
    fn first_run_save_history_and_damage() {
        let dir = test_dir("config");
        let (path, hist) = (dir.join("claude-desktop.json"), dir.join("config-history"));
        crate::fsutil::ensure_private_dir(&hist).unwrap();
        let store = ConfigStore::open(path.clone(), hist.clone(), clock()).unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            serialise(&default_config())
        );
        let mut next = store.get().to_value();
        next["chat"]["temperature"] = json!(0.5);
        for _ in 0..12 {
            store.save(&next).unwrap();
        }
        assert_eq!(store.get().chat.temperature, 0.5);
        assert_eq!(fs::read_dir(&hist).unwrap().count(), CONFIG_HISTORY_KEEP);
        // Invalid input is refused with the validator's message.
        next["services"]["proxy"]["port"] = json!(80);
        assert_eq!(store.save(&next).unwrap_err().code, ErrorCode::BadRequest);
        // A damaged file is moved aside and defaults are used.
        fs::write(&path, "{ not json").unwrap();
        let store = ConfigStore::open(path.clone(), hist.clone(), clock()).unwrap();
        assert!(store
            .startup_warning
            .as_deref()
            .unwrap()
            .contains("it is not valid JSON"));
        assert!(fs::read_dir(&dir).unwrap().any(|e| e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".invalid-")));
        // "Ask me first" for a tool that is not allowed (a spelling mistake) is named; another case still counts.
        let mut ask = default_config().to_value();
        ask["mcp"] = json!({"servers": [{"name": "fs", "type": "sse", "url": "http://127.0.0.1:1/sse"}],
            "allowedTools": ["fs:rm", "fs:write"], "approvalTools": ["FS:rm", "fs:wrtie"]});
        fs::write(&path, ask.to_string()).unwrap();
        let store = ConfigStore::open(path.clone(), hist.clone(), clock()).unwrap();
        assert_eq!(store.get().mcp.approval_tools, vec!["fs:rm".to_string()]);
        let warning = store.startup_warning.clone().unwrap();
        assert!(warning.contains("1 tool(s)") && warning.contains("fs:wrtie") && !warning.contains("FS:rm"), "{warning}");
        store.save(&store.get().to_value()).unwrap();
        assert_eq!(ConfigStore::open(path.clone(), hist.clone(), clock()).unwrap().startup_warning, None);
        // A newer format opens read only and is left untouched.
        fs::write(&path, "{\"version\": 7}").unwrap();
        let store = ConfigStore::open(path.clone(), hist, clock()).unwrap();
        assert!(store
            .read_only_reason
            .as_deref()
            .unwrap()
            .contains("format 7"));
        assert_eq!(
            store.save(&default_config().to_value()).unwrap_err().code,
            ErrorCode::NotAllowed
        );
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"version\": 7}");
        fs::remove_dir_all(&dir).unwrap();
    }
}
