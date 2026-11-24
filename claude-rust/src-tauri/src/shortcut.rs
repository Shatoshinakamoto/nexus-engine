//! File: claude-rust/src-tauri/src/shortcut.rs
//!
//! Purpose: Quick Ask (plan idea 12): one system-wide shortcut, set in Settings › Shortcuts, that brings the
//! window forward on the Chat view. Counterpart of `registerShortcut` in claude-electron `src/main/main.ts`.
//! Inputs: the `shortcuts.quickAsk` setting, already checked by the settings validator against the pattern
//!         `(modifier+){1,3}` then one letter, digit, Space or F1–F12 (claude_rust_core::config).
//! Outputs: a registered global shortcut; `{type:"navigate", view:"chat"}` to the window when it is pressed.
//! Security:
//!  - The accelerator is translated here from the validated grammar to fixed key codes, never handed to a
//!    parser, and anything outside the grammar is refused (CWE-20).
//!  - The shortcut plugin is used from Rust only: no capability grants its JavaScript commands, so the window
//!    cannot register shortcuts (plan section 9.4, NIST AC-6).
//!  - The plugin is loaded only once a shortcut is set (off by default), so by default the app opens no X11
//!    connection and runs no key-listening thread for it (NIST CM-7 least functionality).
//!  - The shortcut only shows the window; it never sends a message or approves anything.
//!
//! Dependencies: tauri-plugin-global-shortcut 2.4.1 (global-hotkey: X11 on Linux, Carbon on macOS,
//! RegisterHotKey on Windows).

use std::sync::{mpsc, Mutex};

use claude_rust_core::app::log_line;
use serde_json::json;
use tauri::{AppHandle, Emitter, EventTarget, Manager, Runtime};
use tauri_plugin_global_shortcut::{Code, GlobalShortcutExt, Modifiers, Shortcut, ShortcutState};

use crate::window;

/// The latest wanted accelerator. Changes are applied on a helper thread; each run applies the newest value, so
/// two quick saves can never leave the older shortcut registered.
static WANTED: Mutex<Option<String>> = Mutex::new(None);
/// Serialises the helper threads.
static APPLYING: Mutex<()> = Mutex::new(());

/// The key code of the main key of an accelerator: one letter, one digit, Space or F1–F12.
fn key_code(key: &str) -> Option<Code> {
    const LETTERS: [Code; 26] = [
        Code::KeyA,
        Code::KeyB,
        Code::KeyC,
        Code::KeyD,
        Code::KeyE,
        Code::KeyF,
        Code::KeyG,
        Code::KeyH,
        Code::KeyI,
        Code::KeyJ,
        Code::KeyK,
        Code::KeyL,
        Code::KeyM,
        Code::KeyN,
        Code::KeyO,
        Code::KeyP,
        Code::KeyQ,
        Code::KeyR,
        Code::KeyS,
        Code::KeyT,
        Code::KeyU,
        Code::KeyV,
        Code::KeyW,
        Code::KeyX,
        Code::KeyY,
        Code::KeyZ,
    ];
    const DIGITS: [Code; 10] = [
        Code::Digit0,
        Code::Digit1,
        Code::Digit2,
        Code::Digit3,
        Code::Digit4,
        Code::Digit5,
        Code::Digit6,
        Code::Digit7,
        Code::Digit8,
        Code::Digit9,
    ];
    const F_KEYS: [Code; 12] = [
        Code::F1,
        Code::F2,
        Code::F3,
        Code::F4,
        Code::F5,
        Code::F6,
        Code::F7,
        Code::F8,
        Code::F9,
        Code::F10,
        Code::F11,
        Code::F12,
    ];
    let mut chars = key.chars();
    if let (Some(c), None) = (chars.next(), chars.next()) {
        return match c {
            'a'..='z' => Some(LETTERS[(c as u8 - b'a') as usize]),
            'A'..='Z' => Some(LETTERS[(c as u8 - b'A') as usize]),
            '0'..='9' => Some(DIGITS[(c as u8 - b'0') as usize]),
            _ => None,
        };
    }
    if key == "Space" {
        return Some(Code::Space);
    }
    let n: usize = key.strip_prefix('F')?.parse().ok()?;
    // "F01" is not in the grammar; only the exact spellings F1–F12.
    if key != format!("F{n}") {
        return None;
    }
    (1..=12).contains(&n).then(|| F_KEYS[n - 1])
}

/// Translates a validated accelerator such as `CommandOrControl+Shift+Space` into a shortcut.
/// CommandOrControl and CmdOrCtrl mean Command on macOS and Control elsewhere, as in Electron; Super and Meta
/// mean the Windows/Command key.
/// @param macos whether Command is the platform's main modifier.
/// @returns None for anything outside the settings grammar.
pub fn to_shortcut(accel: &str, macos: bool) -> Option<Shortcut> {
    let parts: Vec<&str> = accel.split('+').collect();
    let (key, mods) = parts.split_last()?;
    if mods.is_empty() || mods.len() > 3 {
        return None;
    }
    let mut modifiers = Modifiers::empty();
    for m in mods {
        modifiers |= match *m {
            "CommandOrControl" | "CmdOrCtrl" if macos => Modifiers::SUPER,
            "CommandOrControl" | "CmdOrCtrl" => Modifiers::CONTROL,
            "Control" | "Ctrl" => Modifiers::CONTROL,
            "Alt" | "Option" => Modifiers::ALT,
            "Shift" => Modifiers::SHIFT,
            "Super" | "Meta" => Modifiers::SUPER,
            _ => return None,
        };
    }
    Some(Shortcut::new(Some(modifiers), key_code(key)?))
}

/// Applies a new Quick Ask setting (None turns it off). Returns at once; the work runs on a helper thread,
/// because registering waits for the main thread and this is also called from a settings save.
pub fn apply<R: Runtime>(handle: &AppHandle<R>, accel: Option<String>) {
    *WANTED.lock().unwrap_or_else(|e| e.into_inner()) = accel;
    let handle = handle.clone();
    let spawned = std::thread::Builder::new()
        .name("nexus-shortcut".into())
        .spawn(move || {
            let _turn = APPLYING.lock().unwrap_or_else(|e| e.into_inner());
            let wanted = WANTED.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Err(message) = register(&handle, wanted.as_deref()) {
                log_line("shortcut", &message);
            }
        });
    if spawned.is_err() {
        log_line("shortcut", "Could not start the shortcut helper thread.");
    }
}

/// Loads the shortcut plugin on first use, from the main thread (macOS needs its hotkey manager there).
fn ensure_plugin<R: Runtime>(handle: &AppHandle<R>) -> Result<(), String> {
    if handle
        .try_state::<tauri_plugin_global_shortcut::GlobalShortcut<R>>()
        .is_some()
    {
        return Ok(());
    }
    let (tx, rx) = mpsc::channel();
    let h = handle.clone();
    handle
        .run_on_main_thread(move || {
            let plugin = tauri_plugin_global_shortcut::Builder::new().build();
            let _ = tx.send(h.plugin(plugin).map_err(|e| e.to_string()));
        })
        .map_err(|e| e.to_string())?;
    rx.recv()
        .map_err(|_| "The shortcut service did not start.".to_string())?
}

/// Unregisters the current shortcut and registers `accel`, if any.
fn register<R: Runtime>(handle: &AppHandle<R>, accel: Option<&str>) -> Result<(), String> {
    let loaded = handle
        .try_state::<tauri_plugin_global_shortcut::GlobalShortcut<R>>()
        .is_some();
    let Some(accel) = accel else {
        if loaded {
            handle
                .global_shortcut()
                .unregister_all()
                .map_err(|e| e.to_string())?;
        }
        return Ok(());
    };
    let Some(shortcut) = to_shortcut(accel, cfg!(target_os = "macos")) else {
        return Err(format!("The shortcut {accel} cannot be used."));
    };
    ensure_plugin(handle)?;
    let shortcuts = handle.global_shortcut();
    shortcuts.unregister_all().map_err(|e| e.to_string())?;
    shortcuts
        .on_shortcut(shortcut, |app, _shortcut, event| {
            if event.state == ShortcutState::Pressed {
                window::reveal(app);
                let _ = app.emit_to(
                    EventTarget::webview_window(window::MAIN),
                    crate::EVENT_NAME,
                    json!({ "type": "navigate", "view": "chat" }),
                );
            }
        })
        .map_err(|_| format!("The shortcut {accel} is used by another program."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accelerators_map_to_fixed_keys() {
        let s = to_shortcut("CommandOrControl+Shift+Space", false).unwrap();
        assert_eq!(
            s,
            Shortcut::new(Some(Modifiers::CONTROL | Modifiers::SHIFT), Code::Space)
        );
        let s = to_shortcut("CommandOrControl+Shift+Space", true).unwrap();
        assert_eq!(
            s,
            Shortcut::new(Some(Modifiers::SUPER | Modifiers::SHIFT), Code::Space)
        );
        assert_eq!(
            to_shortcut("Ctrl+Alt+k", false).unwrap(),
            Shortcut::new(Some(Modifiers::CONTROL | Modifiers::ALT), Code::KeyK)
        );
        assert_eq!(
            to_shortcut("Meta+Option+F12", false).unwrap(),
            Shortcut::new(Some(Modifiers::SUPER | Modifiers::ALT), Code::F12)
        );
        assert_eq!(
            to_shortcut("CmdOrCtrl+7", false).unwrap(),
            Shortcut::new(Some(Modifiers::CONTROL), Code::Digit7)
        );
        assert_eq!(
            to_shortcut("Super+Control+Shift+Z", false).unwrap(),
            Shortcut::new(
                Some(Modifiers::SUPER | Modifiers::CONTROL | Modifiers::SHIFT),
                Code::KeyZ
            )
        );
    }

    #[test]
    fn anything_outside_the_settings_grammar_is_refused() {
        for bad in [
            "",
            "Space",
            "K",
            "Shift+",
            "+K",
            "Hyper+K",
            "Ctrl+Shift+Alt+Super+K",
            "Ctrl+F13",
            "Ctrl+F0",
            "Ctrl+F01",
            "Ctrl+Enter",
            "Ctrl+KK",
            "Ctrl+é",
            "ctrl+K",
            "Ctrl+ Space",
        ] {
            assert!(to_shortcut(bad, false).is_none(), "{bad:?}");
        }
    }

    /// Whether the settings validator accepts `accel` as the Quick Ask shortcut.
    fn validator_accepts(accel: &str) -> bool {
        let mut config = claude_rust_core::config::default_config().to_value();
        config["shortcuts"]["quickAsk"] = serde_json::Value::String(accel.to_string());
        claude_rust_core::config::validate_config(&config).is_ok()
    }

    #[test]
    fn this_grammar_is_the_settings_validator_grammar() {
        // Every modifier and key the validator's pattern allows maps to a shortcut ...
        let mods = [
            "CommandOrControl",
            "CmdOrCtrl",
            "Control",
            "Ctrl",
            "Alt",
            "Option",
            "Shift",
            "Super",
            "Meta",
        ];
        let mut keys: Vec<String> = ('A'..='Z')
            .chain('a'..='z')
            .chain('0'..='9')
            .map(String::from)
            .collect();
        keys.push("Space".into());
        keys.extend((1..=12).map(|n| format!("F{n}")));
        for m in mods {
            for k in &keys {
                let accel = format!("{m}+{k}");
                assert!(validator_accepts(&accel), "validator: {accel}");
                assert!(to_shortcut(&accel, false).is_some(), "{accel}");
                assert!(to_shortcut(&accel, true).is_some(), "{accel}");
            }
        }
        // ... and what this module refuses, the validator refuses too.
        for bad in [
            "Ctrl+F13",
            "Ctrl+Enter",
            "ctrl+K",
            "Hyper+K",
            "K",
            "Ctrl+Shift+Alt+Super+K",
        ] {
            assert!(!validator_accepts(bad), "validator: {bad}");
            assert!(to_shortcut(bad, false).is_none(), "{bad}");
        }
    }
}
