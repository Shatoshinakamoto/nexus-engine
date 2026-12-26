//! File: claude-rust/src-tauri/src/dialog.rs
//!
//! Purpose: native message dialogs for claude-rust: the confirmation dialog behind every sensitive action
//! ([`NativeDialog`], the core's `DialogPort`), the notice after a settings export is saved, the error shown
//! when the app cannot start, and (2026-11-30) the Browse files / Browse folder pickers of the Model Workshop,
//! whose chosen paths are validated by claude_rust_core::model_intake before the page sees them. GTK 3 through gtk-rs (the toolkit Tauri itself uses) on Linux and the BSDs; rfd
//! (NSAlert on macOS, TaskDialog on Windows) elsewhere.
//! Inputs: questions built by claude_rust_core::approvals (they quote window-supplied values such as tool names,
//!         already shortened and stripped of control and bidi characters there); file names of saved exports.
//! Outputs: whether the person chose the allow button.
//! Security (plan section 4.3; CWE-1188, CWE-1021, CWE-451, CWE-636, CWE-134):
//!  - Cancel is the keyboard default everywhere: Return, Enter and Space decline unless the person moved to the
//!    allow button first, and Escape or closing the dialog decline.
//!     - GTK: Cancel is the dialog's default response and holds the focus when the dialog opens; the allow
//!       button comes after it (GNOME order). An earlier version used rfd on Linux too: rfd gives GTK dialogs no
//!       default and GTK then focuses the first button, the allow one, so Enter allowed the action. The
//!       end-to-end test found it (tests/e2e/tauri-smoke.mjs) and now presses the keys on every run.
//!     - NSAlert and TaskDialog make the FIRST button the Return/Enter default, so there Cancel comes first.
//!  - Only the allow button counts as consent. Escape, closing, Cancel, an unknown answer, a dialog that could
//!    not be shown, and an allow label that is empty or reads "Cancel" all count as declined (fail closed).
//!  - Texts are shown as plain text: GTK's primary text goes through a "%s" format and the secondary text through
//!    a property, so no text is ever a printf format (CWE-134) or markup (CWE-116). NUL characters are removed
//!    (GLib would panic on them, CWE-248). The allow label is shown as written: no mnemonic underscores.
//!  - The dialog is modal and stays over the app window: transient for it on GTK, a sheet on macOS, owned by
//!    it on Windows (CWE-1021). On GTK a question closes itself when the core stops waiting (2 minutes), so
//!    nobody answers a question that no longer counts.
//!
//! Dependencies: gtk 0.18.2 (Linux, BSD), rfd 0.18.0 (macOS, Windows), tauri 2.12.7 (main-thread dispatch,
//! the app window), tokio (oneshot channel).

use std::sync::Arc;

use claude_rust_core::approvals::{BoxFuture, DialogPort, DialogQuestion};
use tauri::{AppHandle, Runtime};

/// The label of the declining button on every platform.
pub const CANCEL_LABEL: &str = "Cancel";
/// The window title of every dialog (the caption on Windows).
const DIALOG_TITLE: &str = "NEXUS Desktop";

/// The icon and tone of a dialog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Warning,
    Error,
}

/// One dialog to show.
#[derive(Clone, Debug)]
pub struct Spec {
    /// The window title.
    pub title: String,
    pub level: Level,
    /// The question or statement, shown in bold.
    pub message: String,
    /// The text under it.
    pub detail: String,
    /// The allow button of a question; None for a notice with one OK button.
    pub allow: Option<String>,
}

/// Text for a title, message or button: NUL characters removed.
pub fn plain_text(s: &str) -> String {
    s.chars().filter(|&c| c != '\0').collect()
}

/// Whether `allow` can label the allow button: not blank and not readable as "Cancel" in any letter case.
pub fn usable_allow_label(allow: &str) -> bool {
    let t = allow.trim();
    // SECURITY: a label that reads "Cancel" could not be told apart from declining (CWE-451).
    !t.is_empty() && !t.eq_ignore_ascii_case(CANCEL_LABEL)
}

/// The dialog's (title, description). GTK and macOS show the message in bold above the detail; TaskDialog
/// shows its title only as the window caption, so there the message opens the description.
pub fn texts(spec: &Spec, windows: bool) -> (String, String) {
    if windows {
        (
            plain_text(&spec.title),
            plain_text(&format!("{}\n\n{}", spec.message, spec.detail)),
        )
    } else {
        (plain_text(&spec.message), plain_text(&spec.detail))
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "dragonfly",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd"
))]
mod platform {
    //! GTK 3 dialogs, built and shown on the GTK main thread.

    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    use gtk::prelude::*;
    use gtk::{ButtonsType, DialogFlags, MessageDialog, MessageType, ResponseType, WindowPosition};
    use tauri::{AppHandle, Manager, Runtime};

    use super::{texts, Level, Pick, Spec, CANCEL_LABEL};
    use crate::window::MAIN;

    thread_local! {
        /// The open dialogs by id. Only the GTK main thread touches it.
        static OPEN: RefCell<HashMap<u64, MessageDialog>> = RefCell::new(HashMap::new());
    }
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    /// Closes dialog `id` when the waiting side gives up (this guard is dropped) before an answer came; after an
    /// answer the dialog is already gone and this does nothing.
    struct CloseOnDrop<R: Runtime> {
        handle: AppHandle<R>,
        id: u64,
    }

    impl<R: Runtime> Drop for CloseOnDrop<R> {
        fn drop(&mut self) {
            let id = self.id;
            let _ = self.handle.run_on_main_thread(move || {
                if let Some(dialog) = OPEN.with(|open| open.borrow_mut().remove(&id)) {
                    dialog.close();
                }
            });
        }
    }

    /// Builds the dialog and returns it with the button that must hold the focus. GTK main thread only.
    fn build<R: Runtime>(handle: &AppHandle<R>, spec: &Spec) -> (MessageDialog, gtk::Button) {
        let parent = handle
            .get_webview_window(MAIN)
            .and_then(|w| w.gtk_window().ok());
        let kind = match spec.level {
            Level::Info => MessageType::Info,
            Level::Warning => MessageType::Warning,
            Level::Error => MessageType::Error,
        };
        let (message, detail) = texts(spec, false);
        // SECURITY: gtk-rs passes the message through a "%s" format, so it is never a format string (CWE-134).
        // Modal and transient for the app window, so the window cannot be used to click it away (CWE-1021).
        let dialog = MessageDialog::new(
            parent.as_ref(),
            DialogFlags::MODAL | DialogFlags::DESTROY_WITH_PARENT,
            kind,
            ButtonsType::None,
            &message,
        );
        dialog.set_title(&super::plain_text(&spec.title));
        dialog.set_position(WindowPosition::CenterOnParent);
        // SECURITY: plain text through properties, never markup or a format string (CWE-116, CWE-134).
        dialog.set_use_markup(false);
        dialog.set_secondary_use_markup(false);
        dialog.set_secondary_text(Some(&detail));

        let (focus, default_response) = match &spec.allow {
            Some(allow) => {
                let cancel = gtk::Button::with_label(CANCEL_LABEL);
                dialog.add_action_widget(&cancel, ResponseType::Cancel);
                // SECURITY: `with_label` shows the label as written; it does not turn "_" into a mnemonic, so a
                // label can neither hide characters nor add a keyboard accelerator (CWE-451).
                let allow_button = gtk::Button::with_label(&super::plain_text(allow));
                dialog.add_action_widget(&allow_button, ResponseType::Accept);
                (cancel, ResponseType::Cancel)
            }
            None => {
                let ok = gtk::Button::with_label("OK");
                dialog.add_action_widget(&ok, ResponseType::Ok);
                (ok, ResponseType::Ok)
            }
        };
        // SECURITY: Cancel (OK on a notice) is the default response and will hold the focus, so Return, Enter and
        // Space never allow by accident (CWE-1188 insecure default, plan section 4.3).
        focus.set_can_default(true);
        dialog.set_default_response(default_response);
        (dialog, focus)
    }

    /// Shows the dialog over the app window and waits for the answer.
    /// @returns Some(true) only for the allow button; Some(false) for any other answer; None when the dialog
    ///          could not be shown. Dropping the future closes the dialog.
    pub async fn ask<R: Runtime>(handle: &AppHandle<R>, spec: Spec) -> Option<bool> {
        let (tx, rx) = tokio::sync::oneshot::channel::<bool>();
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let h = handle.clone();
        handle
            .run_on_main_thread(move || {
                let (dialog, focus) = build(&h, &spec);
                let tx = Cell::new(Some(tx));
                dialog.connect_response(move |d, response| {
                    // Only the first answer counts; GTK reports a second one (DeleteEvent) while the window closes.
                    let Some(tx) = tx.take() else {
                        return;
                    };
                    // SECURITY: only the allow button's response is consent; Cancel, Escape, closing and anything
                    // else decline (CWE-636).
                    let _ = tx.send(response == ResponseType::Accept);
                    OPEN.with(|open| open.borrow_mut().remove(&id));
                    // DeleteEvent (Escape, closing) means GTK is already destroying the window.
                    if response != ResponseType::DeleteEvent {
                        d.close();
                    }
                });
                dialog.show_all();
                focus.grab_focus();
                dialog.present();
                OPEN.with(|open| open.borrow_mut().insert(id, dialog));
            })
            .ok()?;
        let _close = CloseOnDrop {
            handle: handle.clone(),
            id,
        };
        rx.await.ok()
    }

    /// The native GTK file chooser: several model files, one folder, or one program file.
    /// @returns the chosen paths, or None when the person cancelled or the dialog could not be shown.
    /// Security: the OS dialog chooses the paths; the core's model_intake, ide_program or handoff validates them
    /// before use (CWE-22, CWE-59).
    pub async fn pick<R: Runtime>(handle: &AppHandle<R>, what: Pick) -> Option<Vec<std::path::PathBuf>> {
        use gtk::{FileChooserAction, FileChooserDialog, FileFilter};
        let (tx, rx) = tokio::sync::oneshot::channel::<Option<Vec<std::path::PathBuf>>>();
        let h = handle.clone();
        // The model pickers add to a list; the others choose one thing.
        let adds = matches!(what, Pick::Models | Pick::Folder);
        handle
            .run_on_main_thread(move || {
                let parent = h.get_webview_window(MAIN).and_then(|w| w.gtk_window().ok());
                let action = if what.is_folder() { FileChooserAction::SelectFolder } else { FileChooserAction::Open };
                let dialog = FileChooserDialog::with_buttons(
                    Some(super::plain_text(&what.title()).as_str()),
                    parent.as_ref(),
                    action,
                    &[
                        (CANCEL_LABEL, ResponseType::Cancel),
                        (if adds { "Add" } else { "Choose" }, ResponseType::Accept),
                    ],
                );
                dialog.set_modal(true);
                dialog.set_select_multiple(what == Pick::Models);
                // Links are shown as they are; model_intake refuses them with a reason.
                dialog.set_local_only(true);
                // Open in the home folder, not GTK's empty "Recent" view (found by the native click-through
                // 2026-11-30: in "Recent" a typed path became a search and "Add" stayed disabled).
                if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
                    let _ = dialog.set_current_folder(std::path::Path::new(&home));
                }
                if what == Pick::Models {
                    let models = FileFilter::new();
                    models.set_name(Some("Model files"));
                    for pat in super::MODEL_PATTERNS {
                        models.add_pattern(pat);
                    }
                    dialog.add_filter(models);
                    // Ollama blobs have no extension; they are checked for the GGUF magic afterwards.
                    let all = FileFilter::new();
                    all.set_name(Some("All files (Ollama blobs)"));
                    all.add_pattern("*");
                    dialog.add_filter(all);
                }
                let tx = Cell::new(Some(tx));
                dialog.connect_response(move |d, response| {
                    let Some(tx) = tx.take() else { return };
                    let chosen = (response == ResponseType::Accept).then(|| d.filenames());
                    let _ = tx.send(chosen.filter(|v| !v.is_empty()));
                    if response != ResponseType::DeleteEvent {
                        d.close();
                    }
                });
                dialog.show_all();
                dialog.present();
            })
            .ok()?;
        rx.await.ok().flatten()
    }

    /// The native GTK "Save as" chooser for one file, opened in the home folder with `suggested` as the name.
    /// @returns the chosen path, or None when the person cancelled or the dialog could not be shown.
    /// Security: the person chooses the place (NTI-PC-7); GTK asks before replacing an existing file.
    pub async fn save_as<R: Runtime>(
        handle: &AppHandle<R>,
        suggested: String,
    ) -> Option<std::path::PathBuf> {
        use gtk::{FileChooserAction, FileChooserDialog};
        let (tx, rx) = tokio::sync::oneshot::channel::<Option<std::path::PathBuf>>();
        let h = handle.clone();
        handle
            .run_on_main_thread(move || {
                let parent = h.get_webview_window(MAIN).and_then(|w| w.gtk_window().ok());
                let dialog = FileChooserDialog::with_buttons(
                    Some("Save the pack"),
                    parent.as_ref(),
                    FileChooserAction::Save,
                    &[
                        (CANCEL_LABEL, ResponseType::Cancel),
                        ("Save", ResponseType::Accept),
                    ],
                );
                dialog.set_modal(true);
                dialog.set_local_only(true);
                // SECURITY: never replace a file silently (CWE-73).
                dialog.set_do_overwrite_confirmation(true);
                if let Some(home) = std::env::var_os("HOME").filter(|h| !h.is_empty()) {
                    let _ = dialog.set_current_folder(std::path::Path::new(&home));
                }
                dialog.set_current_name(&suggested);
                let tx = Cell::new(Some(tx));
                dialog.connect_response(move |d, response| {
                    let Some(tx) = tx.take() else { return };
                    let chosen = if response == ResponseType::Accept {
                        d.filename()
                    } else {
                        None
                    };
                    let _ = tx.send(chosen);
                    if response != ResponseType::DeleteEvent {
                        d.close();
                    }
                });
                dialog.show_all();
                dialog.present();
            })
            .ok()?;
        rx.await.ok().flatten()
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
mod platform {
    //! NSAlert (macOS) and TaskDialog (Windows) through rfd, created on the main thread.

    use rfd::{AsyncMessageDialog, MessageButtons, MessageDialogResult, MessageLevel};
    use tauri::{AppHandle, Manager, Runtime};

    use super::{plain_text, texts, Level, Pick, Spec, CANCEL_LABEL};
    use crate::window::MAIN;

    /// Closes this app's own TaskDialog with `title` when the question stops being asked (expiry or decline in
    /// the core drops the future), because a TaskDialog does not close by itself (friction F8).
    /// SECURITY: only a top-level dialog-class window of THIS process with exactly this title is closed, and
    /// WM_CLOSE is the Cancel path of the dialog, so closing can never count as consent (CWE-636).
    #[cfg(target_os = "windows")]
    struct CloseOnDrop(Vec<u16>);

    #[cfg(target_os = "windows")]
    impl Drop for CloseOnDrop {
        fn drop(&mut self) {
            use windows_sys::Win32::System::Threading::GetCurrentProcessId;
            use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowExW, GetWindowThreadProcessId, PostMessageW, WM_CLOSE};
            let class: Vec<u16> = "#32770\0".encode_utf16().collect();
            let mut after = std::ptr::null_mut();
            // SAFETY: plain Win32 calls; the buffers are NUL-terminated and outlive the calls.
            unsafe {
                loop {
                    let hwnd = FindWindowExW(std::ptr::null_mut(), after, class.as_ptr(), self.0.as_ptr());
                    if hwnd.is_null() {
                        break;
                    }
                    let mut pid = 0u32;
                    GetWindowThreadProcessId(hwnd, &mut pid);
                    if pid == GetCurrentProcessId() {
                        PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    }
                    after = hwnd;
                }
            }
        }
    }

    /// Shows the dialog over the app window and waits for the answer.
    /// @returns Some(true) only for the allow button; Some(false) for any other answer; None when the dialog
    ///          could not be shown.
    pub async fn ask<R: Runtime>(handle: &AppHandle<R>, spec: Spec) -> Option<bool> {
        let allow = spec.allow.as_deref().map(plain_text);
        let buttons = match &allow {
            // SECURITY: NSAlert and TaskDialog make the first button the Return/Enter default, and give Escape to
            // the button titled "Cancel" (NSAlert) or to IDCANCEL (TaskDialog), so Cancel comes first (CWE-1188).
            Some(a) => MessageButtons::OkCancelCustom(CANCEL_LABEL.to_string(), a.clone()),
            None => MessageButtons::Ok,
        };
        let level = match spec.level {
            Level::Info => MessageLevel::Info,
            Level::Warning => MessageLevel::Warning,
            Level::Error => MessageLevel::Error,
        };
        let (title, description) = texts(&spec, cfg!(target_os = "windows"));
        #[cfg(target_os = "windows")]
        let _closer = CloseOnDrop(title.encode_utf16().chain(std::iter::once(0)).collect());
        let (tx, rx) = tokio::sync::oneshot::channel();
        let h = handle.clone();
        handle
            .run_on_main_thread(move || {
                let mut dialog = AsyncMessageDialog::new()
                    .set_level(level)
                    .set_title(title)
                    .set_description(description)
                    .set_buttons(buttons);
                // A sheet on the app window on macOS, a dialog owned by it on Windows.
                if let Some(window) = h.get_webview_window(MAIN) {
                    dialog = dialog.set_parent(&window);
                }
                let _ = tx.send(dialog.show());
            })
            .ok()?;
        let answer = rx.await.ok()?.await;
        // SECURITY: rfd reports a custom button by its label; only the allow label is consent, and Cancel,
        // Escape and closing (reported as Cancel or the "Cancel" label) decline (CWE-636).
        Some(
            matches!((&answer, &allow), (MessageDialogResult::Custom(label), Some(a)) if label == a),
        )
    }

    /// The native file dialog (IFileOpenDialog on Windows, NSOpenPanel on macOS) through rfd.
    /// @returns the chosen paths, or None when the person cancelled or the dialog could not be shown.
    pub async fn pick<R: Runtime>(handle: &AppHandle<R>, what: Pick) -> Option<Vec<std::path::PathBuf>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let h = handle.clone();
        handle
            .run_on_main_thread(move || {
                let mut dialog = rfd::AsyncFileDialog::new();
                if let Some(window) = h.get_webview_window(MAIN) {
                    dialog = dialog.set_parent(&window);
                }
                let fut: std::pin::Pin<Box<dyn std::future::Future<Output = Option<Vec<std::path::PathBuf>>> + Send>> = if what.is_folder() {
                    let d = dialog.set_title(what.title());
                    Box::pin(async move { d.pick_folder().await.map(|f| vec![f.path().to_path_buf()]) })
                } else if what == Pick::Program {
                    let mut d = dialog.set_title(what.title());
                    if cfg!(windows) {
                        d = d.add_filter("Programs", &["exe"]);
                    }
                    Box::pin(async move { d.pick_file().await.map(|f| vec![f.path().to_path_buf()]) })
                } else {
                    let exts: Vec<&str> = super::MODEL_PATTERNS.iter().filter_map(|p| p.strip_prefix("*.")).collect();
                    let d = dialog
                        .set_title(what.title())
                        .add_filter("Model files", &exts)
                        .add_filter("All files (Ollama blobs)", &["*"]);
                    Box::pin(async move {
                        d.pick_files().await.map(|fs| fs.iter().map(|f| f.path().to_path_buf()).collect())
                    })
                };
                let _ = tx.send(fut);
            })
            .ok()?;
        rx.await.ok()?.await.filter(|v: &Vec<std::path::PathBuf>| !v.is_empty())
    }

    /// The native "Save as" dialog (IFileSaveDialog on Windows, NSSavePanel on macOS) through rfd, with
    /// `suggested` as the file name. Both ask before replacing an existing file.
    /// @returns the chosen path, or None when the person cancelled or the dialog could not be shown.
    pub async fn save_as<R: Runtime>(
        handle: &AppHandle<R>,
        suggested: String,
    ) -> Option<std::path::PathBuf> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let h = handle.clone();
        handle
            .run_on_main_thread(move || {
                let mut dialog = rfd::AsyncFileDialog::new()
                    .set_title("Save the pack")
                    .set_file_name(suggested);
                if let Some(window) = h.get_webview_window(MAIN) {
                    dialog = dialog.set_parent(&window);
                }
                let fut: std::pin::Pin<
                    Box<dyn std::future::Future<Output = Option<std::path::PathBuf>> + Send>,
                > = Box::pin(
                    async move { dialog.save_file().await.map(|f| f.path().to_path_buf()) },
                );
                let _ = tx.send(fut);
            })
            .ok()?;
        rx.await.ok()?.await
    }
}

/// What the native file dialog asks for.
#[derive(Clone, PartialEq, Eq)]
pub enum Pick {
    /// Several model files.
    Models,
    /// One folder of models.
    Folder,
    /// The program file of our own IDE ("Choose your IDE", plan FQK-3).
    Program,
    /// One folder for the core, with the caption it gives (the hand-off folder, plan FQK-6).
    FolderFor(String),
}

impl Pick {
    fn title(&self) -> String {
        match self {
            Pick::Models => "Choose model files".into(),
            Pick::Folder => "Choose a folder of models".into(),
            Pick::Program => "Choose the program file of NEXUS P2P IDE".into(),
            Pick::FolderFor(title) => title.clone(),
        }
    }

    fn is_folder(&self) -> bool {
        matches!(self, Pick::Folder | Pick::FolderFor(_))
    }
}

/// File patterns the Browse files dialog offers first (the allow-list in claude_rust_core::model_intake decides).
pub const MODEL_PATTERNS: [&str; 11] =
    ["*.gguf", "*.safetensors", "*.json", "*.nxm", "*.nexus", "*.dbrt", "*.onnx", "*.pt", "*.pth", "*.bin", "*.npz"];

/// The confirmation dialog for claude_rust_core::approvals (plan section 4.3).
pub struct NativeDialog<R: Runtime> {
    handle: AppHandle<R>,
}

impl<R: Runtime> NativeDialog<R> {
    pub fn new(handle: AppHandle<R>) -> Arc<Self> {
        Arc::new(NativeDialog { handle })
    }
}

impl<R: Runtime> DialogPort for NativeDialog<R> {
    /// Shows the question with Cancel as the default (see the module header) and resolves true only for the allow
    /// button. The core stops waiting after 2 minutes and drops this future, which closes the GTK dialog.
    fn confirm(&self, question: DialogQuestion) -> BoxFuture<bool> {
        let handle = self.handle.clone();
        Box::pin(async move {
            let allow = plain_text(&question.allow_label);
            if !usable_allow_label(&allow) {
                return false;
            }
            let spec = Spec {
                title: question.title,
                level: Level::Warning,
                message: question.message,
                detail: question.detail,
                allow: Some(allow),
            };
            // SECURITY: a dialog that could not be shown is a refusal (CWE-636).
            platform::ask(&handle, spec).await.unwrap_or(false)
        })
    }

    /// The GTK dialog closes when its future is dropped (CloseOnDrop), and so does the Windows one (WM_CLOSE to
    /// its own window); the NSAlert sheet on macOS does not.
    fn closes_when_dropped(&self) -> bool {
        cfg!(not(target_os = "macos"))
    }

    /// Browse files / Browse folder for the Model Workshop (see claude_rust_core::model_intake).
    fn pick_paths(&self, folder: bool) -> BoxFuture<Option<Vec<std::path::PathBuf>>> {
        let handle = self.handle.clone();
        let what = if folder { Pick::Folder } else { Pick::Models };
        Box::pin(async move { platform::pick(&handle, what).await })
    }

    /// The program file for "Choose your IDE" (see claude_rust_core::ide_program for the checks).
    fn pick_program(&self) -> BoxFuture<Option<std::path::PathBuf>> {
        let handle = self.handle.clone();
        Box::pin(async move { platform::pick(&handle, Pick::Program).await?.pop() })
    }

    /// One folder, with a caption from the core (see claude_rust_core::handoff for the checks).
    fn pick_folder(&self, title: &str) -> BoxFuture<Option<std::path::PathBuf>> {
        let handle = self.handle.clone();
        let what = Pick::FolderFor(title.to_string());
        Box::pin(async move { platform::pick(&handle, what).await?.pop() })
    }

    /// "Save as" for the Develop pack (NTI-PC-7).
    fn pick_save_path(&self, suggested: &str) -> BoxFuture<Option<std::path::PathBuf>> {
        let handle = self.handle.clone();
        let suggested = suggested.to_string();
        Box::pin(async move { platform::save_as(&handle, suggested).await })
    }
}

/// Shows an information or error message with one OK button, without waiting for it.
pub fn notice<R: Runtime>(handle: &AppHandle<R>, error: bool, message: &str, detail: &str) {
    let handle = handle.clone();
    let spec = Spec {
        title: DIALOG_TITLE.to_string(),
        level: if error { Level::Error } else { Level::Info },
        message: message.to_string(),
        detail: detail.to_string(),
        allow: None,
    };
    tauri::async_runtime::spawn(async move {
        let _ = platform::ask(&handle, spec).await;
    });
}

/// The start-up error: shows why the app cannot start, then exits with status 1 once the person closes it.
pub fn fatal<R: Runtime>(handle: &AppHandle<R>, detail: &str) {
    let handle = handle.clone();
    let spec = Spec {
        title: DIALOG_TITLE.to_string(),
        level: Level::Error,
        message: "NEXUS Desktop could not start".to_string(),
        detail: detail.to_string(),
        allow: None,
    };
    tauri::async_runtime::spawn(async move {
        let _ = platform::ask(&handle, spec).await;
        handle.exit(1);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec() -> Spec {
        Spec {
            title: "NEXUS Desktop".into(),
            level: Level::Warning,
            message: "Run the tool “fs.write”?".into(),
            detail: "Arguments: {\"path\":\"%s%n\"}\n\nIf there is no answer within 2 minutes, nothing is done."
                .into(),
            allow: Some("Allow once".into()),
        }
    }

    #[test]
    fn an_allow_label_must_not_read_as_cancel() {
        for good in ["Allow once", "Remove", "Run tool_x", "Cancel subscription"] {
            assert!(usable_allow_label(good), "{good:?}");
        }
        for bad in ["", "   ", "Cancel", "cancel", " CANCEL ", "\tCancel\n"] {
            assert!(!usable_allow_label(bad), "{bad:?}");
        }
    }

    #[test]
    fn texts_are_plain_and_complete() {
        assert_eq!(plain_text("Allow\0 once"), "Allow once");
        let (title, desc) = texts(&spec(), false);
        assert_eq!(title, "Run the tool “fs.write”?");
        // No escaping is needed or wanted: neither GTK nor rfd treats these texts as formats any more.
        assert!(desc.contains("\"%s%n\""), "{desc}");
        let (title, desc) = texts(&spec(), true);
        assert_eq!(title, "NEXUS Desktop");
        assert!(desc.starts_with("Run the tool “fs.write”?\n\nArguments:"));
        let mut s = spec();
        s.message = "a\0b".into();
        s.detail = "c\0d".into();
        assert_eq!(texts(&s, false), ("ab".to_string(), "cd".to_string()));
    }
}
