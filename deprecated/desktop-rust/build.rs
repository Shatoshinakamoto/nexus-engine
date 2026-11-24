// File: deprecated/desktop-rust/build.rs — Tauri build hook (generates the context when native-webview is enabled).
fn main() {
    #[cfg(feature = "native-webview")]
    tauri_build::build();
}
