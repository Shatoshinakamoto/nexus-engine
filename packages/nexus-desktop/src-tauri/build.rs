fn main() {
    #[cfg(feature = "native-webview")]
    tauri_build::build();
}
