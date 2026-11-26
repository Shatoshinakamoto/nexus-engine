//! Fuzz target: the folder-side readers (`UNX-SR-18`):
//! `nexus_detect::folders::{read_config_json, read_tokenizer,
//! read_front_matter}` over `ConfinedFile` handles. The harness writes the
//! bytes to a temp file (the readers take an open handle, like a real
//! approved-root scan) and feeds all three entry points.

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::path::{Path, PathBuf};

/// Writes one seed as a file, opens it and feeds the reader. Generic over
/// the reader's success and error types so all three entry points share it.
fn feed<T, E>(
    dir: &Path,
    name: &str,
    data: &[u8],
    limits: &nexus_detect::acquire::Limits,
    f: fn(&mut nexus_detect::acquire::ConfinedFile, &nexus_detect::acquire::Limits) -> Result<T, E>,
) {
    let path = dir.join(name);
    if std::fs::write(&path, data).is_err() {
        return;
    }
    if let Ok(handle) = std::fs::File::open(&path) {
        let mut cf = nexus_detect::acquire::ConfinedFile {
            file: handle,
            relative: PathBuf::from(name),
            len: data.len() as u64,
        };
        let _ = f(&mut cf, limits);
    }
    let _ = std::fs::remove_file(&path);
}

fuzz_target!(|data: &[u8]| {
    // Keep temp writes small; the readers cap at `max_metadata_bytes` anyway.
    if data.len() > 16 * 1024 * 1024 {
        return;
    }
    let dir = std::env::temp_dir().join(format!("nexus_fuzz_{}", std::process::id()));
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let limits = nexus_detect::acquire::Limits::default();
    feed(&dir, "config.json", data, &limits, nexus_detect::folders::read_config_json);
    feed(&dir, "tokenizer.json", data, &limits, nexus_detect::folders::read_tokenizer);
    feed(&dir, "README.md", data, &limits, nexus_detect::folders::read_front_matter);
    let _ = std::fs::remove_dir_all(&dir);
});
