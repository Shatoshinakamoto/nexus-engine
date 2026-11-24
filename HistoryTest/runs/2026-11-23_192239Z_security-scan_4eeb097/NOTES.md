# Notes for 2026-11-23_192239Z_security-scan_4eeb097

## 2026-11-23 20:13 UTC

Correction: this run's scanner (artifacts/hidden-unicode-scan.py) walks folders only: os.walk() yields nothing for a file, so the six files named on its command line were silently not scanned: claude-rust/src-tauri/build.rs, claude-rust/src-tauri/tauri.conf.json, claude-rust/src-tauri/tauri.windows.conf.json, claude-rust/src-tauri/Cargo.toml, claude-rust/Cargo.toml and docs/commands/claude-rust.md. Its pass covers the five folders it walked (53 text files), not those six files. 2026-11-23_200818Z_security-scan_0a5d877 scans them, as they are at 0a5d877, with a scanner that takes files and folders, and passes. This run's scanner copy also holds the characters it looks for raw in its pattern, so later scans name it as a known, reviewed file.
