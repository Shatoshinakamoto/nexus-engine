# Notes for 2026-12-12_153542Z_xiv-slices-pin_883b7d5

## 2026-12-12 15:36 UTC

Windows path (xiv_pin_os.rs) was type-checked separately in the cloud with cargo check --target x86_64-pc-windows-gnu on a scratch crate that includes the file via #[path] (memmap2 0.9.12, libc 0.2.191, windows-sys 0.61.2): no errors or warnings. Running on Windows is PC check FM-PC-XIV-PIN-1.
