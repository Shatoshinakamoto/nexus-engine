# PC report: Windows check of the SignPath preparation (commit 1dcb0b2)

Owner's Windows 11 PC, throwaway worktree at %TEMP%\nexus-wt-1dcb0b2, removed afterwards; the owner's checkout was
not touched (still on main, same untracked file). Nothing committed, pushed, installed or started.
UTC 2026-11-24 19:28:24Z to 19:37:18Z.

| Step | Result |
|---|---|
| npm ci (root, claude-ui, claude-rust) | exit 0 each |
| `npm --prefix claude-rust test` | 27 tests, 26 pass, 1 fail: the options test expected POSIX paths, but `path.resolve("/u")` is `C:\u` on Windows (test-only; fixed after this run by expecting `resolve("/u")`) |
| `external-signing.mjs version` | 0.1.0 |
| `cargo build --release --locked -p nexus-proxy -p nexus-runtime` (NEXUS_PRODUCT_VERSION=0.1.0) | first try: rustc crashed (STATUS_ACCESS_VIOLATION) compiling the third-party crate syn, no source error; retried with -j 4: exit 0, no warnings (no rc.exe warning) |
| VersionInfo nexus-proxy.exe | ProductName NEXUS Desktop, ProductVersion 0.1.0, FileVersion 0.1.0, OriginalFilename nexus-proxy.exe, FileDescription NEXUS proxy service |
| VersionInfo nexus-runtime.exe | ProductName NEXUS Desktop, ProductVersion 0.1.0, FileVersion 0.1.0, OriginalFilename nexus-runtime.exe, FileDescription NEXUS runtime service |
| `cargo test -p nexus-proxy --test windows_version_resource` | 3 passed |
| `package.mjs --bundles msi --services target\release` (unsigned, CARGO_BUILD_JOBS=4) | exit 0; nexus-desktop_0.1.0_x64_en-US.msi, 51724288 bytes, sha256 85d984447bb18ebcc784594c234d14635dfc872b4a49c27aa2d534f3b5dc1fd0 |
| `external-signing.mjs inspect --msi …` | exit 0. Programs at `PFiles/NEXUS Desktop/nexus-desktop.exe`, `.../bin/nexus-proxy.exe`, `.../bin/nexus-runtime.exe` (each NEXUS Desktop 0.1.0), `.../gateway/nexus-gateway.exe` (Node.js 24.21.0); all NotSigned as expected. Summary: title "Installation Database", subject "NEXUS Desktop", author "NEXUS Engine", keywords "Installer". 37 tables exported; exporting twice compared equal. 8 files inside the MSI. |
| Cleanup | worktree and output folder removed |

Verdict: partial (one Windows-only test expectation failed; everything the change is about worked).
Follow-ups made from this run: the test fix; the MSI subject/author restriction in the artifact configuration.
