# Deprecated desktop apps

These are the desktop apps NEXUS Engine had before **NEXUS Desktop** (also called claude-desktop). They moved here
on 2026-11-24 at the owner's request. They still build and their tests still run in CI, so nothing here breaks
without anyone noticing. But they get no new features and they are not shipped. They stay here until they are
removed.

**The default desktop app is NEXUS Desktop:**
- `claude-ui/` holds the React interface.
- `claude-rust/` holds the Tauri 2 app, the installers and the signing.
- The feature page is [`docs/features/claude-desktop.md`](../docs/features/claude-desktop.md).
- The command page is [`docs/commands/claude-rust.md`](../docs/commands/claude-rust.md).
- The CI workflow `.github/workflows/claude-desktop.yml` builds the installers. The `desktop` job in
  `.github/workflows/ci.yml` tests the app on every push and pull request.

## Old path to new path

Older documents, changelog entries and test records still use the old paths. They are records and are not
rewritten (the test archive is append-only). Use this table to find each folder now.

| Old path (before 2026-11-24) | Path now | What it is |
|---|---|---|
| `desktop/electron/` | `deprecated/desktop-electron/` | Electron "Command Center" shell (features F-29 to F-31) |
| `desktop/rust/` | `deprecated/desktop-rust/` | Headless-tested Tauri 2 port of that shell |
| `desktop/README.md` | `deprecated/desktop-shells-README.md` | Overview of the two shells above |
| `packages/nexus-desktop/` | `deprecated/nexus-desktop/` | NEXUS Studio web server (:11438) and its Tauri scaffold (feature F-27) |

Each folder sits two levels below the repository root, as it did before. Relative paths inside these folders, such
as `../../scripts/make-executable.cjs` and `../../tsconfig.json`, therefore still resolve to the same files.

## What still uses them

| Use | Where |
|---|---|
| npm workspace (built by `npm run build` and tested by `npm test`) | `deprecated/nexus-desktop`, listed in the root `package.json` and `pnpm-workspace.yaml` |
| Electron logic tests | `npm run desktop:deprecated:test`, `make desktop-deprecated-test`, CI jobs `js` and `windows-build`, `scripts/release-check.sh` gate A3b, `scripts/validate-all.py` |
| Cargo tests (each folder is its own Cargo workspace, outside the root workspace) | CI job `rust`: `cargo test --manifest-path deprecated/desktop-rust/Cargo.toml` and `deprecated/nexus-desktop/src-tauri/Cargo.toml` |
| Feature coverage (F-27, F-29 to F-31) | `scripts/coverage-audit.py` reads the tests here, and `docs/COVERAGE.md` lists them |
| Settings import | NEXUS Desktop's first-run wizard can import an old Studio settings file (`claude-ui/src/shared/studio-import.ts`, `claude-rust/core/src/studio_import.rs`). It reads the user's file, not this folder. |

The default commands now run NEXUS Desktop: `npm run desktop:test`, `make desktop-test` and `make desktop`.

## Security

Code here gets no new features, but it is still in the repository and still runs in CI.
- **Fixes:** a security problem found here is fixed or recorded in [`docs/SECURITY-LOG.md`](../docs/SECURITY-LOG.md),
  like any other code. This follows NIST SP 800-218 RV.1 and RV.2.
- **Dependencies:** they stay locked. `deprecated/nexus-desktop` uses the root `package-lock.json`, and each
  Cargo folder has its own `Cargo.lock`.
- **Not shipped:** nothing here goes into the NEXUS Desktop installers, the engine container image or a release.
  When the folders are removed, delete them in one pull request and take out each use in the table above.
