# `scripts/desktop-sbom.mjs` - SBOM for a NEXUS Desktop installer

**Purpose.** Writes a CycloneDX 1.6 JSON software bill of materials for one installer of the redesigned NEXUS Desktop
(plan PR 5, section 10.3): every third-party package the installer ships, with exact version, package URL (purl),
licence and the hash its lock file pins. Both package scripts call it
([`claude-rust-package`](./claude-rust-package.md), [`claude-electron-package`](./claude-electron-package.md)); it
can also run alone. Supports NIST SP 800-218 PS.3.2, NIST SP 800-161 and SLSA provenance.

**Synopsis.** `node scripts/desktop-sbom.mjs --shell electron|tauri --out <file.cdx.json> [--services] [--gateway <file>]`

**Privileges.** An ordinary user. No network: `cargo metadata` runs with `--locked --offline`.

## Options

| Option | Type | Default | Allowed values | What it does |
|---|---|---|---|---|
| `--shell` | string | none (required) | `electron`, `tauri` | `electron`: the Electron runtime, the UI's production npm packages and the gateway's packages. `tauri`: the Rust crates of `claude-rust/` (normal dependencies of `claude-rust` and `claude-rust-core` on this platform), the UI and the gateway. |
| `--out` | path | none (required) | a file that does not exist | Created with the `wx` flag, so an existing file or link is never overwritten (CWE-59). |
| `--services` | flag | off | | Adds the crates of `nexus-proxy` and `nexus-runtime` from the root workspace, for installers that bundle them. |
| `--node` | version | none | `<major>.<minor>.<patch>` | `tauri`: the Node.js release inside the single-executable gateway, listed as a `runtime` component. |
| `--gateway` | path | `claude-electron/build/gateway/gateway-packages.json` | a `gateway-packages.json` from `build-gateway-bundle` | The bundled gateway's package list. |

Environment variables: none of its own (cargo and git read theirs). Exit codes: 0 written, 1 unexpected error, 2 bad
use or a missing input. Output on stdout: `<sha256>  <file> (<n> components)`.

## What is and is not listed

- Listed: npm entries of `claude-ui/package-lock.json` without `dev: true`, the 18 gateway packages, the Electron
  runtime (it ships its own Chromium and Node.js), and Cargo packages reachable through normal dependencies. Each
  component has the property `nexus:part` (`ui`, `gateway`, `runtime`, `app`, `services`).
- Not listed: npm devDependencies and Cargo dev- and build-dependencies, because they never reach a user's computer;
  the repository's own scans still cover them ([`docs/SECURITY-LOG.md`](../SECURITY-LOG.md)).
- The timestamp is the commit time; the serial number is a random UUID (CSPRNG).

## Examples

```
node scripts/desktop-sbom.mjs --shell tauri --out /tmp/tauri.cdx.json
node scripts/desktop-sbom.mjs --shell electron --services --out /tmp/electron.cdx.json
osv-scanner scan -L /tmp/tauri.cdx.json -L /tmp/electron.cdx.json      # known advisories for what ships
```

## Troubleshooting

| Message | Fix |
|---|---|
| `… exists already; choose a new file` | Pick a new `--out` path. |
| `cargo metadata … --offline` fails | Run `cargo fetch --locked` once in `claude-rust/` (and the root for `--services`). |
| `gateway-packages.json is missing` | Build the gateway bundle first (`npm run build` in `claude-electron/`). |
