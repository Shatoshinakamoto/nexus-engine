# `claude-rust/scripts/package.mjs` - make the Tauri variant's installers

**Purpose.** Builds the installers of NEXUS Desktop, Tauri variant (plan PR 5, row P52 and section 10.1): it builds
the shared interface, bundles the MCP gateway, optionally adds the engine's service programs, and runs the pinned Tauri
CLI with a generated configuration that turns bundling on. It copies the installers, a CycloneDX SBOM,
`package-manifest.json` and `SHA256SUMS` to the output folder. Nothing is signed unless `--sign` is given (step N4),
and the app has no in-app updater unless `--update-pubkey` and `--update-endpoint` are given (plan section 10.4). Feature page:
[`docs/features/claude-desktop.md`](../features/claude-desktop.md).

**Synopsis.**

```
npm ci --ignore-scripts                                     # once, repository root (gateway bundle)
npm --prefix claude-ui ci --ignore-scripts                  # once
npm --prefix claude-rust ci --ignore-scripts                # once (Tauri CLI 2.12.4)
cargo build --release --locked -p nexus-proxy -p nexus-runtime --features nexus-runtime/docconv   # only for --services
node claude-rust/scripts/package.mjs --out <new folder> [--bundles <list>] [--services <folder>] [--cli <folder> [--fast-anything <folder>]] [--p2p <folder>] [--sign]
    [--update-pubkey <file> --update-endpoint <https url>...] [--allow-dirty]
```

`npm --prefix claude-rust run package -- --out …` runs the same thing.

**Privileges.** An ordinary user (CWE-250). It writes only the output folder and its own staging folder
`claude-rust/target/package/`. Linux needs the WebKitGTK build packages (see
[`docs/commands/claude-rust.md`](./claude-rust.md)) and `rpm` for rpm bundles.

## Options

| Option | Type | Default | Allowed values | What it does |
|---|---|---|---|---|
| `--out <folder>` | path | none (required) | a folder that does not exist yet, or an empty one | Where the results go. Nothing in it is overwritten or deleted (CWE-73). |
| `--bundles <list>` | comma-separated | Linux `deb,rpm`; Windows `nsis`; macOS `app` | Linux `deb`, `rpm`, `appimage`; Windows `nsis`, `msi`; macOS `app`, `dmg` | Installer types. Anything else stops the script before work starts. |
| `--services <folder>` | path | none | a folder holding `nexus-proxy`, `nexus-runtime`, `nexus-s2-converter`, on Linux and Windows `nexus-docconv` (built with `--features nexus-runtime/docconv`; office files and PDFs to Markdown), and, except on Windows, `nexus-browse` (`.exe` on Windows; `-p nexus-runtime` builds the converter, `-p nexus-proxy` builds `nexus-browse`) | Bundles the service programs as resources (`bin/`); the list is `claude-rust/scripts/service-programs.mjs`. `nexus-browse` is what Tools › Browser agent starts; it is left out on Windows, where it does not run. `nexus-s2-converter` is the S2 sandbox's PyTorch converter, which the runtime pins from its own folder (mock audit MA-10). Each must be a regular file, not a link, and answer `--version` with its own name (CWE-59, CWE-345). Without it the first-run wizard looks for the programs. |
| `--cli <folder>` | path | none | a folder holding `nexus` and `nexus-develop` (`.exe` on Windows), for example `claude-rust/target/release` after `cargo build --release -p claude-rust-core --bin nexus --bin nexus-develop` | CLI-9: bundles the terminal agent and the Develop board CLI to `bin/` (manifest key `cli`, with version and SHA-256). Each must be a regular file that answers `--version` with its own name (CWE-59, CWE-345). On Linux the deb and rpm also install them as `/usr/bin/nexus` and `/usr/bin/nexus-develop` (fixed names, `scripts/cli-programs.mjs`, CWE-73). Windows (since 2026-12-13, PC check NTI-PC-8): the per-user NSIS installer appends `<install folder>\bin` to the current user's PATH (HKCU, no admin; value read raw and written back with its own type, so nothing is truncated or expanded; `src-tauri/windows/installer-hooks.nsh`) and the uninstaller removes exactly that entry; the per-machine MSI appends it to the machine PATH through Windows Installer's Environment table, removed on uninstall (`src-tauri/windows/msi-path.wxs`). Both append last, so the entry never shadows programs found earlier (CWE-427). Open a new terminal after installing. macOS does not edit PATH: add `NEXUS Desktop.app/Contents/Resources/bin` yourself or run the program by its full path. |
| `--fast-anything <folder>` | path | none | needs `--cli`; a folder holding `fast-anything` (`.exe` on Windows) built from the pinned fork: `CARGO_TARGET_DIR=target/fast-anything cargo build --release --locked --manifest-path third_party/fast-anything/Cargo.toml`, then `target/fast-anything/release` | NTI-43: ships fast-anything (MIT OR Apache-2.0, EL4CTEO) next to `nexus` in `bin/`, so `nexus fast` and the Develop › Quality › Speed up card work after install. First runs `scripts/vendor/fast_anything_sync.py verify` with the first working Python 3 (Windows: `py -3`, then `python`, then `python3`, because `python3` is often the Microsoft Store alias that exits 9009; elsewhere `python3`, then `python`) (the vendored tree must match its SHA-256 manifest), then requires `--version` to answer exactly the version in `third_party/fast-anything/Cargo.toml` (SLSA source integrity, NIST SI-7, CWE-345). Both licence texts go to `bin/fast-anything.LICENSE-MIT` and `bin/fast-anything.LICENSE-APACHE`. Manifest key `fastAnything` (version, SHA-256, upstream commit); it is also listed under `cli`. Linux deb/rpm install it as `/usr/bin/fast-anything`; Windows gets it on PATH with `nexus` (the `--cli` row); macOS follows the `--cli` PATH rule (`nexus fast` finds it next to `nexus` either way). |
| `--p2p <folder>` | path | none | a folder holding `p2p-node` and `p2p-gateway` (`.exe` on Windows), built from P2P-AI: `go build -o <folder>/p2p-node ./cmd/p2pnode` in `P2P-AI-Nodes/Go`, `go build -o <folder>/p2p-gateway ./cmd/gateway` in `P2P-AI-Gateways/Go` | Bundles the P2P-AI sidecars (p2p porting plan, Phase B) to `bin/` and `deploy/volunteer/options.json` to `share/p2p/options.json`; manifest key `p2p`. Regular files only; the node must answer `--version` with `p2pnode-go`, the gateway must refuse to start without its settings (exit 2), and the options list must match `crates/nexus-p2p-core/UPSTREAM.json` (CWE-59, CWE-345, NIST SI-7). The installed app does not start them yet. |
| `--sign` | flag | off | Windows, macOS | Signs the app, the bundled gateway and service programs, and the installers, then checks every signature with the system's verifier (Windows `Get-AuthenticodeSignature`: Valid, timestamped, the expected certificate; macOS `codesign --verify --deep --strict` and Gatekeeper `spctl`). The manifest then says `"signed": true` and lists each signature. Settings come only from the environment ([below](#signing-settings)). Refused on Linux (Tauri does not sign deb or rpm), together with `--allow-dirty`, and when a setting is missing, partial or malformed. Without `--sign`, any signing variable that is set stops the script, so nothing is signed by accident. |
| `--update-pubkey <file>` | path | none | the `.pub` file `tauri signer generate` wrote: a regular file (not a link) of at most 4 KB holding a minisign Ed25519 public key | Gives the app an in-app updater: the key is embedded as `plugins.updater.pubkey`, the update packages are signed (`bundle.createUpdaterArtifacts`), and their `.sig` files are copied next to the installers. Needs `--update-endpoint` and `TAURI_SIGNING_PRIVATE_KEY` ([below](#update-signing-settings)). Refused with `--allow-dirty`. |
| `--update-endpoint <url>` | URL, repeatable | none | `https://` without user name or password, at most 2,048 characters; Tauri's `{{target}}`, `{{arch}}` and `{{current_version}}` may appear | The feed (`latest.json`) the app asks when the person presses Check now. Embedded with `requireSignedVersion: true`; the plugin's "dangerous" switches are never set, and the app refuses a config that sets them (CWE-319, CWE-757). Needs `--update-pubkey`. |
| `--allow-dirty` | flag | off | | **INSECURE — DEV ONLY.** Packages a tree with uncommitted changes; the manifest then says `"clean": false`. Never publish such an installer (SLSA provenance). |

## Environment variables

Refused (the script stops): `TAURI_CONFIG` (would merge extra JSON into the configuration and could turn the CSP,
the capability list or the asset protocol back on; NIST CM-5, CWE-15) and `ESBUILD_BINARY_PATH` (would replace the
locked esbuild compiler). Everything else is passed to the Tauri CLI as usual.

## Signing settings

Read from the environment only, never from arguments, so they do not land in shell history or build logs (NIST
SP 800-53 IA-5, CWE-214). The private keys never pass through the script: they stay on the hardware token, in the
Windows certificate store, in Azure or in the macOS keychain. Code in [`scripts/signing.mjs`](../../claude-rust/scripts/signing.mjs);
tests `npm --prefix claude-rust test`.

| Variable | System | Required | Allowed values | What it does |
|---|---|---|---|---|
| `NEXUS_SIGNTOOL` | Windows | yes | absolute path of a regular file (not a link) | `signtool.exe` from the Windows SDK, for example `C:\Program Files (x86)\Windows Kits\10\bin\<version>\x64\signtool.exe`. No search through PATH (CWE-426). |
| `NEXUS_SIGN_TIMESTAMP_URL` | Windows | yes (optional with `NEXUS_SIGN_SELF_SIGNED=1`) | `https://` URL without user name or password | The certificate authority's RFC 3161 timestamp service, so signatures stay valid after the certificate expires. |
| `NEXUS_SIGN_CERT_SHA1` | Windows | one of the two methods | 40 hexadecimal characters | Thumbprint of a certificate in the Windows store, for example on a USB token (signtool `/sha1`). It only names the certificate; the signatures use SHA-256. |
| `NEXUS_SIGN_SELF_SIGNED` | Windows | no | `1` or unset | Your own self-signed certificate, named by `NEXUS_SIGN_CERT_SHA1` (owner's choice of 2026-11-24). The check after the build then accepts the "root not trusted" status of that one self-issued certificate instead of `Valid`; `HashMismatch`, `NotSigned` or another signer still fail. The manifest says `"selfSigned": true`. Windows shows the installers as from an **unknown publisher**, and SmartScreen warns on other computers. **Security:** proves the files are unchanged since you signed them, not who you are to anyone else. |
| `NEXUS_SIGN_DLIB`, `NEXUS_SIGN_DMDF` | Windows | the other method, both together | absolute paths of regular files | Azure Trusted Signing: `Azure.CodeSigning.Dlib.dll` and its metadata JSON (endpoint, account name, certificate profile). Sign-in comes from the session's Azure identity (`az login` or a workload identity). |
| `APPLE_SIGNING_IDENTITY` | macOS | yes | `Developer ID Application: …` | The keychain identity. Ad hoc (`-`) and development identities are refused. |
| `APPLE_API_ISSUER`, `APPLE_API_KEY`, `APPLE_API_KEY_PATH` | macOS | these three, or the next three | `APPLE_API_KEY_PATH` an absolute regular file | App Store Connect API key for notarisation (read by the Tauri CLI). |
| `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID` | macOS | instead of the API key | an app-specific password | Notarisation with an Apple ID. |

### Signing with your own self-signed certificate (Windows)

1. Make the certificate once, in your own store only. The key is made on this computer and cannot be exported:
   ```powershell
   $c = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=NEXUS Desktop (self-signed)" `
     -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable `
     -NotAfter (Get-Date).AddYears(3) -CertStoreLocation Cert:\CurrentUser\My
   $c.Thumbprint
   ```
   PowerShell also puts a public copy (no key) in `Cert:\CurrentUser\CA`; that copy does not make it trusted. Do not
   add it to `Root` or `TrustedPublisher` unless you want this one computer to show it as trusted.
2. Sign while packaging (signtool comes with the Windows SDK):
   ```powershell
   $env:NEXUS_SIGNTOOL = "C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe"
   $env:NEXUS_SIGN_CERT_SHA1 = "<thumbprint from step 1>"
   $env:NEXUS_SIGN_SELF_SIGNED = "1"
   # optional: $env:NEXUS_SIGN_TIMESTAMP_URL = "https://<an RFC 3161 timestamp service>"
   node claude-rust\scripts\package.mjs --out $env:TEMP\nexus-signed --bundles nsis,msi --services target\release --sign
   ```
3. `Get-AuthenticodeSignature <installer>` shows `UnknownError` ("terminated in a root certificate which is not
   trusted"): expected for a self-signed certificate. A changed file shows `HashMismatch`.
4. To retire the certificate: `Remove-Item Cert:\CurrentUser\My\<thumbprint>` and the same under `CA`.

A FIDO2 security key (for example a Thetis FIDO key) cannot sign files: it only answers web sign-in challenges, and
Windows cannot use it as a certificate store. A key with a PIV (smart card) part, such as a YubiKey 5, can hold the
certificate instead; so can the computer's TPM (`-Provider "Microsoft Platform Crypto Provider"`, RSA 2048 or ECDSA
P-256 there). For installers that other people's computers trust, use a certificate from a certificate authority
or Azure Trusted Signing.

### Signing by SignPath in CI (Windows MSI)

For public releases with a trusted certificate, the `windows-signpath` job of `.github/workflows/claude-desktop.yml`
runs this script without `--sign` (`--bundles msi`) and has SignPath sign the result afterwards;
[`external-signing.mjs`](./external-signing.md) then checks the signed MSI and writes its manifest. Setup and limits:
[`features/signpath-signing.md`](../features/signpath-signing.md).

## Update signing settings

Used only with `--update-pubkey` and `--update-endpoint` ([`scripts/update-signing.mjs`](../../claude-rust/scripts/update-signing.mjs),
tests `npm --prefix claude-rust test`). The script never reads, prints or records the private key; the Tauri CLI
reads it from the environment. Without the two options, any of these that is set stops the script, so no update
package is ever signed for an app that cannot check it.

| Variable | Required | Allowed values | What it does |
|---|---|---|---|
| `TAURI_SIGNING_PRIVATE_KEY` | yes (or `TAURI_SIGNING_PRIVATE_KEY_PATH`) | the private key text, or the path of its file | The minisign private key matching `--update-pubkey`. Keep it in a secrets manager or a protected CI environment, with an offline backup: losing it means a manual-install release with a new key (plan section 10.4). |
| `TAURI_SIGNING_PRIVATE_KEY_PATH` | instead of the above | path of the key file | Same, as a path. |
| `TAURI_SIGNING_PRIVATE_KEY_PASSWORD` | when the key has one | text | The key's password. |

Make a key pair once, on a trusted machine, and never commit the private key:

```
node claude-rust/node_modules/@tauri-apps/cli/tauri.js signer generate -w ~/nexus-update-keys/nexus-desktop.key
# writes nexus-desktop.key (private, keep secret) and nexus-desktop.key.pub (public, give to --update-pubkey)
```

The installed app accepts an update only when the package's signature matches the embedded key and the version in
the signature's trusted comment matches the feed's version. Linux .deb and .rpm installs are not updated in place:
the plugin would ask for the person's password, which this app refuses to do, so those copies update through the
package manager. AppImage, NSIS, MSI and macOS copies update in place.

Every Windows signature uses `signtool sign /fd sha256 /tr <timestamp URL> /td sha256` plus `/sha1 <thumbprint>` or
`/dlib … /dmdf …`, run from an argument list (Tauri's `signCommand` object form, no shell). Tauri signs the app's
program and the installers; the script signs `gateway/nexus-gateway(.exe)` and every service program in `bin/`
itself before Tauri packs them. On macOS they get the hardened runtime and a secure timestamp, and the
gateway the single entitlement V8 needs ([`claude-desktop-entitlements`](../files/claude-desktop-entitlements.md)).

## Outputs

| File | What it is |
|---|---|
| `nexus-desktop_<version>_<arch>.deb`, `nexus-desktop-<version>-1.<arch>.rpm`, `…setup.exe`, `….msi`, `….dmg` | The installers, renamed from Tauri's "NEXUS Desktop…" names (no spaces). The deb installs `/usr/bin/nexus-desktop` and the resources in `/usr/lib/NEXUS Desktop/`. |
| `gateway/nexus-gateway` (`.exe` on Windows), inside the installer | The MCP gateway as one program with its own Node.js (plan section 11.2 step N1), made by [`build-gateway-sea.mjs`](#the-single-executable-gateway) from the Node.js running the script. A release build starts it instead of `node gateway.js` while `services.gateway.binary` is the default `node`, so the computer needs no Node.js. Its SHA-256 and Node.js version are in the manifest (`gatewayProgram`). |
| `nexus-desktop-<version>.cdx.json` | CycloneDX 1.6 SBOM of the shipped third-party code ([`desktop-sbom`](./desktop-sbom.md)). |
| `package-manifest.json` | Commit, clean tree yes/no, tool versions, `"signed"` (true only after every signature was verified) with `signatures` (file, method, signer, thumbprint), each installer's size and SHA-256, every bundled resource's SHA-256, the service programs and the SBOM. |
| `<installer>.sig`, `<app>.tar.gz` and `.tar.gz.sig` (macOS) | Only with `--update-pubkey`: the minisign signature of each update package (AppImage, NSIS, MSI, and also .deb and .rpm: the installer itself; macOS: the `.app` as `.tar.gz`). The Tauri CLI 2.12.4 writes the version into each signature's trusted comment (`version:<v>`), which `requireSignedVersion` needs. The .deb and .rpm signatures are written but the installed app does not use them (it refuses in-place installs of those). The manifest's `installers[].update` holds each package's name, SHA-256 and signature text for the feed, and `updater` the feed addresses and the SHA-256 of the public key. |
| `SHA256SUMS` | `sha256sum -c` format for the installers, the update packages and signatures, the SBOM and the manifest. |

Exit codes: 0 on success, 1 with a `package:` message on any failure.

## The single-executable gateway

`node claude-rust/scripts/build-gateway-sea.mjs <gateway folder>` (the package script calls it) writes
`nexus-gateway` beside `gateway.js`: Node.js makes the SEA blob (`--experimental-sea-config`, no code cache or
snapshot) and postject 1.0.0-alpha.6 injects it into a copy of the running Node.js binary. It refuses a Node.js that
is not an official nodejs.org release or older than 22.13, an existing output file and a linked `gateway.js`. On
macOS it removes the copied signature first and signs ad hoc afterwards. The program reads `re2.wasm` from its own
folder. It adds about 120 MB unpacked (the Node.js binary). A program entered in Settings › Services is still used as
chosen, after the usual Node.js version check.

## Examples

```
# Basic: Linux deb and rpm without service programs, from a clean checkout.
node claude-rust/scripts/package.mjs --out /tmp/nexus-tauri

# Common: with the service programs bundled.
cargo build --release --locked -p nexus-proxy -p nexus-runtime --features nexus-runtime/docconv
node claude-rust/scripts/package.mjs --out /tmp/nexus-tauri --services target/release

# Advanced: Windows NSIS and MSI, then check the sums.
node claude-rust\scripts\package.mjs --out %TEMP%\nexus-tauri --bundles nsis,msi --services target\release
cd /tmp/nexus-tauri && sha256sum -c SHA256SUMS

# Advanced: an AppImage with the in-app updater (key file from `tauri signer generate`; private key from a secret store).
export TAURI_SIGNING_PRIVATE_KEY_PATH=/run/secrets/nexus-desktop.key TAURI_SIGNING_PRIVATE_KEY_PASSWORD=…
node claude-rust/scripts/package.mjs --out /tmp/nexus-tauri --bundles appimage \
  --update-pubkey keys/nexus-desktop.key.pub \
  --update-endpoint 'https://updates.example.org/nexus-desktop/{{target}}/{{arch}}/{{current_version}}'
```

Check an installed deb in a real window:
`xvfb-run -a node claude-rust/tests/e2e/tauri-smoke.mjs --app /usr/bin/nexus-desktop --resources "/usr/lib/NEXUS Desktop"`.

## Troubleshooting

| Message | Fix |
|---|---|
| `… is set, but --sign was not given` | Unset the signing variables for an unsigned build, or pass `--sign`. |
| `either NEXUS_SIGN_CERT_SHA1 … or NEXUS_SIGN_DLIB and NEXUS_SIGN_DMDF` | Choose one Windows method. |
| `not an intact self-signed one` | With `NEXUS_SIGN_SELF_SIGNED=1`: the file is not signed, was changed after signing (`HashMismatch`), or the certificate is not self-issued. |
| `the signature is NotSigned/HashMismatch/UnknownError, not Valid` | Check that the certificate chains to a trusted root on this computer and that the token is plugged in and unlocked; do not publish that folder. |
| `Gatekeeper refuses it` | Notarisation failed or the ticket is missing; read the notarytool log the Tauri CLI printed. |
| `the Tauri CLI is missing; run npm ci in claude-rust first` | Run `npm --prefix claude-rust ci --ignore-scripts` (the pinned Tauri CLI lives in `claude-rust/package-lock.json`, not in the root one). Seen in the Windows run of 2026-11-24. |
| `the working tree has uncommitted changes` | Commit first, or use `--allow-dirty` for a local test build only. |
| `… is set, but --update-pubkey and --update-endpoint were not given` | Unset `TAURI_SIGNING_PRIVATE_KEY*` for a build without an updater, or give both options. |
| `--update-pubkey does not hold a minisign Ed25519 public key` | Pass the `.pub` file, not the private key or a minisign key made another way. |
| `the updater is on, but Tauri signed no update package for these installer types` | The private key or its password was not accepted by the Tauri CLI, or the bundle type made no package; read the CLI output above the message. |
| `TAURI_CONFIG is set` | Unset it; the configuration comes from `src-tauri/tauri.conf.json` and this script only. |
| `<name> --version did not answer …` | `--services` points at the wrong folder or an old build; rebuild the services. |
| `Cargo build fails on webkit2gtk-4.1` | Install the WebKitGTK development packages. |
