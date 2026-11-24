# SignPath signing of the Windows installer

Added 2026-11-24 (desktop plan section 10.4; owner's choice of SignPath Foundation for free public releases). Status:
**prepared, not active.** It needs a public repository, an accepted SignPath Foundation application and the owner's
settings in GitHub and SignPath (see [What only the owner can do](#what-only-the-owner-can-do)).

## 1. Overview

A self-signed installer shows "Unknown publisher" on every computer but the owner's. SignPath Foundation lends
open-source projects a code-signing certificate issued to "SignPath Foundation" at no cost, on two conditions that
matter here: the files must be built from the public source by a CI system SignPath can check, and a person must
approve every release. This feature adds that path for NEXUS Desktop's Windows MSI installer:

- a job `windows-signpath` in `.github/workflows/claude-desktop.yml` that builds the MSI unsigned, sends it to
  SignPath, waits for the signed MSI and checks it;
- the SignPath artifact configuration, kept in the repository at `claude-rust/signpath/artifact-configuration.xml`
  ([file page](../files/signpath-artifact-configuration.md));
- `claude-rust/scripts/external-signing.mjs` ([command page](../commands/external-signing.md)), which checks what
  came back and writes a truthful `package-manifest.json` and `SHA256SUMS`;
- a Windows version resource for `nexus-proxy.exe` and `nexus-runtime.exe` (`scripts/build/windows_version_resource.rs`,
  used by each crate's `build.rs`), because SignPath signs only programs whose product name and version match;
- the "Code signing policy" section in the top-level `README.md` and an application draft,
  [`docs/release/signpath-application.md`](../release/signpath-application.md).

The local signing methods ([`claude-rust-package.md`](../commands/claude-rust-package.md), self-signed and FIDO-locked
key) are unchanged and remain the way to sign builds made on the owner's PC.

## 2. How it works

```mermaid
sequenceDiagram
  participant GH as GitHub Actions (windows-2025, environment "signpath")
  participant SP as SignPath
  participant A as Approver
  GH->>GH: read version (external-signing.mjs version), check tag desktop-v<version>
  GH->>GH: cargo build services (NEXUS_PRODUCT_VERSION) and package.mjs --bundles msi (unsigned)
  GH->>GH: upload-artifact (unsigned MSI) -> artifact id
  GH->>SP: submit signing request (artifact id, policy, version parameter)
  SP->>GH: origin verification: repository, branch, commit, run on a GitHub-hosted runner
  SP->>A: release policy: approval request
  A->>SP: approve
  SP->>SP: deep-sign: nexus-desktop.exe, bin/nexus-proxy.exe, bin/nexus-runtime.exe, then the MSI
  SP->>GH: signed MSI (downloaded into RUNNER_TEMP/signed)
  GH->>GH: external-signing.mjs verify (signatures, publisher, contents, versions)
  GH->>GH: upload-artifact claude-desktop-windows-signed (MSI, SBOM, manifest, SHA256SUMS)
```

1. **Version.** `external-signing.mjs version` reads `claude-rust/Cargo.toml` `[workspace.package] version`
   (x.y.z only). A tag run must be on `desktop-v<that version>`. The version is exported as
   `NEXUS_PRODUCT_VERSION`, so the service programs carry the same product version as the app.
2. **Build.** The services are built with their version resource, then `package.mjs --bundles msi --services
   target/release` builds the MSI without any signing setting.
3. **Submit.** `actions/upload-artifact` stores the MSI (zipped, kept one day) and returns its artifact id; the
   SignPath action (`signpath/github-action-submit-signing-request`, v3.2, pinned to commit
   `a2c5b60d9c75f073142b653c354b632eedce097b`) submits it. A tag run uses the release-signing policy; a manual run
   uses the test-signing policy.
4. **Sign.** SignPath checks the run's origin, waits for an approver when the policy asks for one (the job waits up
   to two hours), then signs inside out according to the artifact configuration. The bundled MCP gateway
   (`gateway/nexus-gateway.exe`) is a Node.js single executable; SignPath's terms say upstream binaries must not be
   signed with the project's certificate, so it is left unsigned.
5. **Check.** `external-signing.mjs verify` unpacks the unsigned and the signed MSI with an administrative install
   (`msiexec /a`, files only), and requires:
   - the MSI and each of the three programs: status Valid, a timestamp, signer common name exactly
     `SIGNPATH_PUBLISHER` (and the pinned thumbprint when `SIGNPATH_CERT_THUMBPRINT` is set), not self-issued;
   - the three programs: product name `NEXUS Desktop`, product version = the build's version;
   - the same file list in both, the three programs changed (signed), every other file byte-identical, and the
     gateway unchanged;
   - the same installer database (every table exported and compared, so custom actions, registry rows, sequences and
     embedded binaries cannot change), apart from the signature tables and the signed programs' file sizes.
   Each MSI is copied into a private folder and hashed before any check, and only that copy is used.
   It then writes the signed MSI, the SBOM, a new `package-manifest.json` (`"signed": true`, `"selfSigned": false`,
   a `signing` record, one `signatures` entry per checked file, `unsignedContents`, the signed hashes of the two
   service programs in `resources` and `services`, and `unsignedSha256` wherever a hash changed) and `SHA256SUMS`.
6. **Keep.** The result is kept as the workflow artifact `claude-desktop-windows-signed` for 14 days. A test-signed
   run is kept as `claude-desktop-windows-TEST-SIGNED-not-for-release`, and its manifest says `"signed": false`,
   `"testSigned": true`. Publishing a GitHub release stays a manual step.

## 3. How it is secure

**Threat model (STRIDE, short).** Assets: SignPath Foundation's certificate (through our API token) and the users who
trust a signed installer. Attacker inputs: a pull request that changes build scripts or the workflow, a stolen API
token, a compromised third-party action, and whatever the signing service returns.

| Threat | Control | Reference |
|---|---|---|
| A fork or pull request gets a signed build | The workflow runs only on `workflow_dispatch` and `desktop-v*` tags, never on pull requests; the job runs only when `SIGNPATH_ENABLED` is `true`. | NIST SP 800-53 AC-6, CWE-284 |
| The API token leaks or is used by any run | It is a secret of the `signpath` environment with required reviewers and a deployment rule (tags `desktop-v*` and `main`), used only in the SignPath step; the SignPath CI user has only the submitter role. | NIST IA-5, AC-6; CWE-522 |
| Something not built from the public source is signed | SignPath's origin verification (repository, branch, commit, GitHub-hosted runner) and a manual approval of every release request; build scripts and CI files are reviewed like code. | SignPath Foundation terms; NIST SP 800-218 PS.2 |
| A different program is signed, or one is skipped | The artifact configuration names each program; every path must match exactly one file; product name and version restrictions. | CWE-345 |
| The service returns something else | `verify` refuses anything but Valid, timestamped signatures by the exact publisher, compares the unpacked files and the exported installer database, and refuses added, removed or changed files, tables or rows. | CWE-347, CWE-345, CWE-494 |
| The file checked is not the file kept | Each MSI is copied to a private folder and hashed first; checks and the output use only that copy. | CWE-367 |
| A look-alike publisher name | The common name is parsed as one value (quoted commas do not split it) and compared exactly; an optional thumbprint pin. | CWE-295 |
| A moved tag in an action | Every action, including SignPath's, is pinned to a full commit SHA. | SLSA, NIST SP 800-161, CWE-829 |
| Script injection through settings | `vars` reach scripts only through `env`; the version is checked to be x.y.z; the version resource escapes its strings. | CWE-78, CWE-94 |
| A stale update signature | Builds with update packages are refused by `verify` (their minisign `.sig` would not match the signed MSI). | CWE-347 |
| Signed files that cannot be traced | The manifest records the publisher, thumbprints, each file's status and both the unsigned and signed hashes. | NIST AU-10 |

Writing this code does not make the project SignPath-approved or compliant with any standard; SignPath decides on
the application, and formal compliance needs an assessment.

## 4. How to use it

### What only the owner can do

1. **Make the repository public** (GitHub > Settings > General > Danger Zone > Change visibility). SignPath
   Foundation signs only open-source projects with public source, and origin verification needs the public build.
   Before doing so, check that nothing private is in the history; the HistoryTest archive is redacted, but the
   repository also holds planning documents (`*.docx`, `*.pdf`, `chatlogs.md`) worth reviewing first.
2. **Turn on two-factor authentication** for GitHub and, later, SignPath (required by the terms).
3. **Publish a first release** of NEXUS Desktop (unsigned) on GitHub Releases, with a download page that describes
   what the program does and links the "Code signing policy" (the terms require the project to be released and
   documented already).
4. **Apply** at <https://signpath.org/apply> using [`docs/release/signpath-application.md`](../release/signpath-application.md).
   SignPath asks for public references showing the project's reputation; a new project may be asked for more or
   declined.
5. **In SignPath, once accepted:** create the project, a CI user with the submitter role (its API token goes to
   GitHub only), the GitHub trusted build system, an artifact configuration with the content of
   `claude-rust/signpath/artifact-configuration.xml`, a `test-signing` and a `release-signing` policy (release:
   approval by the owner, allowed branch `main` and tags `desktop-v*`).
6. **In GitHub** (Settings > Environments > New environment `signpath`): required reviewer = the owner, deployment
   branches and tags = `main` and `desktop-v*`, secret `SIGNPATH_API_TOKEN`. Then repository variables (Settings >
   Secrets and variables > Actions > Variables):

| Variable | Example | Required | Purpose |
|---|---|---|---|
| `SIGNPATH_ENABLED` | `true` | yes | Turns the job on; anything else leaves it off. |
| `SIGNPATH_ORGANIZATION_ID` | a UUID from SignPath | yes | SignPath organization. |
| `SIGNPATH_PROJECT_SLUG` | `nexus-desktop` | yes | SignPath project. |
| `SIGNPATH_RELEASE_POLICY_SLUG` | `release-signing` | yes | Policy for tag runs. |
| `SIGNPATH_TEST_POLICY_SLUG` | `test-signing` | yes | Policy for manual runs. |
| `SIGNPATH_ARTIFACT_CONFIGURATION_SLUG` | `msi` | yes | Which artifact configuration (the one made from `artifact-configuration.xml`). |
| `SIGNPATH_PUBLISHER` | `SignPath Foundation` | yes for tag runs | Expected signer common name; read it from the certificate SignPath shows. |
| `SIGNPATH_CERT_THUMBPRINT` | 40 hex | no | Pins the release certificate; update it when SignPath renews the certificate. |

### Running it

- **Test run:** Actions > "claude-desktop installers" > Run workflow (on `main`). The `windows-signpath` job asks the
  environment reviewer to approve, builds, submits under the test policy and keeps a `TEST-SIGNED-not-for-release`
  artifact. Use it to check the artifact configuration's paths and the version restrictions.
- **Release:** set the version in `claude-rust/Cargo.toml` and the root `Cargo.toml` if needed, merge, then push the
  tag `desktop-v<version>`. Approve the job in GitHub, then the signing request in SignPath. Download
  `claude-desktop-windows-signed`, check it with `sha256sum -c SHA256SUMS` (or `Get-FileHash`), and attach the MSI,
  SBOM, manifest and `SHA256SUMS` to the GitHub release.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| `signpath/github-action-submit-signing-request` | v3.2, commit `a2c5b60d9c75f073142b653c354b632eedce097b` (2026-11-20) | Submits the request, waits, downloads the result. Runs on Node 24 inside the runner. | OSV (which carries the GitHub Advisory Database's GitHub Actions entries) queried 2026-11-24 under both spellings of the name: no advisory. The libraries bundled inside its `index.js` were not scanned separately. v3.2 only shortened the polling interval against v3.1 (SignPath changelog; `git diff v3.1 v3.2`). It is four days old; v3.1 (2026-11-18) is the fallback. |
| msiexec, Windows PowerShell 5.1 | part of Windows Server 2025 | Unpacking and reading signatures | Covered by Windows updates on the GitHub-hosted image. |
| rc.exe | Windows SDK on the runner | Compiles the version resource | Same. |

No new npm or crate dependency: `external-signing.mjs` uses Node.js built-ins, the version resource uses the Rust
standard library.

## 6. Limitations and known risks

- **Only the MSI is signed.** SignPath can sign inside MSI files but not inside NSIS installers, so the NSIS installer
  of the `windows` job stays unsigned. Signing it would need a second round (sign the programs, then bundle them with
  `tauri bundle --no-binary-patching`), not built yet.
- **The gateway program is unsigned** inside the signed MSI. SignPath's terms allow unsigned upstream binaries in a
  signed package today but say this may change. Ask SignPath (see the application draft) whether the Node.js single
  executable may be signed as the project's own program.
- **Paths inside the MSI** (`**/nexus-desktop.exe` and so on) follow SignPath's documented wildcard rules. A real build
  on the owner's PC (2026-11-24, `external-signing.mjs inspect`) has the programs at `PFiles/NEXUS Desktop/...`,
  each once, with product name `NEXUS Desktop` and version 0.1.0, and summary subject `NEXUS Desktop`, author
  `NEXUS Engine`; whether SignPath reads the paths the same way is confirmed only by the first test-signing run.
- **Not compared after signing:** the MSI's summary information and the embedded cabinet as a stream (its files are
  compared one by one).
- **The version resource of the service programs** was built on the owner's PC (2026-11-24): both programs report
  product name `NEXUS Desktop`, version 0.1.0 and their own file name. The CI runner's build is first checked by the
  first SignPath run.
- **Update packages are refused.** In-app updates (minisign) in CI need the owner's update key and a re-signing step
  after Authenticode; until then a signed build has no update package.
- **Reputation.** SignPath Foundation may ask for more public references or decline; SmartScreen reputation for a new
  certificate also takes time to build. The certificate type (OV or EV) is not stated by SignPath Foundation.
- **Publisher name.** Signed files show "SignPath Foundation", not the project's name.

## 7. Troubleshooting

| Message | Cause and fix |
|---|---|
| The job does not appear | `SIGNPATH_ENABLED` is not `true`. |
| `tag desktop-v… is not desktop-v<version>` | The tag and `claude-rust/Cargo.toml` disagree; fix one and push a new tag. |
| SignPath: origin verification failed | Run from `main` or a `desktop-v*` tag, on a GitHub-hosted runner; check the trusted build system in SignPath. |
| SignPath: a path matched 0 files | The MSI layout differs from the artifact configuration; look at the request's file list in SignPath and change the path in `artifact-configuration.xml` through a pull request. |
| SignPath: product version does not match | A program lacks the version resource (rc.exe not found when building) or has another version; check the build log for the `rc.exe ... not found` warning. |
| `the signature is UnknownError, not Valid` | A test-signing result was checked as a release, or the root is not trusted on the runner. |
| `signed by "…", not "SignPath Foundation"` | `SIGNPATH_PUBLISHER` does not match the certificate's common name. |
| `programs that should have been signed are unchanged` | The artifact configuration does not sign that program. |
| `the build has update packages` | Remove the updater settings for this job (re-signing is not supported yet). |
| The step waits until it times out | Nobody approved the request in SignPath within two hours; run again. |
| `set SIGNPATH_RELEASE_POLICY_SLUG and SIGNPATH_PUBLISHER` | A tag run is missing a release setting; add the repository variable. |
| `the installer database differs: …` | The returned MSI's tables differ from the build's; do not use it, and look at the named tables. |
| `msiexec /a failed …` | The end of msiexec's log is printed above the message; error 1618 means another installation was running, so run again. |

## 8. Test evidence

- Cloud, unit tests: packaging scripts with `external-signing.mjs` 27 of 27 ([`2026-11-24_192646Z_claude-rust_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192646Z_claude-rust_1dcb0b2/RUN.md), again after the PC fix
  [`2026-11-24_193846Z_claude-rust_5ed70c8`](../../HistoryTest/runs/2026-11-24_193846Z_claude-rust_5ed70c8/RUN.md)); version-resource code 3 of 3 ([`2026-11-24_192646Z_proxy_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192646Z_proxy_1dcb0b2/RUN.md)).
- Owner's PC, partial ([`2026-11-24_192824Z_claude-rust_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192824Z_claude-rust_1dcb0b2/RUN.md)): version resources correct on both service programs, unsigned MSI built,
  `inspect` read its layout and summary information, the database export is repeatable; one test expected POSIX
  paths (fixed in 5ed70c8).
- Scans: OSV for the SignPath action [`2026-11-24_192745Z_security-scan_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192745Z_security-scan_1dcb0b2/RUN.md); hidden characters, gitleaks, ignore list, archive check
  [`2026-11-24_192715Z_security-scan_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192715Z_security-scan_1dcb0b2/RUN.md), [`2026-11-24_192715Z_security-scan_1dcb0b2-2`](../../HistoryTest/runs/2026-11-24_192715Z_security-scan_1dcb0b2-2/RUN.md), [`2026-11-24_192716Z_security-scan_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192716Z_security-scan_1dcb0b2/RUN.md), [`2026-11-24_192731Z_history-test_1dcb0b2`](../../HistoryTest/runs/2026-11-24_192731Z_history-test_1dcb0b2/RUN.md).
- Not yet run: the job itself and `verify` on a really signed MSI (both need the owner's SignPath setup).
