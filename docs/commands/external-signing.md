# `external-signing.mjs` - check installers signed by SignPath

`claude-rust/scripts/external-signing.mjs`, added 2026-11-24. It is the last step of the `windows-signpath` job in
`.github/workflows/claude-desktop.yml` ([feature page](../features/signpath-signing.md)): SignPath signs the MSI after
`package.mjs` built it, so this script checks the signed MSI and writes a `package-manifest.json` and `SHA256SUMS`
that match it.

## Synopsis

```text
node claude-rust/scripts/external-signing.mjs version
node claude-rust/scripts/external-signing.mjs inspect --msi <absolute path>
node claude-rust/scripts/external-signing.mjs verify --unsigned <dir> --signed <dir> --out <dir>
     (--publisher <name> [--thumbprint <40 hex>] | --test-signing)
```

Privileges: an ordinary user. `msiexec /a` (administrative install) only copies files out of the MSI into a folder of
your choice; it installs and registers nothing, so no administrator rights are needed.

## Commands and options

| Command / option | Argument | Default | What it does |
|---|---|---|---|
| `version` | none | | Prints `[workspace.package] version` of `claude-rust/Cargo.toml`; refuses anything but x.y.z. |
| `inspect` | `--msi <absolute path>` | | Windows only. Prints JSON: the files inside the MSI, the version and signature of each program the checks look at, the MSI's summary information (title, subject, author, keywords), the database's table names; and checks that exporting the database twice gives the same result. Judges nothing; use it on a real build to confirm the artifact configuration's paths and to read the values for an MSI restriction. |
| `verify` | | | Windows only. Checks and writes the signed build (below). |
| `--unsigned` | absolute folder | required | `package.mjs`'s output: `package-manifest.json`, the MSI, the SBOM. |
| `--signed` | absolute folder | required | What SignPath returned; must hold exactly the MSI files of the manifest and nothing else. |
| `--out` | absolute folder | required | New or empty folder for the result; nothing is overwritten. |
| `--publisher` | text, 2 to 128 letters, digits, spaces and `.,&()'-` | required unless `--test-signing` | Expected common name (CN) of the signer, compared exactly, for example `SignPath Foundation`. |
| `--thumbprint` | 40 hex | none | Also pins the signing certificate. |
| `--test-signing` | none (a flag) | off | For SignPath's test-signing policy: only an intact signature is required (Valid, UnknownError or NotTrusted); the trust, publisher, timestamp and self-issued checks are skipped; one certificate for all files; the file, database and version checks still run. Writes `"signed": false`, `"testSigned": true`. Not allowed with `--publisher` or `--thumbprint`. |

Security of the options: `--publisher` and `--thumbprint` decide what is trusted, so they come from repository
variables set by the owner (`SIGNPATH_PUBLISHER`, `SIGNPATH_CERT_THUMBPRINT`), not from the signing service.
`--test-signing` can never produce a manifest that says `"signed": true`.

## What `verify` checks (fails closed)

1. The manifest is for Windows, unsigned (`"signed": false`), has no update packages, lists only MSI installers with
   plain names and hashes, and the unsigned MSI and SBOM still match their hashes. Each MSI is first copied into a
   private work folder and hashed; every later check, and the copy into `--out`, uses that copy.
2. Each signed MSI: Authenticode status Valid, timestamped, signer CN = `--publisher` (and the thumbprint when given),
   not self-issued.
3. Both MSI files are unpacked with `msiexec /a`. The file lists must be equal; `nexus-desktop.exe`,
   `bin/nexus-proxy.exe` and `bin/nexus-runtime.exe` must each appear once and be changed (signed); every other file,
   including `gateway/nexus-gateway.exe`, must be byte-identical. Only the administrative image's copy of the package
   itself (at the image root) is left out.
4. Both MSI databases are exported table by table (WindowsInstaller COM, read-only) and must be identical, except the
   signature tables (`MsiDigitalSignature`, `MsiDigitalCertificate`) and the `FileSize` of the three signed programs in
   the `File` table. This covers custom actions, registry rows, sequences and embedded binaries. Not compared: the
   summary information and the embedded cabinet stream (its files are compared in step 3).
5. Each of the three programs: the same signature rules as the MSI, product name `NEXUS Desktop`, product version =
   the manifest's version.
6. The copies in `--out` are hashed again before the manifest is written. The manifest's `resources` and `services`
   entries of the two signed service programs get their signed hashes, with the build's hash kept as
   `unsignedSha256`.

Other `.exe` and `.dll` files left unsigned are listed in the manifest's `unsignedContents`.

## Environment, exit codes and output

- Reads `RUNNER_TEMP` (GitHub Actions) for its work folder when set and absolute, else the system temp folder. It
  removes the work folder when done. PowerShell is started without `PSModulePath` (see
  [`claude-rust-package.md`](./claude-rust-package.md)).
- Exit code 0 on success; 1 with one line `external-signing: <reason>` on any failure (a failed `msiexec /a` also
  prints the end of its log first). After a failure, do not use `--out`.
- Output in `--out`: the signed MSI files, the SBOM, `package-manifest.json`, `SHA256SUMS`. The manifest adds
  `signing` (`service`, `test`, `publisher`, `thumbprint`, `pinnedThumbprint`), `signatures` (one per checked file),
  `unsignedContents`, `testSigned`, and per installer `unsignedSha256`, with `bytes` and `sha256` of the signed file.

## Examples

```powershell
# Basic: the version the CI job passes to SignPath
node claude-rust/scripts/external-signing.mjs version

# Look inside a built MSI (paths, versions, summary information)
node claude-rust/scripts/external-signing.mjs inspect --msi C:\b\unsigned\nexus-desktop_0.1.0_x64_en-US.msi

# Common (release run, as in the workflow)
node claude-rust/scripts/external-signing.mjs verify --unsigned $env:RUNNER_TEMP\unsigned `
  --signed $env:RUNNER_TEMP\signed --out $env:RUNNER_TEMP\out-signed --publisher "SignPath Foundation"

# Advanced: pin the certificate as well
node claude-rust/scripts/external-signing.mjs verify --unsigned C:\b\unsigned --signed C:\b\signed `
  --out C:\b\out --publisher "SignPath Foundation" --thumbprint 0123456789ABCDEF0123456789ABCDEF01234567

# Test-signing policy
node claude-rust/scripts/external-signing.mjs verify --unsigned C:\b\unsigned --signed C:\b\signed `
  --out C:\b\out --test-signing
```

Paths given to `msiexec` may not contain spaces, quotes or semicolons (msiexec parses `TARGETDIR=` itself).

## Tests

`npm --prefix claude-rust test` runs `claude-rust/tests/scripts/external-signing.test.mjs` with the other packaging
tests (any platform). The Windows-only parts run in the CI job.

## Troubleshooting

See [`signpath-signing.md`](../features/signpath-signing.md) section 7.
