# SignPath artifact configuration (`claude-rust/signpath/artifact-configuration.xml`)

**What it is.** The list of files SignPath signs in a NEXUS Desktop signing request, in SignPath's XML format
(namespace `http://signpath.io/artifact-configuration/v1`). SignPath reads its own copy (Project > Artifact
configurations); this file is the reviewed source, so a change to what is signed goes through a pull request. Added
2026-11-24 with the SignPath signing job ([feature page](../features/signpath-signing.md)).

**What reads it.** SignPath, after the owner pastes it into the SignPath project. The CI job passes the slug of that
configuration (`SIGNPATH_ARTIFACT_CONFIGURATION_SLUG`) and the parameter `version`.

**Format.** The root is `<zip-file>` because GitHub workflow artifacts are ZIP files. Inside it, one `<msi-file>`
(deep signing): the `<pe-file>` elements are signed first, then the MSI by its own `<authenticode-sign>`. Paths use
SignPath wildcards (`**` = any folders); each element must match exactly one file (SignPath's default `min-matches`
and `max-matches` of 1). `${version}` is a parameter declared in `<parameters>`.

## Entries

| Entry | Why | Requested by, date |
|---|---|---|
| `<parameter name="version" required="true">` | The app's version; used in the MSI name and the version restrictions. | owner's SignPath choice, 2026-11-24 |
| `<msi-file path="nexus-desktop_${version}_x64_en-US.msi" subject="NEXUS Desktop" author="NEXUS Engine">` | The installer `package.mjs` builds, restricted by its summary information (values read from a real build on the owner's PC with `external-signing.mjs inspect`, 2026-11-24). Inside it the programs sit under `PFiles/NEXUS Desktop/`. | same |
| `**/nexus-desktop.exe`, product name `NEXUS Desktop`, product version `${version}` | The app program. | same |
| `**/bin/nexus-proxy.exe`, same restrictions | NEXUS proxy service, built from this repository. | same |
| `**/bin/nexus-runtime.exe`, same restrictions | NEXUS runtime service, built from this repository. | same |
| `<authenticode-sign hash-algorithm="sha256">` on each | SHA-256 (NIST SP 800-131A); SignPath adds the timestamp. | same |
| not listed: `gateway/nexus-gateway.exe` | A Node.js single executable, an upstream binary; SignPath's terms say upstream binaries must not be signed with the project's certificate. | same |

## Changing it safely

- Change the file in a pull request, review it like code (SignPath Foundation's terms single out build scripts and CI
  configuration for review), then paste the same content into SignPath. The owner approves both.
- Add a program only if it is built from this repository's source and carries product name `NEXUS Desktop` and the
  build's version; add the same path to `MUST_BE_SIGNED` in `claude-rust/scripts/external-signing.mjs`, or the check
  after signing fails.
- Never use `max-matches="unbounded"` on `*.exe` or `*.dll`: it would sign whatever happens to be in the installer.

## Risks of getting it wrong

- Too broad a path signs an upstream or unexpected program under SignPath Foundation's name; this can lead to the
  project's certificate being revoked.
- A path that matches nothing makes the signing request fail (safe, but no release).
- Dropping a restriction lets a program with the wrong name or version be signed, against SignPath Foundation's
  metadata rule.
