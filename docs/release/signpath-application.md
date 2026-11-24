# SignPath Foundation application: draft and checklist

Prepared 2026-11-24 for the owner, who chose SignPath Foundation for free trusted signing of public releases. The
application form is at <https://signpath.org/apply> (a HubSpot form; its exact fields could not be read without a
browser, so the answers below cover what such applications are known to ask: project, repository, license, download
page, description, and reputation). The rules quoted come from SignPath Foundation's conditions,
<https://signpath.org/terms>, read on 2026-11-24; that page calls itself a draft, so read it again before applying.

How the signing itself works once accepted: [`docs/features/signpath-signing.md`](../features/signpath-signing.md).

## 1. Before applying (owner)

| # | Step | Why (SignPath Foundation condition) | Status |
|---|---|---|---|
| 1 | Review the repository history for anything private, then make `nexus-engine` public. | Open source, public repository; origin verification needs public source. | not done: the repository is private |
| 2 | Turn on two-factor authentication on GitHub. | "All team members must use multi-factor authentication for both SignPath and source code repository access." | owner to confirm |
| 3 | Publish a first unsigned release of NEXUS Desktop on GitHub Releases, with a description of what it does and a link to "Code signing policy". | "The project must already be released in the form that should be signed"; functionality "described on its download page". | not done |
| 4 | Keep the "Code signing policy" section in `README.md` (added 2026-11-24) and repeat or link it on the release page. | "Use the term 'Code signing policy' on your project's home page and download/release pages." | README done; release page with step 3 |
| 5 | Collect public references to the project (articles, posts, forum threads, other projects that use it). | "For executable programs ... we require a certain verifiable reputation." SignPath has asked other applicants for such references. | owner |
| 6 | Read the conditions once more, in particular: no malware or potentially unwanted programs, no proprietary components, no features designed to find or exploit security weaknesses, an uninstaller, no system changes without warning, and the privacy rule. | Eligibility and conduct rules. | see section 3 |

## 2. Draft answers

Adjust the wording to your own voice; nothing here has been sent.

- **Project name:** NEXUS Desktop (part of NEXUS Engine)
- **Repository:** https://github.com/Shatoshinakamoto/nexus-engine (public once step 1 is done)
- **License:** MIT OR Apache-2.0 (dual-licensed, OSI-approved; no commercial dual-licensing)
- **Download / release page:** https://github.com/Shatoshinakamoto/nexus-engine/releases (after step 3)
- **Short description:** NEXUS Desktop is a local-first desktop app for running and managing local AI models and
  MCP tools. It is a Tauri 2 app with a Rust core and a React interface, and it bundles NEXUS Engine's own
  loopback-only services (nexus-proxy, nexus-runtime) and an MCP gateway. It sends no telemetry; network access
  happens only when the user asks for it (for example checking for updates, which is off by default, or a model
  provider the user adds).
- **What would be signed:** the Windows MSI installer and, inside it, `nexus-desktop.exe`, `nexus-proxy.exe` and
  `nexus-runtime.exe`, all built from this repository by GitHub Actions on GitHub-hosted runners
  (`.github/workflows/claude-desktop.yml`, job `windows-signpath`). The artifact configuration is in the repository
  at `claude-rust/signpath/artifact-configuration.xml`.
- **What would not be signed:** the bundled MCP gateway `nexus-gateway.exe`, a Node.js single executable application
  (the upstream Node.js binary with the project's gateway script injected). It stays unsigned inside the signed MSI.
- **Build system:** GitHub Actions, GitHub-hosted `windows-2025` runner, pinned actions, locked dependencies
  (`npm ci`, `cargo --locked`), a CycloneDX SBOM and SHA256SUMS with every build.
- **Team and roles:** one maintainer, [Shatoshinakamoto](https://github.com/Shatoshinakamoto), who is author,
  reviewer and approver. Changes by anyone else come through pull requests reviewed by the maintainer.
- **Reputation:** (owner to fill in: links from step 5)

## 3. Points to check against the conditions

| Condition | Where the project stands |
|---|---|
| OSI license for all components, no proprietary code | MIT OR Apache-2.0. The repository also holds planning documents (`*.docx`, `*.pdf`); they are not shipped, but check that nothing in the repository is under another license. Third-party components are listed in `NOTICE` and in each build's SBOM. |
| No features "designed to identify or exploit security vulnerabilities" | The project has security tests and an "airlock" for tool output, which are defensive. Mention this plainly if asked. |
| Privacy | The README policy uses SignPath's sentence. If a future version sends data anywhere by default, a privacy policy shown during installation with an option to turn it off is required. |
| Uninstaller | The MSI is removed through Windows' Apps settings (standard MSI uninstall). |
| No system changes without warning | The app has no autostart or service registration (no such plugin or code in `claude-rust/src-tauri`); the MSI uses Tauri's default WiX layout, whose install folder has not been checked on a real install yet. Check both on the first release. |
| Upstream binaries not signed with the project's certificate | The gateway (Node.js single executable) is excluded in the artifact configuration and checked to be unchanged. |
| Metadata restrictions | Product name `NEXUS Desktop` and the build's version on every signed program, enforced in the artifact configuration and checked again after signing. The MSI itself has no restriction yet (SignPath offers subject and author); add it once the values are read from a real build, or ask SignPath whether it is needed. |
| Every release approved manually | Release-signing policy with the owner as approver; GitHub environment `signpath` with the owner as required reviewer. |

## 4. Questions to ask SignPath

1. May the bundled Node.js single executable (`nexus-gateway.exe`, upstream `node.exe` with our script injected via
   postject) be signed as the project's own program, or must it stay unsigned? (Today it stays unsigned.)
2. Can the inner files of an NSIS installer be signed, or only the outer file? (Today only the MSI is signed.)
3. Is `id-token: write` ever needed for the GitHub connector? (The workflow grants `contents: read` and
   `actions: read` only.)
4. Can a signing policy be limited to one workflow file, in addition to branches and tags?
5. Which certificate type (OV or EV) and issuer does SignPath Foundation use today?

## 5. After acceptance

Follow section 4 of [`signpath-signing.md`](../features/signpath-signing.md): create the SignPath project, CI user,
trusted build system, artifact configuration and policies, the GitHub environment and variables, then make one
test-signing run before the first tagged release. Update the README "Code signing policy" section to say that
releases are signed.
