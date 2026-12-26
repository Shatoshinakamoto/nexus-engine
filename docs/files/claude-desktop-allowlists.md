# NEXUS Desktop (redesign): allow-lists and deny-lists

> **2026-11-24:** the Electron shell (`claude-electron/`) was removed in plan section 11.2 step N5. Its rows below
> are kept because its data folder may still exist on test machines and NEXUS Desktop imports its settings file;
> the app in use is the Tauri one.

**What this is.** Every fixed list the redesigned desktop app uses to decide what is allowed: web hosts, request
schemes, the Content-Security-Policy, window permissions, bridge methods, actions that need the person's
confirmation, service flags and environment variables. The lists live in code (TypeScript constants), not in files
a person edits, so changing one is a code change that goes through review. Both shells enforce them: the Electron
variant from the TypeScript constants, the Tauri variant from Rust copies in `claude-rust/core/src/`, where
`claude-rust/core/tests/parity.rs` fails when an answer differs from the TypeScript code. Lists that exist only in
one shell are marked (Electron) or (Tauri).

Feature page: [`docs/features/claude-desktop.md`](../features/claude-desktop.md).

**Who approves changes.** The project owner, in a reviewed pull request. Every entry below was added on
2026-11-23 for the desktop redesign (plan: [`docs/architecture/claude-desktop-redesign-plan.md`](../architecture/claude-desktop-redesign-plan.md),
sections given per list). When you add an entry, add a row here with the date, the reason and the plan section or
issue that asked for it, keep the list as short as possible, and add a test.

**General risks.** Each list is deny by default: anything not listed is refused. The usual mistake is an entry that
is too broad: a wildcard host, a whole scheme, a new bridge method that takes a path or a URL, or a sensitive action
moved to the "no confirmation" side. Each of those gives a compromised page, a hostile model reply or an imported
settings file more power than the person intended.

## 1. Web hosts the app opens in the browser

`EXTERNAL_HOSTS` in [`claude-ui/src/shared/links.ts`](../../claude-ui/src/shared/links.ts) (Rust copy:
`claude-rust/core/src/links.rs`). Read by the shell for `app.openExternal` and for links a page tries to open in a
new window; the interface uses it only to decide whether to show a link.

| Host | Why | Asked for by | Added |
|---|---|---|---|
| `github.com` | Project source, releases, the runtime validation report, issue reporting. | Plan §5.7 (Help center) | 2026-11-23 |
| `ollama.com` | Ollama download page and model library. | Home and Models views (plan §5.4) | 2026-11-23 |
| `huggingface.co` | Model pages from catalog search results. | Models view (plan §5.4) | 2026-11-23 |
| `nodejs.org` | Node.js download, needed by the Rust variant to run the MCP gateway. | Plan §4.9 | 2026-11-23 |
| `owasp.org` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `cheatsheetseries.owasp.org` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `genai.owasp.org` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `cwe.mitre.org` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `csrc.nist.gov` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `nvd.nist.gov` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `www.cisa.gov` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `osv.dev` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `www.first.org` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `slsa.dev` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `rustsec.org` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `anssi-fr.github.io` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `doc.rust-lang.org` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `docs.rs` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `nnethercote.github.io` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `bheisler.github.io` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `go.dev` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `pkg.go.dev` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `docs.python.org` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `bandit.readthedocs.io` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `guides.rubyonrails.org` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `wiki.sei.cmu.edu` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `best.openssf.org` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `learn.microsoft.com` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `docs.oracle.com` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `support.apple.com` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `www.cisecurity.org` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `docs.github.com` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `www.shellcheck.net` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `www.brendangregg.com` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `perfwiki.github.io` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `sre.google` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `web.dev` | Security, language or performance reference shown in Develop › Quality (`audit_kit.rs` REFS). | Owner decision 2026-12-07 (plan QAH-11) | 2026-12-07 |
| `catalog.ngc.nvidia.com` | Discover › "Search on NGC": opens NVIDIA's own catalog search with the typed words; NEXUS lists and downloads nothing from NGC (terms are accepted on NVIDIA's site). Exact host only. | Plan row NTI-130 (owner's tool list, 2026-12-12) | 2026-12-14 |
| `www.kaggle.com` | Discover › Kaggle › "Open on Kaggle": opens the model's Kaggle page from a search row; NEXUS downloads nothing from Kaggle (no SHA-256 published, sign-in needed). Exact host only. | Plan row NTI-123 (owner's tool list, 2026-12-12) | 2026-12-14 |

The 2026-12-07 reference hosts are all documentation or advisory sites run by their publishers. Three are
`*.github.io` project pages (exact host only, so other `github.io` sites stay refused); a test in `audit_kit.rs`
keeps every reference URL on this list, and `tests/audit-diff-links.test.ts` pins the list.

Rules for a URL (`isAllowedExternal`): text of at most 2,048 characters with no spaces or control characters,
`https:` only, exact host match (no subdomains), no user name or password, no explicit port. The bridge also allows
at most 5 links per minute (`OPEN_EXTERNAL_PER_MINUTE` in `claude-electron/src/main/limits.ts`) and records each one
in the activity log without its query string. Format: a TypeScript array of lower-case host names.

Risk: a host that serves user content (for example a paste site or a URL shortener) would let a model reply send the
person anywhere (CWE-601).

## 2. Catalog search hosts

`CATALOG_HOSTS` in [`claude-ui/src/shared/catalog.ts`](../../claude-ui/src/shared/catalog.ts). Read by
`catalog.search` in the shell and by the shell's own request filter (section 5). A catalog request is made only when the
person types a search in Models › Get models, and only while Settings › Privacy › Search model catalogs
(`privacy.allowCatalogSearch`, off by default since 2026-11-23) is on; with the switch off the shell refuses every
catalog request.

| Source | Host | Why | Added |
|---|---|---|---|
| `huggingface` | `huggingface.co` | Search the Hugging Face Hub (`/api/models`), 30 results, sorted by downloads. | 2026-11-23, Models view (plan §5.4) |
| `ollama` | `ollama.com` | Reserved for the Ollama library. Ollama publishes no JSON search API (checked 2026-11-23: `/api/search` answers 404), so no request is made; the view offers "Open ollama.com/search" in the browser and pull by name through the local Ollama. | 2026-11-23 |

Rules: `https:` only, exact host, no credentials or port, redirects refused, the query trimmed to 100 characters and
URL-encoded, answers capped in size and time and normalised to at most 50 rows with links rebuilt from the model id
(CWE-918, CWE-601).

Models › Discover asks more catalogs, under the same switch. Its hosts are in `SourceId::allows_host`
([`claude-rust/core/src/model_sources.rs`](../../claude-rust/core/src/model_sources.rs)); a search sends:

| Source | Host of the search | What is sent |
|---|---|---|
| Hugging Face | `huggingface.co`, or the mirror from the settings | the words and filters |
| Docker Hub | `hub.docker.com` | the words |
| ModelScope | `www.modelscope.cn` | the words and filters |
| Civitai | `civitai.com` | the words and filters |
| Kaggle | `www.kaggle.com` | the words |
| Ollama | `registry.ollama.ai` | the model name that was typed |
| Cloud | `openrouter.ai` | nothing; the whole list is loaded and searched on this computer |
| LocalAI gallery | none | nothing; a copy of the gallery is searched on this computer |

"All sources" asks Hugging Face, Docker Hub and ModelScope at once. The text of the switch in Settings and in the first
setup is `CATALOG_SEARCH_SENDS` in `claude-ui/src/lib/hubModels.ts`; a test keeps every source in it, so change the text
when you add a source (CWE-359).

## 3. Content-Security-Policy of the app window

`STRICT_CSP` in [`claude-ui/src/shared/csp.ts`](../../claude-ui/src/shared/csp.ts). Written into the built
`index.html` by `claude-ui/vite.config.ts`, sent as a response header by the Electron `app://` handler
(`claude-electron/src/main/ui-files.ts`, which adds `frame-ancestors 'none'`), and sent as a header by the Tauri
shell from `tauri.conf.json` (`claude-rust/core/src/csp.rs` holds the Rust copy; every key of that file:
[`docs/configuration/claude-rust-tauri-conf.md`](../configuration/claude-rust-tauri-conf.md)).

| Directive | Value | Why |
|---|---|---|
| `default-src` | `'self'` | Anything not listed below comes only from the app itself. |
| `script-src` | `'self'` | Only the bundled scripts; no inline script, no `eval` (CWE-79, CWE-95). |
| `style-src` | `'self'` | Only the bundled style sheet; React sets `style` props through the CSSOM, so no `'unsafe-inline'`. |
| `img-src` | `'self' data:` | Bundled images and small inline icons. |
| `font-src` | `'self'` | Bundled fonts only; no font CDN. |
| `connect-src` | `'self' ipc: http://ipc.localhost` | The two Tauri 2 IPC origins. Electron talks to its shell over contextBridge, and its request filter (section 4) cancels `ipc:` and `http:` anyway. The Tauri shell sends `'self' ipc:` on Linux and macOS and adds `http://ipc.localhost` only on Windows, where WebView2 serves Tauri's IPC at that address; elsewhere it would only let the page send requests to port 80 on the loopback address (CWE-918; changed 2026-11-23, found by the end-to-end test). |
| `object-src` | `'none'` | No plugins. |
| `base-uri` | `'none'` | A page cannot change where relative links point. |
| `form-action` | `'none'` | No form posts anywhere. |
| `frame-src` | `'none'` | No frames inside the app. |
| `worker-src` | `'none'` | No workers or service workers. |
| `frame-ancestors` (header only) | `'none'` | The app cannot be framed (CWE-1021). Browsers ignore this directive in a meta tag. |

The `npm run dev` server alone uses a relaxed policy with `'unsafe-inline'` for hot reload; it is marked
INSECURE — DEV ONLY in `vite.config.ts` and never written into `dist/`.

## 4. Requests the app window may make (Electron)

`rendererRequestAllowed` in `claude-electron/src/main/ui-files.ts`,
installed as the window session's `onBeforeRequest` filter, a second line behind the CSP (CWE-918, NIST SC-7). This section describes the Electron shell, which was removed on 2026-11-24; the file is in git history at commit `4f9662b`.

| Allowed | Why | Added |
|---|---|---|
| `app://nexus/...` | The app's own files. | 2026-11-23, plan §9.3 |
| `blob:app://nexus/...` | Files the page itself created, for the settings export download. | 2026-11-23 |
| `data:image/...` | Small inline icons. | 2026-11-23 |
| `devtools://...` | Chromium's DevTools, only in an unpackaged build with `NEXUS_DESKTOP_DEV=1`. | 2026-11-23 |

Everything else is cancelled: `http:`, `https:`, `ws:`, `file:`, other schemes, and the local services on 127.0.0.1.
The page reaches services only through the bridge.

The `app://` handler serves `GET` and `HEAD` only, for files inside the bundled `ui/` folder, with these content
types (anything else is refused): `.html`, `.js`, `.mjs`, `.css`, `.json`, `.svg`, `.png`, `.ico`, `.woff2`, `.txt`.
Every response carries the CSP header, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
`Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`, a `Permissions-Policy` that
turns off camera, microphone, location, USB, serial, HID, Bluetooth and payment, and `Cache-Control: no-store`.

## 5. Requests the shell's own session may make (Electron)

`shellRequestAllowed` in the same file, installed on Electron's default session, which the app uses only for catalog
search. Allowed: `https:` to a catalog host from section 2 on the default port, with no credentials. Everything else
is cancelled, including Chromium's own background downloads. The spell-check dictionary download does not pass this
filter, so it is pointed at a `file:` URL the network loader refuses (`quietSpellChecker` in `main.ts`; found with a
network log on 2026-11-23, see the security log).

## 6. Window permissions

`hardenSession` in `claude-electron/src/main/main.ts`. This section describes the Electron shell, which was removed on 2026-11-24; the file is in git history at commit `4f9662b`.

| Permission | Decision | Why | Added |
|---|---|---|---|
| `clipboard-sanitized-write` from an `app://nexus/` page | allowed | Copy buttons: code blocks and client snippets, a conversation as Markdown, activity log lines, workflow evidence records. | 2026-11-23, plan §5.4 and §5.7 |
| Everything else: camera, microphone, location, notifications, clipboard read, MIDI, HID, serial, USB, and others | refused | Not needed (CWE-250, NIST AC-6). | 2026-11-23, plan §9.3 |
| Device permissions (`setDevicePermissionHandler`) | refused | Not needed. | 2026-11-23 |

Navigation away from the app, redirects, new windows, `<webview>` and frames are refused for every web contents
(`hardenContents`). Downloads are allowed only for `blob:app://nexus/` URLs and always go through the save dialog.

### 6a. Window rules of the Tauri shell (Tauri)

`claude-rust/core/src/window_rules.rs`, applied by `claude-rust/src-tauri/src/window.rs`; the page's Tauri commands
are limited by the capability ([`docs/files/claude-rust-capabilities.md`](claude-rust-capabilities.md)).

| Rule | Allowed | Why | Added |
|---|---|---|---|
| App origins (navigation and bridge callers) | `tauri://localhost` (Linux, macOS), `http://tauri.localhost` and `https://tauri.localhost` (Windows); in development builds only, `http://127.0.0.1:5173` | Tauri serves the bundled interface from these origins. The origin must match exactly: look-alikes such as `tauri.localhost.example`, other ports and addresses with a user name or password are refused (CWE-346). | 2026-11-23, plan §9.4 |
| Navigation | the app origins and `blob:` URLs of an app origin | Everything else, including `file://` from a dropped file and any remote page, is refused (CWE-601). | 2026-11-23 |
| New windows | none | An allow-listed https link (section 1) opens in the system browser through `app.openExternal`; any other link is dropped. | 2026-11-23 |
| Bridge callers | the window labelled `main` showing an app origin | Checked inside `bridge_call`, after Tauri's own capability check (CWE-346). | 2026-11-23 |
| Downloads | `blob:` URLs of an app origin (the settings export) | Saved in the Downloads folder under a cleaned name (no path parts, reserved Windows device names or control characters) that never replaces an existing file (CWE-22, CWE-73). | 2026-11-23 |
| Web permissions | microphone only, and only while dictation is armed | The microphone is granted to the app page while `voice.arm` holds its 130 s window (first arm per app run asks in a native dialog); requested by the owner for Develop dictation, added 2026-12-06 (DEV-29). Camera, location, notifications, clipboard reads, screen capture, MIDI, sensors and the rest are all denied (CWE-250, NIST AC-6). | 2026-11-23 |
| Drag and drop | no file paths | Tauri's drop events are turned off, so file paths are never sent to the page. | 2026-11-23 |

## 7. Bridge methods

`BRIDGE_METHODS` in [`claude-ui/src/bridge/methods.ts`](../../claude-ui/src/bridge/methods.ts): the only names the
page can call through the preload script (`window.nexusTransport`) and the main process (`nexus:call`). Any other
name is refused before the payload is read (CWE-749). The first 27 were added on 2026-11-23 for the redesign
(plan §4.6); the four `setup.*` methods were added the same day for the first-run wizard (plan §5.5, PR 4b), then
`services.keep`, `approvals.pending` and `approvals.decline` (PR 4c) and the two `updates.*` methods (2026-11-24, plan
§10.4), then the eight `workspace.*` methods of the chat Workspace (2026-11-24, desktop phase 7, plan P22/P51) and the five `connections.*` methods (2026-11-24, desktop phase 8,
plan P26), then `models.pick` (2026-11-30, Model Workshop intake), so there are 50. The Tauri shell checks the same list (`claude-rust/core/src/methods.rs`, parity-tested).

| Method | Purpose | Payload cap |
|---|---|---|
| `app.info` | Name, versions, data folder. | 4 KiB |
| `app.openExternal` | Open an allow-listed https link (section 1). | 4 KiB |
| `app.diagnostics` | Write the redacted support bundle. | 4 KiB |
| `services.list`, `services.start`, `services.stop`, `services.restart`, `services.logs` | Service supervisor. | 4 KiB |
| `services.keep` | Keep a service that was left running from the last session (Home's "Left running from last session" offer); written to Activity, starts and stops nothing. Added 2026-11-24, PR 4c. | 4 KiB |
| `proxy.call`, `runtime.call` | One named action of the proxy or runtime; the shared endpoint table turns it into a fixed method and path. The one larger action is `sweepRun` (a question over a whole document), because its body holds the document text. | 257 KiB; `sweepRun` 8 MiB + 64 KiB |
| `chat.start`, `chat.cancel` | Streamed chat through the proxy. Since 2026-11-30 a user message may carry `images`: at most 8 base64 PNG pictures, 6 MiB in all, checked in `core/src/chat.rs` (strict base64, PNG signature). Since 2026-12-07 `options.num_predict` (whole number 1..65,536; the app sends 2,048) and `thinkTokens` (DEV-18, 0..16,384, passed as `nexus_min_think_tokens`) are accepted. | 8 MiB + 64 KiB (was 2 MiB + 16 KiB), 4 KiB |
| `models.scan` | List model files in folders the person picked. | 193 KiB |
| `models.pull` | Download a model through the local Ollama (asks first). | 4 KiB |
| `models.pick` | `{ mode: "files" \| "folder" }`: open the operating system's Browse files (several) or Browse folder dialog and return only the allow-listed models in what was chosen (section 11c). The page never names a path. Drops on the window go through the same intake and arrive as a `drop` event. Added 2026-11-30 (Model Workshop intake). | 4 KiB |
| `catalog.search` | Search the Hugging Face Hub when the privacy switch allows it. | 4 KiB |
| `config.get`, `config.set`, `config.reset`, `config.exportJson`, `config.importJson` | Settings. | 4 KiB, 65 KiB, 4 KiB, 4 KiB, 129 KiB |
| `secrets.list`, `secrets.set`, `secrets.remove` | Keys: names and dates only, values are write-only. | 4 KiB, 33 KiB, 4 KiB |
| `approvals.pending`, `approvals.decline` | Activity's "Waiting for your answer" inbox: list the confirmations waiting (action, target, title, since; never the change itself), and decline one by its id. Only ids the shell made (random UUIDs) are accepted; there is no way to allow from the page. Added 2026-11-24, PR 4c. | 4 KiB |
| `audit.list`, `audit.verify` | Activity log and its hash-chain check. | 4 KiB |
| `vault.read`, `vault.write` | Encrypted app data slots (section 11). | 4 KiB, 8 MiB + 64 KiB |
| `setup.find` | First-run wizard: look for `nexus-proxy` and `nexus-runtime` (bundled copy, `target/release` of a named checkout, absolute `PATH` entries) and for settings to import. Reads names and file types only; runs nothing. | 4 KiB |
| `setup.checkProgram` | Run `<path> --version` for one found program, after a native confirmation that names the exact path (a copy bundled inside a packaged release build is checked without asking). The path must be absolute, end in the program's own name (`nexus-proxy` or `nexus-runtime`, `.exe` on Windows), not lie on a network share and be a runnable file; the version answer must name that program before it is shown (CWE-73, CWE-345, CWE-427). | 4 KiB |
| `setup.importPreview` | Read NEXUS Studio's or the other variant's settings once, from a fixed path the shell builds (never one from the page), and return the settings they would give plus what is left out. Nothing is saved. | 4 KiB |
| `setup.ollama` | Ask the person's Ollama on the saved loopback port for its version and models; the page cannot choose the port. | 4 KiB |
| `updates.check` | Ask the app's update feed once whether a newer version exists. Refused while Settings › Privacy › Check for updates (`privacy.allowUpdateChecks`, off by default) is off, and in a build without an update feed; the feed's version must be strict semantic-version text and its notes are cleaned and capped at 1,000 characters (CWE-20, CWE-451). Added 2026-11-24, plan §10.4. | 4 KiB |
| `updates.install` | Download, verify and install the version the last check in this session offered, and only after a native confirmation that names both versions. The updater checks the package's minisign signature (and the signed version) against the key built into the app before anything is installed; the page cannot name another version or package (CWE-494, CWE-807). Added 2026-11-24, plan §10.4. | 4 KiB |
| `workspace.list` | The folders attached to the chat Workspace in this run of the app (id, name, path). Folders are kept in memory only and are gone when the app closes. Added 2026-11-24, desktop phase 7. | 4 KiB |
| `workspace.attach` | Attach a folder the person typed, after a native confirmation that names the canonical folder. Refused before any dialog: a relative path, a missing folder, a whole drive, the home folder itself, a folder whose path contains a secret-store name (`.ssh`, `.git`, ...), or a ninth folder (CWE-22, NIST AC-6, CWE-770). Added 2026-11-24, desktop phase 7. | 4 KiB |
| `workspace.detach` | Remove an attached folder by its id (`ws_` and 16 hex characters, made by the shell). | 4 KiB |
| `workspace.files`, `workspace.read`, `workspace.search` | List (at most 5,000 files, 12 folders deep, links not followed), read (UTF-8 text without NUL, at most 1 MiB) and search (plain text, case-insensitive, at most 200 hits and 64 MiB read) inside an attached folder. Paths are relative, without `..`, `.`, empty parts or a drive, and the canonical file must stay inside the folder; names that usually hold keys are never opened (section 11a) (CWE-22, CWE-59, CWE-200, CWE-400, CWE-1333). Added 2026-11-24, desktop phase 7. | 4 KiB |
| `workspace.diff` | The line change between a file in an attached folder and new text, with the file's current SHA-256. Reads only. | 2 MiB + 8 KiB |
| `connections.list` | The switch and the saved connections (id, name, kind, address, key name; never a key). Added 2026-11-24, desktop phase 8. | 4 KiB |
| `connections.save` | Add or edit one connection. Checked by the shell (section 11b); a new connection, a new address or a different key asks in a native dialog that names the host and the key (CWE-522, CWE-862); at most 16 (64 since 2026-12-06). Added 2026-11-24, desktop phase 8. | 4 KiB |
| `connections.remove` | Remove one connection by id; recorded in Activity. Added 2026-11-24, desktop phase 8. | 4 KiB |
| `connections.setEnabled` | The Connections switch (off by default). Switching on asks in a native dialog listing the saved hosts; switching off does not ask and is recorded. Added 2026-11-24, desktop phase 8. | 4 KiB |
| `connections.test` | Ask one connection's `/v1/models` with its key: refused with E_PRIVACY_LOCK while the switch is off; https only, no redirects, certificate checks on, 10 s, 1 MiB; only allow-listed model ids come back; recorded with the host (CWE-918, CWE-295, CWE-400, NIST AU-2). Added 2026-11-24, desktop phase 8. | 4 KiB |
| `workspace.apply` | Save new text to a file in an attached folder after a native confirmation that names the file and shows the change; the decision is bound to the new text's SHA-256. The save is refused when the file no longer has the SHA-256 the person reviewed (before and again right before writing), a link at the target is never written through, and the file is written to a temporary file in the same folder and renamed over the target (CWE-347, CWE-367, CWE-59). Since 2026-12-07 (DEV-3) up to 4 missing inner folders (never hidden ones) are made after the confirmation, which names them first; each is made with create_dir, so a name that appears in between fails the save. Added 2026-11-24, desktop phase 7. | 2 MiB + 8 KiB |
| `connections.complete` | Send a Develop chat (text only, OpenAI-compatible `/v1/chat/completions`) to one saved P2P-AI or OpenAI-compatible connection: refused while the switch is off; asks in a native dialog once per connection per app run; pictures refused; messages checked like chat requests; https, no redirects, 180 s, 4 MiB reply; recorded with host and model only (CWE-359, CWE-918, NIST AC-4, AU-2). Added 2026-12-06, Develop DEV-27. | `MAX_IPC_PAYLOAD_BYTES` |
| `github.repo` | One repository's name, description, default branch and visibility from `https://api.github.com/repos/<owner>/<name>` (fixed host, re-checked before sending; owner/name allow-listed; optional key `GITHUB_TOKEN`; behind the Connections switch). Added 2026-12-06, Develop DEV-25. | 4 KiB |
| `github.tree` | The file list of a branch or commit (at most 5,000 entries; ref allow-listed; an empty ref means the default branch). Added 2026-12-06, DEV-25. | 4 KiB |
| `github.file` | One text file (path allow-listed, no `..`; at most 512 KiB; binary refused); recorded with repo and path. Added 2026-12-06, DEV-25. | 4 KiB |
| `web.search` | Search with the first (or the named) SearXNG or Brave Search connection; query at most 400 characters, at most 10 results; recorded with the host only (no query). Added 2026-12-06, Develop DEV-26. | 4 KiB |
| `web.fetch` | Read one public https page as text: see section 11d. Added 2026-12-06, DEV-26. | 4 KiB |
| `mcp.tools` | List a connector's tools (saved Connection of kind `mcp`; behind the Connections switch; key or OAuth tokens from the key store; at most 5 pages, 200 tools, names allow-listed, descriptions cut to 1,000 characters, schemas to 8 KiB). Added 2026-12-06, Develop DEV-31. | 4 KiB |
| `mcp.call` | Run one connector tool: asks in a native dialog every time showing connector, tool and arguments; arguments at most 64 KiB; text result at most 64 KiB (media left out); 60 s; audit keeps host and tool only. Added 2026-12-06, DEV-31. | 128 KiB |
| `mcp.signIn` | OAuth 2.1 sign-in for a connector: section 11e. Added 2026-12-06, DEV-31. | 4 KiB |
| `mcp.signOut` | Forget a connector's OAuth tokens and session; recorded in Activity. Added 2026-12-06, DEV-31. | 4 KiB |
| `localMcp.list` | Saved local connectors, which run, and this computer's isolation (`bubblewrap` or `none`). Added 2026-12-06, DEV-36. `mcp.tools` and `mcp.call` take their `stdio-` ids (section 11g). | 4 KiB |
| `localMcp.save` | Add or edit a local connector: argv (1 to 32 parts, 512 characters each, no shells, sudo, inline code or control characters), up to 8 key-to-variable mappings, up to 4 absolute folders (never `/`, a whole drive or a whole network share), network on/off; asks in a native dialog showing all of it; recorded. Added 2026-12-06, DEV-36. | 64 KiB |
| `localMcp.remove` | Stop and forget a local connector; recorded. Added 2026-12-06, DEV-36. | 4 KiB |
| `localMcp.stop` | Stop a running local connector. Added 2026-12-06, DEV-36. | 4 KiB |
| `voice.arm` | Open (or close) the 130 s microphone window for dictation; asks once per app run. Added 2026-12-06, DEV-29. | 4 KiB |
| `voice.transcribe` | Send a checked WAV (base64, at most 4 MiB decoded) to the local runtime's transcription route. Added 2026-12-06, DEV-29. | 6 MiB |
| `voice.speak` | Read up to 1000 characters aloud through the local runtime's text-to-speech; returns a checked WAV (base64). Added 2026-12-07, DEV-29b. | 16 KiB |

Caps are in `method_payload_bytes` and `DEFAULT_PAYLOAD_BYTES` in `claude-rust/core/src/limits.rs` (the removed
Electron shell kept them in `src/main/limits.ts`; the caps of methods added after it was removed are listed in
`POST_FREEZE_METHODS_WITH_OWN_CAP`). A new method
exposes a new privileged capability to the page: it needs its own validation, cap, test and a row here.

## 8. Actions that ask the person first

A native dialog (Cancel is the default and the answer when it times out after 120 s) shows what will happen; the
decision is bound to the SHA-256 of the exact request and written to the activity log, so a compromised page cannot
skip consent or swap the request after approval (CWE-862, NIST AC-3, AU-2).

`SENSITIVE_PROXY_ACTIONS` and `SENSITIVE_RUNTIME_ACTIONS` in
[`claude-ui/src/bridge/types.ts`](../../claude-ui/src/bridge/types.ts):

| Action | Why it asks | Added |
|---|---|---|
| `proxy.statePrune` | Deletes stored engine state. | 2026-11-23 |
| `proxy.memoriesDelete` | Deletes a memory; cannot be undone. | 2026-11-23 |
| `proxy.failuresClear` | The engine forgets failed tool calls and may retry them. | 2026-11-23 |
| `proxy.toolsExecute` | Runs an MCP tool. | 2026-11-23 |
| `proxy.workflowsExecute` | Runs a chain of tools. | 2026-11-23 |
| `proxy.configSet`, `proxy.configReset` | Live tuning can replace the engine's system instructions or turn off its guards. | 2026-11-23 (fourth plan pass) |
| `runtime.safeguardsToggle`, `runtime.safeguardsProfile` | Turns runtime safeguards on or off. | 2026-11-23 |
| `runtime.governorSet` | Changes the resource governor's limits. | 2026-11-23 |
| `runtime.sweepPeersAdd`, `runtime.sweepPeersRemove` | Changes which peers the runtime talks to. | 2026-11-23 |
| `runtime.tuneForDeviceApply` | Applies a device tuning profile. | 2026-11-23 |
| `proxy.sessionRootSet` | Gives one chat session's built-in file tools a folder on disk (or removes it); the dialog shows the exact folder. | 2026-11-24 (desktop phase 7) |
| `runtime.modelLabelSet` | Saves an owner-local `"You said"` label/note on a model file (`UNX-SR-09`). | 2026-11-26 (desktop phase 11) |
| `runtime.offlineSet` | Changes the runtime's Offline Mode egress policy (`DR-28`). | 2026-11-26 (desktop phase 11) |
| `runtime.compositeCreate` | Writes a signed `.nxm` v2.1 composite container file (`UNX-P2`). | 2026-11-26 (desktop phase 11) |
| `runtime.productionRecordCreate` | Records a `ProductionRecordV1` lineage & speaker-consent manifest (`UNX-P9`). | 2026-11-26 (desktop phase 11) |
| `runtime.loraTrain` | Starts native LoRA training of a `.nexus` model (long CPU and memory use; writes a signed `.nxu`). Owner request, thread "Bring all new features into the desktop app". | 2026-11-30 |
| `runtime.adapterSet` | Installs or removes a model's chat adapter: every answer of that model changes. Same request. | 2026-11-30 |
| `runtime.growStart` | Starts a model grow job (depth, widen or MoE): reads local GGUF models and writes a large new model into the models folder. Same request. | 2026-11-30 |
| `runtime.passiveSet` | Turns background (passive) training of a listed model on or off: the machine trains while idle. Same request. | 2026-11-30 |
| `runtime.aggregateStart` | Combines received `.nxu` updates for a model into one new update signed with this computer's key (aggregate job). Same request. | 2026-11-30 |
| `runtime.networkTrainingSet` | Turns network training of a model on or off, and its sharing: the machine receives signed updates from other computers for that model and, with sharing on, publishes its merged rounds and its own enabled update. Owner request, thread "Plan passive and public network training" (NT-09). | 2026-12-02 |
| `runtime.lessonsSet` | Changes the level of lessons between the models of this computer, or starts one lesson now: the machine trains while idle and signs the results with its key. Only `level` and `run` are forwarded; models, folders and limits stay in the person's file. Owner request, thread "Plan autonomous decentralized distillation training" (DST-7). | 2026-12-26 |
| `runtime.generationsSet` | Enables, disables or deletes a stored adapter generation of a model: every later answer of that model changes. Only `enable`, `disable` and `delete` are accepted from the window; `add` (a path or job id) is refused by the endpoint table. Same request (NT-09). | 2026-12-02 |

Also confirmed by the bridge (`claude-electron/src/main/bridge.ts`): `models.pull`; `config.reset`;
`config.importJson`; `secrets.remove`; `setup.checkProgram` (added 2026-11-23, PR 4b: running a program found on
the computer, except the copy bundled inside a packaged release build); `updates.install` (added 2026-11-24, plan
§10.4: installing an update); `workspace.attach` and `workspace.apply` (added 2026-11-24, desktop phase 7: letting
the chat read a folder, and saving an edit there); `connections.save` for a new connection, address or key and
`connections.setEnabled` when switching on (added 2026-11-24, desktop phase 8: a key may go to that host); and `config.set` when the change is sensitive by `configChanges` in
[`claude-ui/src/shared/config-diff.ts`](../../claude-ui/src/shared/config-diff.ts): a service's `binary` or `args`,
an added or edited MCP server, a newly allowed tool, a lower risk level for an allowed tool, new engine system
instructions, a new engine state file (`engineStatePath`, added 2026-11-23, PR 4b), or turning off one of the guards
`failure_loop_guard`, `strict_schema_validation`, `require_fact_provenance`. Removals and stricter settings do not ask.

Risk: moving an action out of these lists lets the page do it silently.

## 9. Governor "what if" fields

`GOVERNOR_SAMPLE_KEYS` in [`claude-ui/src/shared/endpoints.ts`](../../claude-ui/src/shared/endpoints.ts): the only
fields `runtime.governorEvaluate` forwards: `observed_cpu_pct`, `observed_gpu_pct`, `observed_ram_mb`, `prompt`,
`turn_nonce`, `connected_peer_count`. The runtime's evaluate route also accepts `config`, `model_growth_delta_b` and
`active_context_tokens`, which change stored settings; forwarding them would let a call that does not ask bypass the
`governorSet` confirmation (CWE-915, mass assignment). Added 2026-11-23 (fourth plan pass, Runtime view).

## 10. Service flags the app sets itself

`RESERVED_FLAGS` in [`claude-ui/src/shared/config.ts`](../../claude-ui/src/shared/config.ts). Extra `args` in the
settings file may not repeat them (as `--flag` or `--flag=value`), so a settings change or an imported file cannot
expose a service on the network or point it at another database (NIST SC-7, CWE-15).

| Service | Reserved flags | Added |
|---|---|---|
| `proxy` | `--host`, `--port`, `--db-path`, `--ollama-url`, `--mock-ollama` | 2026-11-23 |
| `proxy` | `--runtime-url` (the app points chat at its own native runtime; an argument must not repoint it) | 2026-11-30 |
| `runtime` | `--host`, `--port`, `--models-dir` | 2026-11-23 |
| `gateway` | none (configured through environment variables the app sets) | 2026-11-23 |

## 11. Other fixed lists

| List | Where | Entries | Why | Added |
|---|---|---|---|---|
| Environment removed from services | `childEnv` in `claude-electron/src/main/spawn.ts` (Rust: `child_env` in `claude-rust/core/src/netenv.rs`) | `NODE_OPTIONS`, every `ELECTRON_*`, every inherited `NEXUS_*`; on Windows in every spelling (names compared with the full Unicode upper case) | Options from outside the app must not preload code or change a service's address, database or upstream (CWE-15, CWE-454, CWE-178). | 2026-11-23 |
| Loopback names added to `NO_PROXY` and `no_proxy` | `LOOPBACK_NAMES` in the same file | `127.0.0.1`, `localhost`, `::1` | Traffic between the services (prompts, tool results) must never reach an HTTP proxy from the environment (CWE-668). Existing entries are kept; duplicates are dropped case-insensitively. | 2026-11-23 |
| Vault slots | `VAULT_NAMES` in `claude-ui/src/bridge/types.ts` | `conversations`, `ledger`, `workflows`, `prompts` | Slot names never come from a path (CWE-22). | 2026-11-23, plan §4.7 |
| Shell-only vault slots | `SHELL_SLOTS` in `claude-rust/core/src/vault.rs` | `connections` | Read and written only by the shell; `vault.read` / `vault.write` refuse them, so the window cannot point a key at another host behind the person's back (CWE-639, CWE-522). | 2026-11-24, desktop phase 8 |
| Refused key-store backends (Linux) | `WEAK_BACKENDS` in `claude-electron/src/main/electron-adapters.ts` | `basic_text`, `unknown` | These only obfuscate; keys and the vault key are never stored that way (CWE-312). | 2026-11-23, plan §9.3 |

### 11a. Workspace deny-list and skipped folders

`is_blocked` and `SKIPPED_DIRS` in [`claude-rust/core/src/workspace.rs`](../../claude-rust/core/src/workspace.rs),
added 2026-11-24 (desktop phase 7, chat Workspace P22/P51) by the NEXUS Desktop redesign thread.

| Entry | Kind | Why |
|---|---|---|
| `.git`, `.ssh`, `.gnupg`, `.aws`, `.azure`, `.kube`, `.docker` | folder never entered, read or written | Repository internals and credential stores; a chat has no need for them and their contents could reach a model prompt (CWE-200, CWE-538). |
| `.env`, `.env.*` | file never opened | Usually holds tokens and passwords. |
| `.npmrc`, `.netrc`, `.pypirc`, `.git-credentials`, `credentials`, `credentials.json`, `.htpasswd` | file never opened | Package-registry, network and cloud credentials. |
| `id_rsa*`, `id_ecdsa*`, `id_ed25519*`, `id_dsa*` | file never opened | SSH private keys. |
| `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `*.gpg`, `*.asc` | file never opened | Private keys, key stores and password databases. |
| `node_modules`, `target`, `dist`, `build`, `.venv`, `venv`, `__pycache__`, `.next`, `.cache`, and every other folder starting with `.` | folder skipped by list and search only | Large generated folders; skipping them keeps listing inside its caps. Not a security control: a file inside them can still be read by its path unless its name is on the list above. |

Names are compared in lower case. The list is defence in depth next to the person's own choice of folder: a key
saved under another name is not recognised, so attach project folders, not folders that hold keys. Changing the
list needs review by the app's maintainers; removing an entry lets the chat read that kind of file.

### 11c. Model intake allow-list (drag and drop, Browse files, Browse folder)

`claude-rust/core/src/model_intake.rs` and `models::format_of` (added 2026-11-30 at the owner's request, so the
Workshop's Convert, Merge and Fuse pages can take dropped or browsed files and folders):

| Entry | Why it is there |
|---|---|
| `.gguf` | llama.cpp / Ollama / LM Studio weights; read by convert and fuse. |
| `.safetensors`, `.safetensors.index.json` | Hugging Face weights; the index stands for a sharded model (its shards are hidden). |
| `.nxm`, `.nexus` | NEXUS models (listed; Convert says they are already converted). |
| `.onnx`, `.npy`, `.npz` | Listed for the Models view; not convertible yet (the page says so). |
| `.pt`, `.pth`, `pytorch_model.bin`, `pytorch_model-NNNNN-of-NNNNN.bin` | PyTorch weights for the sandboxed converter. |
| `sha256-<64 hex>` with the `GGUF` magic | Ollama blobs; the first 4 bytes are read to tell weights from Ollama's small text blobs. Named from Ollama's manifests (at most 4,000 files of 256 KiB). |

Refused always: links given directly (a dropped shortcut or symlink), linked folders inside a dropped folder, linked
files whose real path leaves the dropped folder, anything that is not a regular file, files under 1 KiB, more than 64
items per drop, more than 512 results. Changing the list exposes new file types to the runtime's jobs, so changes
need review by the code owner and a row here with the date and the reason.

### 11b. Connection addresses

`check_base_url` in [`claude-rust/core/src/connections.rs`](../../claude-rust/core/src/connections.rs), added
2026-11-24 (desktop phase 8, P26) by the NEXUS Desktop redesign thread.

| Rule | Why |
|---|---|
| Scheme `https` only | A key is never sent in the clear (CWE-319, NIST SC-8). |
| No user name or password in the address | Keys belong in the key store, not in a saved address (CWE-522). |
| No `?` or `#` part, at most 512 characters | Nothing extra rides along with the test request (CWE-20). |
| Refused hosts: `localhost`, `*.localhost`, loopback, unspecified, broadcast, IPv4-mapped IPv6, link-local (`169.254.0.0/16`, `fe80::/10`) | A saved connection must not reach this computer's own services or a cloud metadata address with a key attached (CWE-918). |

A host name that resolves to a private or loopback address is not detected (DNS is not checked before the request),
so only add services you trust. Loosening a rule needs review by the app's maintainers.

Added 2026-12-06 (Develop DEV-33, owner request): kind `local` uses `check_local_url` instead: http or https; the
host must be `localhost`, `127.0.0.0/8`, `::1`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`
(IP literals only, so DNS cannot redirect it); no credentials, query or fragment; a key over plain http only to
loopback. The shared fetcher picks its client per request (`ReqwestFetcher::client_for`): plain http only for those
hosts, through a client that never uses the system proxy; https elsewhere through the https-only client. Kinds
`gitlab` and `gitea` (self-hosted code servers, DEV-34) use the normal https rules.

Added 2026-12-06 (Develop DEV-30): kind `mcp` (a remote MCP server; the same address rules). Request addresses are
joined like the OpenAI SDKs (`api_url`): an address with a path gets `/<route>`, a bare host gets `/v1/<route>`.

Added 2026-12-06 (Develop DEV-26): kinds `searxng` (any https address, JSON search output must be on) and `brave`
(address must be `https://api.search.brave.com` and a key must be picked).

### 11d. Web page reads (`web.fetch`)

`check_page_url` and `is_public_ip` in [`claude-rust/core/src/web.rs`](../../claude-rust/core/src/web.rs) and
`fetch_public_page` in `catalog_search.rs`, added 2026-12-06 by the Develop thread (owner request for web search and
Research).

| Rule | Why |
|---|---|
| `https`, port 443, no user name or password | No clear text, no odd ports, no credentials in addresses (CWE-319, CWE-522). |
| Domain names only: no IP literals, no `localhost`, `*.local`, `*.internal`, `*.localhost` | Obvious local targets refused before any lookup (CWE-918). |
| DNS resolved once; every address must be public (refused: private, loopback, link-local, CGNAT `100.64/10`, multicast, broadcast, documentation, `fc00::/7`, `fe80::/10`, IPv4-mapped and NAT64 `64:ff9b::/96`) and the connection is pinned to those addresses | Stops SSRF to the local network and DNS rebinding between check and connect (CWE-918, CWE-367). |
| At most 3 redirects, each checked the same way | A public page cannot bounce the request inward. |
| 2 MiB read cap, text types only (`text/*`, XHTML, JSON, XML), 60,000 characters of text kept | CWE-400. |

Loosening a rule needs review by the app's maintainers.

### 11e. Connector sign-in (`mcp.signIn`)

`mcp_oauth.rs` and `mcp_bridge.rs` in [`claude-rust/core/src/`](../../claude-rust/core/src/), added 2026-12-06 by
the Develop thread (owner request: Claude's default connectors and more).

| Rule | Why |
|---|---|
| Metadata from the connector's `WWW-Authenticate` `resource_metadata` or its well-known paths (RFC 9728), then the authorization server's (RFC 8414); `S256` must be listed | No sign-in without PKCE (RFC 9700, CWE-352). |
| Every metadata, registration, authorization and token endpoint: https, no credentials or fragment, not `localhost`, IP literals only when public | Sign-in steps cannot be pointed at this computer or the local network (CWE-918). |
| The protected resource named by the metadata must match the connector address; the token request carries `resource` (RFC 8707) | Tokens are bound to that connector and not reused elsewhere (CWE-522). |
| Dynamic client registration (RFC 7591) as a public client; redirect `http://127.0.0.1:<random port>/callback` (RFC 8252) | No client secret to keep; nothing listens beyond loopback. |
| A native dialog ("Sign in to …?") before the browser opens; the opener takes https only, no leading `-`, no control characters | The person decides; the opener cannot be turned into a program launch (CWE-88). |
| Callback listener: loopback peers only, `GET /callback` only, 8 KiB request head, at most 32 connections, 5 minutes; `state` compared in constant time; the reply page has a CSP and no script | Stray or forged callbacks are refused (CWE-352, CWE-400, CWE-208). |
| Tokens stored in the key store as `mcp-oauth.<connection id>`, refreshed 60 s before expiry; Sign out removes them | Tokens stay with other keys and never reach the page (NIST IA-5, CWE-312). |

The opener is the one exception to section 1's host allow-list: it opens the address the connector's own
authorization server names, after the person allowed the dialog that names that host. Loosening any rule needs
review by the app's maintainers.

### 11f. Code hosts other than GitHub (`github.*` with `host/path`)

`forge.rs` and the forge part of `github_bridge.rs` in [`claude-rust/core/src/`](../../claude-rust/core/src/),
added 2026-12-06 by the Develop thread (owner request: open source GitHub alternatives).

| Entry | API | Stored key | Why it is there |
|---|---|---|---|
| `gitlab.com` | GitLab REST v4 (`/api/v4`) | `GITLAB_TOKEN` | Largest public GitLab; owner request 2026-12-06. |
| `codeberg.org` | Forgejo / Gitea REST v1 (`/api/v1`) | `CODEBERG_TOKEN` | Main public Forgejo host; owner request 2026-12-06. |
| `gitea.com` | Gitea REST v1 | `GITEA_TOKEN` | Gitea's own public host; owner request 2026-12-06. |
| A saved Connection of kind `gitlab` or `gitea` | as its kind | the connection's own key | Self-hosted servers; matched by exact host and port. |

Any other host is refused before a request is made. Adding a public host here needs a code change and review; a
self-hosted server is added by the person under Connections (the save asks in a native dialog).

### 11h. Credit comparison sources (`develop.act creditCompare`)

`SOURCE_HOSTS`, `raw_source_url` and `robots_allows` in
[`claude-rust/core/src/credit_match.rs`](../../claude-rust/core/src/credit_match.rs), added 2026-12-07 by the Develop
thread (plan DEV-12, owner's Develop plan: "fetch candidate upstream files (allow-listed hosts, robots-aware, size
caps)").

| Entry | Paths accepted | Why it is there |
|---|---|---|
| `raw.githubusercontent.com` | `/{owner}/{repo}/{ref}/{path}`; `github.com/…/blob/…` links are rewritten here | GitHub raw files, the most common upstream. |
| `gist.githubusercontent.com` | raw gist files | Snippets are often copied from gists. |
| `gitlab.com` | `/-/raw/` (rewritten from `/-/blob/`) | Same hosts as 11f. |
| `codeberg.org`, `gitea.com` | `/raw/` (rewritten from `/src/`) | Same hosts as 11f. Codeberg's robots.txt disallows `/*/*/raw/` today, so it is refused there. |

| Rule | Why |
|---|---|
| Person only (the model actor is refused), Connections must be on, a click per fetch | The person decides when the app reaches the internet (NIST AC-6, SC-7). |
| https, no user info, port or query; host re-checked after rewriting | CWE-918, CWE-522. |
| `robots.txt` read first (64 KiB cap); 4xx = no rules, 5xx or no answer = do not fetch; groups for `nexus-desktop` or `*`, longest rule wins (RFC 9309) | Robots-aware, as the plan asks. |
| No redirects followed; 512 KiB file cap, 15 s timeout; 24 MiB of local source compared | CWE-601, CWE-400. |
| The activity log keeps the host only | AU-2 without recording which project file was compared. |

Adding a host needs a code change and review.

### 11g. Local connectors (`localMcp.*`, `mcp.*` with `stdio-` ids)

`mcp_stdio.rs` and `local_mcp_bridge.rs` in [`claude-rust/core/src/`](../../claude-rust/core/src/), added 2026-12-06 by
the Develop thread (owner request: what Antigravity, LM Studio and AnythingLLM support; plan DEV-36). Changing any list
below changes what a local program can see or do and needs review.

| List | Entries | Why |
|---|---|---|
| bubblewrap paths | `/usr/bin/bwrap`, `/bin/bwrap`, `/usr/local/bin/bwrap` | Fixed system paths only, never PATH (CWE-427). |
| macOS sandbox | `/usr/bin/sandbox-exec` with `SEATBELT_PROFILE` (mcp_stdio.rs); paths only as `-D` parameters `HOME`, `WORK`, `F0..F3`, `T0..T7` | Paths never enter the profile text (CWE-94); added 2026-12-06 (coordinator relay of the owner's "continue"). |
| Windows Job Object caps | kill on close, 64 processes, 4 GiB job memory, die on unhandled exception | Whole process tree ends with the connector (CWE-404, CWE-400); added 2026-12-06. |
| Variables passed from the app | `PATH`, `LANG`, `LC_ALL`, `SYSTEMROOT`, `WINDIR`, `PATHEXT` | Programs need them to start; no keys. |
| Passed only with the network on | `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` (and lower case), `SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `UV_NATIVE_TLS` | Package downloads behind a company proxy; certificate files under home are shared read-only. |
| Set by the app | `HOME`, `USERPROFILE` = the connector's folder; `TMPDIR`, `TEMP`, `TMP`, `APPDATA`, `LOCALAPPDATA`, `npm_config_cache`, `UV_CACHE_DIR` inside it; `NO_COLOR=1`, `npm_config_update_notifier=false` | Keeps caches and writes in the connector's own folder. |
| Variables a key may not set | `PATH`, `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `TMPDIR`, `TEMP`, `TMP`, `NODE_OPTIONS`, `NODE_PATH`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `PERL5LIB`, `RUBYOPT`, `BASH_ENV`, `ENV`, `IFS`, `SHELLOPTS`, and any `LD_*`, `DYLD_*`, `NPM_CONFIG_*`, `UV_*` | They change how programs find and load code (CWE-427). |
| Shared read-only from home (Linux) | PATH entries under home (the toolchain folder above a `bin` entry, never home or `~/.local` whole), `~/.local/share/uv` | So `node`/`npx` from nvm or volta and uv's Pythons start inside the sandbox. |
| UI presets (`claude-ui/src/lib/localConnectors.ts`) | the nine servers listed in features/develop-tab.md, exact versions | Common servers in Claude Desktop, LM Studio and AnythingLLM docs; pinned for supply chain (NIST SP 800-161); OSV.dev clean 2026-12-06. |

