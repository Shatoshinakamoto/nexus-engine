# `claude-desktop.json`: NEXUS Desktop (redesign) settings

> **2026-11-24:** the Electron shell (`claude-electron/`) was removed in plan section 11.2 step N5. Its rows below
> are kept because its data folder may still exist on test machines and NEXUS Desktop imports its settings file;
> the app in use is the Tauri one.

## Location, format and loading

| Shell | Default location |
|---|---|
| claude-electron | `<app data>/dev.nexusengine.claude-electron/claude-desktop.json` (Linux `~/.config/…`, macOS `~/Library/Application Support/…`, Windows `%APPDATA%\…`), or `<folder>/claude-desktop.json` with `--nexus-data-dir=<absolute folder>` |
| claude-rust (universal NEXUS Desktop) | `<app data>/dev.nexusengine.nexus-desktop/claude-desktop.json` (Linux `~/.local/share/…` or `$XDG_DATA_HOME/…`, macOS `~/Library/Application Support/…`, Windows `%APPDATA%\…`), or `<folder>/claude-desktop.json` with `--nexus-data-dir=<absolute folder>`; the format and the validator are the same (ported to `claude-rust/core/src/config.rs`, parity-tested) |

- Format: one JSON object, at most 64 KiB, UTF-8. Comments are not allowed (JSON), so every key is described here.
- Validation: `claude-ui/src/shared/config.ts` (`validateConfig`), used by the interface and the Electron main
  process, and its Rust port `claude-rust/core/src/config.rs` (`claude-rust/core/tests/parity.rs` checks that both
  give the same answers). Every key is checked for type, range, length and format; unknown keys are dropped; a
  missing key takes its default. The first bad key is named in the error.
- Loading: read once at start-up with a size cap and without following symbolic links. A damaged or invalid file
  is kept as `claude-desktop.invalid-<time>.json` and the defaults are used (the app says so). A file written by a
  newer version (`version` greater than 1) is left untouched: the app runs with defaults and refuses to save until
  it is updated.
- Changes: made in Settings (draft, review, save). Each save is atomic (temporary file, flush, rename), mode 0600,
  and the previous 10 versions are kept in `config-history/`. The shortcut applies at once; service settings,
  ports included, apply the next time the service starts (restart a running service to use them). Editing the
  file by hand while the app runs is not supported: the next save overwrites it.
- Sensitive changes need a native confirmation (see "Security impact"); importing a file or resetting always asks
  when anything changes. Each decision is in the audit log.
- Secrets never go in this file. API keys and tokens live in the OS key store (Settings › Keys) and are referenced
  as `${secret:NAME}` in MCP server environments.

## Keys

### Top level

| Key | Type | Default | Allowed | Required | Description |
|---|---|---|---|---|---|
| `version` | integer | `1` | `1` | no | Format version. |
| `services` | object | see below | | no | The local services the app runs. |
| `mockUpstream` | boolean | `false` | | no | `true` starts nexus-proxy with `--mock-ollama`: answers come from a built-in fixed mock and not from a model, so the app can be tried without one. Off since 2026-11-29: chats go to your Ollama and to the runtime's models. Settings shows it as "Offline demo replies". |
| `modelLibraryDir` | string (left out when not set) | not set | an absolute folder path (`/…` or `X:\…`), at most 1,024 characters, without `..` and without control, bidirectional or zero-width characters; empty means not set | no | Settings › Models › Model downloads folder (added 2026-12-13, PC finding). Folder for Discover downloads (`<dir>/hf`, `<dir>/<source>`), imported files (`<dir>/imported`) and the runtime's model library (passed as `NEXUS_LIBRARY_DIR`). Not set: `~/.cache/nexus/models`. Written last in the file and only when set. Takes effect the next time NEXUS Desktop starts; files already downloaded stay where they are and stay listed (the runtime lists the chosen folder and the default one). |
| `engineStatePath` | string or null | `null` | null (or empty), or an absolute path to a `.db`, `.sqlite` or `.sqlite3` file, at most 1,024 characters, without `..` and without control, bidirectional or zero-width characters | no | The proxy's engine state file (`--db-path`: memories, tool cards, artifacts). `null` means the app's own `<data folder>/services/nexus_state.db`. Set by "Keep using your existing engine state" when importing NEXUS Studio's settings, or in Settings › Services › Engine state. Before every proxy start the shell checks the file again (see "Security impact") and refuses to start the proxy if the check fails. |
| `setupDone` | boolean | `false` | | no | `true` once the first-run setup was finished or skipped. Until then the setup wizard opens at every start and **no service starts by itself**. A settings file written before this key existed has no `setupDone`, so the wizard opens once. Settings › Advanced › "Run setup again" opens the wizard without changing this key. |
| `modelRoots` | string[] | `[]` | at most 16 absolute paths (or `~/…`), 1,024 characters each | no | Extra folders for Models › On this computer. The usual folders (`~/models`, `~/.cache/nexus/models`, the Hugging Face cache, Ollama's and LM Studio's model folders) are always scanned. The first folder listed is also the runtime's models folder (`--models-dir`); with none, the runtime uses `models/` in the data folder. |
| `appearance` | object | | | no | Look of the interface. |
| `chat` | object | | | no | Chat defaults. |
| `privacy` | object | | | no | What may use the internet. |
| `shortcuts` | object | | | no | Global keyboard shortcut. |
| `mcp` | object | | | no | MCP servers, allowed tools and their risk levels. |
| `tuning` | object | `{}` | | no | Saved live tuning for nexus-proxy, re-applied when the proxy starts. |
| `agentBrowserRuns` | boolean (left out when `false`) | `false` | `true`, `false` | no | Tools › Browser agent › Requests from agents (added 2026-12-26, `NTI-110`). `true`: the app starts nexus-proxy with `NEXUS_BROWSER_AGENT=1`, so an agent that uses the proxy's tools can ask for a browser run. A request only waits; the person starts each one in a native dialog ([feature page](../features/browser-agent.md#agents-that-ask-for-a-run-nti-110)). Restart the proxy after a change. |

### `services.proxy`, `services.runtime`, `services.gateway`

| Key | Type | Default (proxy / runtime / gateway) | Allowed | Description |
|---|---|---|---|---|
| `enabled` | boolean | `true` / `true` / `false` | | The app may start this service. |
| `autoStart` | boolean | `true` / `false` / `false` | | Started with the app. |
| `binary` | string | `nexus-proxy` / `nexus-runtime` / `node` | a bare program name (letters, digits, `._-`, at most 64) or an absolute path without shell characters or `..` | Program to run. Bare names are looked up in the bundled `bin/` (packaged) or `target/release/` (development), then in absolute `PATH` entries. The Electron shell runs the gateway with its own Node.js and ignores `binary` for it. For the gateway the Tauri shell needs Node.js 22.13 or newer (23.4+ or 24+ also work): it asks `<binary> --version` at every start of the gateway and refuses an older or unreadable one (state Unavailable, with the next step), because the gateway keeps its state with `node:sqlite`. |
| `port` | integer | `11435` / `11436` / `11437` | 1024–65535, different for every service | Loopback port. |
| `args` | string[] | `[]` | at most 32, 512 characters each, no control characters; reserved flags refused | Extra arguments, passed as a list (never through a shell). For the runtime, Settings › Services › NEXUS runtime › "Memory to plan model layers with" writes `--ram-budget-mb N` here (256 to 16,777,216 MiB; added 2026-11-30), and "Chats served at once" writes `--max-sessions N` (1 to 64; added 2026-12-02; security: bounded, the runtime's KV page budget still caps memory). "CPU threads" writes `--cpu-threads N` (1 to 64; added 2026-12-26; empty: the runtime decides). `--gpu-share-pct` and `--max-concurrent-models`, which builds of 24 to 26 December wrote here, do not exist in the runtime: they are left out at the start, and the field offers to remove them. |

Reserved flags (the app sets them itself and refuses them in `args`): proxy `--host`, `--port`, `--db-path`,
`--ollama-url`, `--runtime-url` (added 2026-11-30; set to the runtime's loopback port while `services.runtime.enabled`),
`--mock-ollama`; runtime `--host`, `--port`, `--models-dir`.

### `services.ollama`

| Key | Type | Default | Allowed | Description |
|---|---|---|---|---|
| `port` | integer | `11434` | 1024–65535 | Where the person's Ollama listens (the app never starts or stops Ollama). |

### `appearance`

| Key | Type | Default | Allowed | Description |
|---|---|---|---|---|
| `theme` | string | `system` | `system`, `light`, `dark` | Colour theme. |
| `density` | string | `comfortable` | `comfortable`, `compact` | Spacing. |
| `reduceMotion` | boolean | `false` | | Turns off animations (the system setting is honoured too). |

### `chat`

| Key | Type | Default | Allowed | Description |
|---|---|---|---|---|
| `defaultModel` | string | `""` | up to 256 of `A-Z a-z 0-9 . _ : / @ -` | Model chosen for new chats. |
| `temperature` | number | `0.7` | 0–2 | Default sampling temperature. |
| `showReceipts` | boolean | `true` | | Shows the per-reply receipt (tokens saved, prefix hash, mode). |
| `keepHistory` | boolean | `true` | | Saves conversations in the encrypted vault. When `false`, the shell also refuses vault writes of conversations. |

### `privacy`

| Key | Type | Default | Allowed | Description |
|---|---|---|---|---|
| `allowCatalogSearch` | boolean | `false` (was `true` before 2026-11-23) | | Models › Get models and Discover may ask the model catalogs when you search: Hugging Face (or your mirror), Docker Hub, ModelScope, Civitai and Kaggle get the words you type, Ollama's registry the model name; from OpenRouter the whole list is loaded without your words. Every host is listed in [claude-desktop-allowlists.md](../files/claude-desktop-allowlists.md). Off by default, so a fresh install sends nothing until the person turns it on (in the setup wizard's Privacy step or in Settings › Privacy). Existing settings files keep their value. |
| `allowUpdateChecks` | boolean | `false` | | Settings › Privacy › Check for updates. When on, Settings › Privacy › Check now asks the app's update feed once (no background checks); the app asks again before it downloads or installs anything. Off: `updates.check` and `updates.install` are refused and nothing is contacted. A build made without `--update-pubkey` has no feed and refuses both either way. Secure value: `false` unless the person wants in-app updates (NIST AC-21). |
| `allowMatureModels` | boolean | `false` | | Settings › Privacy › Show mature (18+) models (added 2026-12-13, owner decision D10: mature content is a switchable safe default). On: Models › Discover lists Civitai models rated above PG. Content that sexualises minors, models marked `minor` or `poi` (a real person's likeness) and young-people words on mature models stay hidden whatever this says (child-safety lock). Secure value: `false` unless the person wants mature models. |

### `shortcuts`

| Key | Type | Default | Allowed | Description |
|---|---|---|---|---|
| `quickAsk` | string or null | `null` | 1–3 modifiers (`CommandOrControl`, `Control`, `Alt`, `Shift`, `Super`, …) plus a letter, digit, `Space` or `F1`–`F12` | Global shortcut that shows the window on Chat. |

### `mcp`

| Key | Type | Default | Allowed | Description |
|---|---|---|---|---|
| `servers` | array | `[]` | at most 32, unique names | MCP servers the gateway connects to. |
| `servers[].name` | string | | 1–64 of `A-Z a-z 0-9 _ -` | Server name, also the prefix of its tool ids. |
| `servers[].type` | string | | `stdio`, `sse` | How to reach the server. |
| `servers[].command` | string | | stdio: 1–2,048 characters | Program to start. |
| `servers[].args` | string[] | `[]` | stdio: at most 32, 512 characters each | Its arguments (a list, no shell). |
| `servers[].env` | object | `{}` | stdio: at most 64 names matching `[A-Za-z_][A-Za-z0-9_]*`, values up to 4,096 characters | Environment for the server. Names that look like credentials (`token`, `secret`, `password`, `api_key`, `auth`, `credential`, `private_key`) must hold a `${secret:NAME}` reference. |
| `servers[].url` | string | | sse: http(s) URL without user name or password | Server address. The gateway accepts loopback addresses only unless it is configured otherwise. |
| `allowedTools` | string[] | `[]` | at most 512 unique `server:tool` ids of configured servers | Tools the model may call. Nothing is allowed by default. |
| `toolPolicies` | object | `{}` | `readonly`, `write`, `destructive` per allowed tool; missing means `destructive` | Risk level per tool, passed to the proxy and the gateway (`NEXUS_MCP_TOOL_POLICIES`) for their workflow policy. A tool run started from the app always asks first, and the dialog states the risk level. |
| `approvalTools` | string[] | omitted (none) | at most 512 entries, 193 characters each; only ids that are in `allowedTools` are kept, in `allowedTools` order and spelling (upper and lower case do not matter); an entry that fits no allowed tool holds nothing and is named in the start-up log, the diagnostics and the import preview; the key is left out when the list is empty | "Ask me first" (NTI-86), for tools of any risk level (Read only too since 2026-12-22). The gateway holds each call of these tools (`NEXUS_MCP_APPROVAL_TOOLS`) until you approve it in the native dialog from Activity › Held tool calls. A `destructive` tool on this list is also granted to the proxy (`NEXUS_ALLOW_DESTRUCTIVE_TOOLS`), because each of its calls now waits for you; destructive tools off this list stay refused. Restart the gateway and the proxy to apply. |

### `tuning` (nexus-proxy live tuning)

Ranges match `crates/nexus-proxy/src/routes/state.rs`. Only keys you set are stored and re-applied.

| Key | Type | Allowed | Proxy default | Description |
|---|---|---|---|---|
| `token_budget` | integer | 64–32,768 | 2,048 | Tokens the packed prompt may use. |
| `airlock_threshold` | integer | 50–8,192 | 250 | Tool output larger than this goes to the Airlock as a bookmark. |
| `top_k_tools` | integer | 1–50 | 5 | Routed tools offered per prompt. |
| `working_memory_max_words` | integer | 100–4,096 | 650 | Recent conversation kept verbatim. |
| `episodic_recall_budget_tokens` | integer | 32–8,192 | 256 | Space for recalled memories. |
| `semantic_cache_enabled` | boolean | | on | Reuse the answer of a read-only tool call that has the same session, tool, server version and arguments. A call that may change something removes all stored answers. |
| `semantic_cache_threshold` | number | 0.5–1.0 | 0.85 | Has no effect: only exact repeats share an answer. The key is still accepted, so older settings files load; Settings does not show it. |
| `readonly_cache_ttl_ms` | integer | 0–86,400,000 | 60,000 | Lifetime of such an answer; 0 switches the reuse off. Security: with a long lifetime an answer can be out of date when something outside NEXUS changed the file or record. (Until 26 December 2026 values above 60,000 were cut to 60,000.) |
| `failure_loop_guard` | boolean | | on | Stops repeating a tool call that already failed. |
| `strict_schema_validation` | boolean | | on | Rejects tool arguments that do not match the schema. |
| `require_fact_provenance` | boolean | | on | Keeps only facts that point back to their source. |
| `vision_dedup_enabled` | boolean | | on | Sends an image that is in one request several times only once. |
| `active_model_mode` | string | `standard_proxy`, `native_nexus`, `mamba_hybrid`, `fourth_mode` | `standard_proxy` | Model mode; the last three are experimental. |
| `quality_tier` | string | `low`, `medium`, `high`, `ultra`, `custom` | | Preset for budgets and thresholds. |
| `system_instructions_override` | string or null | up to 16,384 characters, no control characters except tab and newline; empty means null | null | Replaces the engine's system instructions. |

## Security impact

| Setting | Risk | Secure recommendation | Confirmation |
|---|---|---|---|
| `services.*.binary` | Runs a program as you | Keep the bare default names, or an absolute path you control | Yes (dialog shows the new command line and the old one) |
| `services.*.args` | Changes service behaviour | Leave empty; reserved flags keep services on 127.0.0.1 with the app's own ports and databases (NIST SC-7, CWE-15) | Yes |
| `services.*.port` | None beyond a clash | Unprivileged ports only (1024+), enforced | No |
| `mockUpstream` | On: every answer is made up by the mock and can be taken for a model's answer | Leave off (the default); switch it on only to try the app without a model | No |
| `engineStatePath` | Another file decides what the proxy remembers and which tools it offers; a file others can change could feed it planted memories or tool cards | Keep `null` (the app's own file) unless you want Studio's memories. The shells start the proxy with a chosen file only when it is a regular file (not a symbolic link) that is a SQLite database: on Linux and macOS given by its real path (starting with `/`, no symbolic link on the way), owned by you, not writable by group or others, and with every folder from its own up to `/` owned by you or root and not writable by group or others unless the folder is sticky (like `/tmp`); on Windows inside your own user folder (CWE-59, CWE-73, CWE-367, CWE-732) | Yes for a new file; going back to the app's own file does not ask |
| `modelLibraryDir` | Decides where model files are written and which files the runtime lists and loads; a folder others can write could feed the runtime planted model files | A folder only you can write (your own drive or folder). Choosing one is confirmed in the native dialog; going back to the default does not ask (CWE-22, CWE-73, NIST CM-5) | Yes for a new folder |
| `setupDone` | `false`: nothing starts by itself, so a program found on `PATH` that you have not seen is never run unasked (CWE-427, CWE-829) | Let the wizard set it | No |
| `privacy.allowCatalogSearch` | On: your search words go to the catalogs you search (Hugging Face, Docker Hub, ModelScope, Civitai, Kaggle, Ollama's registry), and each of them sees your internet address | Off (the default) for offline or private use (CWE-359) | No |
| `mcp.servers` | Runs programs or connects to servers with access to your data | Only servers you trust; credentials as `${secret:NAME}` (CWE-798, CWE-312) | Yes for an added or changed server; removing one does not ask |
| `mcp.allowedTools`, `mcp.toolPolicies` | Lets the model call tools; lower risk levels skip per-run questions | Allow few tools; keep `destructive` unless sure | Yes for a newly allowed tool or a lowered risk level |
| `mcp.approvalTools` | On: each call waits for your yes in the native dialog, and a `destructive` tool becomes callable (one approved call at a time). Removing a `write` tool lets its calls run without asking; a `destructive` one goes back to refused | Switch it on for every tool that changes or deletes things; approve only after reading the whole arguments in the dialog (CWE-862, CWE-451, NIST AC-3) | Yes when a tool stops asking; switching it on does not ask |
| `agentBrowserRuns` | On: agents can put requests for browser runs in front of you. They cannot start one, and every form, sign-in or purchase of a started run asks you again | Off (the default) unless you use it; read the whole task in the Start dialog, because an agent wrote it, maybe from a web page (OWASP LLM01, LLM06, NIST AC-3, CM-7) | Yes when switched on; no when switched off |
| `tuning.system_instructions_override` | Replaces the engine's safety-relevant instructions | Leave null | Yes for new text |
| `tuning.failure_loop_guard`, `strict_schema_validation`, `require_fact_provenance` | Off weakens guards | Keep on | Yes when switched off |
| `chat.keepHistory` | On: conversations are kept (encrypted) | Off on shared computers | No |
| `shortcuts.quickAsk` | Shows the window from anywhere | Any | No |

## Example (placeholder values, no secrets)

```json
{
  "version": 1,
  "services": {
    "proxy": { "enabled": true, "autoStart": true, "binary": "nexus-proxy", "port": 11435, "args": [] },
    "runtime": { "enabled": true, "autoStart": false, "binary": "nexus-runtime", "port": 11436, "args": [] },
    "gateway": { "enabled": false, "autoStart": false, "binary": "node", "port": 11437, "args": [] },
    "ollama": { "port": 11434 }
  },
  "mockUpstream": false,
  "engineStatePath": null,
  "setupDone": true,
  "modelRoots": ["~/models", "/data/models"],
  "appearance": { "theme": "system", "density": "comfortable", "reduceMotion": false },
  "chat": { "defaultModel": "llama3.2", "temperature": 0.7, "showReceipts": true, "keepHistory": true },
  "privacy": { "allowCatalogSearch": false, "allowUpdateChecks": false, "allowMatureModels": false },
  "shortcuts": { "quickAsk": "CommandOrControl+Shift+Space" },
  "mcp": {
    "servers": [
      { "name": "files", "type": "stdio", "command": "/usr/local/bin/mcp-files", "args": ["--root", "/data/shared"], "env": { "FILES_TOKEN": "${secret:files-token}" } }
    ],
    "allowedTools": ["files:read_file", "files:delete_file"],
    "toolPolicies": { "files:read_file": "readonly", "files:delete_file": "destructive" },
    "approvalTools": ["files:delete_file"]
  },
  "tuning": { "token_budget": 4096, "failure_loop_guard": true },
  "modelLibraryDir": "/data/nexus-models",
  "agentBrowserRuns": true
}
```

`${secret:files-token}` names a key saved in Settings › Keys; the shell resolves it only when it starts the server
and never writes the value to disk or logs.
