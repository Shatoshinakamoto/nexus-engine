# Settings export, import and share codes

Status: built 2026-12-07 (thread "Add project settings export and share codes"). Desktop: **Settings › Backup ›
Export & share settings** and **Import settings**. Terminal: [`nexus-settings`](../commands/nexus-settings.md).
Formats: [`files/settings-bundle-format.md`](../files/settings-bundle-format.md),
[`files/settings-dictionary.md`](../files/settings-dictionary.md).

## 1. Overview

A person can hand their NEXUS project settings to another computer or another person in three ways:

| Way | What it is | Size | Needs |
|---|---|---|---|
| **Settings file** | Plain, readable JSON (`nexus-settings/1`), full or redacted | as big as the settings | nothing |
| **Offline code** | `NXS:` + base32 of the compressed bundle; fits a chat message or a QR code | typical redacted settings 450-700 characters; up to ~1,024 for most projects | nothing (no network) |
| **Share code** | 16 hex characters (`30b6-f63d-9ad3-c973`), or 32 for 128-bit | always 16 or 32 | a share store: a folder (LAN/USB/synced) or a relay such as a P2P-AI gateway |

What travels (each section can be left out): desktop settings, routing policy, Develop projects (instructions,
knowledge, repos, docs folder, credits, checks), coordinator rules/switches/resources/memory notes
(`coord::portable`, schema `nexus-coord-portable/1`), documenter settings (`docs_kit::portable_settings`),
connections (without their on switch), local connectors, project memory files (the `docs/project-memory/`
layout of `scripts/sync_project_memory.py`), and, only when asked and only with a passphrase, secret values.

Two profiles: **full** keeps everything except secret values and the start options of one computer (below);
**redacted** also strips local paths, internal
ids, e-mail addresses, private hosts, home folders and secret-looking strings (rules R01-R10, same ids as the
project-memory copy tool).

What stays on its computer, in both profiles: start options of the runtime that fit only the computer where they were
set. These are `--cpu-threads`, `--ram-budget-mb`, `--bench-pick-key` and `--bench-pick-results`, and two options that
older settings files hold although no runtime has them (`--gpu-share-pct`, `--max-concurrent-models`; a runtime that gets
one does not start). The export names what it left out in the file's notes. When an older file brings such options, the
import ignores them, the preview has a line that says so, and the options of the receiving computer stay as they are.
Other start options, such as `--max-sessions`, travel.

### Why the short code is a reference, not the compressed settings

The owner asked whether arena-nexus-engine's recursive compression could shrink a whole settings bundle to 16
characters, with as many slow passes as needed. It was measured, not assumed
([lab run](../../HistoryTest/runs/2026-12-07_053102Z_settings-compression-lab_e9565f4/RUN.md)):

- 16 hex characters hold 64 bits. Any decoder can tell apart at most 2^64 inputs from such a code, so no codec
  can turn every possible settings file into 16 characters and back. Arena's own codec says the same: on all four
  samples it answers `below_format_floor` for a 16-character target. Its only 16-character successes are inputs
  like one byte repeated N times.
- Repeated passes do not help: after the first pass the data is already near random, and every extra pass adds a
  small header. Forced layers on S1: 445, 450, 455, 460 … 753 bytes at 64 layers
  ([bench run](../../HistoryTest/runs/2026-12-07_052401Z_claude-rust-settings-bench_6b7d4a5/RUN.md)).
- What does help is shared knowledge both sides already have: a frozen **settings dictionary** (S1 1,703 B ->
  445 B), and a slower **context-mixing codec** primed with that dictionary (S1 -> 370 B, S3 25.9 KB -> 4.6 KB).

So the design reaches the goal the honest way: the 16-character code is the **key and address** of an
end-to-end encrypted copy kept in a share store (the store never sees the code), and the **offline code** is the
real compressed settings, which fits the 1,024-character target for typical redacted settings.

| Sample | Compact JSON | Best codec | Packed | Offline code | Fits 1,024? |
|---|---|---|---|---|---|
| S0 tiny | 474 B | context mix + dict | 163 B | 265 chars | yes |
| S1 typical redacted | 1,703 B | context mix + dict | 370 B | 596 chars | yes |
| S2v long instructions | 17,981 B | context mix + dict | 2,230 B | 3,572 chars | no (use file or share code) |
| S3 large | 25,894 B | context mix + dict | 4,632 B | 7,416 chars | no (use file or share code) |

All results byte-exact; search 37-116 ms, unpack 17-44 ms (cloud, 4 vCPU, release build).

## 2. How it works

```mermaid
flowchart LR
  S["Stores on this computer"] --> B["build: nexus-settings/1 bundle<br/>full or redacted"]
  B --> F["Settings file"]
  B --> P["pack: stored / deflate / deflate+dict / context mix"]
  P --> O["Offline code NXS:..."]
  P --> E["NXE envelope AES-256-GCM<br/>key = HKDF(share token) (+ PBKDF2 passphrase)"]
  E --> FS["Folder store &lt;id&gt;.nxe"]
  E --> R["Relay PUT /v1/settings-shares/&lt;id&gt;"]
  T["16-char share token"] -->|"SHA-256"| ID["lookup id"]
  ID --> FS
  ID --> R
```

- `settings_bundle.rs` builds and checks bundles, redacts, and applies an import as the person.
- `settings_plan.rs` writes the import plan. It runs the import on copies of the stores and compares them with the
  originals, so the list is made from the change itself and not from a description of the file.
- `settings_pack.rs` packs (smallest byte-exact candidate wins), seals envelopes, makes codes and share tokens.
- `settings_cm.rs` is the context-mixing codec: orders 1-6 + word + order-0 models, a match model, a two-layer
  mixer and a 32-bit arithmetic coder, all integer-only so every platform decodes the same bytes.
- `settings_share.rs` is the folder store and the relay client; the P2P-AI gateway serves the relay
  (`P2P-AI-Gateways/Go/internal/gateway/settings_shares.go`, off by default).
- `settings_lan.rs` finds a share on the home network by code alone (opt-in, see *Home network lookup* below).
- `settings_pack::qr_rows` turns a code of at most 1,500 characters into a QR matrix (qrcodegen, medium error
  correction); the desktop draws it as one SVG path and `nexus-settings code --qr` prints it in the terminal.
- `settings_bridge.rs` gives the desktop window `settings.bundleExport`, `settings.bundleShare`,
  `settings.bundlePreview`, `settings.bundleApply`, `settings.shareRevoke`. Preview keeps the fetched bundle
  under a handle for 10 minutes so a single-use code is fetched once.
- Import: read (file, offline code or share code) -> `check` (allow-listed keys, size caps) -> trial run on copies (a
  file that a store refuses stops here, before the question) -> plan shown -> person confirms -> each part goes through its own store's validator (config validator, `develop::apply`,
  `coord::apply`, `connections::check_connection`, `docs_kit::settings_from_portable`).

### Home network lookup (opt-in)

A computer that offers its share folder (`nexus-settings serve --lan`, or the desktop switch **Offer my shares on
this network**, which needs Connections on) listens on UDP 47731 and joins multicast group 239.255.73.88. An
importer with `--lan` (or the desktop preview when Connections are on) sends one query with the share's lookup id
and a random nonce, with multicast TTL 1 so it never leaves the local link. A computer that holds that id answers
with its TCP port; the importer then fetches the envelope over TCP. Only the lookup id travels, never the code or
the key, and the envelope is still AES-256-GCM. Wire format: [settings-bundle-format §6b](../files/settings-bundle-format.md).

### Dictionary v2 and QR

Packing tries dictionary v1 and v2 and keeps the smaller result, so a code never gets longer than with v1 alone.
v2 adds the P2P-AI test-archive rules and common project-memory words in front of v1
([settings-dictionary](../files/settings-dictionary.md)). Codes of at most 1,500 characters get a QR code.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Secrets leak through a shared file | Secret values never in clear; only with explicit opt-in + passphrase (>= 12 chars), PBKDF2-SHA256 600k rounds, AES-256-GCM; desktop asks with a native dialog | CWE-312, CWE-522, SP 800-132, SP 800-38D |
| Personal data in a shared file | Redacted profile R01-R10; preview shows redaction counts | CWE-200, CWE-359 |
| Store or relay reads the settings | End-to-end: store holds ciphertext under SHA-256-derived id; key from HKDF of the token, never sent | SC-8, SC-28, CWE-311 |
| Code guessed or leaked | 64-bit token + expiry (default 7 d, max 30 d) + use limit + revoke; 128-bit option; secrets always need a passphrase too | CWE-330, IA-5 |
| Revocation abuse | Separate 128-bit revoke token, only its hash stored, constant-time compare | CWE-640, CWE-208 |
| Tampered file / envelope parameters | Header bound as AES-GCM AAD; KDF rounds floor 600k, cap 10M; SHA-256 prefix + length check after unpack | CWE-345, CWE-916, CWE-354 |
| Decompression bomb / huge input | 8 MiB plain cap, 4 MiB bundle/envelope cap, code length cap, 64-pass cap | CWE-409, CWE-400 |
| Hostile import changes behaviour | Plan shown first; import is the person's act; checks arrive unapproved; connections switch stays off; local connectors not started; steering text quoted in the plan | AC-3, AC-6, CWE-862, OWASP LLM01 |
| An import does more than its plan says | The plan compares the stores before and after a trial run and names every change; nothing is cut without saying how long it is; a plan that does not fit is asked in parts or refused; every line is cleaned of control and bidirectional characters | CWE-451, CWE-636, CWE-150, CM-5 |
| A redacted file replaces something of yours with a placeholder | Desktop settings, project texts and folders, memory notes, connections and local connectors that were hidden are left out of the import and named in the plan; yours stay | CWE-20, SI-10 |
| A file brings start options that fit another computer, and the runtime no longer starts | The options listed in section 1 are neither exported nor imported (`COMPUTER_OPTIONS`); the preview names them; yours stay | CWE-20, SI-10 |
| The list of keys in a file names other keys than the encrypted part holds | Both lists must be the same, or nothing is imported | CWE-451, CWE-345 |
| A file names one project twice, or hides a second one behind spaces | Names are trimmed and must be unique, or the file is refused | CWE-20, CWE-451 |
| Settings change while the question is open | The plan is made again after the last yes; when it is not the list you allowed, nothing is written | CWE-367 |
| Path tricks in memory / documenter folders | Memory paths must match the layout; documenter folders must be simple relative names | CWE-22 |
| Relay SSRF / downgrade | https only (http only to loopback), no redirects, 20 s timeout, no credentials in URL; relay key sent only to that relay as bearer | CWE-918, CWE-319, CWE-522 |
| Secrets on the command line | Passphrase and relay key only from environment or stdin | CWE-214 |
| Home-network listener reached from outside | Off by default; desktop needs Connections on and stops it when they go off; answers only private, loopback or link-local IPv4 senders (not 100.64/10); multicast TTL 1 | AC-4, SC-7, CWE-306 |
| Listener flooded or used to amplify | Fixed-size messages, 15-byte answer to a 29-byte query, 30 answers per address per minute, at most 8 fetches at once, 2 s timeouts | CWE-400, CWE-406, CWE-770 |
| Share fetched by a neighbour | Lookup id only on the wire; ciphertext only; each fetch counts a use; expiry and revoke still apply | SC-8, CWE-311 |
| Hostile QR input in the window | The window checks the matrix (square, 21..177, only 0/1) and draws it as an SVG path, no HTML | CWE-79 |

Formal compliance with any standard needs an assessment; these controls are designed to the cited guidance.

## 4. How to use it

Desktop: **Settings › Backup**. *Export & share settings*: pick full or redacted and the sections, then **Make file and
offline code** (and **Save plain file** to keep the file) or **Make share code** (with expiry, one use and an optional
passphrase). Keep the revoke token. *Import settings*: use **Choose file**, or paste an `NXS:` code, a share code or the
settings text; press **Preview**, read the plan, then press **Import…**.

The plan has one line for every change: each desktop setting, routing field, project text, check, rule, memory note,
connection, local connector and saved key. A part of the file that changes nothing says "no change". The preview shows
long texts in full; the confirmation shows their first 200 characters and the full length. A confirmation that does not
fit one dialog is asked in up to four parts ("part 1 of 2"), and nothing changes until you allow every part. A longer
import is refused; import fewer sections or use the terminal, where the whole plan is printed.

The confirmation shows addresses, host names and folders as they are in the file, because you decide about them. A key
or password that somebody typed into an ordinary field is masked, and the line says so. Sensitive desktop settings have
a second question. All questions come before the first change: a no to any of them, a store that cannot be read, a wrong
passphrase or an engine state file that cannot be used leaves everything as it was. If a disk or the key store fails
while the import is being saved, the message names what is already saved.

Two projects of yours can have the same name. The export gives the second one a number (`Demo (2)`) and says so in the
file's notes; an import changes the first project of a name.

The desktop does not read or write the files of `docs/project-memory/`, so it has no switch for them. Use
`nexus-settings export` and `nexus-settings import` with `--memory-dir` in a terminal. The coordinator's memory notes of a
project are part of **Projects**.

Terminal:

```bash
nexus-settings export --profile redacted -o my-settings.json
nexus-settings code                         # offline NXS: code of the redacted settings
nexus-settings share --expires 2d --once    # 16-character code in the default share folder
NEXUS_SHARE_RELAYS=https://gw.example.net nexus-settings share --bits 128
nexus-settings import 30b6-f63d-9ad3-c973 -o got.json   # preview + keep a copy
nexus-settings import got.json --apply
```

Home network: on the computer that made the share run `nexus-settings serve --lan` (or switch on **Offer my
shares on this network** in Settings › Backup); on the other computer run
`nexus-settings import 30b6-f63d-9ad3-c973 --lan -o got.json`. `nexus-settings code --qr` prints the offline code
as a QR code; the desktop has **Show QR code** next to every code.

Relay: on a P2P-AI gateway set `GATEWAY_SETTINGS_SHARES=open` (home/LAN) or `keys` (an API key is needed; the
desktop uses the saved P2P-AI connection's key, the CLI `NEXUS_SHARE_RELAY_KEY`). To keep shares across a
gateway restart set `GATEWAY_SETTINGS_SHARES_DIR` to an absolute folder (ciphertext only, owner-only files). The desktop also uses every
saved P2P-AI connection as a relay when Connections are on.

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| pbkdf2 | =0.13.0 | passphrase KDF | OSV 2026-12-07: none |
| hkdf | =0.13.0 | token -> key | OSV 2026-12-07: none |
| hmac | 0.13.0 (via pbkdf2/hkdf) | PRF | OSV 2026-12-07: none |
| miniz_oxide | =0.9.1 | pure-Rust DEFLATE with preset dictionary | OSV 2026-12-07: none |
| aes-gcm | 0.11.1 (existing) | envelope | OSV 2026-12-07: none |
| qrcodegen | =1.8.0 | QR matrix for codes (MIT, no dependencies) | OSV 2026-12-07: none |

## 6. Limitations and known risks

- A 64-bit share code is fine for short-lived shares, not for long-term secrets: use `--bits 128` or a passphrase.
  Against a quantum attacker a 64-bit token gives about 32-bit strength (accepted risk, SECURITY-LOG).
- Folder store limits (expiry, uses) are advisory: anyone who can write the folder can copy files. The
  encryption is not advisory.
- The P2P-AI relay keeps shares in memory unless `GATEWAY_SETTINGS_SHARES_DIR` is set; then they survive a restart.
- Home network lookup needs multicast on the local network; some Wi-Fi access points and guest networks block it,
  and Windows asks once to allow the listener through its firewall. Use `--lan-target ADDRESS:PORT` or a folder store
  then. Real multicast between two computers has not been tested yet (the cloud test used loopback).
- Anyone on the same network can ask whether a lookup id exists (an id is useless without the code).
- Each fetch of a share code counts one use (preview + apply in the terminal = 2; use `-o FILE`).
- The plan is made when you press Preview, when you press Import and after your last yes. Only a change in the moment
  between that last check and the save is not noticed.
- Large projects (long instructions, many memory files) do not fit 1,024 characters; use the file or a share code.
- The context-mixing codec is slow on big inputs (it is only tried up to 1 MiB).
- The N-layer wrapper (`code --layers N`, `layers`) is experimental and only shows that extra layers grow.
- Not tested yet in the real desktop window on the owner's PC.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `no share with that code …` | Expired, used up, revoked, or stored on a relay/folder you did not give (`--relay`, `--store`). |
| `This share also needs its passphrase.` | Ask the sender for the passphrase; set `NEXUS_SETTINGS_PASSPHRASE` or use `--passphrase-stdin`. |
| `The list of keys in this file does not match the keys inside it …` | The file was changed after it was made. Ask the sender for a new one. |
| `This file names the project "…" twice.` | Rename one of the two projects where the file was made and export again. |
| `Something this file changes was changed on this computer while the question was open …` | Press **Preview** again and read the new plan. |
| `With this file you would have more than 256 saved keys.` | Delete keys you no longer need, or export without keys. |
| `The relay needs a key (keys mode).` | Set `NEXUS_SHARE_RELAY_KEY` or save the gateway as a P2P-AI connection with its key. |
| `A relay must use https …` | Use the gateway's https address (plain http works only on this computer). |
| `no share with that code` with `--lan` | Is `serve --lan` (or the desktop switch) running on the other computer, on the same network? Try `--lan-target ADDRESS:47731`. |
| `Connections are off` on the LAN switch | Switch Connections on first; the listener is a network service. |
| `Routing: …` on apply | The file's routing policy is not valid here; nothing was changed. Remove the `routing` section or fix it. |
| `This file changes too much to show in full …` | The plan needs more than four dialogs. Export fewer sections, or use `nexus-settings import FILE --apply`. |
| `skipped connection …: your list is full` | Remove connections you no longer use, then import again. |

## 8. Test evidence

- Codec bench: [`2026-12-07_052401Z_claude-rust-settings-bench_6b7d4a5`](../../HistoryTest/runs/2026-12-07_052401Z_claude-rust-settings-bench_6b7d4a5/RUN.md)
- Compression lab (arena, passes, primed codecs): [`2026-12-07_053102Z_settings-compression-lab_e9565f4`](../../HistoryTest/runs/2026-12-07_053102Z_settings-compression-lab_e9565f4/RUN.md)
- End to end through a real P2P-AI relay, 20/20: [`2026-12-07_053048Z_settings-share-e2e_e9565f4`](../../HistoryTest/runs/2026-12-07_053048Z_settings-share-e2e_e9565f4/RUN.md)
- Desktop preview click-through 13/13 (Settings › Backup): [`2026-12-07_065222Z_claude-ui-settings-preview_e787f55`](../../HistoryTest/runs/2026-12-07_065222Z_claude-ui-settings-preview_e787f55/RUN.md)
- Core suite: [`2026-12-07_052414Z_claude-rust_6b7d4a5`](../../HistoryTest/runs/2026-12-07_052414Z_claude-rust_6b7d4a5/RUN.md); UI suite: [`2026-12-07_052511Z_claude-ui_6b7d4a5`](../../HistoryTest/runs/2026-12-07_052511Z_claude-ui_6b7d4a5/RUN.md)
- QR codes decode back to the exact code (zxing-cpp): [`2026-12-07_073600Z_settings-qr-scan_30f9538`](../../HistoryTest/runs/2026-12-07_073600Z_settings-qr-scan_30f9538/RUN.md)
- Dictionary v2 bench: [`2026-12-07_074626Z_settings-dict-v2-bench_0a06c74`](../../HistoryTest/runs/2026-12-07_074626Z_settings-dict-v2-bench_0a06c74/RUN.md)
- Home network lookup over loopback, 6/6: [`2026-12-07_075534Z_settings-lan_c03aaf6`](../../HistoryTest/runs/2026-12-07_075534Z_settings-lan_c03aaf6/RUN.md)
- End to end with gateway restart persistence, 24/24: [`2026-12-07_075539Z_settings-share-e2e_c03aaf6`](../../HistoryTest/runs/2026-12-07_075539Z_settings-share-e2e_c03aaf6/RUN.md)
- Keys, project names, hidden values and changes during the question: [`2026-12-22_173320Z_claude-rust_1b2d705`](../../HistoryTest/runs/2026-12-22_173320Z_claude-rust_1b2d705/RUN.md)
- The plan names every change, long plans in parts, redacted values kept: [`2026-12-22_170404Z_claude-rust_56b7b4d`](../../HistoryTest/runs/2026-12-22_170404Z_claude-rust_56b7b4d/RUN.md)
