# Remote hands: the "I'm here" switch

Plan row ENW-33 of the embodied network plan in nexus-p2p-network (people first, ENW-20). Added 2026-12-22.

## 1. Overview

A computer can offer its apps to remote agents through a remote-hands provider (`p2phands serve`, part of
nexus-p2p-network). The person sitting at that computer must always win over remote work. The provider already
supports a presence file: while the file exists it refuses new remote tasks and stops (or, with
`--yield-wait-s`, pauses) a running one.

This feature gives that file a switch in NEXUS Desktop. Tools › Toolkits › **Remote hands** shows one switch,
"I'm here". The NEXUS runtime keeps it as an empty marker file. It is off until used and does nothing unless
you also run a provider that watches the file.

## 2. How it works

```mermaid
flowchart LR
  P[Person] -->|switch| W[Desktop window]
  W -->|handsPresenceHere / handsPresenceAway| C[Desktop core: allow-list, confirmation for away, audit]
  C -->|POST /v1/nexus/hands/presence| R[NEXUS runtime]
  R -->|create or remove| F[models/.nexus-hands/here.flag]
  H[p2phands serve --presence-file] -->|exists?| F
```

- `GET /v1/nexus/hands/presence` answers `{"here": true|false, "file": "<absolute path>"}`.
- `POST /v1/nexus/hands/presence` with exactly `{"here": true|false}` creates or removes the file and answers
  the same way. Both directions can be repeated without harm.
- The file is `<models folder>/.nexus-hands/here.flag`. The runtime chooses the path; no request can name one.
- Code: `crates/nexus-runtime/src/hands_presence_routes.rs`, `claude-ui/src/components/RemoteHands.tsx`,
  `claude-ui/src/lib/hands.ts`, and the three actions `handsPresenceGet`, `handsPresenceHere`,
  `handsPresenceAway` in `claude-ui/src/shared/endpoints.ts` and `claude-rust/core/src/endpoints.rs`.

## 3. How it is secure

Threat model: a compromised window or another local account tries to re-allow remote hands while the person is
at the machine, or tries to use the route to create or delete some other file.

| Control | Standard |
|---|---|
| The runtime fixes the path. The body is one boolean; unknown fields are refused. The window's actions send fixed bodies and ignore what the caller passes | CWE-22, CWE-73, CWE-20, CWE-915 |
| "I'm here" needs no confirmation because it only stops remote work. "I'm away" is a sensitive action: native confirmation and an audit entry | NIST AC-3, AU-2 |
| Management token required for both methods, like every `/v1/nexus/*` route | CWE-306 |
| Folder 0700 and file 0600 (owner-only ACL on Windows); the file is created with `create_new` | CWE-732, CWE-59 |
| A symlink or folder at the path is refused, never followed, written through or removed | CWE-59 |
| If the state cannot be read, the answer is an error and the card shows "Unknown" with the switch locked; it never shows "Away" by default | CWE-636 |
| Errors are fixed words (`io`, `not_a_file`); no OS error text | CWE-209 |
| The command line shown on the card quotes the path and is hidden if the path holds a quote, backtick, dollar sign or control character | CWE-88 |
| The card never starts, stops or contacts a provider and shows no remote task content | least privilege, NIST AC-6 |

Writing code to these rules does not make the system certified against any of the standards named; that needs an
assessment.

## 4. How to use it

1. Open NEXUS Desktop, Tools › Toolkits, card **Remote hands**. Open "How a provider watches this switch" and copy
   the flag.
2. Start your provider with it, for example
   `p2phands serve --node-key <file> --apps notepad --presence-file "<path from the card>"`.
   Add `--yield-wait-s 120` if a short visit should pause a task instead of stopping it.
3. Turn "I'm here" on whenever you use the computer. It takes effect at the provider's next step and next poll
   (at most about 5 seconds for the gateway's directory).
4. Turn it off when you leave. The desktop asks you to confirm.

Without the desktop the same routes work with the management token:

```
curl -s -H "Authorization: Bearer $NEXUS_TOKEN" http://127.0.0.1:11436/v1/nexus/hands/presence
curl -s -H "Authorization: Bearer $NEXUS_TOKEN" -H "content-type: application/json" \
     -d '{"here": true}' http://127.0.0.1:11436/v1/nexus/hands/presence
```

## 5. Dependencies

No new dependency. Runtime: axum and serde (already used by every route). Window: React and the shared component
kit. CVE check: none needed for this change, because no package or version was added or changed.

## 6. Limitations and known risks

- The card cannot see whether a provider is running or whether it watches this file. It says so. A provider
  started without the flag ignores the switch.
- The switch is manual. For an automatic rule use the provider's `--yield-idle-s` (Windows), alone or together
  with this file; either one being true is enough.
- The switch does not survive deleting the models folder, and it is per runtime (per models folder).
- Anyone who holds the management token can clear the switch through the route without the desktop's
  confirmation. The token already allows far more, so keep it private.
- Not yet tried in the real desktop window on Windows (PC check ENW-PC-6 in the embodied network plan).

## 7. Troubleshooting

| What you see | Meaning |
|---|---|
| "Start the NEXUS runtime to use the switch" | the window has no runtime (browser preview, or the runtime is stopped) |
| Badge "Unknown", switch locked | the runtime's answer was not understood; restart the runtime |
| HTTP 500 `not_a_file` | something other than a regular file sits at the marker path; remove it by hand |
| HTTP 500 `io` | the folder could not be created or protected; check the models folder's permissions |
| The provider keeps working while the switch is on | it was started without `--presence-file`, or with another path |
| HTTP 401 | the management token is missing |

## 8. Test evidence

- `crates/nexus-runtime/tests/hands_presence_http.rs` (token, create and remove, modes, body checks, symlink).
- `claude-ui/tests/hands.test.ts` (fixed bodies, only "away" sensitive, malformed answers, quoted flag).
- `claude-rust` parity fixtures regenerated (`claude-rust/parity/fixtures.json`).
- Run folder: `HistoryTest/runs/2026-12-22_115121Z_remote-hands-presence_5117c3b`
