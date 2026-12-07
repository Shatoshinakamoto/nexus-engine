# Shared P2P-AI desktop core and owner-local P2P control routes

Status: **built 2026-12-07** (p2p porting plan, Phase A:
[`architecture/p2p-ai-porting-and-orchestration-plan.md`](../architecture/p2p-ai-porting-and-orchestration-plan.md)).
Code: `crates/nexus-p2p-core/` (a recorded copy of P2P-AI `P2P-AI-Desktop/core`), `scripts/sync-p2p-core.py`,
`crates/nexus-runtime/src/p2p_control.rs`, `deploy/volunteer/options.json`.

## 1. Overview

The P2P-AI desktop app has a GUI-free Rust core that reads the volunteer options list, turns a person's choices into
the argument array for `deploy/volunteer/setup.sh`, checks `.p2pjoin` files, issues API keys, approves nodes, talks
to the federation hub and verifies the master's signed lists. NEXUS Desktop needs exactly the same rules, so a join
file or a choice that P2P-AI refuses is refused here too. Instead of writing a second version, NEXUS keeps a
**recorded copy** of those modules in the workspace crate `nexus-p2p-core` and serves the read-only and checking
parts to the desktop through owner-local runtime routes.

## 2. How it works

```mermaid
flowchart LR
  P[P2P-AI checkout<br/>P2P-AI-Desktop/core] -- sync-p2p-core.py --> C[crates/nexus-p2p-core<br/>+ UPSTREAM.json hashes]
  O[P2P-AI deploy/volunteer/options.json] -- sync-p2p-core.py --> D[deploy/volunteer/options.json]
  C --> R[nexus-runtime p2p_control.rs]
  D -- include_str! + SHA-256 --> R
  UI[NEXUS Desktop / curl on 127.0.0.1] -- management guard --> R
```

* **The copy**: `scripts/sync-p2p-core.py --p2p-ai <checkout>` copies the eleven modules the plan names (`options`,
  `args`, `issue`, `join`, `admin`, `keys`, `control`, `federation`, `network`, `master_list`, `security`), plus
  every module they reach (`account`, `current`, `hardware`, `observe`, `operator`) and `orch` (covered by the
  upstream `gateway_admin` test). It copies six offline upstream test files and their data, renames the library
  path in the tests (`p2p_desktop_core` to `nexus_p2p_core`), generates `src/lib.rs`, and writes `UPSTREAM.json`
  with the P2P-AI commit and the SHA-256 of every upstream file and every written file. The `bundle` module (it
  embeds the whole Go source tree) and the `*_live` tests (they build Go programs and use the network) are left out.
* **Routes** (`nexus-runtime serve --enable-p2p-control`, or `NEXUS_P2P_CONTROL=1`):

| Method and path | Body | Answer |
|---|---|---|
| `GET /v1/nexus/p2p/control` | none | `enabled`, `options_sha256`, number of options and groups |
| `GET /v1/nexus/p2p/control/options` | none | each option's id, kind, group, label, hint, roles, default, recommended, choice values, `experimental`, `opens` |
| `POST /v1/nexus/p2p/control/args` | `{role, values?, confirmed?, force?}` | `{args: [...], program: "deploy/volunteer/setup.sh"}` |
| `POST /v1/nexus/p2p/control/join` | `{text}` (a `.p2pjoin` file) | gateway id, URL, public key, TLS pins, `has_ca`, relays, rendezvous, `expires_unix`, role |

Errors are JSON `{error, code}` with these codes: `p2p_control_off` (404), `bad_json` and `bad_role` (400),
`choice_refused` (400, names the option id only), `join_refused` (400, names the field only), `body_too_large` (413),
`options_list_invalid` (500).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Remote people reach owner controls | Off by default; refused while the P2P-AI volunteer profile is active; management routes (token, Origin and Host checks) | NIST AC-3, CM-7, UNX-API-06, AUD-NEX-01, CWE-346 |
| Shell or argument injection | Arguments come only from the allow-listed options list (type, choices, range, linear-time regex, role, `requires`, double confirmation of `opens`); the routes return the array and never run it | CWE-78, CWE-88, CWE-1333 |
| Join token leaks | `JoinFile` keeps the token private; the route returns public fields only; a test checks the token never appears | CWE-532, CWE-200 |
| Expired, oversized or forged join files | `JoinFile::parse` checks size, format, expiry, URL, pins and CA; the route caps bodies at 64 KiB | CWE-20, CWE-295, CWE-400 |
| Two diverging copies of the rules | `sync-p2p-core.py --check` (against a checkout) and `--verify` (against `UPSTREAM.json`) fail on any hand edit; a runtime test pins the compiled-in options list to the recorded hash | NIST SI-7, SP 800-161, SLSA provenance |
| Error detail leaks | Fixed codes and messages; ids and field names only | CWE-209 |

This follows the standards named; it is not a formal compliance assessment.

## 4. How to use it

```bash
# Refresh the copy after a P2P-AI change (then run the tests and commit):
python3 -I scripts/sync-p2p-core.py --p2p-ai ../P2P-AI
python3 -I scripts/sync-p2p-core.py --verify

# Serve the routes (loopback only) and ask for the setup arguments of a node:
nexus-runtime serve --enable-p2p-control
curl -s http://127.0.0.1:11436/v1/nexus/p2p/control
curl -s -X POST http://127.0.0.1:11436/v1/nexus/p2p/control/args \
  -H 'Content-Type: application/json' -d '{"role":"node"}'
curl -s -X POST http://127.0.0.1:11436/v1/nexus/p2p/control/join \
  -H 'Content-Type: application/json' --data-binary @<(jq -Rs '{text: .}' my-gateway.p2pjoin)
```

With `NEXUS_MANAGEMENT_TOKEN` set, add `-H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN"`.

## 5. Dependencies

`nexus-p2p-core` uses serde 1, serde_json 1 (1.0.157), regex 1.13.2, sha2 0.10.9, base64 0.23.1, ureq 3.5.2
(rustls only), getrandom 0.2.17 and ring 0.17.14. All were already locked in this workspace, so the crate adds no
new third-party crate. `cargo audit` on 2026-12-07 (after the serde_json 1.0.157 update): 0 vulnerabilities.

## 5a. Installer sidecars and the Share compute card

* `node claude-rust/scripts/package.mjs --out <dir> --services target/release --p2p <folder>` packs `bin/p2p-node`,
  `bin/p2p-gateway` and `share/p2p/options.json` with their SHA-256 in `package-manifest.json` (key `p2p`); the checks
  are in `claude-rust/scripts/p2p-sidecars.mjs` ([command page](../commands/claude-rust-package.md)).
* Swarm › **Share compute** (`claude-ui/src/components/ShareCompute.tsx`): Off / Join a team sweep (paste a join file;
  the runtime checks it with P2P-AI's parser and shows coordinator, address, pins, relays and expiry, never the token)
  / Host a team coordinator (shows the exact `setup.sh` command for a gateway). Bridge actions `p2pControlStatus`,
  `p2pControlOptions`, `p2pControlArgs`, `p2pControlJoin` (read and check only, so no native confirmation).

## 5b. Running the P2P-AI node from NEXUS (plan Phase B step 2)

`crates/nexus-runtime/src/p2p_node_setup.rs` adds, under the same `--enable-p2p-control` switch and management guard:

| Route | Body | Does |
|---|---|---|
| `GET /v1/nexus/p2p/control/node` | none | prepared?, gateway id and address, node name, models, role, public-network flag, the supervisor entry |
| `POST /v1/nexus/p2p/control/node/prepare` | `join_text`, `node_name`, `models[]`, `role?`, `serve_public_network?`, `status_port?` | checks the join file and choices, writes the node folder |
| `POST /v1/nexus/p2p/control/node/start` | `{}` | starts `p2p-node --config <folder>/node.json` through the supervisor |
| `POST /v1/nexus/p2p/control/node/stop` | `{}` | stops it |

The node folder is `NEXUS_P2P_NODE_DIR` (absolute) or `<models>/.nexus-p2p-node`: folder 0700, `node.json`,
`enroll_token` and `gateway-ca.pem` 0600 (created new and renamed in; a symlinked folder is refused). `node.json`
has the keys P2P-AI's `deploy/node-native-entrypoint.sh` writes, built as JSON: loopback host Ollama
(`http://127.0.0.1:11434`, no second model store), `allow_pull: false`, `serve_master: false`,
`serve_public_network` false unless ticked, status server on `127.0.0.1:<status_port>` (default 8081), certificate
pins and CA from the join file. The program must sit in `NEXUS_SUPERVISOR_DIR` as `p2p-node` (`p2p-node.exe` on
Windows), which is where `package.mjs --p2p` puts it in an install. Start, prepare and stop are
`SENSITIVE_RUNTIME_ACTIONS` in the desktop (native confirmation + audit); the Share compute card's
**Join with this computer** button runs prepare then start.

Checked against the real Go node: `p2pnode --config <ours> --print-capabilities` loads it (token, identity key,
pins), and the node runs and stops under the supervisor (`HistoryTest/runs/2026-12-07_224615Z_p2p-node_732daff`).

## 6. Limitations and known risks

* Gateways behind NAT (join files with relays or rendezvous) are refused (`reach_unsupported`): the reach settings are
  not written yet. Hosting (`p2p-gateway`) still uses the P2P-AI setup.
* The node serves through the host's Ollama only; a NEXUS volunteer runtime as the backend (`model_engine: nexus`,
  needs the profile token) is not wired yet.
* The Connections view's older join helper reads the `version: 1` format, not P2P-AI's `p2p-join/1` (plan section 3a).
* The routes read and check only. Writing join files to disk, issuing keys and approving nodes stay in the P2P-AI
  desktop app and the gateway's admin API until the desktop gains its P2P page (Phase D).
* The copy is as current as its last sync. Run `--check` against a fresh P2P-AI checkout before a release.
* Live upstream tests (`*_live`) are not copied; they run in P2P-AI.

## 7. Troubleshooting

| Symptom | Fix |
|---|---|
| 404 `p2p_control_off` | Start with `--enable-p2p-control` (or `NEXUS_P2P_CONTROL=1`), and not with `--profile p2p-ai` |
| 403 `cross_origin_refused` / `foreign_host_refused` | Call from 127.0.0.1 or the desktop; set the management token on shared machines |
| `DRIFT:` from `--verify` | Someone edited the copy; re-run the sync from P2P-AI and fix upstream instead |
| `choice_refused: <id>: confirm this choice first` | The option opens something to others; send its id in `confirmed` after asking the person twice |

## 8. Test evidence

* `cargo test -p nexus-p2p-core`: 88 tests (49 unit, 39 upstream integration).
* `cargo test -p nexus-runtime --test p2p_control_routes`, `--lib p2p_control`.
* Archived runs: `HistoryTest/runs/2026-12-07_210933Z_p2p-core_d794d28` (pass) and
  `HistoryTest/runs/2026-12-07_211205Z_security-scan_d794d28` (cargo-audit, pass).
