# PC pass list: desktop, P2P porting, remediation and release rows

**Purpose:** the checks that the cloud cannot run for the desktop redesign plan, the p2p porting plan, the 2026-11-20
remediation plans, the release checklist and the 2026-12-05 audit. They wait for the one full PC pass the owner asked
for (2026-12-07). Every run goes on the A: drive and is archived in `HistoryTest/` with `--machine pc`.

**Security:** no GPU work in this list (owner rule 2026-12-01); no test certificate goes into Root or TrustedPublisher;
join tokens and keys used for the P2P checks are throwaway and deleted afterwards (CWE-798, NIST IA-5).

| # | Check | Command or steps | Closes |
|---|---|---|---|
| 1 | Hard-link refusal on Windows | `cargo test -p nexus-runtime --lib windows_link_tests` | AUD-NEX-06 |
| 2 | P2P core on Windows | `cargo test -p nexus-p2p-core` | p2p plan item 2 (Windows) |
| 3 | P2P control routes on Windows | `cargo test -p nexus-runtime --test p2p_control_routes` | p2p plan B1 (Windows) |
| 4 | Package with P2P sidecars | build `p2p-node.exe` / `p2p-gateway.exe` from P2P-AI, then `node scripts/package.mjs --p2p <folder>`; open the Share compute card, Join with a test join file | p2p plan B/D |
| 5 | README Docker quick start | `docker compose up` from the README (cloud run invalid: TLS proxy breaks crates.io in `docker build`) | RELEASE-VALIDATION quick start |
| 6 | Settings import on Windows | first run of NEXUS Desktop with old `claude-electron` / `claude-rust` settings present | desktop plan N2 |
| 7 | axe/contrast per webview | WebView2 click-through with the axe step | desktop plan gate 1 |
| 8 | Size, memory, cold start | measure the MSI size, idle memory and cold start of the Tauri app | desktop plan gate 5 |
| 9 | Config migration, uninstall, update | install old MSI, update, uninstall; check settings kept and files removed | desktop plan 9.1 |
| 10 | C++ stage worker build | build the C++ worker (FetchContent needs github.com, refused in the cloud) | remediation item 7 |
| 11 | Three-format benchmark | GGUF vs `.nexus` vs `.nxm` on the same model, CPU only | remediation item 9 |

| 12 | CI workflows locally (optional) | run `.github/workflows/ci.yml`, `claude-desktop.yml` and `release.yml` jobs on the PC with a local runner (`act`, or each job's steps as a script); archive each job as its own HistoryTest run | release checklist CI boxes |
| 13 | P2P node under the supervisor on Windows | `NEXUS_P2P_NODE_GO_BIN=<p2p-node.exe> cargo test -p nexus-runtime --lib p2p_node_setup -- --include-ignored` and `--test p2p_node_routes -- --include-ignored`; then join a real test gateway from the Share compute card with a 24-hour join file and check the folder ACL is owner-only | p2p plan B2 (Windows) |
| 14 | Desktop gateway admin on Windows | `python -I scripts/p2p-desktop-gateway-e2e.py --p2p-ai <P2P-AI> --runtime target\debug\nexus-runtime.exe --work A:\nexus-tests\p2pe2e`; then in NEXUS Desktop: Host › Your gateway › Show nodes, Approve with a trust level, create a key (check the handout file is owner-only in its ACL), issue a join file, and see the certificate banner on a short-lived test certificate | p2p plan A3, Phase D |
| 15 | Real NAT join | a gateway on another network (relay or rendezvous join file), join from the Share compute card with Advanced › STUN; check the node attaches and serves one prompt through the NEXUS proxy backend (`--profile p2p-ai`) and one through the native lane (a model on the parity pass list) | p2p plan B2 host-first, NAT/relay join |
| 16 | Measured multi-user sweep speedup | two or more machines (the PC plus a second computer) join one test gateway; run the same full-audit sweep alone and across the peers, record wall time for each and compare with the planned speedup shown in Swarm › Launch sliced swarm | p2p plan Phase D speedup monitor |
| 17 | Tool share click-through (NR-21a) | start the local MCP gateway with one readonly and one write tool; in NEXUS Desktop Tools › Share start a share into a test project on a real gateway (`GATEWAY_TOOL_SHARES=on`); from a second machine start an agent run with `tool_shares:[shr_...]` and a real model; check the readonly call runs unasked, the write call shows under Waiting for you, Approve runs it and Decline answers denied; Stop removes the share; archive both machines' runs | desktop plan Phase 10, P2P-AI NR-21a |

**Owner decisions:** GitHub Actions is ignored for now (owner, 2026-12-07); check 12 is the optional local stand-in.
The `v0.1.0` tag is the owner's decision.
