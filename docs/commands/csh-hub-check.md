# `csh_hub_check.sh`: the community hub client against a real hub (CSH-10, 18, 43, 49, 50, 51, 53, 54, 55, 57)

`scripts/real/csh_hub_check.sh` starts two real `nexus-runtime` processes and one real P2P-AI gateway run as a hub,
and takes a package from one computer to the other through the hub (see
[features/community-sharing-hub.md](../features/community-sharing-hub.md), sections 4b, 4j and 4k). Security references:
CWE-306, CWE-347, CWE-352, CWE-522, CWE-732, CWE-918, NIST SC-7.

## Synopsis

```
bash scripts/real/csh_hub_check.sh NEXUS_RUNTIME_BIN P2P_GATEWAY_BIN [NEXUS_BIN]
```

Privileges: an ordinary user (never root). No GPU. No network beyond loopback ports 18441 to 18444. Everything is
written to a private temporary folder that is removed on exit. The hub's admin key, the management token and the
stand-in master's signing keys are random, made for the run and never printed.

## Arguments

| Name | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `NEXUS_RUNTIME_BIN` | path | required | a built `nexus-runtime` (debug is fine) | started twice, as computer A (publisher) and computer B (reader) | loopback only |
| `P2P_GATEWAY_BIN` | path | required | a gateway built from nexus-p2p-network (`go build -o gateway ./cmd/gateway` in `P2P-AI-Gateways/Go`) | run as the hub with `GATEWAY_HUB=on`, file mirroring and the pack commons on | loopback only; its data folder is in the temporary folder |
| `NEXUS_BIN` | path | none | the built `nexus` program (`cargo build --bin nexus` in `claude-rust`) | adds the checks of the terminal commands for publishers, votes, keeping and reports | gets the made-up management token as `NEXUS_API_KEY`; loopback only |

The script takes no flags and reads no environment variables of its own. It needs `bash`, `curl`, `python3`
(standard library only) and `openssl` (used only to make the stand-in master's Ed25519 keys and signatures).

## What it checks (137 `ok` lines in a full run, 117 without `NEXUS_BIN`)

1. **Settings and access**: saving a hub works while Offline Mode is on, and a sync is then refused; the routes need
   the management token and refuse another origin; a private-network address and the cloud metadata address are
   refused as a hub (`bad_hub_url`); an unknown settings field is refused.
2. **Publish**: computer A signs a package, lists it on the hub and uploads the files; the hub shows it as mirrored.
3. **Read**: computer B, with the peer swarm off, fails cleanly with a wrong key, then pulls the listings, finds the
   package in its own search, downloads the hub's copy and installs it; the installed file is the signed one. A
   reader key cannot upload files.
4. **Packs** (CSH-43): a real signed pack goes to the hub's commons, another key reports a measured replay, and computer B
   sees that score in its own search. A pack takes no vote.
5. **Publishers** (CSH-54, CSH-57): computer B trusts the key of A, is told what is new, finds only the items of trusted
   keys, and opens the page of the key. A wrong key is refused, and the list is readable for its owner only.
6. **Votes** (CSH-50): no vote before the item was used; after that one signed vote is counted, a second one replaces it,
   and A sees it. A cannot vote for the own item, a call without the token or from another origin is refused, and the
   public vote holds no path.
7. **Keeping items** (CSH-51, CSH-52): no promise while the community swarm is off; a changed copy is not shared; both
   computers promise to keep the skill and count each other; the public promise holds no address and no path; the space is
   saved and used by the store; a promise can be stopped. The swarm asks no outside server and does not listen on the LAN.
8. **Collections, works with, reports** (CSH-49, CSH-53, CSH-55): a collection takes only listed items and no other collection;
   its list is read only after it was fetched; both reads need the token; a report goes to the master and not to the hub, and
   an unknown reason or another origin is refused.
9. **Items in need** (CSH-51): the hub's list of items with too few keepers reaches a computer that has one installed; the
   switch that keeps such items by itself is off at first, needs the token and refuses another origin.
10. **Revocation**: a list signed by another key changes nothing; the master's list removes the listing, blocks a new
   download and a new listing, and the status names the copy that is already installed.
11. **Removal**: an empty hub address forgets the hub.
12. **Terminal commands** (only with `NEXUS_BIN`): each command of `nexus share` about publishers, votes, keeping and reports
   works on computer B; a public action without `--yes` changes nothing on the hub and says what it would send.

## Exit codes and output

- `0` and a last line `PASS`: every check passed. Each check prints `ok <name>`.
- `1`: the first failed check prints `FAIL <name>: <first 600 characters of the answer>` and the script stops.

## Examples

```bash
# Basic: build both programs, then run.
cargo build -p nexus-runtime --bin nexus-runtime
(cd ../nexus-p2p-network/P2P-AI-Gateways/Go && go build -o /tmp/gateway ./cmd/gateway)
bash scripts/real/csh_hub_check.sh target/debug/nexus-runtime /tmp/gateway

# Common: keep the output for a test record.
bash scripts/real/csh_hub_check.sh target/debug/nexus-runtime /tmp/gateway | tee hub-check.log

# Advanced: archive the run in HistoryTest.
python3 scripts/history_test.py run --area share --kind integration --machine cloud --by "your name" \
  --title "Hub client against a real hub" --what "CSH-10/18 gate" --how "csh_hub_check.sh" \
  --reproduce "bash scripts/real/csh_hub_check.sh target/debug/nexus-runtime /tmp/gateway" \
  -- bash scripts/real/csh_hub_check.sh target/debug/nexus-runtime /tmp/gateway
```

## Troubleshooting

- A port between 18441 and 18444 is in use: stop the other program, or wait for an earlier run to end.
- `FAIL ... did not start`: one of the three programs did not come up; run that binary by hand to see its error.
- `hub_refused:429`: the hub takes one listing per 2 seconds from a key; the script waits 2.1 seconds between them.
- The gateway does not build: use the Go toolchain version that nexus-p2p-network's `go.mod` names.

Test evidence: [2026-12-26_190329Z_share](../../HistoryTest/runs/2026-12-26_190329Z_share_31256c5/RUN.md) (pass, 117 checks); before
items in need were added: [2026-12-26_161528Z_share](../../HistoryTest/runs/2026-12-26_161528Z_share_576df40/RUN.md) (pass, 92 checks); before keeping items was added:
[2026-12-26_143405Z_share](../../HistoryTest/runs/2026-12-26_143405Z_share_5231bc4/RUN.md) (pass, 68 checks); before the packs, publishers and
votes were added: [`2026-12-22_095821Z_share_253c1e4`](../../HistoryTest/runs/2026-12-22_095821Z_share_253c1e4/RUN.md)
(pass, 36 checks).
