# `csh_hub_check.sh`: the community hub client against a real hub (CSH-10, CSH-18)

`scripts/real/csh_hub_check.sh` starts two real `nexus-runtime` processes and one real P2P-AI gateway run as a hub,
and takes a package from one computer to the other through the hub (see
[features/community-sharing-hub.md](../features/community-sharing-hub.md), section 4b). Security references:
CWE-306, CWE-347, CWE-352, CWE-522, CWE-732, CWE-918, NIST SC-7.

## Synopsis

```
bash scripts/real/csh_hub_check.sh NEXUS_RUNTIME_BIN P2P_GATEWAY_BIN
```

Privileges: an ordinary user (never root). No GPU. No network beyond loopback ports 18441 to 18444. Everything is
written to a private temporary folder that is removed on exit. The hub's admin key, the management token and the
stand-in master's signing keys are random, made for the run and never printed.

## Arguments

| Name | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `NEXUS_RUNTIME_BIN` | path | required | a built `nexus-runtime` (debug is fine) | started twice, as computer A (publisher) and computer B (reader) | loopback only |
| `P2P_GATEWAY_BIN` | path | required | a gateway built from nexus-p2p-network (`go build -o gateway ./cmd/gateway` in `P2P-AI-Gateways/Go`) | run as the hub with `GATEWAY_HUB=on` and file mirroring on | loopback only; its data folder is in the temporary folder |

The script takes no flags and reads no environment variables of its own. It needs `bash`, `curl`, `python3`
(standard library only) and `openssl` (used only to make the stand-in master's Ed25519 keys and signatures).

## What it checks (36 `ok` lines in a full run)

1. **Settings and access**: saving a hub works while Offline Mode is on, and a sync is then refused; the routes need
   the management token and refuse another origin; a private-network address and the cloud metadata address are
   refused as a hub (`bad_hub_url`); an unknown settings field is refused.
2. **Publish**: computer A signs a package, lists it on the hub and uploads the files; the hub shows it as mirrored.
3. **Read**: computer B, with the peer swarm off, fails cleanly with a wrong key, then pulls the listings, finds the
   package in its own search, downloads the hub's copy and installs it; the installed file is the signed one. A
   reader key cannot upload files.
4. **Revocation**: a list signed by another key changes nothing; the master's list removes the listing, blocks a new
   download and a new listing, and the status names the copy that is already installed.
5. **Removal**: an empty hub address forgets the hub.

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
- The gateway does not build: use the Go toolchain version that nexus-p2p-network's `go.mod` names.

Test evidence: [`2026-12-22_095821Z_share_253c1e4`](../../HistoryTest/runs/2026-12-22_095821Z_share_253c1e4/RUN.md)
(pass, 36 checks).
