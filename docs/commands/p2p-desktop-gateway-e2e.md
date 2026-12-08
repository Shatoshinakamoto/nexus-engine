# `scripts/p2p-desktop-gateway-e2e.py`

End-to-end check of NEXUS Desktop's P2P routes against **real** P2P-AI programs built from source: a Go gateway with
its own test CA and node approval on, the NEXUS runtime with `--enable-p2p-control`, and the Go node started by the
runtime's supervisor. It is a development check, not shipped. Feature page:
[features/nexus-p2p-core.md](../features/nexus-p2p-core.md) sections 5b-5d.

```text
python3 -I scripts/p2p-desktop-gateway-e2e.py --p2p-ai <P2P-AI checkout> --runtime <nexus-runtime binary> [--work <empty folder>]
```

**Privileges:** an ordinary user. Needs Go (to build `P2P-AI-Gateways/Go`, `P2P-AI-Nodes/Go` and
`deploy/ingress` gencert) and a built `nexus-runtime` (`cargo build -p nexus-runtime --bin nexus-runtime`). No
Ollama is needed: the node attaches and is approved without serving a prompt.

## Options

| Option | Argument | Default | What it does |
|---|---|---|---|
| `--p2p-ai` | path | required | P2P-AI checkout the three Go programs are built from. |
| `--runtime` | path | required | The `nexus-runtime` binary to test. |
| `--work` | path | a new temp folder | Scratch folder for builds, the gateway setup folder, the models folder and logs. Must be empty or absent. |
| `-h`, `--help` | none | | Show help. |

## What it checks (25 steps)

Build gateway, node and gencert; make a test certificate (the CA key is deleted afterwards); start the gateway and
the runtime; gateway status (configured, certificate expiry); create a user key (secret only in a 0600 file, not in
the answer); list keys without secrets; issue a join file (path only); prepare and start the node from that join
file; the node attaches and waits for approval; the node's live readings (hardware and bounds) reach the runtime;
approve; revoke; a malformed peer id is refused (400); then the tool-share connector (desktop Phase 10, gateway
started with `GATEWAY_TOOL_SHARES=on`): create a project over TLS with the test CA, list the local MCP tools from a
loopback stand-in, start a share with the pasted CA (key not echoed), see the connector's heartbeat and the
`peer_e2e__notes__find` tool name on the gateway, read the status without the key, stop and see the share gone (404);
delete the key; stop the node. Feature page: [features/tool-share-connector.md](../features/tool-share-connector.md).

## Environment, exit codes, output

Reads no environment variables of its own. The children get a minimal environment it builds:
`NEXUS_P2P_GATEWAY_SETUP_DIR`, `NEXUS_SUPERVISOR_DIR` (the folder holding the built `p2p-node`) and
`NEXUS_SUPERVISOR_SWEEP=0`, and `NEXUS_MCP_GATEWAY_URL` / `NEXUS_MCP_GATEWAY_TOKEN` (a loopback MCP stand-in
run by the script with a fresh 32-byte token) for the runtime; `GATEWAY_TOOL_SHARES=on` for the gateway. Prints `PASS`/`FAIL` lines then one JSON line
`{"passed": N, "failed": M, "work": "<folder>"}`. Exit `0` only when every check passed, `1` otherwise, `2` when
port 8090 is busy or arguments are wrong.

## Security

* The gateway API is reached over TLS with only the test CA trusted (verification on, CWE-295).
* Every listener binds 127.0.0.1; the join file's node port is P2P-AI's fixed 8090.
* Admin key and enrolment token are fresh CSPRNG values (`secrets.token_urlsafe`), written 0600, never printed
  (CWE-532). Child processes run from argument lists, no shell (CWE-78).
* The work folder holds a test TLS key and the gateway's admin key: delete it after the run (it is under `/tmp` by
  default). Never point `--work` at a real gateway's setup folder.

## Examples

```bash
# Basic (cloud or Linux PC):
cargo build -p nexus-runtime --bin nexus-runtime
python3 -I scripts/p2p-desktop-gateway-e2e.py --p2p-ai ../P2P-AI --runtime target/debug/nexus-runtime

# Keep the logs in a named folder for HistoryTest:
python3 -I scripts/p2p-desktop-gateway-e2e.py --p2p-ai ../P2P-AI --runtime target/debug/nexus-runtime --work /tmp/p2pe2e
```

On Windows the same steps are PC-pass check 14 (`docs/qa/pc-pass-desktop-p2p-release.md`).
