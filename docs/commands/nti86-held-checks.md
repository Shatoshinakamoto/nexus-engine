# `nti86_real_gateway_check.mjs` and `nti86_held_runs_check.mjs`

Two checks of [held tool calls ("Ask me first")](../features/held-tool-calls.md) with real services instead of answers
written by hand.

| Script | What runs for real | What it checks |
|---|---|---|
| `scripts/research/nti86_real_gateway_check.mjs` | the MCP gateway and a fixture MCP server | the desktop's parser reads the gateway's own list; approve, run once, decline and expiry answer as the desktop expects |
| `scripts/research/nti86_held_runs_check.mjs` | the MCP gateway, a fixture MCP server and `nexus-proxy` | the shell's own code finishes a held tool and a held workflow: one yes per run, each held step asked, nothing left waiting. The fixture writes one line per run, so the check counts what ran |

## Synopsis

```bash
cd packages/mcp-gateway && npm run build && cd ../..
cargo build -p nexus-proxy
node scripts/research/nti86_real_gateway_check.mjs --out DIR
node scripts/research/nti86_held_runs_check.mjs --out DIR --proxy target/debug/nexus-proxy
```

No special rights are needed; run them as an ordinary user.

## Options

| Option | Script | Type | Default | Meaning |
|---|---|---|---|---|
| `--out DIR` | both | folder, required | none | Where the results are written; created when it does not exist |
| `--proxy FILE` | `nti86_held_runs_check.mjs` | file, required | none | The built proxy program. It is started as given, so name only a program you built yourself |

## Output and exit codes

`DIR/result.json` holds every check with its outcome. The first script also saves the gateway's list
(`approvals.json`), the second the output of the Rust test (`test.log`). Exit code 0: every check passed; 1: one failed;
2: a wrong option, or something is not built.

## Environment

Both read `PATH` and what `cargo` needs (for example `CARGO_TARGET_DIR`). The second one sets `NEXUS_HELD_PROXY_PORT`,
`NEXUS_HELD_GATEWAY_PORT`, `NEXUS_HELD_APPROVER_TOKEN` and `NEXUS_HELD_MARKER` for the ignored Rust test
`held_runs_work_with_the_real_gateway_and_proxy`; nothing else reads them.

## Security

- The tokens are new random values for each run (CWE-330). They are not printed and not written to `DIR` (CWE-532).
- The services listen on 127.0.0.1 only, on free ports, and get their own settings instead of your environment
  (NIST SC-7, CWE-526). They are stopped at the end and their temporary folder is deleted.
- The scripts add no package; the gateway uses its own pinned ones.
