# `nexus-runtime stage` (worker, head, print-public-key)

**Purpose.** Runs one half of a P2P-AI two-stage split session on the NEXUS engine (ADR-038 phase E4): `worker` is the
tail (stage 1, a drop-in for the C++ `p2p_stage_worker`), `head` is the head (stage 0, a drop-in for
`p2p_stage_head`). Feature page: [features/p2pg-stage-worker.md](../features/p2pg-stage-worker.md).

**Synopsis.**

```
nexus-runtime stage worker --listen IPV4:PORT --ca CA --cert CERT --key KEY --peer-id ID --identity-seed SEED
    --trust TRUST --trusted-gateway GW [--trusted-gateway GW2 ...] --ledger FILE --model M.gguf --model-sha256 HEX
    --layers BEGIN:END [options]
nexus-runtime stage head --connect IPV4:PORT --ca CA --cert CERT --key KEY --peer-id ID --identity-seed SEED
    --trust TRUST --trusted-gateway GW --model M.gguf --model-sha256 HEX
    (--plan FILE --prompt-file FILE|- [--max-new-tokens N] | --mode serve [--layers B:E]) [options]
nexus-runtime stage print-public-key SEED
nexus-runtime stage --help
```

**Privileges.** An ordinary user; never root. Binding a port below 1024 is not needed (pick 1024-65535). The model,
key and ledger files must be readable (ledger: writable) by that user only.

## Flags shared by `worker` and `head`

Every flag takes one value (`--flag value`). Unknown flags, missing values and out-of-range numbers stop the command
with exit code 2 and a message naming the flag; file contents are never echoed.

| Flag | Type | Default | Allowed | Required | Meaning and security notes |
|---|---|---|---|---|---|
| `--ca` | path | none | PEM certificate(s) | yes | Cluster CA, the only trust anchor for the other stage's certificate (CWE-295). A CA with a critical URI name constraint is refused by rustls (see limitations in the feature page). |
| `--cert` | path | none | PEM chain | yes | This node's certificate; its one URI SAN must be `spiffe://<trust-domain>/peer/<--peer-id>`, plus an IP SAN for the address heads dial (worker). |
| `--key` | path | none | PEM private key | yes | Key for `--cert`. Secret: 0600, from your secrets store. |
| `--crl` | path | off | PEM CRL | no | Enforces revocation for the other stage's certificate (end-entity). Strongly recommended (CWE-299). Read at start. |
| `--trust-domain` | string | empty (any) | `[a-z0-9._-]{1,255}` | no | The other stage's SPIFFE trust domain must equal this. Set it when the CA serves more than one domain. |
| `--peer-id` | string | none | `[A-Za-z0-9._-]{1,128}` | yes | This node's id in plans and in its certificate. |
| `--identity-seed` | path | none | 64 hex chars + optional newline, at most 256 bytes, mode 0600 | yes | Ed25519 seed that seals every message. Refused if readable or writable by group/others (CWE-732). Same file format as the C++ stages. |
| `--trust` | path | none | `<signer_id> <64 hex key>` lines, `#` comments, at most 1 MiB / 4096 keys, not writable by others | yes | Pinned keys of gateways and of the other stage. Anyone who can edit it can authorize a gateway, so keep it owner-writable. Duplicates are refused. |
| `--trusted-gateway` | string, repeatable | none | `[A-Za-z0-9._:-]{1,128}`, must have a key in `--trust` | yes | Gateways whose plans are accepted (deny by default, NIST AC-3). |
| `--model` | path | none | GGUF (or any file the NEXUS engine loads) | yes | Model file. |
| `--model-sha256` | hex | none | 64 hex chars | yes | SHA-256 of the model file, checked before the engine parses it (CWE-494); plans must name this digest. |
| `--n-ctx` | integer | 512 | 16-32768 | no | Context positions per session (capped by the model's own limit). Bounds memory (CWE-770). |
| `--max-model-bytes` | integer | 8589934592 | 1048576-4398046511104 | no | Largest model file loaded. |
| `--threads` | integer | 0 | 0-1024 | no | Compute threads; 0 = all hardware threads. |
| `--backend` | name | `cpu` | `cpu` | no | Only `cpu` in this release; any other value is refused (no silent fallback). |
| `--gpu-device` | integer | 0 | 0-63 | no | Accepted for compatibility; unused while only `cpu` exists. |
| `--recv-timeout-ms` | integer | worker 10000, head 30000 | 100-600000 | no | Deadline per received frame (CWE-400). Raise it for long prompts on slow machines. |
| `--send-timeout-ms` | integer | 10000 | 100-600000 | no | Deadline per sent frame; a peer that stops reading is dropped. |

## `worker` flags

| Flag | Type | Default | Allowed | Required | Meaning |
|---|---|---|---|---|---|
| `--listen` | `IPV4:PORT` | none | IPv4 literal, port 1-65535 | yes | Bind address. `127.0.0.1` accepts local heads only; `0.0.0.0` every interface: firewall the port to the head nodes. |
| `--ledger` | path | none | writable file | yes | Persistent record of consumed plans (CWE-294). Created 0600. Same format as the C++ worker's ledger. |
| `--layers` | `BEGIN:END` | none | `1 <= BEGIN < END <= 4096` | yes | Tail layers; `END` must equal the model's layer count (exit 2 otherwise). |
| `--allow-digest` | hex, repeatable | `--model-sha256` | must equal `--model-sha256` | no | Accepted for compatibility; a worker serves only the model it loaded. |
| `--sessions` | integer | 1 | 1-16 | no | Sessions served at once, each with its own KV state on the one loaded model. No connection is accepted while all are busy. |
| `--max-sessions` | integer | 0 | 0-1000000000 | no | Stop after this many authenticated connections (0 = until stopped). |
| `--accept-timeout-ms` | integer | 1000 | 100-60000 | no | TLS handshake deadline (slowloris defence). |

## `head` flags

| Flag | Type | Default | Allowed | Required | Meaning |
|---|---|---|---|---|---|
| `--connect` | `IPV4:PORT` | none | IPv4 literal | yes | The tail. Its certificate must carry an IP SAN for this address (CWE-297). |
| `--mode` | `once` / `serve` | `once` | | no | `once`: one plan and prompt from files. `serve`: resident, requests on stdin (below). |
| `--plan` | path | none | regular file, at most 32 KiB, standard base64 | `once` | The gateway's `plan_b64`. |
| `--prompt-file` | path or `-` | none | 1 B - 1 MiB, UTF-8 | `once` | The prompt (`-` = stdin). Never logged. |
| `--prompt` | | | | | Refused on purpose: command lines are visible to other local users (CWE-214). |
| `--prompt-format` | `raw` / `chatml` | `raw` | | no | `chatml`: one `ROLE<TAB>BASE64` line per turn (system, user, assistant, at most 512); markers inserted by token id so message text cannot forge a turn (CWE-74). |
| `--max-new-tokens` | integer | 64 | 1-4096 | no | Tokens to generate (`once`); stops early at the model's end token. |
| `--layers` | `BEGIN:END` | load with the first plan | `0 <= BEGIN < END <= 4096` | no, `serve` only | Preload the head layers before `READY`. |
| `--connect-timeout-ms` | integer | 5000 | 100-60000 | no | TCP connect plus TLS handshake deadline. |

### Serve protocol (`--mode serve`)

Byte-compatible with the C++ head (used by P2P-AI's `p2pshard`):

- head to parent once: `P2PHEAD1 READY <layer_begin> <layer_end>\n`
- parent to head: `P2PHEAD1 RUN <plan_bytes> <prompt_bytes> <max_new_tokens>\n` then the plan text and the prompt
- head to parent: `P2PHEAD1 OK <text_bytes> <tokens> <hit_eos 0|1> <prompt_tokens>\n` + text, or
  `P2PHEAD1 ERR <1|2> <detail_bytes>\n` + detail (1 runtime, 2 plan, request or refused text)

A malformed request line ends the head with exit 2; EOF on stdin ends it with exit 0.

## `print-public-key`

`nexus-runtime stage print-public-key SEED` prints the 64-hex Ed25519 public key for a seed file (same checks as
`--identity-seed`) for the other side's trust file.

## Environment, output, exit codes

- Environment: none read by these commands (rayon honours `RAYON_NUM_THREADS` when `--threads` is 0).
- Output: `head --mode once` prints the generated text (terminal control characters removed) on stdout; status lines
  with UTC epoch timestamps go to stderr. The worker logs one line per session and per failed handshake (peer ids
  sanitized, CWE-117).
- The head asks the same content check as the server, for the prompt (before the model is loaded) and for the whole answer
  (before any of it is written). A refused text is `content-blocked:...` on stderr, or an `ERR 2` reply in serve mode
  ([details](../features/child-safety-broad-screen.md)). The tail sees numbers only, never text.
- Exit codes: 0 success; 1 runtime failure (head: session or model error); 2 bad flags, files or plan, or a refused text.

## Examples

```bash
# Basic: tail on this machine, layers 12-24 of a 24-layer model.
nexus-runtime stage worker --listen 127.0.0.1:7400 --ca ca.pem --cert node-b.pem --key node-b.key \
  --peer-id node-b --identity-seed node-b.seed --trust trust.txt --trusted-gateway gw-1 --ledger b.ledger \
  --model m.gguf --model-sha256 "$SHA" --layers 12:24

# Common: head with a chat prompt.
nexus-runtime stage head --connect 10.0.0.2:7400 --ca ca.pem --cert node-a.pem --key node-a.key \
  --trust-domain p2p.local --peer-id node-a --identity-seed node-a.seed --trust trust.txt --trusted-gateway gw-1 \
  --model m.gguf --model-sha256 "$SHA" --plan plan.b64 --prompt-file chat.txt --prompt-format chatml

# Advanced: resident head for p2pshard, layers preloaded, CRL enforced.
nexus-runtime stage head --mode serve --layers 0:12 --crl cluster.crl ... < requests
```

The full real-model check that pairs NEXUS and C++ stages is `scripts/p2pg_stage_e2e.py` (header comment lists its
flags).
