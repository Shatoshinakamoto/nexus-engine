# `nexus a2a` — hand tasks to other agents over A2A 1.0 (A2A-2, opt-in)

**Purpose.** NEXUS as an Agent2Agent (A2A) 1.0 client. `nexus a2a` keeps an allow-list of outside agents, each
with a pinned card key, and sends them tasks: start, follow, cancel, and answer the write questions they raise.
A NEXUS P2P gateway with `GATEWAY_A2A=true` is one such agent. NEXUS's own protocols stay the default; this
command is off unless switched on. Code: `claude-rust/core/src/a2a_client.rs`, dispatched from
`claude-rust/core/src/bin/nexus.rs`. Feature page: [a2a-client.md](../features/a2a-client.md).

Security references: CWE-345, CWE-347 (pinned card signatures), CWE-918 (JSON-RPC only on the card's host),
CWE-522 and CWE-532 (tokens), CWE-150 (terminal escapes); NIST SC-7, SC-8, SC-13, CM-7; OWASP LLM01.

**Synopsis.**

```
nexus a2a list
nexus a2a add NAME --card URL --key HEX64 [--token-env NEXUS_A2A_TOKEN_X]
nexus a2a remove NAME
nexus a2a card NAME
nexus a2a send NAME "TASK" [--project ID] [--model M] [--tools a,b] [--no-wait]
nexus a2a get NAME TASK_ID
nexus a2a tasks NAME
nexus a2a cancel NAME TASK_ID
nexus a2a approve NAME TASK_ID --approval ID --sha256 HEX64
nexus a2a reject  NAME TASK_ID --approval ID --sha256 HEX64
nexus a2a directory HUB
nexus a2a adopt HUB MEMBER_ID --as NAME [--token-env NEXUS_A2A_TOKEN_X]
   (every form also takes --runtime URL and --nexus-data-dir=PATH; --help prints this)
```

**Privileges.** Normal user. Writes only `<data>/a2a/agents.json` (owner-only folder and file).

## Commands

| Command | Network | What it does |
|---|---|---|
| `list` | no | Prints the allow-list (name, card address, first 16 hex digits of the key, token variable). Works with the switch off. |
| `add NAME` | yes | Fetches the card at `--card`, checks its signature with `--key` and that it offers an A2A 1.0 JSON-RPC address on its own host, then saves the entry. Nothing is saved when any check fails. |
| `remove NAME` | no | Removes the entry. Works with the switch off. |
| `card NAME` | yes | Fetches and checks the card again; prints its name, description, version and skills (labelled untrusted). |
| `send NAME "TASK"` | yes | `SendMessage` with the task as one text part. Waits for a terminal or input-required state unless `--no-wait`. |
| `get NAME TASK_ID` | yes | `GetTask`. |
| `tasks NAME` | yes | `ListTasks` (first 50). |
| `cancel NAME TASK_ID` | yes | `CancelTask`. |
| `approve` / `reject` | yes | Answers a write question: `SendMessage` with `taskId` and a data part `{decision, approvalId, argumentsSha256}`. |
| `directory HUB` | yes | A2A-4a: fetches the signed agent directory of a NEXUS hub already on the list (its card's `/a2a/v1` address with `/a2a/directory`, the hub's token if it has one), checks the signature with the hub's pinned key and the expiry, and prints member id, untrusted name, card address and key prefix. |
| `adopt HUB MEMBER_ID` | yes | Adds a listed member as `--as NAME` with the key from the verified directory, after its own card verifies with that key and offers a JSON-RPC address on its host. Nothing is saved when any check fails. |

## Options

| Option | Type | Default | Allowed values | Description and security |
|---|---|---|---|---|
| `--card URL` | URL | none (needed by `add`) | `https://…`, or `http://` to 127.0.0.1 / localhost / ::1 | The Agent Card address, normally `https://host/.well-known/agent-card.json`. No user info or fragment (CWE-598). |
| `--key HEX64` | hex | none (needed by `add`) | 64 hex digits | The agent's Ed25519 card key, obtained from its operator (a NEXUS gateway logs it as `card_public_key_hex` at start). This is the trust anchor: a card not signed with it is refused (CWE-345). |
| `--token-env NAME` | variable name | none | `NEXUS_A2A_TOKEN_` + 1-40 of `A-Z 0-9 _` | Environment variable that holds the agent's bearer token. Only the name is saved; the fixed prefix stops an entry from sending another secret (CWE-522). |
| `--project ID` | id | none | 1-128 of `A-Z a-z 0-9 - _ . : /` | Sent as `metadata.nexus.projectId` (NEXUS gateways). |
| `--model M` | name | none | same characters | Sent as `metadata.nexus.model`. |
| `--tools a,b` | list | none | up to 32 names of `A-Z a-z 0-9 _ -` | Sent as `metadata.nexus.tools`. |
| `--no-wait` | flag | off | | Ask the agent to answer at once (`returnImmediately`). |
| `--approval ID` | id | none | `A-Z a-z 0-9 _ -` | The approval id shown with the write question. |
| `--sha256 HEX64` | hex | none | 64 hex digits | The arguments digest shown with the question; the agent refuses a decision whose digest does not match. |
| `--as NAME` | name | none (needed by `adopt`) | 1-32 of `a-z 0-9 -` | The allow-list name for the adopted agent. |
| `--runtime URL` | URL | `http://127.0.0.1:11436` | an address on this computer | The NEXUS runtime asked for Offline Mode. |
| `--nexus-data-dir=PATH` | folder | the NEXUS Desktop data folder | absolute path | Where `a2a/agents.json` lives. |

## Environment

| Variable | Effect |
|---|---|
| `NEXUS_A2A_CLIENT` | `1`, `on` or `true` turns the network commands on. Anything else: refused (`A2A is off`). |
| `NEXUS_A2A_TOKEN_*` | Bearer tokens named by entries. Never printed, logged or stored. |

The runtime must also answer `offline_mode: false` at `GET <runtime>/v1/nexus/offline`. A runtime that is not
running, or any other answer, counts as Offline Mode on (fail closed, NIST SC-7).

## Output and exit codes

Text on standard output. Every remote string is cleaned of control, zero-width and bidi characters, cut to a
length cap, and printed under an `[untrusted …]` label. A write question prints the tool, access class,
arguments, approval id, digest, expiry, and (when the ids are plain) the exact `nexus a2a approve …` command.

| Code | Meaning |
|---|---|
| 0 | Done. |
| 1 | Refused or failed (switch off, Offline Mode on, card not signed with the pinned key, agent error, missing token variable). |
| 2 | Bad usage. |

## Examples

```sh
# Basic: allow-list a NEXUS P2P gateway (key from its start-up log) and check its card.
export NEXUS_A2A_CLIENT=1
nexus a2a add home-gw --card https://gw.example.org/.well-known/agent-card.json \
  --key 79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664 --token-env NEXUS_A2A_TOKEN_HOME_GW
nexus a2a card home-gw

# Common: give it a task with read tools on a project.
export NEXUS_A2A_TOKEN_HOME_GW=...   # the gateway API key, from your secrets manager
nexus a2a send home-gw "Summarize the README" --project prj-123 --tools list_files,read_file

# Advanced: a task that writes; answer the question it raises.
nexus a2a send home-gw "Fix the typo in a.txt" --project prj-123 --tools read_file,write_file
nexus a2a approve home-gw run_… --approval ap_… --sha256 <digest shown>

# Federation: list the agents of a hub you already pinned and adopt one (hub runs GATEWAY_A2A_DIRECTORY=true).
nexus a2a directory home-gw
nexus a2a adopt home-gw 4251c995497df27e9b6cdfa9a6bc9a282aa2cb54 --as site-a --token-env NEXUS_A2A_TOKEN_SITE_A
```

(The key above is the public test key of the repository's fixture, not a real gateway's.)
