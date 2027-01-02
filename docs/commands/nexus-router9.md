# `nexus-router9` (Experimental)

Stand-alone NEXUS port of 9router: one OpenAI-, Anthropic- and Gemini-compatible endpoint that routes to providers and
combos with fixes for local Ollama models. Feature page: [router9](../features/router9.md). The same router is
served inside `nexus-proxy` at `/r9` with `nexus-proxy --router9` or `NEXUS_ROUTER9=1`.

## Synopsis

```
nexus-router9 [--host IP] [--port N] [--config PATH] [--print-default-config] [--new-key APP]
```

Privileges: none. Run as a normal user; it needs no root and binds an unprivileged port.

## Options

| Flag | Argument | Default | What it does | Security |
|---|---|---|---|---|
| `--host` | IP address | `127.0.0.1` | Address to listen on. Hostnames are refused. | A non-loopback address is refused unless `NEXUS_ROUTER9_KEY` and `NEXUS_MANAGEMENT_TOKEN` (16+ characters each) are set (CWE-306, NIST SC-7). |
| `--port` | 1-65535 | `20129` | Port. 9router uses 20128, so both can run side by side. | — |
| `--config` | path | `$NEXUS_ROUTER9_CONFIG`, else `~/.nexus/router9.json` | Config file ([reference](../configuration/router9-json.md)). Missing file = defaults; invalid file = exit 2. | The file names key *variables*, never keys. |
| `--print-default-config` | — | off | Print the default config as JSON and exit. | — |
| `--new-key` | app name | — | Print a new app key once, with the entry for `clients` in the config, and exit. | The key is a secret: only its SHA-256 belongs in the config (CWE-256). |
| `-h`, `--help` | — | — | Help. | — |

## Environment variables

| Name | Purpose |
|---|---|
| `NEXUS_ROUTER9_CONFIG` | Default config path. |
| `NEXUS_ROUTER9_KEY` | Client key required on `/v1/*` and `/v1beta/*` when set (Bearer, `x-api-key` or `x-goog-api-key`; never `?key=` in the URL); required for non-loopback binds. Secret: keep in a secrets manager or the OS key store. |
| `NEXUS_MANAGEMENT_TOKEN` | When set, `/api/*` needs it (`x-nexus-management-token` or Bearer); only `/api/providers`, the built-in provider list, stays open. Required for non-loopback binds since 2026-12-26. Secret. |
| `NEXUS_ALLOWED_HOSTS` | More names of this computer that a request may carry as `Host` ([page](../features/local-request-gate.md)). |
| Provider `key_env` names (e.g. `GROQ_API_KEY`) | Read at request time for that provider. Secrets; never written to the config. |
| `NEXUS_ROUTER9` | Read by `nexus-proxy`, not by this binary: `1` serves the router at `/r9`, as `nexus-proxy --router9` does. NEXUS Desktop does not pass it on; use its switch. |

## Exit codes and output

`0` after `--print-default-config`; `1` cannot listen or server stopped; `2` bad `--host`, refused network bind
or invalid config. Logs go to stderr (one line at start: address and config path; no keys).

## Examples

```bash
# Basic: defaults (local Ollama at 127.0.0.1:11434), loopback only.
nexus-router9

# Common: own config, then point Claude Code at it.
nexus-router9 --config ~/.nexus/router9.json &
ANTHROPIC_BASE_URL=http://127.0.0.1:20129 ANTHROPIC_AUTH_TOKEN=unused claude

# Advanced: listen on the LAN with both secrets from the environment (set by your secrets tool, not typed inline).
NEXUS_ROUTER9_KEY="$(secret-tool lookup service nexus-router9)" \
NEXUS_MANAGEMENT_TOKEN="$(secret-tool lookup service nexus-management)" nexus-router9 --host 0.0.0.0 --port 20129

# Gemini CLI through the router (NTI-99): Gemini model names mapped by an alias such as "gemini-*": "local".
GOOGLE_GEMINI_BASE_URL=http://127.0.0.1:20129 GEMINI_API_KEY=unused gemini -p "hello"

# Watch routing live.
curl -s http://127.0.0.1:20129/api/status
```
