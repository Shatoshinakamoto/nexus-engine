# `scripts/check_local_http.py`

Fails when shipped code uses a general HTTP client in a place that nobody reviewed. A general client obeys proxy settings
and follows redirects, so text meant for this computer could leave it (CWE-200, CWE-601, NIST SC-7, SSDF PW.7).

```
python3 -I scripts/check_local_http.py [--list]
```

No special rights are needed. It reads source files as text. It writes nothing and opens no connection.

| Option | Default | Meaning |
|---|---|---|
| (none) | | Compares the code with [`scripts/local_http_reviewed.txt`](../files/local-http-reviewed.md) |
| `--list` | off | Prints `path \| number of uses` for every file with a use, and always exits 0. For looking only, not for CI. |

`-I` is Python's isolated mode: no code is loaded from the current folder (CWE-427). No environment variables are read.

| Exit code | Meaning |
|---|---|
| 0 | Every use is reviewed |
| 1 | A new use, or a reviewed use that has gone; one line per file |
| 2 | Wrong option, or the list cannot be read |

**What it looks at:** `crates/*/src`, `claude-rust/core/src`, `claude-rust/src-tauri/src`, `claude-electron/src`,
`claude-ui/src`, `packages/*/src` and `scripts/media-mcp-server.mjs`. Comments and Rust test modules do not count.

**What it cannot see:** it is a text search. It knows reqwest, ureq, hyper-util's client, Node's `fetch` and
`http.request`, and a few npm names; another library needs a new pattern. It does not look at raw TCP code, which reads
no proxy setting and follows no redirect, or at developer scripts. The reasons in the list are a person's or an agent's
judgement; the script does not check them.

**CI:** step "Local-only HTTP client check" in `.github/workflows/ci.yml`, with its tests
(`python3 -m unittest tests.test_check_local_http`).

**When it fails:** if the server is on this computer, use the shared client
([local-only HTTP](../features/local-only-http.md)). If it is on the internet, add a line to the list with the reason.
