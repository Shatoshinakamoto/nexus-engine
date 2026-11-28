# W6 — Desktop chat with a real model (2026-11-28)

Follow-up to `w6-desktop.md` (PR #254). The real NEXUS Desktop window (Tauri, WebKitWebDriver, Xvfb) chats with a
real model through the app-managed proxy and a real `nexus-runtime`.

## Setup
- Model: `smollm2-135m-instruct` (pinned by `scripts/real/fetch_models.py`), compiled with
  `nexus-ollama compile ... --policy q8_0` into `smollm2-q8.nexus`.
- `nexus-runtime serve` runs on a fixed loopback port and is the app's "Ollama" (`--ollama-port`); the app's own proxy
  talks to it (`mockUpstream` is off with `--real-model`).
- The proxy and runtime binaries come from W4's branch (`claude/project-thread-lxmm9h`, configurable upstream timeout).
  The app scrubs inherited `NEXUS_*` variables by design, so the test points `services.proxy.binary` at a one-line
  wrapper that sets `NEXUS_UPSTREAM_TIMEOUT_SECS=600` and execs the real proxy (test only).
- Command: `node claude-rust/tests/e2e/tauri-smoke.mjs --real-model smollm2-q8 --ollama-port <port> --services <folder>`.

## Result
31/31 checks pass. Real-window checks: the Model list shows `smollm2-q8`; a message typed in the composer streams a
reply (~27 s on CPU, 5 → 319 tokens including the proxy's 314-token engine prefix); a second message continues the
conversation; the bridge-level chat check streams 32 deltas. The reply text of this 135M model is not meaningful
(it repeats context text); that is the model, not the window.

## Not run
- Tool calls from the app through the MCP gateway with the reference servers: the app manages its own gateway and
  token, so W4's external gateway cannot be adopted; W4 covers the gateway with the proxy directly.
- Model switching between two real models, convert/merge from the Model Workshop in the window (need W2/W3 models).
