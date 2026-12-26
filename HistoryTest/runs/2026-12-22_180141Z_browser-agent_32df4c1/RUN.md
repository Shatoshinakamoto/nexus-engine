# 2026-12-22_180141Z_browser-agent_32df4c1 — Browser agent: repeats reach the person, and the write gate holds in more places

- **Date (UTC) / duration:** 2026-12-22T18:01:41Z / not recorded
- **Requested by / task or thread:** thread Fix false safety claims in NEXUS
- **Commit / branch / PR:** 32df4c16523725e767970cf1c980a028f52ebc5a (plus uncommitted changes) / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

A repeated action asks the person also on a page that shows nothing when its write is refused (click, list choice); a self-saving checkbox is not offered; what the next page tries by itself is not blamed on the link; an approved WebSocket lives until a site that needs 1.5 s has answered; a service worker stays behind the gate when its tab opens another site; sendBeacon and fetch with keepalive on leaving, fetchLater, link ping and report-uri are refused; a browser that ends stops the run at once and the report stays; typed passwords are masked in every escaped form and before texts are shortened; nexus-browse without flags.

## How it was run

Linux cloud container, Rust 1.100.1, Chromium build 1243 from Playwright (full Chrome and the headless shell) against a site on loopback. The browser that ends is a shell script on the DevTools pipe. The same page is also opened without the gate, where its writes do reach the site.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-proxy: 29 test binaries, 603 passed, 15 ignored (models or real servers). Browser agent tests in the headless shell: twice 25 passed, 5 ignored. clippy clean. logs/before-the-fix-service-worker.log shows the new service worker test before the fix: three requests left the browser.

passed 653, failed 0, skipped 25.

## Failures and analysis

None after the fix. One log is from before the fix on purpose. Not run: Windows (the message there is a test that only Windows builds), macOS, a real desktop window, a local model.

## Verdict: pass

The second look at the fixes of 2026-12-22 found these weak spots.

## How to reproduce

NEXUS_TEST_CHROMIUM=/path/to/chrome cargo test --locked -p nexus-proxy --test nti10_browser_agent --test nexus_browse_start; cargo test --locked -p nexus-proxy --lib mcp_nx::browser

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/evC/before-the-fix-service-worker.log`: log of the run
- `logs/evC/headless-shell.log`: log of the run
- `logs/evC/proxy-suite/fourth_mode_mcp_nx_caps-f9121af1f336287d.log`: log of the run
- `logs/evC/proxy-suite/nexus_browse-930abd34a328499c.log`: log of the run
- `logs/evC/proxy-suite/nexus_browse_start-26421aadbcf1e4d5.log`: log of the run
- `logs/evC/proxy-suite/nexus_proxy-45b89bbd71a037a9.log`: log of the run
- `logs/evC/proxy-suite/nexus_proxy-d6b9faf0685c2403.log`: log of the run
- `logs/evC/proxy-suite/nexus_render-06daa1342b16d6e1.log`: log of the run
- `logs/evC/proxy-suite/nti10_browser_agent-fba2158c8733519e.log`: log of the run
- `logs/evC/proxy-suite/nti11_render_javascript-82c6db56c7baf945.log`: log of the run
- `logs/evC/proxy-suite/summary`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_180141Z_browser-agent_32df4c1`
