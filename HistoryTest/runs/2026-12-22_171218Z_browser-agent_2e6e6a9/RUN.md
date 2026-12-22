# 2026-12-22_171218Z_browser-agent_2e6e6a9 — Browser agent in the installers, and why a browser does not start

- **Date (UTC) / duration:** 2026-12-22T17:12:18Z / not recorded
- **Requested by / task or thread:** thread Fix false safety claims in NEXUS
- **Commit / branch / PR:** 2e6e6a996deea9dbd6953646d9f113bd35ea67f1 / not recorded
- **Area / components under test:** browser-agent (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-browse names Windows as the reason, and explains a browser that did not start (real program with a file that is no program and with one that ends at once); the browser broker calls a dead browser dead; the desktop finds shipped programs in the installed app folder first; the list of programs in an installer per system and its signing; the Browser agent card on Windows.

## How it was run

Linux cloud container, Rust 1.100.1, Node 22, Chromium build 1243 from Playwright. The Windows answer is a function with the system as a parameter, tested here for both cases.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

nexus-proxy 597 passed, 15 ignored (models or real servers), with the browser agent, render and MCP-NX browser tests on a real Chromium. clippy clean. Desktop core 712 passed, 19 ignored. Interface 667 passed, 3 skipped. Packaging scripts 51 passed.

passed 2027, failed 0, skipped 37.

## Failures and analysis

None.

## Verdict: pass

All checks that run in this container passed. Not run: a finished installer (no WebKitGTK here), Windows, macOS.

## How to reproduce

The commands above from the repository root, after npm ci in claude-ui and claude-rust; RUST_MIN_STACK=67108864.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/ev9/clippy.log`: log of the run
- `logs/ev9/core.log`: log of the run
- `logs/ev9/i18n.log`: log of the run
- `logs/ev9/pack.log`: log of the run
- `logs/ev9/proxy/artex_adapter_e2e-6b10e9cf255e656a.log`: log of the run
- `logs/ev9/proxy/chat_stays_local-52b6626215d972db.log`: log of the run
- `logs/ev9/proxy/events_tokens_tuning-84b517561eb8c1d0.log`: log of the run
- `logs/ev9/proxy/fourth_mode_cap_contracts-562778bd562a4595.log`: log of the run
- `logs/ev9/proxy/fourth_mode_mcp_nx_caps-f9121af1f336287d.log`: log of the run
- `logs/ev9/proxy/fourth_mode_mcp_nx_deep_grid-bf95ffcc356994f7.log`: log of the run
- `logs/ev9/proxy/fourth_mode_mcp_nx_more_caps-b03d4ee4c4d296ad.log`: log of the run
- `logs/ev9/proxy/fourth_mode_mcp_nx_profiles-3bed21c196f0dcac.log`: log of the run
- `logs/ev9/proxy/fourth_mode_ring_ipc-3303786f2b15ea5f.log`: log of the run
- `logs/ev9/proxy/fourth_mode_vii_deep_grid-acaa3d899adac0ca.log`: log of the run
- `logs/ev9/proxy/fourth_mode_vii_telemetry-d9d186f88c698cfb.log`: log of the run
- `logs/ev9/proxy/fourth_mode_xiv_proxy_engine-2694259d3d7efb76.log`: log of the run
- `logs/ev9/proxy/fourth_mode_xiv_proxy_layer-ca2277f30e56c643.log`: log of the run
- `logs/ev9/proxy/graceful_shutdown-586d64998f54dc9b.log`: log of the run
- `logs/ev9/proxy/mcp_nx_exec_route-e471663a2a923a1b.log`: log of the run
- `logs/ev9/proxy/mcp_nx_tools_route-07f6b63438e3723b.log`: log of the run
- `logs/ev9/proxy/nexus_artex-faec5f33790a2983.log`: log of the run
- `logs/ev9/proxy/nexus_browse-930abd34a328499c.log`: log of the run
- `logs/ev9/proxy/nexus_browse_start-26421aadbcf1e4d5.log`: log of the run
- `logs/ev9/proxy/nexus_proxy-45b89bbd71a037a9.log`: log of the run
- `logs/ev9/proxy/nexus_proxy-d6b9faf0685c2403.log`: log of the run
- `logs/ev9/proxy/nexus_render-06daa1342b16d6e1.log`: log of the run
- `logs/ev9/proxy/nti10_browser_agent-fba2158c8733519e.log`: log of the run
- `logs/ev9/proxy/nti11_render_javascript-82c6db56c7baf945.log`: log of the run
- `logs/ev9/proxy/p2p_profile-7b6668de14a2389e.log`: log of the run
- `logs/ev9/proxy/p2p_sandbox_stage_and_tools-6587ab8279d6535c.log`: log of the run
- `logs/ev9/proxy/router_builds-c6ff5cd94b33fbf3.log`: log of the run
- `logs/ev9/proxy/summary`: log of the run
- `logs/ev9/proxy/windows_version_resource-c0def4d0ffeb1719.log`: log of the run
- `logs/ev9/proxy/xiv_grid_proxy_routes-61b3de59782c6873.log`: log of the run
- `logs/ev9/typecheck.log`: log of the run
- `logs/ev9/ui-test.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_171218Z_browser-agent_2e6e6a9`
