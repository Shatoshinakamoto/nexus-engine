# Notes for 2026-12-12_165550Z_browser-agent_eb3fdc7

## 2026-12-12 16:56 UTC

Analysis (same thread): 15/16 pass incl. cap306_browser_dom_broker_ephemeral_profile. The failure is cap1352_1353_wasi_bounded_memory_and_latency: p99 of 500 wasmi runs must be under 2 ms in a debug build; measured 4.12 ms with load average 5.7 on 4 vCPU (the CPU-bound NTI-3 LLMLingua compression was running). That test exercises mcp_nx::wasi only, which NTI-10 did not change. It passed in the two earlier runs today at lower load. To be re-run in a quiet window; see the follow-up run.
