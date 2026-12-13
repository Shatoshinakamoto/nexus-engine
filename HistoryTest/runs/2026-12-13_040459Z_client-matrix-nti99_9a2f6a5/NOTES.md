# Notes for 2026-12-13_040459Z_client-matrix-nti99_9a2f6a5

## 2026-12-13 04:09 UTC

Reading note (2026-12-13 04:12Z): the CLI printed 'ready' and exited 0 after 266 s, so the chat path Gemini CLI -> router9 Gemini surface -> nexus-runtime 1.5B works end to end. The time is not a cold-start number: about 10 minutes earlier, while finding the cause of attempt 1's failures, two timing probes sent the first 8,000 and 24,000 characters of this same Gemini CLI system prompt to the runtime (4,767 prompt tokens), so the runtime's prefix cache may have held part of the prompt. Attempt 1 (cold) did not finish within 480 s. Expect a cold first request of several minutes on a 4 vCPU CPU box with the 1.5B; later requests of the same session reuse the prefix.
