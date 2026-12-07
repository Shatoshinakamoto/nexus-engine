# PC test pass, native runtime thread (owner's Windows PC, CPU only)

Commit ec2e41a3f88cf56efa141a244a9430e32b969981 (origin/main), detached worktree on A:, 2026-12-07 11:45:51Z to 13:45:15Z.
Results kept on the PC under A:\nexus-tests\nrt-ct (models, bench-e2b, bench-26b, ct-out, logs). Summarised by the remote session; raw JSON not copied into the repo.

## Build
- nexus-runtime + nexus-proxy release: OK, 4m52s (one deprecation warning: AtomicU64::fetch_update in nexus-ollama hot_cache.rs:123).
- claude-ui npm ci 8 s (project-local), build 8 s; claude-rust release OK, 5m54s, no warnings.

## Model
gemma-4-E2B-it-Q4_0.gguf (fetch id gemma-4-e2b-it-gguf), 2,841,481,184 bytes, sha256 8e30dff3ac4c8434c49a7036fa15564bdbb6044e42bf04550bf1a096ad7e6a52 = pin.

## Desktop click-through (--only "Chat (direct load):,Runtime › Retrieval:"), 105 s, 4/4
ok 1 - the app starts its real proxy and native runtime (no mock upstream, no Ollama) (30.6 s)
ok 2 - Chat (direct load): reply "The capital of France is Paris." (11.0 s; 7.7 s model time, 7 output tokens)
ok 3 - Runtime › Retrieval: incremental sweep, 4 slices; cycle 1 not found, 2 not found, 3 grounded "copper-otter-nine"; Next cycle resumed (18.8 s)
ok 4 - every main view opens without page errors (21 views, 41.3 s)

## Sweep through POST /v1/nexus/sweep/run, Gemma 4 E2B, all 7 configurations x 7 questions (5,544 s, 49/49 reports)
| config | correct | answered | mean cycles | mean prompt tok | mean gen tok | mean wall s |
|---|---|---|---|---|---|---|
| oneshot_full | 7/7 | 7 | 1.0 | 9521 | 102 | 258.6 |
| full_k4 | 7/7 | 7 | 6.0 | 10753 | 409 | 253.7 |
| cycles2_k4 | 5/7 | 5 | 2.0 | 3766 | 127 | 79.0 |
| until_seq_k4 | 7/7 | 7 | 2.3 | 4354 | 151 | 91.1 |
| until_ranked_k4 | 6/7 | 7 | 1.0 | 1898 | 100 | 44.7 |
| until_ranked_doubling | 7/7 | 7 | 1.1 | 783 | 102 | 18.4 |
| incremental_ranked_k4 | 6/7 | 7 | 1.0 | 1898 | 100 | 46.4 |
- cycles2_k4 q5, q6: cycle_limit (answers past slice 8; until_seq found them in cycles 4 and 5).
- until_ranked_k4 / incremental q4: false stop "The policy file wins over all others." (wrong); doubling right in 2 cycles.
- incremental over HTTP = till-answered in one call: same prompt and generated tokens on every question.
- EXP-SWP-01: doubling 7/7 at 7.3% of full_k4's prompt tokens (target <=40%, equal accuracy): met. ranked_k4 6/7 at 17.7%.
- EXP-SWP-02 false-stop rate: ranked_k4 1/7, doubling 0/7.
- E2B server peak working set 2.36 GB.

## Sweep, Gemma 4 26B-A4B (Q4_K_M), reduced: 2 configurations x 3 questions (1,009 s)
| config | correct | answered | mean cycles | mean prompt tok | mean gen tok | mean wall s |
|---|---|---|---|---|---|---|
| until_ranked_doubling | 3/3 | 3 | 1.0 | 601 | 67 | 136.2 |
| until_ranked_k4 | 3/3 | 3 | 1.0 | 1735 | 76 | 200.2 |
(first call includes the 26B load). Loaded directly: 726 of 12,118 tensors in place, 22,884 MiB transcoded into RAM. Peak working set 37.81 GB (35.2 GiB).

## 26B chat template
tokenizer.chat_template (18,922 chars) ends with: if add_generation_prompt -> '<|turn>model\n' then, if not enable_thinking, '<|channel>thought\n<channel|>'. The literal with a Jinja backslash-n is present once, so the runtime's template check keeps the empty thought channel for the 26B (and leaves it out for E2B, whose template lacks it).

## Cleanup
Server stopped, worktree removed, build folders and hard-link folder deleted, original GGUFs intact.
