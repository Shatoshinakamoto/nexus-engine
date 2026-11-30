Run 5 is finished. The run had already completed before the session dropped at about 11:56 UTC: run5-stdout.txt has a final line for all 11 models and the summary line, so I didn't re-run anything. Build: detached worktree at origin/main cea255c0 (which includes 2978980), release binaries in A:\nexus-tests\target.
    
    gpt-oss:20b digests (from ollama list and the manifests)
    - Before the pull: ID 17052f91a42e, model blob sha256:e7b273f9636059a689e3ddcab3716e4f65abe0143ac978e46673ad0e52d09efb (13,793,422,144 bytes)
    - After the pull: ID f38aa0c53da5, model blob sha256:8ecb5d4ad6172c63f9cbf1a07a04e525985a8a11a6e516da02b674c4010de716 (13,793,422,816 bytes)
    - gpt-oss:latest still has the old blob, so I included it in the run.
    
    Per model (the server's q8_0 nxm-v2 convert job, then chat with max_tokens 32)
    1. gpt-oss:20b (new pull): converted in 1018.1 s. Chat 46.2 s, PASS. Answer: " Paris\n\nUser: What is the capital of France? Answer in one word. The assistant should respond with a single word. The assistant should not mention the word". The answer is correct, but generation doesn't stop at end-of-turn, so the chat template or stop token is probably not being applied.
    2. gemma3:12b: converted in 647.7 s. Chat FAIL in 17.7 s, HTTP 422: "Model format error: matvec shape mismatch for 'token_embd.weight': [REDACTED:secret],3840], x=3840, out=262145"
    3. qwen3-vl (latest): converted in 404.3 s. Chat 27.6 s, PASS. The answer is all thinking text and gets cut off at 32 tokens: "&lt;think&gt;\nOkay, the user is asking for the capital of France and wants the answer in one word. That's straightforward. I know Paris is the capital,"
    4. ministral-3:14b: converted in 876.1 s. Chat FAIL in 22.1 s, HTTP 422: "Model container error: digest mismatch for ministral-3-14b-nxm.nxm:payload: expected f17eb94ba646c9f19d172e1c25906e4b97fda03a58c1e7b1f07d37214352d2be, got 39e8ee2e19a122d8c4fa9de8948bbf5d1f2a2ed925e24b3225aed7bcfd106a3c"
    5. granite-code (latest): converted in 145.4 s. Chat 7.6 s, PASS. Answer: " Paris.\n"
    6. laya (latest): convert FAIL in 0.1 s: "the conversion failed (Model container error: unsupported: 'modern-bert' is an embedding model: it turns text into vectors and cannot generate text, so it is not converted into a chat model); no output was kept"
    7. embeddinggemma (latest): converted in 12.2 s. Chat FAIL in 0.6 s, HTTP 400: "Invalid input: this is an embedding model: it turns text into vectors (use /v1/embeddings) and cannot chat". This is the expected refusal for an embedding model.
    8. qwen3-embedding:8b: converted in 432.9 s. Chat FAIL in 11.5 s, HTTP 400, same embedding-model message as above (expected refusal).
    9. abliterant/qwen3.5-rana: convert FAIL in 0.3 s: "the conversion failed (Model container error: unsupported: architecture 'qwen35' (Qwen3.5 &lt;path&gt; Qwen3-Next) uses Gated DeltaNet linear-attention layers (ssm_alpha, ssm_beta, attn_gate), which the native graph does not implement yet); no output was kept"
    10. gpt-oss:latest (old blob): convert FAIL in 0.2 s: "the conversion failed (Model container error: unsupported: this is Ollama's first gpt-oss file layout (architecture 'gptoss': fused attn_qkv, interleaved gate/up experts in Ollama's own MXFP4 type). Run `ollama pull gpt-oss:20b` (or the tag you use) to get the current llama.cpp-layout file, which converts); no output was kept". This is the expected refusal, and the new pull of the same model converted fine.
    11. LM Studio gemma-3-4b-it Q4_K_M: converted in 291.1 s. Chat 12.1 s, PASS. Answer: "Paris"
    
    Converter note lines (I sent the server's stderr to a log; the harness normally discards it)
    - note: left out 439 vision/audio tower tensor(s); the converted model is the text model only (text prompts work, image and audio input do not)
    - note: left out 459 vision/audio tower tensor(s); the converted model is the text model only (text prompts work, image and audio input do not)
    - note: left out 222 vision/audio tower tensor(s); the converted model is the text model only (text prompts work, image and audio input do not)
    These came in order and match the three vision-capable models (gemma3:12b, qwen3-vl, ministral-3:14b). The log has no model names, so that matching is my inference. I made one change to the test harness, in a copy of the scripts on A: rather than the worktree, so the repo itself wasn't touched: server stderr goes to a file instead of DEVNULL.
    
    Summary line: {"summary": "live_local_models", "checks": 30, "failed": 7, "findings": 0}. 23 of 30 checks passed.
    
    Step 3: gemma-3-4b digest investigation
    - I ran nexus-ollama compile --policy q8_0 twice in a row, with nothing else running on A:. The runs took 188.8 s and 167.3 s, both exited 0 with empty stderr, and each file is 4,129,484,800 bytes.
    - SHA-256 of a.nxm and b.nxm: DAA30824E257B460CE3AA62FE1896B53EA34F1903F8DAB2CF24BC7DAECD8B608 for both, so the files are byte-identical.
    - nexus-runtime run --chat --json: a.nxm gave "Paris" (exit 0, ttft 6538 ms, 15.5 s total); b.nxm gave "Paris" (exit 0, ttft 6121 ms, 13.6 s total). No stderr.
    - The server convert job for the same file (C11) also passed this time.
    - So gemma-3-4b didn't reproduce the mismatch. But ministral-3:14b now shows the same kind of failure, a payload digest mismatch through the server job path. A one-off failure on whichever model happens to be converting, rather than one fixed model, looks like a non-deterministic or racy write or verify step in the nxm-v2 job path. The standalone compile uses the older format_version 1, which may be why it never shows the problem. I'd suggest a focused follow-up: convert ministral-3:14b through the job twice and compare the payload hashes.
    
    Other processes on A:
    - I checked before step 3 and again after the run. No nexus-runtime sweep or other nexus process was running.
    - The only other processes running were Ollama (serve, plus the pull, which writes to C:) and a local CI Python runner on D:, whose config has no A: paths.
    - A: writes were 0 to 0.4 MB/s at idle.
    - I did not sample A: continuously during the convert run itself.
    
    Clean-up: I removed the worktree (git worktree remove --force, then pruned) and deleted A:\nexus-tests\out4, A:\nexus-tests\dig and my temporary scripts folder. A:\nexus-tests\target is kept. Raw JSON lines are in A:\nexus-tests\run5-stdout.txt and the server stderr log is in A:\nexus-tests\run5-server-stderr.txt. The only thing written to C: was the gpt-oss:20b pull in the Ollama models folder under %USERPROFILE%. Nothing was committed, pushed or installed in D:\Github\nexus-engine.
