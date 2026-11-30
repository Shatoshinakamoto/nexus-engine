Run 6 is done: both PR 358 fixes hold, and all 9 checks pass. Build: detached worktree at origin/main c62c57c9, release nexus-ollama and nexus-runtime in A:\nexus-tests\target.
    
    1. gemma3:12b (checks the head-size fix): converted in 510.6 s. Chat 30.4 s, PASS. Answer: "Paris". The earlier token_embd matvec shape mismatch is gone.
    2. ministral-3:14b (checks the read-back verification): converted in 555.1 s. Chat 32.0 s, PASS. Answer: " Paris.". No digest mismatch this time.
    3. gpt-oss:20b (new pull, blob 8ecb5d4a…): converted in 946.6 s. Chat 51.5 s, PASS. Answer: "Paris". It now stops after the answer, where run 5 kept generating up to 32 tokens.
    
    Summary line: {"summary": "live_local_models", "checks": 9, "failed": 0, "findings": 0}
    
    Server stderr is saved in A:\nexus-tests\run6-server-stderr.txt. It has no "a converted model failed its read-back integrity check" line (0 matches for "read-back"), so no bad bytes were detected and no conversion was retried. Ministral passed on the first write, though, so this run doesn't prove the retry path itself works. The converter wrote two note lines:
    - note: left out 439 vision/audio tower tensor(s); the converted model is the text model only (text prompts work, image and audio input do not)
    - note: left out 222 vision/audio tower tensor(s); the converted model is the text model only (text prompts work, image and audio input do not)
    Only two vision models were in this run, in this order, so 439 is gemma3:12b and 222 is ministral-3:14b. That also means the 459 note in run 5 was qwen3-vl.
    
    As in run 5, the repo's harness sends server stderr to DEVNULL. To capture it, I ran a copy of the two test scripts on A: with only that line changed. The copy is deleted now.
    
    Clean-up: I removed the worktree and deleted A:\nexus-tests\out6. A:\nexus-tests\target is kept. Raw lines are in A:\nexus-tests\run6-stdout.txt. Nothing was written to C:, and nothing was committed, pushed or installed.
