# Notes for 2026-12-02_071625Z_claude-ui-mpx-click_7e32dab

## 2026-12-02 07:19 UTC

2026-12-02: the chat answered with qwen2.5-0.5b-instruct-q4_k_m, not the Q8_0 file named on the command line. In the fresh data folder the model picker lists models as 'name (direct)', so selecting by the plain label fell back to the first listed model, which is the Q4_K_M quantization of the same Qwen 2.5 0.5B Instruct model in the same models folder. The checks are valid for that model; the earlier try (071134Z) ran on Q8_0 and passed the same follow-up and context checks.
