# Notes for 2026-12-02_065124Z_runtime-mpx-real_450ad13

## 2026-12-02 06:52 UTC

Results: all three models attach the queued follow-up after HELLO and answer BANANA in the same stream; the follow-up continuation equals the two-turn prompt token for token (asserted). Context updates (framed turn + carried partial answer + fresh budget): no model restarted its list. Update 'After the number 12, also write the word END': all three wrote END at once instead of finishing the list. Update 'Use semicolons from now on': Qwen and Gemma continued the list past the original 14-token budget (22 tokens: 4, 5, 6, 7, 8) but kept commas; Granite ended. So the mechanism (continue, not restart; run longer) works; instruction-following of the update on 0.27B-0.5B models is weak. Earlier probes before the carried-answer change (not archived as runs, same test file at 228f7d6): framed turn alone made all three models restart the list.
