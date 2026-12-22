# PC-NXDB-49-1: quick model (store merge of base + Instruct) vs its sources, Qwen2.5-1.5B

LiveCodeBench code_generation_lite v6, 40 easy problems (seed 1), greedy, at most 1000 new tokens, one sample each.
Answers were generated on the owner's Windows PC (CPU only) and graded in the cloud sandbox.

| Model | Passed | pass@1 | 95 % interval | Answers cut at the limit | Tokens written | Seconds |
|---|---|---|---|---|---|---|
| base (Qwen2.5-1.5B, no chat tuning) | 1 of 40 | 2.5 % | 0.44 to 12.88 | 40 | 40,000 | 10,350 |
| Instruct (Qwen2.5-1.5B-Instruct) | 14 of 40 | 35.0 % | 22.13 to 50.49 | 0 | 3,598 | 949 |
| merged (store linear merge 0.5 / 0.5 of the two) | 10 of 40 | 25.0 % | 14.19 to 40.19 | 1 | 4,268 | 1,226 |

Paired comparison (same 40 problems): merged minus Instruct = -10.0 points (95 % interval -22.5 to +2.5, not
significant at 40 problems); merged minus base = +22.5 points (95 % interval +7.5 to +37.5). Both solved 8 problems;
the merged model solved 2 that Instruct did not, Instruct solved 6 that the merged model did not.

Reading: the quick merged model does not beat its best source. It keeps most of the chat tuning (it stops by itself
on 39 of 40 answers, the base model on none) and scores between its two sources, nearer the better one.
