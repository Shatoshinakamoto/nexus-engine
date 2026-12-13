# NTI-80 study: review panel versus one read, on planted bugs

Date: 2026-12-13. Plan row: `NTI-80` in [`NATIVE-TOOLS-INTEGRATION-PLAN.md`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).
Design: [item 09](nti-items/09-orchestration-comparison.md) section 3 (the panel idea comes from gstack, MIT).
Script: [`scripts/research/nti80_review_panel.py`](../../scripts/research/nti80_review_panel.py).
Evidence: `HistoryTest/runs/2026-12-12_215335Z_review-panel_c8b35af` (first 784 answers; the model server was
OOM-killed near the end, see its notes) and `HistoryTest/runs/2026-12-13_020422Z_review-panel_c8b35af` (the 176 lost
calls made again, all 960 answers, final scores).

## Question

NEXUS has no review action yet. gstack reviews code with a "panel": several focused passes and a final merge instead
of one plain read. With NEXUS's own small local models, does a panel find more real bugs than one read without
raising more false alarms?

**Gate (set before the run):** build a Develop **Review** action only if the panel finds at least 10 points more
planted bugs than one read, at no more than 5 points more false alarms, on both model sizes. The script is stricter
in two ways: the 95% interval of the found-gain must stay above 0, and no answer may be missing. Owner rule
(2026-12-06): build only what measures better.

## Method

- **Items.** 40 HumanEval problems (MIT, OpenAI; file SHA-256 `b796127e...79ef`, pinned in the script), seed 80,
  entry functions with at least 6 code lines. Each problem gives one **mutant**, the reference solution with one
  planted bug, and one **control**, the same solution unchanged. Operators: off-by-one 10, flipped comparison 9,
  wrong variable 10, dropped edge case 3, swapped arguments 8. A mutant was kept only if the problem's own tests fail
  on it, and a control only if they pass. So every planted bug is real and every control is correct. Tests ran in a
  sandbox: `unshare -rn`, `python3 -I`, an empty environment and rlimits.
- **Models.** Qwen2.5-Coder-1.5B-Instruct Q8_0 ("small") and Qwen2.5-Coder-7B-Instruct Q4_K_M ("large") on the native
  `nexus-runtime serve` (CPU, 4 vCPU cloud container), through `/v1/chat/completions` on loopback. One greedy sample
  per call (temperature 0, seed 0, at most 64 answer tokens): the LiveCodeBench-style single-sample rule.
- **Arms** (same items and prompts for both sizes):
  - **(a) one read:** "Review this code. Is there a bug? If there is, where?"
  - **(b) panel:** three focused passes (correctness against the docstring, edge cases, data flow), then a merge by
    the same model that sees the three answers and is told reviewers can be wrong.
  - **(c) panel + second model:** the same three passes, merged by the other size.
  - Every reply must start with `ANSWER: LINE <n>` or `ANSWER: NO BUG`; the system prompt says most code shown is
    correct.
- **Score.** Found = a mutant's answer names the planted line, plus or minus one line. False alarm = any line named
  on a control. Paired bootstrap 95% intervals against arm (a). Chance floor: naming a random code line finds 35.3%
  of the mutants (plus or minus one line).

## Results

| Size | Arm | Found (of 40 mutants) | False alarms (of 40 controls) | Found vs one read (95% CI) | False alarms vs one read |
|---|---|---|---|---|---|
| 1.5B | (a) one read | 22 (55.0%) | 40 (100%) | | |
| 1.5B | (b) panel | 21 (52.5%) | 40 (100%) | -2.5 (-12.5..+5.0) | +0.0 |
| 1.5B | (c) panel, merged by 7B | 1 (2.5%) | 0 (0%) | -52.5 (-70.0..-35.0) | -100.0 |
| 7B | (a) one read | 8 (20.0%) | 0 (0%) | | |
| 7B | (b) panel | 4 (10.0%) | 0 (0%) | -10.0 (-22.5..+0.0) | +0.0 |
| 7B | (c) panel, merged by 1.5B | 9 (22.5%) | 2 (5.0%) | +2.5 (-5.0..+12.5) | +5.0 |

Single passes, for comparison: the 1.5B found 21 (correctness), 17 (edge cases) and 23 (data flow), each with 40
false alarms. The 7B found 4, 2 and 9, each with 0 false alarms.

**Verdict: gate NOT met on either size, for either panel arm. The Develop Review action is not built.**

What the answers show:

- **The 1.5B cannot say "no bug".** It named a line on all 40 controls in every arm and every pass. Its 55% found
  rate is only 20 points above the 35% chance floor of naming a random line, so it gives no usable signal.
- **The 7B is precise but rarely speaks.** In one read it named a line on 9 of 40 mutants (8 right) and on 0 controls.
  Every focused pass and the same-model merge made it more cautious, not less (4 found with the panel).
- **Mixing sizes does not fix either.** When the 7B merged the 1.5B's passes, it discarded nearly everything (1 found).
  When the 1.5B merged the 7B's passes, it found 9 but added 2 false alarms: +2.5 points at the +5 limit, with an
  interval that crosses 0.
- **Cost.** A panel is 4 calls instead of 1, about 4.5 times the prompt tokens (3 passes of about 450 tokens plus a
  merge of about 590, against one read of about 440). On the 7B it took about 118 s per item against 46 s.
- **By operator,** no arm found a flipped comparison with the 7B, and dropped edge cases (3 items) were found only by
  the 1.5B, at its 100% false-alarm rate.

## What this means for NEXUS

- No review action built on a small local model reading code. A reviewer that flags every control (1.5B) or names
  one bug in five (7B) would waste the person's time or give false comfort.
- Deterministic checks work better at this scale. The `NTI-108` explain outline points the reviewer at the changed
  code no test names, and its held-out mutation check found 95.7% of planted bugs in checked and reached code
  ([explain-outline.md](../features/explain-outline.md)). A future review action should lead with tests and
  mutation, and use a model only to explain what they found.

## What would change the verdict

- A clearly stronger reviewer model (a 14B-32B coder, or a cloud model the person chooses) re-run on the same items
  with the same script. That needs more RAM than the cloud container has (the 7B alone holds about 8 GB), so it would
  be a run on the owner's PC.
- Items from real NEXUS changes instead of HumanEval (the design's first source, LiveCodeBench accepted answers, ships
  no reference solutions).
- A panel the plan does not describe (for example, passes that must quote the failing input) is a new study, not a
  re-reading of this one.

## Licence and data

HumanEval is MIT-licensed (OpenAI); its problems and reference code appear in the run artifacts (`items.jsonl`) with
the planted mutations. The models are Apache-2.0 (Qwen2.5-Coder 1.5B and 7B). Nothing left the machine: the script
refuses any endpoint that is not loopback.

## Reproduce

```sh
# Both GGUFs in one folder; the runtime serves them on loopback.
nexus-runtime serve --models-dir DIR_WITH_BOTH_GGUFS --port 11532
python3 -I scripts/research/nti80_review_panel.py all --humaneval HumanEval.jsonl.gz --out NEWDIR --n 40 --seed 80 \
  --endpoint http://127.0.0.1:11532 --small qwen2.5-coder-1.5b-instruct-q8_0 --large qwen2.5-coder-7b-instruct-q4_k_m
```

The `run` step caches every answer and resumes where it stopped. Do not build `nexus-runtime` (or any heavy crate)
in the same 15 GiB container while the 7B is loaded: the first run lost 176 calls when the kernel killed the model
server for memory.
