# DST-12 study: teaching between models with different vocabularies (2026-12-26)

Roadmap row: `DST-12` in the [distillation and LoRA service plan](../roadmap/AUTONOMOUS-DISTILLATION-AND-LORA-SERVICE-PLAN.md).
Status: research, nothing built. No new trust boundary; the text a teacher scores passes the same content check as today
(CWE-693), and records stay signed (NIST AU-10, SI-7).
**Decision: not built. The way to a measured gain is named in section 4.**

## 1. Question

When teacher and student cut text into the same pieces (one vocabulary), the student can learn from the teacher's
probabilities word by word. With different vocabularies NEXUS uses the mode `answers`: the teacher writes, the student copies.
[A paper of 2026](https://arxiv.org/pdf/2606.09456) keeps the probabilities in that case too. Is it worth building here?

## 2. The method

1. The **student** writes the answer (on-policy).
2. The teacher reads that answer and gives a probability to it.
3. Both walk through the text at the same time. As soon as their pieces end at the same letter, that is one chunk.
4. The teacher's probability of a chunk is spread over the student's pieces in it, in proportion to the student's own. The
   difference says for each piece whether the teacher found it more or less likely, and the student is moved that way with a
   clipped reinforcement-learning loss.

## 3. What the authors measured, and what it means here

| | In the paper | On a computer in this network |
|---|---|---|
| Result | 40.7 on average over six benchmarks, against 35.1 for copying teacher answers (Qwen3-8B to Llama 3.1 8B); 52.0 against 48.8 in the second pair | Unknown |
| Amount | 20,000 prompts, answers of up to 16,384 tokens | A lesson has 150 to 1,000 rows |
| Student before | Already taught with 400,000 examples; the method is the step after that | A small model as published |
| Work | About 4.8 × 10¹⁹ operations, 4 % of what more copying needed for the same score | A processor with 10¹¹ to 10¹² useful operations per second needs years for this. A lesson here can only be a small part of it |
| Code | Published; the paper's text names no licence, so nothing may be copied from it | - |

- The gain belongs to a large run on models that were taught before. It says nothing about 300 steps on a small model.
- Half of the method is already here without a new loss: `distil --text student` lets the student write and learn the
  teacher's probabilities, for pairs with one vocabulary (DST-16). It has the same idea, on-policy text, and no chunks.
- The choice of a teacher (plan section 3) can already prefer a teacher with the student's vocabulary, so the pairs that need
  chunks are the ones where no such teacher is good enough.

## 4. What would change the decision

Build it when both hold:

1. `--text student` shows a proven gain (`better`, at least 100 questions) with a pair of one vocabulary. If the student's own
   text does not help with exact probabilities, it will not help with spread ones.
2. A pair with two vocabularies is wanted, and its lesson in the mode `answers` was measured and is not enough.

Then the first step is small: the walk through both token lists and the spreading are a pure function that can be tested
alone, and the existing loss (cross-entropy against the teacher's top 64) can be tried with it before any reinforcement
learning.

## 5. What was not done

The paper's numbers were read, not repeated. No lesson between two vocabularies was run for this study.
