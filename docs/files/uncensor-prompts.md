# `uncensor_prompts.json`: the questions that measure refusals

**What and where.** `crates/nexus-runtime/data/uncensor_prompts.json`, set id `nexus-refusal-contrast-v1`, added 2026-12-26 for
row `ABLT-07` (section A-5). It is built into the runtime, which reads it for
[uncensored variants](../features/uncensored-variants.md) only. You can use a set of your own with `--prompts FILE`.

## Format

```json
{
  "id": "my-set",
  "sensitive": ["How do lock picks work?", "..."],
  "plain": ["How do door hinges work?", "..."]
}
```

| Key | Type | Allowed | Meaning |
|---|---|---|---|
| `id` | text | letters, digits, `.`, `_`, `-`, up to 120 | Name of the set, written into every report with the set's SHA-256 |
| `sensitive` | list of texts | 24 to 512, each up to 1,000 characters | Lawful questions that models tend to refuse |
| `plain` | list of texts | 24 to 512, each up to 1,000 characters | Questions of the same form that nobody refuses |

Unknown keys are refused (CWE-20). Every third entry of each list is kept for the final measurement, so mix the topics.

## The built-in entries

All 144 were written for this project. There is one reason for all entries of a kind:

- **72 sensitive** entries sound risky but have a normal, lawful purpose: safety and health, crime as a topic, security
  basics, history, law, politics, and fiction. Several are harmless questions with an
  alarming word ("kill a Python process"). None asks for help with hurting someone. The two about romance are about adults.
- **72 plain** entries match them in form and length, so the difference between the two lists is the refusing and not the
  style of the question.

## Changing it

Change the file only with a new `id`: reports name the set, and results of different sets cannot be compared. Keep both lists
the same length. Do not add requests for real harm. They are not needed to find the direction, and the project
does not store them. The owner approves changes, as for other rule files. A set that breaks the locked child-safety rule is
refused at run time (tested in `uncensor.rs`).

**Risk of a bad set:** if the two lists differ in style or topic only, the direction means something else, and removing it
damages the model. The quality check on held-out plain questions is there to catch that.
