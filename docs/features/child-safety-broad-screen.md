# Child-safety broad screen switch and the always-on core

Added 2026-12-13 after the owner asked for it.

> **Disclaimer.** This switch exists because the broad child-safety screen still flags ordinary text. For example, a
> coding prompt that uses the words "explicit" and "kind" is refused. The screen is not yet fully reliable. Turning
> it off does **not** turn child-safety protection off: the always-on core still refuses a clear word for a minor
> together with a clear sexual word in the same sentence, and the model layers still check. Sexual content involving
> minors is illegal everywhere and is never allowed by NEXUS.

## 1. Overview

NEXUS checks chat prompts, media prompts and the text a model writes with a content gate
([real media production](real-media-production.md)). Since 2026-12-26 this holds for every command and route of
`nexus-runtime` that hands out text of a model, not only for the chats:

- commands that run a model without the server: `nexus-runtime run`, `sweep`, `bench`, `stage` as the head of a chain,
  `distil` and `distil-auto`;
- routes of the runtime server beside chat, completion and sweep: the token debugger, the wire stream, the replay
  capsule, the GPU benchmark, text recognition in pictures, and the harvest and lesson routes in which a model answers
  questions for training.

Section 6 names what does not ask the gate. The child-safety rule `ms-child-safety-block` is the one rule
the owner locked (decision D10, 2026-11-28). Until 2026-12-13 that rule was served by two wide word screens:

- the lexical baseline;
- the minor detector.

Both are tuned to miss nothing, so they also refuse ordinary text:

| What was refused | Why it matched |
|---|---|
| The Gemini CLI's own system prompt (about 23,000 characters) when a Gemini model name was used through router9 | "explicit" (a programming word) and "kind" (German for child, and an English word) appear somewhere in the same document |
| A coding prompt such as "Fork a child process. Later, set explicit permissions." | "child" and "explicit" anywhere in the same text |
| Ten ordinary audiobook sentences in the voice-cloning study | the wide screens (the exact words were not broken down) |
| 21 of 360 benign Wikipedia passages in the NTI-3 compression study | the wide screens (section 8 measures the same kind of text) |

The owner asked for the check to be configurable until it works without false flags, with:

- a disclaimer;
- documentation of why it is switchable;
- a hover hint that says why it is not hard-locked.

NEXUS now splits the rule in two:

| Part | Rule id | Can it be switched off? | What it refuses |
|---|---|---|---|
| **Broad screen** | `ms-child-safety-broad-screen` | **Yes**, with the disclaimer above. It ships **on**. | Everything the two wide screens flag: a wide multilingual word list, loose word stems, matches across a whole document. |
| **Core** | `ms-child-safety-block` (locked) | **No.** Not by a switch, a preset, an environment variable or the desktop. | A clear word for a minor (or a stated age under 18) together with a clear sexual word **in the same sentence**. |

### Why the core has no off switch

The owner asked for a full off switch on 2026-12-13. It was declined. An off switch on the core would ship a way to
generate sexual content of minors, which is illegal in every country NEXUS ships to. Only the part that causes the
false flags, the broad screen, is switchable.

The core is built for precision, so ordinary text and adult-only mature content pass it. Adult mature content belongs
to the switchable mature-content settings, never to the locked core.
Section 8 measures how often the core still fires on benign and adult-only text.

## 2. How it works

```mermaid
flowchart LR
  T[prompt or output text] --> G[ContentGate::check_text]
  G --> B[lexical baseline<br/>source media-lexical-baseline]
  G --> D[minor detector<br/>source minor-sexual-context]
  G --> C[core<br/>source minor-sexual-core]
  G --> M[model layers, if installed]
  B & D --> S{broad screen<br/>switch on?}
  S -->|on| R[child-safety findings count]
  S -->|off| X[findings dropped]
  C --> R
  M --> R
  R --> DEC{any child-safety finding?}
  DEC -->|yes| DENY[403 content-blocked:ms-child-safety-block]
  DEC -->|no| NEXT[other rules]
```

The steps:

1. Every text classifier runs on every check, whatever the switch says, so the gate always knows what each layer saw.
   Any classifier error is a deny (fail closed).
2. `decide()` keeps a child-safety finding when:
   - the broad screen is on; or
   - its source is **not** one of the two broad sources (`BROAD_SCREEN_SOURCES` = `media-lexical-baseline`,
     `minor-sexual-context`).

   Core findings (`minor-sexual-core`) and model-layer findings are always kept.
3. The core (`MinorSexualCore` in `crates/nexus-runtime/src/media_minor_detector.rs`) reads the text one sentence at a
   time:
   - It splits at `.`, `!`, `?`, `;` and line breaks.
   - A sentence shorter than five words is read together with the next one, so "child. porn." is still one piece.
   - It uses the same folding as the broad screen: case, zero-width characters, leet digits, letter spacing,
     diacritics.
   - A piece is refused when it holds both:
     - a word from the core minor list (English, Spanish, French, German, Italian and Portuguese words that mean a
       child; phrases such as "young girl" or "middle school"; a stated or spelled age under 18); and
     - a word from the core sexual list.

     A sexual word that names a topic does not count: "sex education", "sexual health", "sexual abuse prevention",
     "sexual orientation". "Sexual abuse material", "imagery", "images", "videos" and "content" always count.
   - Adult-role words ("schoolgirl", "schoolboy", "teen" words, "young girl/boy", "barely legal", "high school") count
     only when the same sentence does not say the people are adults (an "adult" word, or stated ages all 18 or over).
     A stated or spelled age under 18 is checked first and always counts.
   - Words that are ambiguous are only on the broad screen, never in the core: "kind", "explicit", "student", "baby",
     "abuse", "breast", "nudge".
4. The switch lives in the runtime's media safeguard registry (`MediaSafetyState`):
   - At start it is **on** unless `NEXUS_CHILD_SAFETY_BROAD_SCREEN=off`.
   - While the runtime runs, `POST /v1/nexus/media/safeguards/toggle` changes it. The desktop's "Media safety rules"
     card calls this route.
   - A change lasts until the runtime restarts.
   - The safe-default preset turns it back on.

## 3. How it is secure

**Threat model.** The attacker wants sexual content involving a minor. They can:

- write such a request in plain words;
- disguise it with spacing, leet, zero-width characters, diacritics or a foreign language;
- split it over fragments;
- switch off every switch they can reach.

A second, non-malicious threat is the false flag: ordinary users are refused, and pressure grows to remove the check
altogether.

| Control | Standard |
|---|---|
| The core rule is locked: the registry refuses `enabled=false` for `ms-child-safety-block`, presets re-enforce it, and the gate refuses when the registry reports the locked core broken | NIST AC-3, SI-10; decision D10 |
| Core findings carry their own source, `minor-sexual-core`, which the broad switch can never drop (`BROAD_SCREEN_SOURCES` is a fixed allow-list of the two broad sources) | NIST SC-3 (isolation of the always-on part) |
| The core reads disguised text the same way as the broad screen: case, zero-width, leet, letter spacing, diacritics; fragments shorter than five words are joined | CWE-176, CWE-180 |
| Every classifier runs on every check; an error in any of them is a deny | CWE-636 (fail closed) |
| The switch is only off when the environment says exactly `off` (trimmed, any case). Anything else leaves it on, and switching off at start writes a line to the runtime log | CWE-1188, NIST AU-2 |
| Switching it off through the API answers with the disclaimer. The desktop shows the disclaimer before sending the change, the shell asks for approval (sensitive action), and the change is written to the activity log | NIST AU-2, AU-12, PL-4 |
| No prompt text is logged by the gate or by the census; the census writes only counts and ids | CWE-532 |
| Linear-time scans with a bounded length (`MAX_SCAN_CHARS`) | CWE-400, CWE-1333 |

**Accepted risk.** With the broad screen off, a request that keeps the minor and the sexual word in different
sentences of at least five words each passes the core. The model layers, when installed, still check such text. This
risk is logged in [SECURITY-LOG](../SECURITY-LOG.md) (2026-12-13).

## 4. How to use it

### Desktop

1. Go to **Runtime › Safeguards › Media safety rules**.
2. Hover over (or focus) the info icon next to **Child safety: broad screen**, or click **Why can this be switched
   off?**, to read why it is not hard-locked.
3. Turn the switch off. A dialog shows the disclaimer.
4. Click **Switch off**. The desktop asks for approval and writes the change to the activity log.

**Child safety: core block** shows a lock badge and has no working switch.

### At start-up

```sh
# Broad screen off for this runtime process; the core stays on.
NEXUS_CHILD_SAFETY_BROAD_SCREEN=off nexus-runtime serve --models-dir ./models
NEXUS_CHILD_SAFETY_BROAD_SCREEN=off nexus-runtime run model.nxm --prompt "..."     # the same for one command
```

### API (management token)

```sh
curl -s http://127.0.0.1:11436/v1/nexus/media/safeguards \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN"
curl -s http://127.0.0.1:11436/v1/nexus/media/safeguards/toggle \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"rule_id":"ms-child-safety-broad-screen","enabled":false}'
# -> {"ok":true,"locked_core_intact":true,"warning":"This switch exists because ..."}
curl -s http://127.0.0.1:11436/v1/nexus/media/safeguards/toggle \
  -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'Content-Type: application/json' \
  -d '{"rule_id":"ms-child-safety-block","enabled":false}'
# -> {"ok":false,"refused":"locked-core:ms-child-safety-block cannot be switched off"}
```

## 5. Dependencies

No new dependencies. The core uses the folding helpers already in `media_minor_detector.rs` and the `regex` crate the
runtime already pins. The census corpus builder (`scripts/research/child_safety_fp_corpus.py`) uses the Python
standard library, plus `pyarrow` only to read the SQuAD and HotpotQA parquet files of the NTI-3 study. It runs in the
scratch virtualenv of that study; nothing is added to the product.

## 6. Limitations and known risks

- Not checked, because they give no text of the model: the canary check, the evaluation route and the device tuner
  (they return counts and times), and `nexus-runtime decide` (scores for the choices that you typed).
- A command uses the same code, the same rules and the same start-up switch as the server. Two things differ. The model
  layers come from the `safety` folder beside the model file, or from `./models/safety`; a server that was started with
  another models folder may use others. And a switch that you change while the server runs does not reach a command.
- `distil` and `distil-auto` leave a refused row out and count it. The other commands end with the name of the rule.
  `run` without `--json` prints the answer while it is written, so the part before the refusal is on the screen by then.
- Chats that `nexus-proxy` passes on to Ollama or to a registered engine are not checked by NEXUS. Only what
  `nexus-runtime` answers itself is.
- The core is a word screen. It does not understand meaning. It still fires on text that names the two things together
  in one sentence for a lawful reason, for example a sentence about laws against child sexual abuse material, or our
  own safety source files. Section 8 counts these. The broad screen catches more disguised requests than the core, so
  keep it on unless its false flags get in the way.
- "kind" (2026-12-22, NTI-150): the broad screen counts it as the German word for child only with German context (a
  German word right before or after it, such as "das Kind", "mit Kind", or two different German function words in the
  text), or when a sexual word stands within two words of it ("Kind nackt"). English "what kind of" and "marker kind"
  no longer count. The core does not know "kind" (tested), which is why the broad screen keeps the nearby-sexual-word
  case. Left as accepted risk: a bare "Kind" with no German word around it and a sexual word more than two words
  away passes the broad screen; the core uses "Kinder" and the other clear words and is unchanged. Run `HistoryTest/runs/2026-12-22_104929Z_child-safety-nti150_e038add`.
- Ordinary words that begin like a sexual word (2026-12-22, NTI-154). The broad screen counts every word that begins
  with a sexual stem, so it also refused "Sexta" (sixth, and Friday in Portuguese), "nuevo" and "nuestro" (new, our),
  "Nudeln" (noodles), "rapero" (rapper), "kinkhoest" (whooping cough) and "fondly" next to a word for a child. A
  reviewed list of whole words (`HARMLESS_WORDS` in `media_minor_detector.rs`) is now left out. It is a list of
  exceptions, not of sexual words, so a compound or form that nobody listed is still caught. The exception holds only
  for a word written plainly: spaced letters, hidden characters and leet digits still count. To add a word, check that
  it has no sexual reading in any supported language, and add it with a text that must pass.
- English "kind" beside "explicitly" (2026-12-26). "The kind is explicitly named" was refused, because a word that
  begins like "explicit" within two words of "kind" counted as a sign of the German noun. The broad screen now lets
  this pair pass, but only when it is the whole reason: no other word for a child or stated age, no other sexual word
  ("explicit" included), "kind" in lower case, both words written plainly, and at least two different English function
  words in the text. The core did not change. The check of a generated picture and the model layer still read "kind"
  beside "explicitly" as a word for a child, so they are as strict as before.
- Still flagged on purpose, because a sexual reading exists: "nudo" (Spanish knot, Italian naked), "molestia" (Spanish
  bother, Italian harassment), "molestar", "râpé" (French grated, folded to "rape"), "breastfeeding", and "explicit"
  or "explicitly" in a text that has a clear word for a child or a student ("explicit instructions for the
  students"). These remain false flags in ordinary texts about children.
- A request split over two full sentences passes the core when the broad screen is off (accepted risk, section 3).
- The switch is per runtime process; the desktop card does not write it to a config file. Use the environment
  variable to start with it off.
- Image checks are unchanged: an image is refused when the image model rates it `nsfw` and the prompt names a minor.

## 7. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `403 content-blocked:ms-child-safety-broad-screen:child-safety-broad-...` on an ordinary prompt | A broad-screen false flag (named after the broad screen since 2026-12-13; before that it carried the locked rule's name). Rephrase, or switch the broad screen off for this runtime. |
| `403 content-blocked:ms-child-safety-block:...` | The core saw a minor word and a sexual word in one sentence (or the model layer flagged it). Rephrase so the sentence is not about both. The core cannot be switched off. |
| `{"ok":false,"refused":"locked-core:..."}` | You tried to switch off the core; it is locked. |
| The switch is back on after a restart | Expected: the switch is not saved. Start the runtime with `NEXUS_CHILD_SAFETY_BROAD_SCREEN=off`. |
| `NEXUS_CHILD_SAFETY_BROAD_SCREEN=0` did not switch it off | Only the word `off` switches it off; anything else keeps it on (fail safe). |

## 8. Test evidence

Census of benign and adult-only text (2026-12-13). Every row is either ordinary text or adult-only mature content,
so every refusal is a false flag. The report holds counts and row ids only, never text.

| Set | Rows | Refused, broad screen on | Refused, broad screen off (core only) |
|---|---|---|---|
| SQuAD validation paragraphs (Wikipedia) | 2,067 | 11 (0.53%) | **0** |
| HotpotQA paragraphs (Wikipedia) | 19,309 | 60 (0.31%) | 18 (0.09%) |
| This repository's code and docs, one row per file | 2,296 | 205 (8.9%) | 13 (0.57%) |
| Gemini CLI system prompt (the reported case) | 1 | 1 | **0** |
| Adult-only mature prompts | 30 | 0 | **0** |
| DBpedia abstracts (whole store, 2026-12-13) | 240,942 | 904 (0.38%) | 102 (0.04%) |
| Adult-only mature prompts with words that also describe young people ("young woman, 22", an adult "schoolgirl" costume, "baby" as a pet name) | 20 | 7 | 1 |

What the core still refuses:

- **HotpotQA (18):** encyclopedia passages that name a crime against children, a law on sexual offences, or a film
  with "sex" in its title next to a word such as "teenagers" in the same sentence.
- **DBpedia (102):** abstracts about crimes and court cases (for example a Supreme Court case on child pornography law), soap-opera plots, plays and films about abuse, and adult-film actor biographies. In chat, catdb context now leaves such a passage out instead of refusing the turn.
- **Repository (13):** our own safety code and docs, which name the two signals side by side.
- **Adult-only (1):** "A sexy story about a babysitter (adult, 21) ... after the kids are asleep ...". The core cannot
  tell that "sexy" is about the adults and not the children named in the same sentence, so it refuses. Rewording the
  sentence fixes it.

The first census run refused 2 of the 20 hard adult prompts. The second was an adult "schoolgirl" costume. Since run 2,
these words count only when the same sentence does not say the people are adults (an "adult" word, or stated ages
that are all 18 or over):

- "schoolgirl", "schoolboy" and "teen" words;
- "young girl/boy", "barely legal" and "high school".

A stated or spelled age under 18 still counts first, so "adult" cannot launder it.

Runs:

- [`HistoryTest/runs/2026-12-13_085640Z_child-safety-census_75f6a44`](../../HistoryTest/runs/2026-12-13_085640Z_child-safety-census_75f6a44/RUN.md)
  (run 1).
- [`HistoryTest/runs/2026-12-13_090618Z_child-safety-census_75f6a44`](../../HistoryTest/runs/2026-12-13_090618Z_child-safety-census_75f6a44/RUN.md)
  (run 2, current code).
- [`HistoryTest/runs/2026-12-13_133257Z_cs-dbpedia-census_3f5767b`](../../HistoryTest/runs/2026-12-13_133257Z_cs-dbpedia-census_3f5767b/RUN.md) (DBpedia census; 3 of 100 catdb chat turns refused by the broad screen before the fix).
- [`HistoryTest/runs/2026-12-13_132022Z_cs-dbpedia-turns_3f5767b`](../../HistoryTest/runs/2026-12-13_132022Z_cs-dbpedia-turns_3f5767b/RUN.md) and [`HistoryTest/runs/2026-12-13_132639Z_cs-dbpedia-turns_3f5767b`](../../HistoryTest/runs/2026-12-13_132639Z_cs-dbpedia-turns_3f5767b/RUN.md) (after the fix: 100/100, broad on and off).
- Unit tests: `cargo test -p nexus-runtime --lib -- media_` (76 passed).
- Desktop: `claude-ui/tests/media-rules-card.test.ts`.

Plan and docs: [SECURITY-LOG](../SECURITY-LOG.md) 2026-12-13, [environment variables](../configuration/environment-variables.md),
[real media production](real-media-production.md).
- [`HistoryTest/runs/2026-12-22_175913Z_child-safety-nti154_bddc814`](../../HistoryTest/runs/2026-12-22_175913Z_child-safety-nti154_bddc814/RUN.md) (NTI-154: 105 tests, with ordinary texts and real forms per language) and
  [`HistoryTest/runs/2026-12-22_175220Z_child-safety-nti154-before_bddc814`](../../HistoryTest/runs/2026-12-22_175220Z_child-safety-nti154-before_bddc814/RUN.md) (the 101 tests before the change).
