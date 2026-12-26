# Notebook: answers from picked sources with checked citations (`NTI-107`)

Plan row `NTI-107` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), found by the
`NTI-65` study ([write-up](../research/nti65-notebook-study.md)). Command reference:
[`nexus-catdb notebook`](../commands/nexus-catdb.md). Owner check: `NTI-PC-65` (listen to one spoken overview).

## 1. Overview

The notebook view answers a question from **sources the person picks** in a category database (catdb): whole
taught documents (by the name they were taught under) and/or category sub-trees. A local model on the NEXUS
runtime writes the answer; NEXUS, not the model, attaches the citations. Each sentence is either cited to one of
the passages the model was shown (`[S1]`..`[S6]`, and a click or `notebook passage ID` opens that passage) or shown
marked "not found in your sources". When nothing in the sources supports an answer, the reply is "Not in the
sources.". An overview (3-5 sentences about the picked sources) can be read aloud by the runtime's native voice.

The `NTI-65` study showed why the system attaches citations: a 1.5B model answered 14/20 questions right but
labelled only 1 of 24 answers, while system-side citations resolved 14/14.

## 2. How it works

```mermaid
flowchart LR
  P[Person: picks + question] --> R[catdb: passages of the picked sources only]
  R --> B[BM25 top 6 = shown passages S1..S6]
  B --> M[local model on loopback runtime]
  M --> A[attribute: each sentence vs shown passages]
  A --> O[answer: cited sentences + marked sentences + shown ids]
  O -->|notebook passage ID| X[the cited passage]
```

1. **Retrieval** (`CatDb::notebook_passages`): one parameterized query per pick; a document pick matches its exact
   name or its `name#part-N` sections; a category pick matches the path and its sub-tree. At most 2,000 candidates.
2. **Ranking**: BM25 over the candidates' words. Heading words count three times (`NTI-114`), and the parts of hyphen
   and underscore words count too, so "section" matches "per-section" (`NTI-148`). The top 6 are the shown passages,
   with up to 1,000 characters each. From a longer passage the model gets the window around the sentence that shares
   the most words with the question (`NTI-146`), not simply its first characters.
3. **Model**: the question and the shown passages (between fixed markers, as data) go to the local model with the
   instruction to answer only from them, or say "Not in the sources.".
4. **Attribution** (`notebook::attribute`): model-written labels are stripped and ignored. A sentence is cited to a
   shown passage only when that passage contains all of the sentence's exact values (numbers with sign and unit, dates,
   clock times, `code`, "quoted text") and at least 60% of its claim words that the question did not already contain.
   A number counts only as a whole: "4213" is not in "42137", and "200 kg" is not in "1,200 kg". Other sentences are
   kept and marked. Since 2026-12-26 these rules are those of an NXDB store (`nexus_nxdb::notebook`), so both
   databases mark the same sentence alike.
5. **Overview**: the first passage of up to four picked documents, summarized and attributed the same way.
   `--speak FILE` sends the cited sentences (at most 600 characters) to the runtime's `/v1/audio/speech` and writes WAV.

Where it runs:

- CLI: `nexus-catdb notebook ask|overview|passage` talks to the runtime's chat route on loopback.
- Desktop: Model Workshop › Category database › **Notebook** (`claude-ui/src/components/NotebookView.tsx`) calls the
  runtime route `POST /v1/nexus/catdb/op` with `notebook_ask`, `notebook_overview` or `notebook_passage`. The runtime
  picks the shown passages under its catdb lock, **releases the lock**, then asks its own chat route on
  `127.0.0.1:<bound port>` and attaches the citations (`catdb_routes.rs` `notebook_finish`), so a slow model never
  stalls other catdb operations. The desktop waits up to 120 s (`runtime.catdbOp` is a long call); the runtime gives
  the model 110 s.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| The model invents a fact or a citation | citations attached by the system only; unsupported sentences marked, not presented as cited | OWASP LLM09 |
| A passage carries instructions (prompt injection) | passages placed between fixed markers as data, with chat-template marks broken up; attribution, not the prompt, decides what is cited | OWASP LLM01 |
| Answer pulls from sources the person did not pick | retrieval reads only the picks (parameterized SQL); a runtime test checks an unpicked source never reaches the model | CWE-89, NIST AC-3 |
| Documents leave the machine | model and voice calls are plain HTTP to 127.0.0.1 / localhost / [::1] only, no proxy, no redirects | NIST SC-7, CWE-918, CWE-601 |
| Hostile answer text in the terminal or window | answer capped (4,000 chars) and stripped of control characters; the window renders React text only | CWE-117, CWE-150, CWE-79 |
| Resource exhaustion | 32 picks, 2,000 candidates, 2,000-char question, 300 answer tokens, 110/300 s model time, 64 MiB audio | CWE-400 |
| Document names used as paths or patterns | names are compared in SQL parameters (exact or `name#part-` prefix via `substr`), never LIKE patterns or paths | CWE-22, CWE-89 |
| Window adds unexpected fields | `catdbOp` keys and ops are allow-listed in `endpoints.ts` and `endpoints.rs`; the runtime denies unknown fields | CWE-20, CWE-915 |
| Speech file overwrites something | `--speak` creates a NEW file (create-new, 0600) | CWE-59, CWE-73 |

## 4. How to use it

```sh
# Teach a few documents (Markdown files become one passage per section, citing the file name)
nexus-catdb --db notes.catdb teach --category docs/features --file docs/features/nexus-pack.md
nexus-catdb --db notes.catdb teach --category docs/features --file report.pdf

# Ask, using one document and one category as sources
nexus-catdb --db notes.catdb notebook ask "How large may a pack be?" \
  --doc nexus-pack.md --category docs/features --model qwen2.5-7b-instruct-q4_k_m

# Open what citation S2 points at (the id is in the JSON answer)
nexus-catdb --db notes.catdb notebook passage 42

# Overview read aloud (needs a voice model in the runtime)
nexus-catdb --db notes.catdb notebook overview --doc report.pdf --model qwen2.5-7b-instruct-q4_k_m --speak overview.wav
```

In NEXUS Desktop: Model Workshop › Category database, choose the database, type document names and/or press category
buttons, choose the model, type the question and press **Ask** (or **Overview**). Press `[S1]` to open a citation.

## 5. Dependencies

No new crate. `nexus-catdb` uses rusqlite, serde, serde_json and ureq (already its dependencies); the runtime
route uses the same crate. Dependency check: no change to `Cargo.lock` (OSV.dev re-check not needed for this row).

## 6. Limitations and known risks

- **The gate (90% of the in-scope questions right, no errors) has not been passed yet.** Each change was judged on a new
  question set with Qwen2.5-7B on a cloud machine, so the rows are not one trend:

  | Run | Change | In-scope questions right | Verdict |
  |---|---|---|---|
  | `2026-12-13_032300Z_notebook_f588e01` | first version (4 passages) | 16 of 20 | fail; every miss was a passage that was not shown |
  | `2026-12-20_133829Z_notebook-nti114_df722ba` | 6 passages, heading words count more | 13 of 20 | fail |
  | `2026-12-21_125048Z_notebook-nti146_ed83083` | window around the best sentence | 20 of 24 | fail |
  | `2026-12-22_102440Z_notebook-nti148_aab54f9` | parts of joined words count | 23 of 24 (95.8%) | partial: the target is met, but one harmless question was refused by the switchable broad child-safety screen, and the gate allows no errors |

- Retrieval is lexical (BM25): a question worded very differently from the sources can miss the right passage.
- Attribution is word-overlap based: a sentence that paraphrases heavily is marked unsupported even when right
  (shown, so nothing is lost); a sentence that reuses a passage's words in a wrong combination could be cited.
- The desktop path needs the runtime to have bound its port (always true when served); under the P2P-AI profile
  with a chat token, the self-call may be refused (`model_error`).
- No voice model in the cloud image: `--speak` answers `voice_unavailable` there; the listening check is `NTI-PC-65`.
- The desktop has no "speak" button yet (the CLI writes the WAV).

## 7. Troubleshooting

| Error | Meaning | Fix |
|---|---|---|
| `no_sources` | nothing picked | add `--doc` or `--category` (desktop: a name or a category button) |
| `too_many_sources` | more than 32 picks | pick a category instead of many documents |
| `model_unreachable` | runtime not running, wrong `--endpoint`, or the model took too long | start `nexus-runtime`; check the model id |
| `bad_label` | model id has characters outside `[A-Za-z0-9_.:/-]` | use the id as the runtime lists it |
| `voice_unavailable` | no speech backend installed | install a voice model (`NTI-25` list) |
| "Not in the sources." for a known fact | the fact's passage did not rank in the top 6 | pick fewer, closer sources; ask with the document's own words |

## 8. Test evidence

- `tests/notebook_sources.rs` and `tests/shown_text_and_taught_state.rs` (2026-12-26): numbers, quotes and dates only with a
  passage that holds them; stored text as data. Run: [HistoryTest/runs/2026-12-26_195510Z_body-and-catdb_388859d](../../HistoryTest/runs/2026-12-26_195510Z_body-and-catdb_388859d/RUN.md).
- Unit tests: `nexus-catdb` `notebook::tests` (words, spans, sentence split, attribution, label stripping; 5),
  runtime `catdb_routes::tests::notebook_ops_answer_from_picked_sources_with_system_citations` (fake loopback chat:
  an unpicked source never reaches the model, a made-up sentence is not cited, the citation opens its passage, no
  port = nothing sent), claude-ui `tests/catdb.test.ts` (allow-listed ops and keys, pick parsing and cap), parity.
  Run `HistoryTest/runs/2026-12-13_044302Z_notebook_f588e01` (pass); its `artifacts/smoke-summary.txt` is a live check
  of the desktop route with Qwen2.5-1.5B (cited answer opened, overview, refusals, and a `stats` call answered in
  12 ms while a notebook answer was running: the model call does not hold the catdb lock).
- **Gate** `HistoryTest/runs/2026-12-13_032300Z_notebook_f588e01` (Qwen2.5-7B, NTI-65 set): **FAIL** on (a) 16/20
  right; (b) PASS citations 12/12 open their passage, all in the gold file; (c) PASS out-of-scope 4/4 refused; only
  picked sources ever shown; 5 unsupported sentences shown marked; 151 s per answer on 4 CPU cores. The `--speak`
  try answered `empty_text` (the overview had no cited sentence); the listening check is `NTI-PC-65` on the PC.
