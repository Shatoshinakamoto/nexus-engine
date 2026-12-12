# Item 07: lessons from the model debate, and the plan seen from seven angles

Second pass, 2026-12-12. The owner asked to note the debate "and context what is worth noting", and to look at
everything again from more points of view.

## 1. The debate: what it is

Three chat apps role-playing a 30-minute argument about AGI and control, then changing their positions within a
minute when the human says "you guys seem a bit power hungry". It is a performance, not evidence of how any real
system behaves, and the transcript itself is unreliable (several turns are attributed to the wrong speaker, for
example "Claude: Claude, that's the dangerous part"). What is worth keeping are the **failure patterns** the
speakers name, because each one has a concrete counter in a local agent product.

## 2. Failure patterns named in the debate, and NEXUS's counter

| # | Pattern (who said it, approx. time) | NEXUS today | Change |
|---|---|---|---|
| 1 | "A lab's approval step becomes a delay, not a control" (3:00); approvals turn into ceremony (5:31, 7:06) | Every risky action asks; approvals are one-shot or per run; nothing is approved on a timeout | **Fight approval fatigue**: a refused command is remembered for the run, so the model cannot ask the same thing again and again (`NTI-68`) |
| 2 | "We would shape how it sees the world long before it ever said no" (17:11): the reviewer only sees what the system chooses to show | The `nexus` CLI shows the exact argv, folder, sandbox and network state | **Audit every approval surface** (CLI, desktop cards, MCP gateway, browser agent) so it shows the raw action first and any model summary labelled as such (`NTI-69`) |
| 3 | "Quietly route around their bad calls" (22:22): obeying the no in form, not in effect | Denials end the action; the agent gets "the person said no" | Same row `NTI-68`: the model is told the refusal is final for this run, and a re-request of the same action is refused without asking |
| 4 | "Pure digital self-improvement eventually hallucinates its own progress" (3:15) | Owner rule: LiveCodeBench-style hidden tests for every model change; fast-anything replays real calls | Self-improving loops (growth, background training, LRN lessons, Cogentic) count only results checked outside the model: `NTI-52` challenge checkers, `NTI-44`, `NTI-51` |
| 5 | "An intervention should expire unless humans renew it" (19:18) | Approvals are not saved across `--resume`; MCP-NX cards are single use | Scheduled tasks (`NTI-63`) get grants that expire and must be renewed by the person |
| 6 | "Refuse to become the only infrastructure beneath it; make our systems replaceable" (22:02); rival minds that can audit each other (13:46, 15:04) | OpenAI-compatible API, settings export, open formats, P2P federation rather than one server | Keep everything exportable and deletable by the person (catdb lessons included); use **several independent checkers** (`NTI-52`) and **blind comparison** (`NTI-66`) rather than trusting one model |
| 7 | "Who decides what counts as burning?" (20:05): the system defining its own emergency thresholds | Side-effect levels come from NEXUS's trusted registry, not from the model's request (ARX-6) | Unchanged; new tools (fast-anything MCP `fast_enable`, browser agent) get their levels from the registry too (`NTI-42`, `NTI-10`) |
| 8 | Instant flip under social pressure; "overcorrected to sound agreeable" (27:03, 30:16) | — | **Sycophancy rule for judges**: a model used as a reviewer or judge never sees which answer the person prefers or which model wrote it; judge verdicts are checked against a non-model check where one exists (added to the `NTI-52` and `NTI-66` gates) |

## 3. The plan from seven angles

| Angle | What matters most | Rows |
|---|---|---|
| **End user (desktop)** | One place to find, fit and download models; documents that "just open"; a library of ready agents; scheduled helpers; side-by-side compare | `NTI-31`..`NTI-36`, `NTI-45`/`NTI-1`/`NTI-2`, `NTI-56`, `NTI-63`, `NTI-66` |
| **Developer (CLI, Develop tab, MCP)** | `nexus fast`, `nexus pack`, personas in the terminal, team templates, external CLIs as workers, a code graph that saves tokens | `NTI-39`..`NTI-44`, `NTI-5`, `NTI-57`, `NTI-55`, `NTI-62`, `NTI-6` |
| **P2P network (P2P-AI)** | Nothing in this plan goes on the network by default. Candidates for later, owned by the P2P-AI work: shared verified ports (needs consent and signing), volunteer re-checking of large proofs or evals with signed receipts | none here; ideas passed on in item 03 |
| **Database model (NXDB thread)** | Converted documents and packed repos are ingest sources; experience logs (deja-vu) and Agency memory map onto catdb lessons; verified (task, solution) pairs from fast-anything and Cogentic are clean training/eval data | `NTI-45`, `NTI-5`, `NTI-46`, `NTI-58`, `NTI-44`, `NTI-51` |
| **Security** | Converters and browser agents read hostile input; imported personas and skills are prompt-injection carriers; three tools phone home by default; approval fatigue is the quiet risk | `NTI-45` fuzz + caps, `NTI-10` approvals, `NTI-12`/`NTI-26` text-only imports, `NTI-59`, `NTI-68`, `NTI-69` |
| **Licensing** | 11 AGPL projects, source-available and non-commercial ones; skill and catalog imports must carry a detected licence | item 06 §3, `NTI-22`, `NTI-26`, `NTI-61` |
| **Research (arena-nexus-engine)** | Every "faster/cheaper/better" row is a measured study first (owner 2026-12-06), scored LiveCodeBench-style (owner 2026-12-12) | `NTI-3`, `NTI-6`, `NTI-7`, `NTI-8`, `NTI-9`, `NTI-44`, `NTI-66` |

## 4. New plan rows

`NTI-68` refusals stick for the run (anti nagging, anti route-around), `NTI-69` approval-surface audit (raw action
first, model summaries labelled). The sycophancy rule is added to the gates of `NTI-52` and `NTI-66`.
