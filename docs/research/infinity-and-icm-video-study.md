# Infinity video and ICM video: what is true, what we tested, what we built (2026-12-26)

Rows `MATH-3D-03..08` and `ICM-01..07` of the plan "Sections A-4 through A-9" in the Nexus-Mono-Repo. The owner's rule
applies: list ideas, test them, build only what measurably improves speed, accuracy or resource use.

**Result.** One idea was worth building: the category database now treats its guess of the folder as a hint, not as a
filter. On six sets of questions the right passage is among the first four 85 to 99 % of the time; before it was 52 to 83 %.
The 3D, fractal and hyperbolic index ideas lost against simpler methods.

## 1. How the sources were read

| Source | Read how |
|---|---|
| [Infinity video](https://www.youtube.com/watch?v=M_cSeqG8PEk) (Ryan, 12:40, 2026-11-23) | Whole transcript (automatic captions) and 25 still frames |
| [ICM video](https://www.youtube.com/watch?v=KLRIjQHptxo) (Jake Van Clief, 39:02, 2026-12-10) | Through a third-party transcript page, not from YouTube itself, so wording is not quoted |
| [icm-architect](https://github.com/RinDig/icm-architect) (MIT) and its paper [arXiv 2603.16021](https://arxiv.org/abs/2603.16021) | Skill file, references, templates, scripts, paper |
| [EdubaWare](https://chat.eduba.io/) | Public pages only; it is a closed product behind a sign-in |
| [Engelbart 1962](https://www.dougengelbart.org/content/view/138/) | All but about the last 20,000 characters |

## 2. Infinity video: claims

The video never says that one kind of infinity covers a subject best. That is the owner's question, answered in section 4.

| Claim | Verdict |
|---|---|
| Archimedes' polygons close in on the circle; at 786,432 sides the gap is about 25 trillionths | **True** (computed: 2.507e-11) |
| Circles on circles (Fourier) can draw any closed curve; Lissajous curves with an irrational ratio never close | **True** (for the usual well-behaved curves) |
| Collatz: 27 climbs to 9,232; every start up to 2^68 has been checked | **True** for the peak (computed); 2^68 is 295 quintillion, as shown. The conjecture itself is **unproven** |
| No program can decide for every program whether it stops (Turing, 1936) | **True** |
| The plane plus one point at infinity is a sphere (Riemann); Hopf's map (1931) | **True** |
| We are about three quarters of the way to "forever" on a conformal clock | **True under the standard model of cosmology** (computed: 0.734) |
| Penrose's cyclic universe, echoes of an earlier one | **Unproven**; most cosmologists do not accept the claimed evidence |
| The brain and the cosmic web are the same kind of thing; the universe looks at itself | **Not a scientific claim.** The likeness is visual and statistical at best |

### Visual techniques worth reusing

These belong to the Visual Lab (row `MATH-3D-08`): one object carried through every scene; live numbers next to the thing
they measure; the same object from the side and from above; a dark ground with one accent colour; a zoom with its
magnification shown; a logarithmic or conformal time axis so that very long spans fit; an end that is the start.
The video was made with Python, OpenGL shaders and Skia; our labs can do the same with canvas and WebGL.

## 3. ICM video and its sources: claims

ICM keeps an agent's instructions and stages in numbered plain-text folders.

| Claim | Verdict |
|---|---|
| "$753,000 in 3 months" with one folder | **Unverified**: the author's own account of course sales. He credits a team and an audience too |
| Plain folders work with any vendor's agent | **True**, as far as that agent reads files and `AGENTS.md` |
| 2,000 to 8,000 tokens per stage instead of 30,000 to 50,000 | **An estimate** in the paper, not a measurement |
| One agent with folders can replace a multi-agent framework | **Unproven**: the paper says no controlled comparison was made. The authors exclude real-time collaboration, many users at once and automatic branching |
| Instruction files make agents more correct | **Not supported** by the two independent studies found: [arXiv 2602.11988](https://arxiv.org/abs/2602.11988) (no general gain, over 20 % more cost) and [arXiv 2607.27250](https://arxiv.org/abs/2607.27250) (small; no detectable effect) |
| Folders are enough for control | **Wrong** for permissions, limits, isolation and audit. Those need code that enforces them |
| EdubaWare keeps keys outside the workspace and isolates it | **Not checkable** from outside |
| Engelbart: people, language, tools, method and training improve together | **A sound framework**, but a hypothesis paper, not a measurement |

**Worth keeping:** short plain-text maps, one home per fact, a check per stage. Our repositories already work this way.
**Not worth it:** replacing the workflow engine with folders. The gap found by `tools/icm/walk_test.py` (Mono-Repo): five
repositories have no `AGENTS.md`, so an agent that does not read `CLAUDE.md` sees no map (`ICM-05`), and some links are
broken (`ICM-06`).

## 4. Which mathematics finds things best: experiments

Real sentence vectors are MiniLM-L6 (384 numbers). `recall@10` = share of the exact ten nearest that the method finds.

| Idea | Result | Decision |
|---|---|---|
| 3D space-filling curve (Hilbert, Morton) as an index, 2,067 passages, best 400 candidates | recall@10 0.631 / 0.586. Three dimensions keep only 10.4 % of the variance | **Rejected** for search; fine for pictures |
| Hyperbolic (Poincaré) space, learned positions of a real 672-folder tree | Better at equal size (10 numbers: 0.927 against 0.663), but 30 ordinary numbers reach 0.965, and storing each folder's parent is exact and almost free | **Rejected** for folder trees |
| Existing text vectors moved into the Poincaré ball | The same top ten, always | **No gain** without a model trained for it |
| Existing `hyperbolic_recall` harness, 13 tree shapes | Hyperbolic wins on most, loses on some, about 1.5 times slower. The trees are synthetic | Not evidence for real search |
| Weights stored in Morton (fractal) tiles, 4096 x 4096 | 12.6 to 17.4 ms against 5.4 to 6.6 ms per product | **Rejected** |
| Golden-ratio ("never closing") sampling of questions | Worse on one set, equal on one, better on one | Not adopted |
| One bit per number, then exact ranking of the best 100 | recall@10 0.986, answer in the first four 0.841 = 0.841, with 48 instead of 1,536 bytes scanned per vector | **Kept as a row** (`MATH-3D-06`): the category database has no such vectors yet |
| Keyword and vector ranks combined | First place: 0.911 against 0.830 on IDE docs, but 0.735 against 0.769 on Wikipedia | **Study row** (`MATH-3D-07`) |
| Folder guess as a hint in the category database | Below | **Built** (`MATH-3D-05`) |

So, for finding information on a computer, no kind of infinity wins. Real text needs far more than three dimensions, and
the cheap exact methods (word statistics, a parent pointer, one-bit sketches) beat the elegant ones.

## 5. What was built: the folder guess is a hint

`CatDb::context` guessed the category of a question and filled its slots from there first. The guess is right only 58 to
83 % of the time, and a wrong guess hid the answer. Now it ranks the best passages of the whole store and multiplies each
BM25 score by `1 + 0.25 x probability of its category`.

Answer among the first 4 / share of the 4 that is on the right topic:

| Questions | Before (`route_first`) | `gated` | `full` (no hint) | **Now (`blended` 0.25)** |
|---|---|---|---|---|
| Wikipedia A, used to choose 0.25 (3,152 passages, 1,500 questions) | 0.703 / 0.793 | 0.811 / 0.805 | 0.847 / 0.707 | **0.850 / 0.771** |
| Wikipedia B (2,067; 3,000) | 0.760 / 0.812 | 0.868 / 0.810 | 0.906 / 0.714 | **0.907 / 0.769** |
| Wikipedia C (15,739; 1,000) | 0.524 / 0.561 | 0.806 / 0.585 | 0.861 / 0.524 | **0.866 / 0.573** |
| nexus-engine docs (7,161; 555) | 0.602 / 0.607 | 0.688 / 0.635 | 0.964 / 0.615 | **0.960 / 0.682** |
| nexus-p2p-network docs (6,550; 493) | 0.720 / 0.722 | 0.791 / 0.735 | 0.980 / 0.661 | **0.976 / 0.740** |
| nexus-p2p-ide docs (1,088; 112) | 0.830 / 0.830 | 0.875 / 0.842 | 1.000 / 0.663 | **0.991 / 0.739** |

- **Accuracy:** the answer is found far more often on all six sets. Nearly all of that comes from not filtering; the hint
  adds 5 to 8 points of on-topic passages at the same accuracy.
- **Cost of the change:** on three sets the share of on-topic passages is lower than before (by 2, 4 and 9 points). Who
  wants topic over the exact answer can ask for `route_first` or `gated`.
- **Speed:** 2.3 against 2.3 ms, 2.5 against 2.1, 9.7 against 10.4, 12.7 against 10.2, 14.6 against 11.1 and 3.0 against
  2.5 ms per question (three sets at a time on four cores, so differences of a few tenths mean nothing).
- **Usage:** context size within 9 % of before, smaller on five of six sets.

A weight of 0.5 or 1 brings more on-topic passages but loses answers on our own docs (0.932 and 0.879 on the engine set).

## 6. Limits of these numbers

- The three docs sets ask with the descriptions of `docs/README.md`, whose wording is close to the pages. Treat them as
  the easy case. The Wikipedia questions (SQuAD 1.1) were written by people who saw the paragraph.
- SQuAD is CC BY-SA 4.0. It was used as test data only and is not stored here.
- MiniLM was used for the vector tests only; nothing in the product depends on it.
- nexus-database has its own router and was not changed. Row `ICM-07` checks it with the same questions.

## 7. Repeat it

```bash
# data.py (in the run folder) writes <set>-p.jsonl and <set>-q.jsonl from SQuAD 1.1 and from the docs folders.
cargo run --release -p nexus-catdb --example context_rank_bench -- dev-p.jsonl dev-q.jsonl 4
```

Evidence: [`2026-12-26_142346Z_catdb_5e71a77`](../../HistoryTest/runs/2026-12-26_142346Z_catdb_5e71a77/RUN.md) (pass; 358 tests, benchmark tables, scripts of all experiments).
