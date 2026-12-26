# `nexus lean`: Lean 4 proof checker and Cogentic receipts

Plan rows: `NTI-23` (Lean 4 proof checker as a supported MCP tool, verdicts stored as evidence) and `NTI-51`
(Cogentic verifier backend) in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), both
done 2026-12-12. Background: [item 03](../research/nti-items/03-math-results.md). Command reference:
[commands/nexus.md](../commands/nexus.md#nexus-lean-nti-23-nti-51).

## 1. Overview

A model that claims a proof should be checked by a machine, not trusted. `nexus lean check` takes a **challenge** (the
statements to prove, each `:= sorry`) written or frozen by the person, and a **solution** written by anyone (a model,
a person), and answers passed or refused with reasons. `nexus lean mcp` offers the same check as one MCP tool,
`lean_check`, so any agent can call it. Every verdict is stored as a receipt (`lnr_…`), and a passing receipt can be
attached to a Cogentic verdict so the Cogentic ledger records a **checked proof**.

## 2. How it works

```mermaid
flowchart LR
  C[challenge.lean\nfrozen, hashed] --> L1[lean -o Challenge.olean]
  S[solution.lean\nuntrusted] --> L2[lean -o Solution.olean\nin the sandbox]
  L1 --> K[NexusLeanCheck.lean\nkernel replay + compare]
  L2 --> K
  K --> V[verdict JSON + receipt lnr_...]
  V --> E[lean-evidence/receipt.json]
  V --> G[Cogentic verdict\nchecker receipt]
```

1. If `--challenge-sha256` is given, the challenge must hash to it before anything runs.
2. The challenge must contain `sorry` (it is a statement list, not a proof).
3. Both files compile with the real `lean` in a private temp folder; the solution compiles inside the `nexus`
   sandbox (bubblewrap / Seatbelt) with only its own folder writable. On Windows `--sandbox on` refuses: Lean would run
   under a Job Object only, which does not isolate files or network (NTI-PC-64 finding, 2026-12-13).
4. The challenge `.olean` is hashed before and after the solution compiles, so a solution cannot overwrite it.
5. A trusted script shipped inside NEXUS (`claude-rust/core/src/lean/NexusLeanCheck.lean`) loads both `.olean`
   files, **replays every constant of the solution through the Lean kernel** (the lean4checker method, so
   elaborator tricks and `native_decide` are rejected) and then checks three things:
   - every challenge theorem exists in the solution with an identical statement;
   - everything the statements **speak of** is unchanged: definitions and opaque values, inductive types and structures
     with all their constructors, the order of the universe parameters, also behind `private` and helper names; and a
     name that the challenge takes from a library comes from the same library module in the solution;
   - the axioms used are only `propext`, `Classical.choice` and `Quot.sound` (so `sorry` and any extra `axiom` are
     refused).
6. The verdict holds the SHA-256 of the challenge, the solution and the script, the Lean version, the theorems and
   problems. Its receipt id is `lnr_` + 24 hex of the SHA-256 of the verdict JSON.

Cogentic (`POST /v1/nexus/cogentic`): a problem can carry `challenge_sha256` and `require_checker`; an attempt can
carry `proof_sha256`; a verdict can carry a `checker` receipt. The kernel binds the receipt to the attempt's proof
hash and the problem's challenge hash, a refusing checker forces a reject, `require_checker` rejects any verdict
without a receipt, and the accepted attempt gets a `CheckedProof` ledger entry naming `verified_by`.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Solution changes the statement (weaker theorem, evil `instance`) | statement compared as kernel terms against the frozen challenge | SI-7, CWE-345 |
| Solution keeps the statement and changes what its words mean (another constructor, a shorter structure, another helper definition, its own version of a library name) | every constant a statement speaks of is followed and compared by content; library names must come from the same module | SI-7, CWE-345 |
| Solution without Lean's base library gives `Nat.add`, which the kernel computes by name, a wrong definition | a solution that is not built on `Init` is refused | SI-7, CWE-345 |
| `sorry`, extra `axiom`, `native_decide`, `implemented_by` | axiom closure check; full kernel replay | SI-7, CWE-693 |
| Solution runs code while compiling (`#eval`, macros) writing files or using the network | compiles in the sandbox, only its folder writable, no network; `--sandbox on` refuses to run without one | SC-39, CWE-78, CWE-269 |
| Solution overwrites the challenge `.olean` | hash before/after | SI-7, CWE-367 |
| Challenge swapped after freezing | `--challenge-sha256` checked before any run | SI-7, CWE-494 |
| Huge inputs | challenge 4 MiB, solution 16 MiB, 512 theorems, MCP line 24 MiB, per-run timeout | CWE-400 |
| MCP tool given paths or extra fields | the tool takes file **contents** only; unknown arguments refused | CWE-22, ASVS V5 |
| Receipt forged in Cogentic | receipt must match the attempt's `proof_sha256` and the problem's `challenge_sha256`; ids validated as hex | SI-7 |

A pass is a machine verdict (`"verdict": "machine"`, `"reviewed": false` in the evidence), not a human review. The
trust base is the `lean` binary and its library folders (`--lean-path` folders are trusted as found).

## 4. How to use it

```bash
nexus lean check --challenge challenge.lean --solution solution.lean \
  --challenge-sha256 "$(sha256sum challenge.lean | cut -d' ' -f1)" --lean /opt/lean-4.22.0/bin/lean
# MCP: add `nexus lean mcp --lean /opt/lean-4.22.0/bin/lean` to an agent's MCP servers; call lean_check with
# {"challenge": "...", "solution": "...", "challenge_sha256": "..."}.
# Cogentic: --cogentic-attempt ATTEMPT_ID also prints the verdict body to POST.
# Mathlib (NTI-94): build the project once (lake exe cache get), then:
nexus lean check --challenge ch.lean --solution sol.lean --lake-project /abs/path/to/project --lean /opt/lean-4.22.0/bin/lean
```

## 5. Dependencies

| Name | Version | Purpose | CVE status |
|---|---|---|---|
| Lean 4 toolchain | person-installed; tested with v4.22.0 (GitHub release tarball) | compiler + kernel | not bundled; no NVD/OSV entries for Lean 4 found on 2026-12-12 |
| bubblewrap | distro package (Linux) | sandbox | existing `nexus` jail dependency |

No new Rust crates.

## 6. Limitations and known risks

- Mathlib/`lake` projects (`NTI-94`, done 2026-12-12): `--lake-project DIR` adds the compiled library folders of a
  built Lake project (`.lake/build/lib/lean` and each `.lake/packages/*/.lake/build/lib/lean`). Lake is **not run** by
  NEXUS (a project's build scripts could execute code); build it yourself first (`lake exe cache get` for Mathlib).
  The challenge should import everything the solution imports: statements are compared as kernel terms, and extra
  imports can change which instance a statement elaborates to, which is refused as `statement-differs`.
- The comparison is strict: a type or definition of the challenge must be repeated in the solution word for word. For
  `deriving` the text before it must be the same as well, because Lean numbers the helper names it makes. Put your own
  lemmas after the definitions of the challenge.
- Receipts of the first version of the rules (`"checker": "nexus-lean-check/1"`, before 2026-12-26) did not compare
  everything a statement speaks of. Check such a proof again before you rely on it.
- The compiled solution is a file that the untrusted side wrote, and Lean loads it as it is. The checks above find wrong
  content; a file that is broken on purpose to attack Lean's own loader is held only by the sandbox.
- On Windows there is no isolating sandbox for Lean, so `--sandbox on` (the default) refuses; `--sandbox off` checks
  proofs you trust only. The AppContainer that `NTI-109` added holds Python and JavaScript code blocks
  ([nexus-run-code.md](nexus-run-code.md)), not the Lean compiler. macOS Seatbelt is untested here.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `the challenge has no sorry` | a challenge states theorems with `:= sorry` |
| `solution-does-not-compile` | run `lean solution.lean` yourself; in the sandbox only the solution folder is writable |
| `kernel-rejected` | the solution uses something the kernel refuses (often `native_decide`) |
| `nonstandard-axiom sorryAx` | the solution still has `sorry` |
| `definition-differs NAME`, `statement-differs NAME`, `missing NAME` | the solution must repeat the types, definitions and statements of the challenge unchanged |
| `library-name-differs NAME` | the solution defines a library name itself or does not import it: use the same `import` lines as the challenge |
| `base-library-missing Init` | the solution starts with `prelude`: remove it |
| `no sandbox` with `--sandbox on` | install bubblewrap, or `--sandbox auto` for proofs you trust |
| `NEXUS has no sandbox for this program on Windows ...` | expected with `--sandbox on` on Windows; check the proof on Linux or inside WSL with bubblewrap |

## 8. Test evidence

- `HistoryTest/runs/2026-12-12_220051Z_claude-rust_8967f79`: real Lean gate (good proof passes; sorry, extra axiom,
  weaker statement, evil instance, `native_decide`, `.olean` overwrite refused).
- `HistoryTest/runs/2026-12-12_215942Z_claude-rust_8967f79`: end-to-end gate through the `nexus` binary, 17/17.
- `HistoryTest/runs/2026-12-12_224115Z_claude-rust_69e6455`: Mathlib gate (Mathlib v4.22.0): sample proof accepted;
  sorry and weaker statement refused; relative project refused. `..._224134Z_claude-rust_69e6455`: unit tests.
- `HistoryTest/runs/2026-12-12_220105Z_runtime_8967f79`: Cogentic tests, 12 passed (5 new NTI-51 tests).
