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
  C[challenge.lean\nfrozen, hashed] --> L1[lean -o\ncompiled file]
  S[solution.lean\nuntrusted] --> L2[lean -o\ncompiled file]
  L1 --> X1[NexusLeanCheck.lean export\nplain text]
  L2 --> X2[NexusLeanCheck.lean export\nplain text]
  X1 --> K[NexusLeanCheck.lean check\nkernel + compare]
  X2 --> K
  K --> V[verdict JSON + receipt lnr_...]
  V --> E[lean-evidence/receipt.json]
  V --> G[Cogentic verdict\nchecker receipt]
```

1. If `--challenge-sha256` is given, the challenge must hash to it before anything runs.
2. The challenge must contain `sorry` (it is a statement list, not a proof).
3. Both files compile with the real `lean`, first the challenge, then the solution. Every run of Lean, these two and
   the ones below, has a new private folder of its own and runs inside the `nexus` sandbox (bubblewrap / Seatbelt), where
   only that folder is writable. On Windows `--sandbox on` refuses: Lean would run under a Job Object only, which does
   not isolate files or network (NTI-PC-64 finding, 2026-12-13).
4. A compiled file (`.olean`) is a picture of Lean's memory, and the code of the solution runs in the program that writes
   it. So nothing that judges the proof opens the solution's compiled file. A script shipped inside NEXUS
   (`claude-rust/core/src/lean/NexusLeanCheck.lean`) reads each compiled file in a run of its own (`export`) and writes
   its declarations as plain text. The text of the challenge is hashed before and after the solution runs.
5. In the last run the same script (`check`) reads the two texts, builds every term anew and **sends every declaration
   through the Lean kernel**. So elaborator tricks, `set_option debug.skipKernelTC` and `native_decide` are rejected. Then
   it checks these points:
   - every statement of the challenge that still rests on `sorry` exists in the solution as a theorem with an identical
     type, whatever its name is, also when the name begins with an underscore or is `private`;
   - everything the statements **speak of** is unchanged: definitions and opaque values, inductive types and structures
     with all their constructors, the order of the universe parameters, also behind `private` and helper names; and a
     name that the challenge takes from a library comes from the same library module in the solution;
   - the solution imports library modules by plain names only, and is built on Lean's base library `Init`;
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
| Solution writes a compiled file with false notes inside a term, or a number stored in two forms, which the kernel would believe | the kernel run never opens the solution's compiled file; it reads plain text and builds every name, level, term and number itself; a line it does not know is a refusal | CWE-345, CWE-502 |
| Solution imports a file that it wrote itself, by a module name with path parts | an import must be a plain module name below a library folder | CWE-22, CWE-427 |
| Challenge states something that a compiled file does not keep (`example`) | the challenge is refused with the line, so nobody relies on a check that did not happen | SI-7 |
| Solution without Lean's base library gives `Nat.add`, which the kernel computes by name, a wrong definition | a solution that is not built on `Init` is refused | SI-7, CWE-345 |
| `sorry`, extra `axiom`, `native_decide`, `implemented_by` | axiom closure check; full kernel replay | SI-7, CWE-693 |
| Solution runs code while compiling (`#eval`, macros) writing files or using the network | compiles in the sandbox, only its folder writable, no network; `--sandbox on` refuses to run without one | SC-39, CWE-78, CWE-269 |
| Solution changes the files of the challenge | a folder of its own for each run; hash of the challenge's text before and after | SI-7, CWE-367 |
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
- For the same reason a solution can be refused although its proof is right: Lean reuses helper names of `match` between
  neighbouring definitions. If you see `missing NAME.match_1` or `statement-differs` after you added a lemma of your own,
  move the lemma behind the definitions of the challenge.
- A definition that the challenge leaves open with `sorry` cannot be filled in: the solution is refused as
  `definition-differs`. Only theorems can be open.
- An open `example` in the challenge is refused, because Lean checks it and then forgets it. Give it a name.
- Receipts of the first version of the rules (`"checker": "nexus-lean-check/1"`, before 2026-12-26) did not compare
  everything a statement speaks of. Check such a proof again before you rely on it.
- The script needs Lean 4.17 or newer; it is tested with 4.22.0.
- Trusted as found: the `lean` program, its libraries and the folders of `--lean-path` and `--lake-project`. A changed
  library file on your disk is not noticed.
- The `export` run loads the solution's compiled file. A file that is made to attack Lean's own loader is held there by
  the sandbox. Without one (`--sandbox off`, or `--sandbox auto` on a computer that has none) nothing holds it, and the solution can already run any code while it compiles.
- On Windows there is no isolating sandbox for Lean, so `--sandbox on` (the default) refuses; `--sandbox off` checks
  proofs you trust only. The AppContainer that `NTI-109` added holds Python and JavaScript code blocks
  ([nexus-run-code.md](nexus-run-code.md)), not the Lean compiler. macOS Seatbelt is untested here.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| `the challenge has no sorry` | a challenge states theorems with `:= sorry` |
| `solution-does-not-compile` | run `lean solution.lean` yourself; in the sandbox only the solution folder is writable |
| `kernel-rejected` | the solution uses something the kernel refuses (often `native_decide`) |
| `nonstandard-axiom NAME sorryAx` | the solution still has `sorry` |
| `definition-differs NAME`, `statement-differs NAME`, `missing NAME` | the solution must repeat the types, definitions and statements of the challenge unchanged |
| `solution-not-readable`, `challenge-not-readable` | the compiled file could not be written as text, for example because it holds an unfinished term; compile the file yourself and look at the message |
| `challenge-not-accepted` | the kernel refuses a definition of the challenge itself: correct the challenge |
| `challenge-has-example line N` | make the `example` in line N a theorem with a name |
| `import-not-a-library NAME`, `import-not-found` | import modules by their plain names and give their folder with `--lean-path` or `--lake-project` |
| `challenge-changed-during-solution-compile` | the solution wrote to the files of the challenge (possible only without a sandbox: `--sandbox off`, or `--sandbox auto` on a computer that has none): do not trust it |
| `library-name-differs NAME` | the solution defines a library name itself or does not import it: use the same `import` lines as the challenge |
| `base-library-missing Init` | the solution starts with `prelude`: remove it |
| `no sandbox` with `--sandbox on` | install bubblewrap, or `--sandbox auto` for proofs you trust |
| `NEXUS has no sandbox for this program on Windows ...` | expected with `--sandbox on` on Windows; check the proof on Linux or inside WSL with bubblewrap |

## 8. Test evidence

- `HistoryTest/runs/2026-12-26_203320Z_claude-desktop_6808b3c`: real Lean 4.22.0: changed meanings, forged compiled files, imports by path and
  open statements under any name are refused; unchanged tasks with own types pass.
- `HistoryTest/runs/2026-12-12_220051Z_claude-rust_8967f79`: real Lean gate (good proof passes; sorry, extra axiom,
  weaker statement, evil instance, `native_decide`, `.olean` overwrite refused).
- `HistoryTest/runs/2026-12-12_215942Z_claude-rust_8967f79`: end-to-end gate through the `nexus` binary, 17/17.
- `HistoryTest/runs/2026-12-12_224115Z_claude-rust_69e6455`: Mathlib gate (Mathlib v4.22.0): sample proof accepted;
  sorry and weaker statement refused; relative project refused. `..._224134Z_claude-rust_69e6455`: unit tests.
- `HistoryTest/runs/2026-12-12_220105Z_runtime_8967f79`: Cogentic tests, 12 passed (5 new NTI-51 tests).
