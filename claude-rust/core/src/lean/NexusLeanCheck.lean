/-
File: claude-rust/core/src/lean/NexusLeanCheck.lean

Purpose: NTI-23 / NTI-51 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). The trusted half of the NEXUS Lean
checker (claude_rust_core::lean_check). It is embedded in the `nexus` binary, written next to the two compiled
modules and run with `lean --run`. It never imports the untrusted solution as source, so the solution's macros,
notations, elaborators and `initialize` hooks never run here.

Inputs: CHALLENGE.olean (the person's frozen statements, proofs are `sorry`) and SOLUTION.olean (the model's
untrusted proof), both compiled by `lean -o` in the sandbox beforehand.
Output: one `NEXUS-LEAN ...` line per finding; exit 0 = every challenge statement is proved with only Lean's three
standard axioms, 1 = refused, 2 = usage, 3 = the kernel rejected a solution constant.

Security controls (CWE-345 insufficient verification of data authenticity, CWE-20):
  - Kernel re-check: every constant the solution adds is replayed into the kernel (Lean.Environment.replay, the
    lean4checker method), so `set_option debug.skipKernelTC` or a forged .olean cannot slip a proof past it.
  - Statement match: each challenge theorem/definition must exist in the solution with an alpha-equivalent type
    (Expr equality on elaborated terms, so notation or instance tricks change the term and are refused).
  - Axiom audit: any axiom outside propext, Classical.choice and Quot.sound (sorryAx, a new axiom,
    Lean.ofReduceBool from native_decide) refuses the theorem.
Limits: imported library modules (core, Mathlib) are trusted as found on the search path, not replayed.
Dependencies: Lean core only (Lean.Replay, Lean.Environment; Apache-2.0).
-/
import Lean
open Lean

/-- Axioms a checked proof may use (Lean's three standard axioms). -/
def standardAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

partial def collectAxiomsIn (env : Environment) (root : Name) : Array Name := Id.run do
  let mut seen : NameSet := {}
  let mut todo : Array Name := #[root]
  let mut out : Array Name := #[]
  while h : todo.size > 0 do
    let c := todo.back
    todo := todo.pop
    if seen.contains c then continue
    seen := seen.insert c
    match env.find? c with
    | some (.axiomInfo _) => out := out.push c
    | some (.defnInfo v) => todo := todo ++ v.type.getUsedConstants ++ v.value.getUsedConstants
    | some (.thmInfo v) => todo := todo ++ v.type.getUsedConstants ++ v.value.getUsedConstants
    | some (.opaqueInfo v) => todo := todo ++ v.type.getUsedConstants ++ v.value.getUsedConstants
    | some (.ctorInfo v) => todo := todo ++ v.type.getUsedConstants
    | some (.recInfo v) => todo := todo ++ v.type.getUsedConstants
    | some (.inductInfo v) => todo := todo ++ v.type.getUsedConstants ++ v.ctors.toArray
    | some (.quotInfo _) => pure ()
    | none => out := out.push c
  return out

def main (args : List String) : IO UInt32 := do
  match args with
  | [chOlean, solOlean] =>
    let some sysroot := (← IO.appDir).parent | return (2 : UInt32)
    initSearchPath sysroot
    let (ch, _) ← readModuleData chOlean
    let (sol, _) ← readModuleData solOlean
    -- Kernel re-check (replay) of every constant the solution adds, on top of its imports.
    let base ← importModules sol.imports {}
    let mut newC : Std.HashMap Name ConstantInfo := {}
    for (n, ci) in sol.constNames.zip sol.constants do
      newC := newC.insert n ci
    let env ← try base.replay newC catch e =>
      IO.println s!"NEXUS-LEAN kernel-rejected {repr (toString e)}"
      return (3 : UInt32)
    IO.println "NEXUS-LEAN replayed ok"
    let mut bad := false
    for ci in ch.constants do
      let n := ci.name
      if n.isInternal then continue
      match ci with
      | .thmInfo _ | .defnInfo _ | .axiomInfo _ | .opaqueInfo _ => pure ()
      | _ => continue
      match env.find? n with
      | none =>
        IO.println s!"NEXUS-LEAN missing {n}"
        bad := true
      | some s =>
        if !(s.type == ci.type) then
          IO.println s!"NEXUS-LEAN statement-differs {n}"
          bad := true
        else
          match ci, s with
          | .thmInfo _, .thmInfo _ => pure ()
          | .defnInfo d, .defnInfo d' =>
            if !(d.value == d'.value) then
              IO.println s!"NEXUS-LEAN definition-differs {n}"
              bad := true
          | .thmInfo _, _ =>
            IO.println s!"NEXUS-LEAN not-a-theorem {n}"
            bad := true
          | _, _ =>
            IO.println s!"NEXUS-LEAN kind-differs {n}"
            bad := true
          let axs := collectAxiomsIn env n
          IO.println s!"NEXUS-LEAN axioms {n} {axs.toList}"
          for a in axs do
            if !standardAxioms.contains a then
              IO.println s!"NEXUS-LEAN nonstandard-axiom {n} {a}"
              bad := true
    return if bad then 1 else 0
  | _ =>
    IO.println "usage: lean --run NexusLeanCheck.lean CHALLENGE.olean SOLUTION.olean"
    return 2
