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
  - Statement match: each theorem of the challenge must exist in the solution with the same type (Expr equality on
    elaborated terms, so notation or instance tricks change the term and are refused).
  - Meaning match: equal types are not enough, because a type only NAMES the things it speaks of. Every constant that
    a statement depends on is compared too, whatever its kind and also when Lean calls its name internal: definitions
    and opaques by value, inductive types and structures with all constructors, and the universe parameters.
  - Library names: a name that the challenge takes from a library must come from the same library module in the
    solution, so a solution cannot leave the import out and define its own easier version of that name.
  - Base library: the solution must be built on Lean's `Init`. The kernel computes with `Nat.add` and its relatives by
    name, so a file without `Init` could give such a name a wrong definition and prove everything from it.
  - Axiom audit: any axiom outside propext, Classical.choice and Quot.sound (sorryAx, a new axiom,
    Lean.ofReduceBool from native_decide) refuses the theorem.
Limits: imported library modules (core, Mathlib) are trusted as found on the search path, not replayed.
Dependencies: Lean core only (Lean.Replay, Lean.Environment; Apache-2.0).
-/
import Lean
open Lean

/-- Axioms a checked proof may use (Lean's three standard axioms). -/
def standardAxioms : List Name := [``propext, ``Classical.choice, ``Quot.sound]

/-- Every axiom that `root` rests on, through statements, definitions and proofs. `find` looks a constant up. A name
that it does not know counts as an axiom, so nothing unknown passes. -/
partial def collectAxiomsIn (find : Name → Option ConstantInfo) (root : Name) : Array Name := Id.run do
  let mut seen : NameSet := {}
  let mut todo : Array Name := #[root]
  let mut out : Array Name := #[]
  while h : todo.size > 0 do
    let c := todo.back
    todo := todo.pop
    if seen.contains c then continue
    seen := seen.insert c
    match find c with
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

/-- The constants that `ci` speaks of, so that a change in one of them can change what `ci` means. The proof of a
theorem is left out on purpose: every proof of the same statement is as good as another, and the solution is expected
to bring its own. -/
def meaningOf (ci : ConstantInfo) : Array Name :=
  let t := ci.type.getUsedConstants
  match ci with
  | .defnInfo v => t ++ v.value.getUsedConstants
  | .opaqueInfo v => t ++ v.value.getUsedConstants
  | .inductInfo v => t ++ v.all.toArray ++ v.ctors.toArray
  | .ctorInfo v => t.push v.induct
  | .recInfo v => t ++ v.all.toArray
  | _ => t

/-- How the solution's constant `s` differs from the challenge's constant `c` of the same name; `none` = the same.
SECURITY (CWE-345): the comparison is by kind AND content, and a kind that is not named here is refused. -/
def difference (c s : ConstantInfo) : Option String :=
  -- The order of the universe parameters counts: `d.{0,1}` means something else once `u` and `v` are swapped.
  if c.levelParams != s.levelParams || !(c.type == s.type) then
    some (match c, s with
      | .thmInfo _, _ => "statement-differs"
      | .defnInfo _, .defnInfo _ => "statement-differs"
      | .axiomInfo _, .axiomInfo _ => "statement-differs"
      | .opaqueInfo _, .opaqueInfo _ => "statement-differs"
      | _, _ => "definition-differs")
  else match c, s with
    | .thmInfo _, .thmInfo _ => none
    | .thmInfo _, _ => some "not-a-theorem"
    -- Accepted here and then refused by the axiom audit of every theorem that uses it.
    | .axiomInfo _, .axiomInfo _ => none
    | .defnInfo d, .defnInfo d' => if d.value == d'.value then none else some "definition-differs"
    | .opaqueInfo d, .opaqueInfo d' => if d.value == d'.value then none else some "definition-differs"
    | .inductInfo d, .inductInfo d' =>
      if d.numParams == d'.numParams && d.numIndices == d'.numIndices && d.all == d'.all && d.ctors == d'.ctors then
        none
      else some "definition-differs"
    | .ctorInfo d, .ctorInfo d' =>
      if d.induct == d'.induct && d.cidx == d'.cidx && d.numParams == d'.numParams && d.numFields == d'.numFields then
        none
      else some "definition-differs"
    -- The kernel makes recursors itself from the inductive type during the replay, so equal types say it all.
    | .recInfo _, .recInfo _ => none
    | .quotInfo _, .quotInfo _ => none
    | _, _ => some "kind-differs"

/-- The module that an imported constant comes from; `none` for a constant that no imported module holds. -/
def moduleOf (env : Environment) (n : Name) : Option Name :=
  (env.getModuleIdxFor? n).bind fun i => env.header.moduleNames[i.toNat]?

/-- True for the constants of the challenge that must be there and be proved: every name that is not one of Lean's own
helper names (`foo._proof_1`), and `private` theorems that are still `sorry` (Lean counts every private name as a
helper name). Helper names that a statement needs are compared as well, because the check follows them from there. -/
def isGoal (own : Std.HashMap Name ConstantInfo) (ci : ConstantInfo) : Bool :=
  !ci.name.isInternal ||
    (isPrivateName ci.name && ci.isTheorem && (collectAxiomsIn (own[·]?) ci.name).contains ``sorryAx)

def main (args : List String) : IO UInt32 := do
  match args with
  | [chOlean, solOlean] =>
    let some sysroot := (← IO.appDir).parent | return (2 : UInt32)
    initSearchPath sysroot
    let (ch, _) ← readModuleData chOlean
    let (sol, _) ← readModuleData solOlean
    -- Kernel re-check (replay) of every constant the solution adds, on top of its imports.
    let base ← importModules sol.imports {}
    -- SECURITY: see "Base library" at the top.
    if !base.header.moduleNames.contains `Init then
      IO.println "NEXUS-LEAN base-library-missing Init"
      return (1 : UInt32)
    let mut newC : Std.HashMap Name ConstantInfo := {}
    -- SECURITY: the key is the constant's own name. The separate list of names in the file is not trusted.
    for ci in sol.constants do
      newC := newC.insert ci.name ci
    let env ← try base.replay newC catch e =>
      IO.println s!"NEXUS-LEAN kernel-rejected {repr (toString e)}"
      return (3 : UInt32)
    IO.println "NEXUS-LEAN replayed ok"
    -- Where the challenge finds its library names. When the solution loads everything that the challenge imports, both
    -- read the same modules and the second import can be saved (Mathlib is large).
    let chBase ← if ch.imports.all (fun i => base.header.moduleNames.contains i.module) then pure base
      else importModules ch.imports {}
    let mut own : Std.HashMap Name ConstantInfo := {}
    for ci in ch.constants do
      own := own.insert ci.name ci
    let mut bad := false
    let ownC := own
    -- 1. Meaning: start from everything the person wrote and follow what it speaks of.
    let mut todo : Array Name := ch.constants.filterMap fun ci => if isGoal ownC ci then some ci.name else none
    let goals := todo
    let mut seen : NameSet := {}
    while h : todo.size > 0 do
      let n := todo.back
      todo := todo.pop
      if seen.contains n then continue
      seen := seen.insert n
      match own[n]? with
      | some ci =>
        todo := todo ++ meaningOf ci
        match env.find? n with
        | none =>
          IO.println s!"NEXUS-LEAN missing {n}"
          bad := true
        | some s =>
          if let some tag := difference ci s then
            IO.println s!"NEXUS-LEAN {tag} {n}"
            bad := true
      | none =>
        -- SECURITY (CWE-345): a library name must be the library's own in the solution, too. What it speaks of comes
        -- from the same module and the modules below it, so there is nothing more to follow.
        if newC.contains n || (moduleOf base n).isNone || moduleOf base n != moduleOf chBase n then
          IO.println s!"NEXUS-LEAN library-name-differs {n}"
          bad := true
    -- 2. Axioms: every theorem, definition, axiom and opaque that the person wrote.
    for n in goals do
      match own[n]?, env.find? n with
      | some (.thmInfo _), some _ | some (.defnInfo _), some _ | some (.axiomInfo _), some _
      | some (.opaqueInfo _), some _ =>
        let axs := collectAxiomsIn (env.find? ·) n
        IO.println s!"NEXUS-LEAN axioms {n} {axs.toList}"
        for a in axs do
          if !standardAxioms.contains a then
            IO.println s!"NEXUS-LEAN nonstandard-axiom {n} {a}"
            bad := true
      | _, _ => pure ()
    return if bad then 1 else 0
  | _ =>
    IO.println "usage: lean --run NexusLeanCheck.lean CHALLENGE.olean SOLUTION.olean"
    return 2
