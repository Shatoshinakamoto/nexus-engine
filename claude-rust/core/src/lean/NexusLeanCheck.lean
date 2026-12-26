/-
File: claude-rust/core/src/lean/NexusLeanCheck.lean

Purpose: NTI-23 / NTI-51 (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). The trusted half of the NEXUS Lean
checker (claude_rust_core::lean_check). It is embedded in the `nexus` binary and run with `lean --run`. It never loads
the untrusted solution as source, so the solution's macros, notations, elaborators and `initialize` hooks never run
here.

Two uses, always in two separate runs and in two separate folders:
  export FILE.olean OUT.txt        read one compiled file and write its declarations as plain text
  check CHALLENGE.txt SOLUTION.txt read the two texts, let the kernel check them and compare them

Inputs: CHALLENGE (the person's frozen statements, proofs are `sorry`) and SOLUTION (the model's untrusted proof),
both compiled by `lean -o` in the sandbox beforehand.
Output of `check`: one `NEXUS-LEAN ...` line per finding; exit 0 = every challenge statement is proved with only Lean's
three standard axioms, 1 = refused, 2 = usage, 3 = the kernel rejected a declaration of the solution.

Security controls (CWE-345 insufficient verification of data authenticity, CWE-502, CWE-20):
  - Text in between: a compiled file is a picture of Lean's memory, and the solution's own code runs in the program that
    writes it. So the file can hold terms whose stored notes are false (for example "contains no free variable") or a
    number that is stored in two different forms, and the kernel believes both. `check` therefore never opens a compiled
    file of the solution. It reads text and builds every name, level, term, number and string anew with Lean's own
    constructors, which compute those notes themselves. `export` is only a translator: whatever a broken file makes it
    write is judged like any other text.
  - Kernel check: every declaration is sent to the kernel, so `set_option debug.skipKernelTC` or an edited file cannot
    slip a proof past it. Constructors and recursors are made by the kernel and never taken from the text.
  - Library modules only: a solution may import modules by plain names. Lean builds a file path from the name, so a name
    with path parts would load a file that the solution wrote itself, and imported modules are not checked again.
  - Statement match: each theorem of the challenge that is still `sorry` must exist in the solution with the same type
    (Expr equality on elaborated terms, so notation or instance tricks change the term and are refused).
  - Meaning match: equal types are not enough, because a type only NAMES the things it speaks of. Every constant that
    a statement depends on is compared too, whatever its kind and also when Lean calls its name internal: definitions
    and opaques by value, inductive types and structures with all constructors, and the universe parameters.
  - Library names: a name that the challenge takes from a library must come from the same library module in the
    solution, so a solution cannot leave the import out and define its own easier version of that name.
  - Base library: the solution must be built on Lean's `Init`. The kernel computes with `Nat.add` and its relatives by
    name, so a file without `Init` could give such a name a wrong definition and prove everything from it.
  - Axiom audit: any axiom outside propext, Classical.choice and Quot.sound (sorryAx, a new axiom,
    Lean.ofReduceBool from native_decide) refuses the theorem.
Limits: imported library modules (core, Mathlib) are trusted as found on the search path, not checked again. `example`
is not stored in a compiled file, so it cannot be seen here (lean_check.rs refuses an open one).
Dependencies: Lean core only (Lean.Environment and its kernel; Apache-2.0). Needs Lean 4.17 or later
(`Kernel.Environment.addDeclCore`); tested with 4.22.0.
-/
import Lean
open Lean

/-- First line of an exported text. A text of another version is refused. -/
def exportHeader : String := "NEXUS-LEAN-EXPORT 1"

/-! ## Export: compiled file to text -/

/-- What the exporter has written so far: the line number of every name, level and term, so shared parts are written
once, and the text that is not on the disk yet. -/
structure ExportState where
  names : Std.HashMap Name Nat := ({} : Std.HashMap Name Nat).insert .anonymous 0
  levels : Std.HashMap Level Nat := ({} : Std.HashMap Level Nat).insert .zero 0
  exprs : Std.HashMap Expr Nat := {}
  done : NameSet := {}
  buf : String := ""

structure ExportContext where
  out : IO.FS.Handle
  own : Std.HashMap Name ConstantInfo

abbrev ExportM := ReaderT ExportContext <| StateRefT ExportState IO

/-- Writes what is still in memory to the file. -/
def flushText : ExportM Unit := do
  let s ← get
  (← read).out.putStr s.buf
  set { s with buf := "" }

/-- One line of text. -/
def emit (line : String) : ExportM Unit := do
  modify fun s => { s with buf := s.buf ++ line ++ "\n" }
  if (← get).buf.utf8ByteSize > 65536 then flushText

/-- A string as `x` and two hex digits for each byte, so no text of the solution can end a line or a word (CWE-93). -/
def hexOf (s : String) : String := Id.run do
  let digit (n : UInt8) : Char := "0123456789abcdef".toList[n.toNat]!
  let mut r := "x"
  for b in s.toUTF8.toList do
    r := (r.push (digit (b / 16))).push (digit (b % 16))
  return r

partial def exportName (n : Name) : ExportM Nat := do
  if let some i := (← get).names[n]? then return i
  match n with
  | .anonymous => return 0
  | .str p s => emit s!"ns {← exportName p} {hexOf s}"
  | .num p k => emit s!"nn {← exportName p} {k}"
  let i := (← get).names.size
  modify fun s => { s with names := s.names.insert n i }
  return i

partial def exportLevel (l : Level) : ExportM Nat := do
  if let some i := (← get).levels[l]? then return i
  match l with
  | .zero => return 0
  | .succ a => emit s!"ls {← exportLevel a}"
  | .max a b => emit s!"lm {← exportLevel a} {← exportLevel b}"
  | .imax a b => emit s!"li {← exportLevel a} {← exportLevel b}"
  | .param n => emit s!"lp {← exportName n}"
  | .mvar _ => throw <| IO.userError "a level that is not finished"
  let i := (← get).levels.size
  modify fun s => { s with levels := s.levels.insert l i }
  return i

/-- The four kinds of binder as one digit. The kernel does not look at them. -/
def binderDigit : BinderInfo → Nat
  | .default => 0 | .implicit => 1 | .strictImplicit => 2 | .instImplicit => 3

/-- The number of a term. The counter is the size of a list with one entry for each line, so notes (`mdata`), which mean
nothing to the kernel, take the number of the term inside. -/
partial def exportExpr (e : Expr) : ExportM Nat := do
  if let .mdata _ b := e then return ← exportExpr b
  if let some i := (← get).exprs[e]? then return i
  match e with
  | .bvar i => emit s!"ev {i}"
  | .sort l => emit s!"es {← exportLevel l}"
  | .const n us =>
    let us ← us.mapM exportLevel
    emit s!"ec {← exportName n}{String.join (us.map fun u => s!" {u}")}"
  | .app f a => emit s!"ea {← exportExpr f} {← exportExpr a}"
  | .lam n t b i => emit s!"el {← exportName n} {binderDigit i} {← exportExpr t} {← exportExpr b}"
  | .forallE n t b i => emit s!"ep {← exportName n} {binderDigit i} {← exportExpr t} {← exportExpr b}"
  | .letE n t v b _ => emit s!"ez {← exportName n} {← exportExpr t} {← exportExpr v} {← exportExpr b}"
  | .lit (.natVal n) => emit s!"en {n}"
  | .lit (.strVal s) => emit s!"et {hexOf s}"
  | .proj s i b => emit s!"ej {← exportName s} {i} {← exportExpr b}"
  | .mdata _ b => return ← exportExpr b
  | .fvar _ | .mvar _ => throw <| IO.userError "a term that is not finished"
  let i := (← get).exprs.size
  modify fun s => { s with exprs := s.exprs.insert e i }
  return i

/-- Name, type and universe parameters, the part that every declaration has. -/
def exportHead (v : ConstantVal) : ExportM (Nat × Nat × String) := do
  let ps ← v.levelParams.mapM exportName
  return (← exportName v.name, ← exportExpr v.type, String.join (ps.map fun p => s!" {p}"))

mutual
/-- Writes the declaration that holds `name`, after everything of the same file that it speaks of. `unsafe` and
`partial` helpers are left out: the kernel does not check them, and no checked declaration can use them. -/
partial def exportConstant (name : Name) : ExportM Unit := do
  if (← get).done.contains name then return
  let some ci := (← read).own[name]? | return
  modify fun s => { s with done := s.done.insert name }
  if ci.isUnsafe || ci.isPartial then return
  match ci with
  | .axiomInfo v =>
    exportUsed v.type
    let (n, t, ps) ← exportHead v.toConstantVal
    emit s!"da {n} {t}{ps}"
  | .defnInfo v =>
    exportUsed v.type; exportUsed v.value
    let (n, t, ps) ← exportHead v.toConstantVal
    let h := match v.hints with | .opaque => "o" | .abbrev => "a" | .regular k => toString k
    emit s!"dd {n} {t} {← exportExpr v.value} {h}{ps}"
  | .thmInfo v =>
    exportUsed v.type; exportUsed v.value
    let (n, t, ps) ← exportHead v.toConstantVal
    emit s!"dt {n} {t} {← exportExpr v.value}{ps}"
  | .opaqueInfo v =>
    exportUsed v.type; exportUsed v.value
    let (n, t, ps) ← exportHead v.toConstantVal
    emit s!"do {n} {t} {← exportExpr v.value}{ps}"
  | .inductInfo v => exportInductive v
  -- The kernel makes these itself from the inductive type.
  | .ctorInfo v => exportConstant v.induct
  | .recInfo v => for t in v.all do exportConstant t
  | .quotInfo _ => throw <| IO.userError "a file without the base library"

/-- A group of inductive types is one declaration. -/
partial def exportInductive (v : InductiveVal) : ExportM Unit := do
  let own := (← read).own
  let mut types : List (InductiveVal × List ConstantVal) := []
  for t in v.all do
    let some (ConstantInfo.inductInfo i) := own[t]? | throw <| IO.userError "an incomplete inductive type"
    let ctors ← i.ctors.mapM fun c => do
      let some k := own[c]? | throw <| IO.userError "an incomplete inductive type"
      return k.toConstantVal
    types := types ++ [(i, ctors)]
    modify fun s => { s with done := s.done.insert t }
  for (i, ctors) in types do
    exportUsed i.type
    for c in ctors do exportUsed c.type
  let ps ← v.levelParams.mapM exportName
  let mut line := s!"di {v.numParams} {ps.length}{String.join (ps.map fun p => s!" {p}")} {types.length}"
  for (i, ctors) in types do
    line := line ++ s!" {← exportName i.name} {← exportExpr i.type} {ctors.length}"
    for c in ctors do
      line := line ++ s!" {← exportName c.name} {← exportExpr c.type}"
  emit line

/-- Everything of the same file that a term speaks of. -/
partial def exportUsed (e : Expr) : ExportM Unit := do
  for c in e.getUsedConstants do exportConstant c
end

/-- `export FILE.olean OUT.txt`. SECURITY (CWE-502): this is the only place that opens a compiled file of the untrusted
side. It runs in its own sandboxed process, and nothing but its text goes on. -/
def exportFile (olean out : String) : IO UInt32 := do
  let (data, _) ← readModuleData olean
  let mut own : Std.HashMap Name ConstantInfo := {}
  -- SECURITY: the key is the constant's own name. The separate list of names in the file is not trusted.
  for ci in data.constants do own := own.insert ci.name ci
  let h ← IO.FS.Handle.mk out .write
  let act : ExportM Unit := do
    emit exportHeader
    for i in data.imports do emit s!"im {← exportName i.module}"
    for ci in data.constants do exportConstant ci.name
    emit "end"
    flushText
  let _ ← (act.run { out := h, own }).run {}
  h.flush
  return 0

/-! ## Reading the text -/

/-- The parts that the text has built so far, by line number. -/
structure ParseState where
  names : Array Name := #[.anonymous]
  /-- Levels with their depth: Lean cannot store more than 2^24 steps, and says so only on the screen. -/
  levels : Array (Level × Nat) := #[(.zero, 0)]
  exprs : Array Expr := #[]
  imports : Array Name := #[]
  decls : Array Declaration := #[]

/-- Largest index of a bound variable and largest depth of a level. SECURITY (CWE-190): Lean keeps both in a few bits
of its notes about a term; beyond that it prints a message and goes on with empty notes, which would make an open term
look closed. No honest proof comes near these values. -/
def maxBound : Nat := 100000

def unhex (s : String) : Option String := do
  let value (c : Char) : Option UInt8 :=
    if '0' ≤ c && c ≤ '9' then some (c.toNat - '0'.toNat).toUInt8
    else if 'a' ≤ c && c ≤ 'f' then some (c.toNat - 'a'.toNat + 10).toUInt8
    else none
  let rec go : List Char → ByteArray → Option ByteArray
    | [], acc => some acc
    | a :: b :: rest, acc => do go rest (acc.push ((← value a) * 16 + (← value b)))
    | _, _ => none
  match s.toList with
  | 'x' :: rest => do String.fromUTF8? (← go rest .empty)
  | _ => none

/-- What one line of the text adds. -/
inductive Item where
  | import (n : Name)
  | name (n : Name)
  | level (l : Level) (depth : Nat)
  | term (e : Expr)
  | decl (d : Declaration)

/-- Adds the item. The state is used up here, so Lean extends its lists in place and does not copy them. -/
def ParseState.add (st : ParseState) : Item → ParseState
  | .import n => { st with imports := st.imports.push n }
  | .name n => { st with names := st.names.push n }
  | .level l d => { st with levels := st.levels.push (l, d) }
  | .term e => { st with exprs := st.exprs.push e }
  | .decl d => { st with decls := st.decls.push d }

/-- A number with at most `digits` digits. -/
def number (digits : Nat) (s : String) : Option Nat :=
  if s != "" && s.length ≤ digits && s.all Char.isDigit then s.toNat? else none

/-- Reads one line. `none` = the line is not one that `export` writes. Every number must point to an earlier line, so
the text cannot describe a term that contains itself. Free variables and open parts have no line form at all. -/
def parseLine (st : ParseState) (line : String) : Option Item := do
  let nat := number 9
  let name (s : String) : Option Name := do st.names[← nat s]?
  let levelAt (s : String) : Option (Level × Nat) := do st.levels[← nat s]?
  let level (s : String) : Option Level := do return (← levelAt s).1
  let term (s : String) : Option Expr := do st.exprs[← nat s]?
  let binder (s : String) : Option BinderInfo := match s with
    | "0" => some .default | "1" => some .implicit | "2" => some .strictImplicit | "3" => some .instImplicit
    | _ => none
  let deeper (l : Level) (depth : Nat) : Option Item := if depth < maxBound then some (.level l (depth + 1)) else none
  let head (n t : String) (ps : List String) : Option ConstantVal := do
    return { name := ← name n, levelParams := ← ps.mapM name, type := ← term t }
  match line.splitOn " " with
  | ["im", n] => return .import (← name n)
  | ["ns", p, s] => return .name (.str (← name p) (← unhex s))
  | ["nn", p, k] => return .name (.num (← name p) (← number 19 k))
  | ["ls", a] =>
    let (l, d) ← levelAt a
    deeper (.succ l) d
  | ["lm", a, b] =>
    let (l, d) ← levelAt a
    let (l', d') ← levelAt b
    deeper (.max l l') (max d d')
  | ["li", a, b] =>
    let (l, d) ← levelAt a
    let (l', d') ← levelAt b
    deeper (.imax l l') (max d d')
  | ["lp", n] => return .level (.param (← name n)) 0
  | ["ev", i] =>
    let i ← nat i
    if i < maxBound then some (.term (.bvar i)) else none
  | ["es", l] => return .term (.sort (← level l))
  | "ec" :: n :: us => return .term (.const (← name n) (← us.mapM level))
  | ["ea", f, a] => return .term (.app (← term f) (← term a))
  | ["el", n, i, t, b] => return .term (.lam (← name n) (← term t) (← term b) (← binder i))
  | ["ep", n, i, t, b] => return .term (.forallE (← name n) (← term t) (← term b) (← binder i))
  | ["ez", n, t, v, b] => return .term (.letE (← name n) (← term t) (← term v) (← term b) false)
  -- SECURITY: a number of the proof is computed from its digits, so it has exactly one form in memory.
  | ["en", k] => return .term (.lit (.natVal (← number k.length k)))
  | ["et", s] => return .term (.lit (.strVal (← unhex s)))
  | ["ej", s, i, b] => return .term (.proj (← name s) (← nat i) (← term b))
  | "da" :: n :: t :: ps =>
    return .decl (.axiomDecl { toConstantVal := ← head n t ps, isUnsafe := false })
  | "dd" :: n :: t :: v :: h :: ps =>
    let hints ← match h with
      | "o" => some ReducibilityHints.opaque
      | "a" => some ReducibilityHints.abbrev
      | _ => (nat h).map fun k => ReducibilityHints.regular k.toUInt32
    let c ← head n t ps
    return .decl (.defnDecl { toConstantVal := c, value := ← term v, hints, safety := .safe, all := [c.name] })
  | "dt" :: n :: t :: v :: ps =>
    let c ← head n t ps
    return .decl (.thmDecl { toConstantVal := c, value := ← term v, all := [c.name] })
  | "do" :: n :: t :: v :: ps =>
    let c ← head n t ps
    return .decl (.opaqueDecl { toConstantVal := c, value := ← term v, isUnsafe := false, all := [c.name] })
  | "di" :: np :: nl :: rest =>
    let nl ← nat nl
    let lparams ← (rest.take nl).mapM name
    let count :: more := rest.drop nl | none
    -- The types follow one after the other, each with its constructors; nothing may be left over.
    let mut rest := more
    let mut types : List InductiveType := []
    let count ← nat count
    for _ in [0:count] do
      let n :: t :: k :: more := rest | none
      let k ← nat k
      rest := more
      let mut ctors : List Constructor := []
      for _ in [0:k] do
        let cn :: ct :: more := rest | none
        ctors := ctors ++ [{ name := ← name cn, type := ← term ct }]
        rest := more
      types := types ++ [{ name := ← name n, type := ← term t, ctors }]
    if !rest.isEmpty || types.isEmpty then none
    return .decl (.inductDecl lparams (← nat np) types false)
  | _ => none

/-- Reads the next line without its line end. A last line without one means that the text was cut off. -/
def nextLine (h : IO.FS.Handle) : IO String := do
  let l ← h.getLine
  unless l.endsWith "\n" do throw <| IO.userError "the text ends too early"
  return l.dropRight 1

/-- Reads the lines up to `end`; `n` is the number of the next line. -/
partial def readLines (h : IO.FS.Handle) (st : ParseState) (n : Nat) : IO ParseState := do
  let l ← nextLine h
  if l == "end" then return st
  match parseLine st l with
  | some item => readLines h (st.add item) (n + 1)
  | none => throw <| IO.userError s!"line {n} is not understood"

/-- Reads an exported text. Throws when a line is not understood or the end is missing (the export was cut off). -/
def readExport (path : String) : IO ParseState := do
  let h ← IO.FS.Handle.mk path .read
  unless (← nextLine h) == exportHeader do throw <| IO.userError "the text has another version"
  let st ← readLines h {} 2
  unless (← h.getLine) == "" do throw <| IO.userError "there is text after the end"
  return st

/-! ## The check -/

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
    -- The kernel made both from the inductive type, which is compared through `meaningOf`.
    | .recInfo _, .recInfo _ => none
    | .quotInfo _, .quotInfo _ => none
    | _, _ => some "kind-differs"

/-- The module that an imported constant comes from; `none` for a constant that no imported module holds. -/
def moduleOf (env : Environment) (n : Name) : Option Name :=
  (env.getModuleIdxFor? n).bind fun i => env.header.moduleNames[i.toNat]?

/-- A module name without path parts, so Lean can find it only below a library folder.
SECURITY (CWE-22, CWE-427): Lean joins the parts of the name to a path, and a part may be `..` or a whole path. -/
def isLibraryModule : Name → Bool
  | .str .anonymous s => plain s
  | .str p s => plain s && isLibraryModule p
  | _ => false
where
  plain (s : String) : Bool :=
    s != "" && s != "." && s != ".." && s.all fun c => c.val ≥ 32 && c != '/' && c != '\\' && c != ':'

/-- A name for a message: control characters are replaced, so a name cannot start a line of its own (CWE-117). -/
def shown (n : Name) : String :=
  (toString n).map fun c => if c.val < 32 || c.val == 127 then '?' else c

/-- Sends the declarations to the kernel, in the order of the text. On an error: the message of the kernel. -/
def addAll (env : Kernel.Environment) (decls : Array Declaration) : IO (Except String Kernel.Environment) := do
  let mut env := env
  for d in decls do
    match env.addDeclCore 0 d none with
    | .ok e => env := e
    | .error ex => return .error (← (ex.toMessageData {}).toString)
  return .ok env

/-- The names that a declaration defines. -/
def namesOf : Declaration → List Name
  | .axiomDecl v => [v.name]
  | .defnDecl v => [v.name]
  | .thmDecl v => [v.name]
  | .opaqueDecl v => [v.name]
  | .inductDecl _ _ ts _ => ts.flatMap fun t => t.name :: t.ctors.map (·.name)
  | _ => []

/-- A report about the text of one side; `shown` keeps it on one line. -/
def say (tag text : String) : IO Unit :=
  IO.println s!"NEXUS-LEAN {tag} {text.map fun c => if c.val < 32 || c.val == 127 then ' ' else c}"

/-- `check CHALLENGE.txt SOLUTION.txt`: the exit code (see the top of the file). -/
def checkTexts (chFile solFile : String) : IO UInt32 := do
  let refused : UInt32 := 1
  let ch ← try readExport chFile catch e =>
    say "challenge-not-readable" (toString e); return refused
  let sol ← try readExport solFile catch e =>
    say "solution-not-readable" (toString e); return refused
  -- SECURITY: see "Library modules only" at the top.
  for i in sol.imports do
    if !isLibraryModule i then
      say "import-not-a-library" (shown i)
      return refused
  let load (names : Array Name) : IO Environment := importModules (names.map fun n => { module := n }) {}
  let base ← try load sol.imports catch e =>
    say "import-not-found" (toString e); return refused
  -- SECURITY: see "Base library" at the top.
  if !base.header.moduleNames.contains `Init then
    say "base-library-missing" "Init"
    return refused
  let env ← match ← addAll base.toKernelEnv sol.decls with
    | .ok e => pure e
    | .error m => say "kernel-rejected" m; return (3 : UInt32)
  IO.println "NEXUS-LEAN replayed ok"
  -- Where the challenge finds its library names. When the solution loads everything that the challenge imports, both
  -- read the same modules and the second import can be saved (Mathlib is large).
  let chNames := ch.decls.toList.flatMap namesOf
  let shared := ch.imports.all (base.header.moduleNames.contains ·) && chNames.all (moduleOf base · |>.isNone)
  let chBase ← if shared then pure base else load ch.imports
  -- The challenge goes through the kernel too, so both sides hold constants of the same making.
  let chEnv ← match ← addAll chBase.toKernelEnv ch.decls with
    | .ok e => pure e
    | .error m => say "challenge-not-accepted" m; return refused
  let mut bad := false
  -- 1. Meaning: start from everything the person wrote and follow what it speaks of.
  -- SECURITY (CWE-345): whatever still rests on `sorry` is a task, whatever its name. A theorem that the challenge
  -- proves itself is no task: the solution may leave it out, but may not use its name for another statement.
  let mut tasks : Array Name := #[]
  let mut others : Array Name := #[]
  for n in chNames do
    let some ci := chEnv.find? n | continue
    if (collectAxiomsIn chEnv.find? n).contains ``sorryAx then tasks := tasks.push n
    else if !n.isInternal && (!(ci matches .thmInfo _) || (env.find? n).isSome) then others := others.push n
  let mut todo := tasks ++ others
  let mut seen : NameSet := {}
  while h : todo.size > 0 do
    let n := todo.back
    todo := todo.pop
    if seen.contains n then continue
    seen := seen.insert n
    if (moduleOf chBase n).isNone then
      match chEnv.find? n, env.find? n with
      | some ci, some s =>
        todo := todo ++ meaningOf ci
        if let some tag := difference ci s then
          say tag (shown n)
          bad := true
      | c?, _ =>
        if let some ci := c? then todo := todo ++ meaningOf ci
        say "missing" (shown n)
        bad := true
    -- SECURITY (CWE-345): a library name must be the library's own in the solution, too. What it speaks of comes
    -- from the same module and the modules below it, so there is nothing more to follow.
    else if moduleOf base n != moduleOf chBase n then
      say "library-name-differs" (shown n)
      bad := true
  -- 2. Axioms: every task, and everything else that the person wrote. The report names all tasks; of the rest it names
  -- only what rests on another axiom.
  for (n, isTask) in tasks.map (·, true) ++ others.map (·, false) do
    if (env.find? n).isNone then continue
    let axs := collectAxiomsIn env.find? n
    let extra := axs.filter (!standardAxioms.contains ·)
    if isTask || !extra.isEmpty then
      IO.println s!"NEXUS-LEAN axioms {shown n} [{", ".intercalate (axs.toList.map shown)}]"
    for a in extra do
      IO.println s!"NEXUS-LEAN nonstandard-axiom {shown n} {shown a}"
      bad := true
  return if bad then refused else 0

def main (args : List String) : IO UInt32 := do
  match args with
  | ["export", olean, out] => exportFile olean out
  | ["check", challenge, solution] =>
    let some sysroot := (← IO.appDir).parent | return 2
    initSearchPath sysroot
    checkTexts challenge solution
  | _ =>
    IO.println "usage: lean --run NexusLeanCheck.lean export FILE.olean OUT.txt | check CHALLENGE.txt SOLUTION.txt"
    return 2
