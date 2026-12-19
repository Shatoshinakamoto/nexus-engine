// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_hoare.rs
// @security NIST SP 800-53 SA-11 / SI-10 / CM-3, NIST SSDF PW.7 / PW.8, OWASP ASVS L2 V1.14,
//           CWE-20 / CWE-190 / CWE-400 / CWE-617 / CWE-670
// Purpose: CAP-399 (fourth mode, 2026-12-08, opt-in library API): formal pre-condition /
//   post-condition (Hoare triple) verification for code edits.
//
//   * Contracts are read from the source the project twin holds: `/// requires: <expr>` and
//     `/// ensures: <expr>` doc lines (`result` names the return value), the parameter and return
//     TYPES (u8/u16/u32/u64/bool fix the value ranges), leading `assert!` / `debug_assert!`
//     statements in a body (they are obligations, because they panic), and the `assert!` /
//     `assert_eq!` lines of `#[test]` functions (checked concretely after an edit).
//   * Each function body is bit-blasted to CNF (Tseitin encoding, Rust debug semantics: `+ - *`
//     overflow and over-wide shifts are panics, `as` truncates, `wrapping_*` / `saturating_*`
//     wrap / clamp) and `{Pre} body {Post}` is proved with the CDCL SAT solver below:
//     `Pre AND (panic OR NOT Post)` unsatisfiable = proved for EVERY input, satisfiable = a
//     concrete counterexample, which is replayed on the concrete interpreter.
//   * Calls are modular: at a call site the callee's `requires` is a proof obligation and its
//     `ensures` is assumed for the result. So after an edit, `check_edit` re-proves the edited
//     function against its NEW contract and against its OLD contract (what callers relied on),
//     then re-proves every transitive CALLER in the call graph against the new contracts, and
//     re-runs the unit assertions. Anything the encoder does not support (division, loops,
//     references, signed types, ...) is reported `unsupported`, never `proved` (fail closed).
//
// Inputs:  Rust source text (UNTRUSTED model output or files). Outputs: verdicts + witnesses.
// Security: bounded source size, token count, nesting depth, CNF size and conflict budget
//   (CWE-400); every SAT model is checked against all clauses before use and every
//   counterexample is replayed concretely (CWE-345); unsupported syntax fails closed.
// Dependencies: std, serde (already in the crate). No new crates: the CDCL solver is local
//   because the older DPLL (`solve_sat_cnf_checked`) is limited to 256 variables, too small for
//   bit-blasted 16/32-bit arithmetic.
// =============================================================================

use crate::error::{Result, RuntimeError};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// Largest source file `parse_program` accepts.
pub const MAX_SOURCE_BYTES: usize = 1 << 20;
/// Expression nesting limit (CWE-674 stack exhaustion).
pub const MAX_DEPTH: usize = 64;
/// CNF limits for one proof obligation.
pub const MAX_CNF_VARS: usize = 1 << 20;
pub const MAX_CNF_CLAUSES: usize = 1 << 22;
/// Default conflict budget; an exhausted budget is reported as `unknown`, never `proved`.
pub const DEFAULT_CONFLICT_BUDGET: u64 = 2_000_000;

// =============================================================================
// CDCL SAT solver (two watched literals, 1-UIP learning, VSIDS, Luby restarts, phase saving)
// =============================================================================

/// Answer of [`solve_cdcl`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SatAnswer {
    /// Satisfying assignment (index 0 = variable 1); checked against every clause.
    Sat(Vec<bool>),
    Unsat,
    /// Conflict budget exhausted.
    Unknown,
}

#[inline]
fn lit_of(d: i32) -> usize {
    // DIMACS literal -> internal: 2*(v-1) + (negative as usize)
    let v = d.unsigned_abs() as usize - 1;
    2 * v + usize::from(d < 0)
}

/// Heap key: activity compared with `total_cmp` (activities are finite, never NaN).
#[derive(Clone, Copy)]
struct Act(f64);
impl PartialEq for Act {
    fn eq(&self, o: &Self) -> bool {
        self.0.total_cmp(&o.0).is_eq()
    }
}
impl Eq for Act {}
impl PartialOrd for Act {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Act {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        self.0.total_cmp(&o.0)
    }
}

fn luby(x: u64) -> u64 {
    // Luby restart sequence 1,1,2,1,1,2,4,... (index from 0), as in MiniSat.
    let (mut size, mut seq) = (1u64, 0u32);
    while size < x + 1 {
        seq += 1;
        size = 2 * size + 1;
    }
    let mut x = x;
    while size - 1 != x {
        size = (size - 1) >> 1;
        seq -= 1;
        x %= size;
    }
    1u64 << seq
}

/// CDCL SAT solver over DIMACS-style clauses (`+v` / `-v`, variables 1..=num_vars).
///
/// # Errors
/// Bad literals or a problem over [`MAX_CNF_VARS`] / [`MAX_CNF_CLAUSES`].
///
/// # Security
/// Bounded memory and work (CWE-400); the model is checked against every input clause before it
/// is returned (CWE-345).
pub fn solve_cdcl(
    num_vars: usize,
    clauses: &[Vec<i32>],
    conflict_budget: u64,
) -> Result<SatAnswer> {
    if num_vars > MAX_CNF_VARS || clauses.len() > MAX_CNF_CLAUSES {
        return Err(bad("CNF too large"));
    }
    let n = num_vars;
    // value per var: 0 unassigned, 1 true, -1 false
    let mut val = vec![0i8; n];
    let mut level = vec![0u32; n];
    let mut reason: Vec<Option<usize>> = vec![None; n];
    let mut phase = vec![false; n];
    let mut activity = vec![0f64; n];
    let mut seen = vec![false; n];
    let mut db: Vec<Vec<usize>> = Vec::with_capacity(clauses.len());
    let mut watches: Vec<Vec<usize>> = vec![Vec::new(); 2 * n];
    let mut trail: Vec<usize> = Vec::new();
    let mut trail_lim: Vec<usize> = Vec::new();
    let mut units: Vec<usize> = Vec::new();

    let lit_val = |val: &[i8], l: usize| -> i8 {
        let v = val[l >> 1];
        if l & 1 == 1 {
            -v
        } else {
            v
        }
    };

    for c in clauses {
        let mut lits: Vec<usize> = Vec::with_capacity(c.len());
        for &d in c {
            let v = d.unsigned_abs() as usize;
            if d == 0 || v > n {
                return Err(bad(format!("literal {d} outside 1..={n}")));
            }
            lits.push(lit_of(d));
        }
        lits.sort_unstable();
        lits.dedup();
        if lits.windows(2).any(|w| w[0] ^ 1 == w[1]) {
            continue; // tautology
        }
        match lits.len() {
            0 => return Ok(SatAnswer::Unsat),
            1 => units.push(lits[0]),
            _ => {
                let ci = db.len();
                watches[lits[0]].push(ci);
                watches[lits[1]].push(ci);
                db.push(lits);
            }
        }
    }

    // Enqueue helper as a macro over local state.
    macro_rules! assign {
        ($l:expr, $r:expr) => {{
            let l: usize = $l;
            let v = l >> 1;
            val[v] = if l & 1 == 1 { -1 } else { 1 };
            level[v] = trail_lim.len() as u32;
            reason[v] = $r;
            phase[v] = l & 1 == 0;
            trail.push(l);
        }};
    }

    for &u in &units {
        match lit_val(&val, u) {
            1 => {}
            -1 => return Ok(SatAnswer::Unsat),
            _ => assign!(u, None),
        }
    }

    let mut heap: BinaryHeap<(Act, usize)> = (0..n).map(|v| (Act(0.0), v)).collect();
    let mut var_inc = 1.0f64;
    let mut qhead = 0usize;
    let mut conflicts = 0u64;
    let mut restart_idx = 0u64;
    let mut next_restart = 100 * luby(0);
    let mut since_restart = 0u64;

    loop {
        // ---- propagate ----
        let mut conflict: Option<usize> = None;
        while qhead < trail.len() && conflict.is_none() {
            let p = trail[qhead];
            qhead += 1;
            let false_lit = p ^ 1;
            let ws = std::mem::take(&mut watches[false_lit]);
            let mut keep: Vec<usize> = Vec::with_capacity(ws.len());
            let mut i = 0;
            while i < ws.len() {
                let ci = ws[i];
                i += 1;
                let c = &mut db[ci];
                if c[0] == false_lit {
                    c.swap(0, 1);
                }
                // c[1] == false_lit now
                if lit_val(&val, c[0]) == 1 {
                    keep.push(ci);
                    continue;
                }
                let mut moved = false;
                for k in 2..c.len() {
                    if lit_val(&val, c[k]) != -1 {
                        c.swap(1, k);
                        watches[c[1]].push(ci);
                        moved = true;
                        break;
                    }
                }
                if moved {
                    continue;
                }
                keep.push(ci);
                let first = c[0];
                match lit_val(&val, first) {
                    -1 => {
                        conflict = Some(ci);
                        keep.extend_from_slice(&ws[i..]);
                        break;
                    }
                    0 => assign!(first, Some(ci)),
                    _ => {}
                }
            }
            watches[false_lit] = keep;
        }

        if let Some(mut ci) = conflict {
            conflicts += 1;
            since_restart += 1;
            if conflicts > conflict_budget {
                return Ok(SatAnswer::Unknown);
            }
            if trail_lim.is_empty() {
                return Ok(SatAnswer::Unsat);
            }
            // ---- analyze (1-UIP) ----
            let cur = trail_lim.len() as u32;
            let mut learnt: Vec<usize> = vec![0];
            let mut counter = 0usize;
            let mut idx = trail.len();
            let mut p: Option<usize> = None;
            loop {
                let c = db[ci].clone();
                let start = usize::from(p.is_some());
                for &q in &c[start..] {
                    let v = q >> 1;
                    if !seen[v] && level[v] > 0 {
                        seen[v] = true;
                        activity[v] += var_inc;
                        if activity[v] > 1e100 {
                            for a in activity.iter_mut() {
                                *a *= 1e-100;
                            }
                            var_inc *= 1e-100;
                        }
                        heap.push((Act(activity[v]), v));
                        if level[v] >= cur {
                            counter += 1;
                        } else {
                            learnt.push(q);
                        }
                    }
                }
                // next literal on the trail that is seen
                loop {
                    idx -= 1;
                    if seen[trail[idx] >> 1] {
                        break;
                    }
                }
                let pl = trail[idx];
                p = Some(pl);
                seen[pl >> 1] = false;
                counter -= 1;
                if counter == 0 {
                    learnt[0] = pl ^ 1;
                    break;
                }
                ci = reason[pl >> 1].expect("implied literal has a reason");
                // the reason clause has pl at position 0
                let rc = &mut db[ci];
                if rc[0] != pl {
                    if let Some(pos) = rc.iter().position(|&x| x == pl) {
                        rc.swap(0, pos);
                    }
                }
            }
            for &q in &learnt[1..] {
                seen[q >> 1] = false;
            }
            var_inc /= 0.95;
            // backtrack level
            let mut bt = 0u32;
            let mut max_i = 1;
            for (k, &q) in learnt.iter().enumerate().skip(1) {
                if level[q >> 1] > bt {
                    bt = level[q >> 1];
                    max_i = k;
                }
            }
            // cancel to bt
            let target = bt as usize;
            if trail_lim.len() > target {
                let lim = trail_lim[target];
                for &l in &trail[lim..] {
                    let v = l >> 1;
                    val[v] = 0;
                    reason[v] = None;
                    heap.push((Act(activity[v]), v));
                }
                trail.truncate(lim);
                trail_lim.truncate(target);
                qhead = trail.len();
            }
            if learnt.len() == 1 {
                assign!(learnt[0], None);
            } else {
                learnt.swap(1, max_i);
                let ci2 = db.len();
                if db.len() >= MAX_CNF_CLAUSES * 2 {
                    return Ok(SatAnswer::Unknown);
                }
                watches[learnt[0]].push(ci2);
                watches[learnt[1]].push(ci2);
                let l0 = learnt[0];
                db.push(learnt);
                assign!(l0, Some(ci2));
            }
            continue;
        }

        // ---- restart ----
        if since_restart >= next_restart {
            since_restart = 0;
            restart_idx += 1;
            next_restart = 100 * luby(restart_idx);
            if !trail_lim.is_empty() {
                let lim = trail_lim[0];
                for &l in &trail[lim..] {
                    let v = l >> 1;
                    val[v] = 0;
                    reason[v] = None;
                    heap.push((Act(activity[v]), v));
                }
                trail.truncate(lim);
                trail_lim.clear();
                qhead = trail.len();
            }
        }

        // ---- decide ----
        let mut next = None;
        while let Some((_, v)) = heap.pop() {
            if val[v] == 0 {
                next = Some(v);
                break;
            }
        }
        let Some(v) = next else {
            // all assigned: model
            let model: Vec<bool> = val.iter().map(|&x| x == 1).collect();
            // SECURITY: never return an unchecked model (CWE-345).
            for c in clauses {
                if !c
                    .iter()
                    .any(|&d| model[d.unsigned_abs() as usize - 1] == (d > 0))
                {
                    return Err(bad("CDCL internal check failed"));
                }
            }
            return Ok(SatAnswer::Sat(model));
        };
        trail_lim.push(trail.len());
        let l = 2 * v + usize::from(!phase[v]);
        assign!(l, None);
    }
}

// =============================================================================
// Tseitin circuit builder
// =============================================================================

/// A literal in the circuit (DIMACS sign convention).
pub type Lit = i32;

/// Boolean circuit under construction; `t` is a literal fixed to true.
pub struct Circuit {
    pub nvars: usize,
    pub clauses: Vec<Vec<i32>>,
    t: Lit,
}

impl Default for Circuit {
    fn default() -> Self {
        Self::new()
    }
}

impl Circuit {
    pub fn new() -> Self {
        let mut c = Circuit {
            nvars: 0,
            clauses: Vec::new(),
            t: 0,
        };
        let t = c.fresh();
        c.clauses.push(vec![t]);
        c.t = t;
        c
    }
    pub fn fresh(&mut self) -> Lit {
        self.nvars += 1;
        self.nvars as Lit
    }
    pub fn tru(&self) -> Lit {
        self.t
    }
    pub fn fls(&self) -> Lit {
        -self.t
    }
    fn konst(&self, b: bool) -> Lit {
        if b {
            self.t
        } else {
            -self.t
        }
    }
    fn is_const(&self, a: Lit) -> Option<bool> {
        if a == self.t {
            Some(true)
        } else if a == -self.t {
            Some(false)
        } else {
            None
        }
    }
    pub fn and(&mut self, a: Lit, b: Lit) -> Lit {
        match (self.is_const(a), self.is_const(b)) {
            (Some(false), _) | (_, Some(false)) => return self.fls(),
            (Some(true), _) => return b,
            (_, Some(true)) => return a,
            _ => {}
        }
        if a == b {
            return a;
        }
        if a == -b {
            return self.fls();
        }
        let o = self.fresh();
        self.clauses.push(vec![-o, a]);
        self.clauses.push(vec![-o, b]);
        self.clauses.push(vec![o, -a, -b]);
        o
    }
    pub fn or(&mut self, a: Lit, b: Lit) -> Lit {
        -self.and(-a, -b)
    }
    pub fn xor(&mut self, a: Lit, b: Lit) -> Lit {
        match (self.is_const(a), self.is_const(b)) {
            (Some(x), _) => return if x { -b } else { b },
            (_, Some(y)) => return if y { -a } else { a },
            _ => {}
        }
        if a == b {
            return self.fls();
        }
        if a == -b {
            return self.tru();
        }
        let o = self.fresh();
        self.clauses.push(vec![-o, a, b]);
        self.clauses.push(vec![-o, -a, -b]);
        self.clauses.push(vec![o, -a, b]);
        self.clauses.push(vec![o, a, -b]);
        o
    }
    pub fn mux(&mut self, s: Lit, a: Lit, b: Lit) -> Lit {
        // s ? a : b
        match self.is_const(s) {
            Some(true) => return a,
            Some(false) => return b,
            None => {}
        }
        if a == b {
            return a;
        }
        let o = self.fresh();
        self.clauses.push(vec![-s, -a, o]);
        self.clauses.push(vec![-s, a, -o]);
        self.clauses.push(vec![s, -b, o]);
        self.clauses.push(vec![s, b, -o]);
        o
    }
    pub fn or_all(&mut self, xs: &[Lit]) -> Lit {
        let mut acc = self.fls();
        for &x in xs {
            acc = self.or(acc, x);
        }
        acc
    }
    /// Full adder: (sum, carry).
    fn fa(&mut self, a: Lit, b: Lit, c: Lit) -> (Lit, Lit) {
        let ab = self.xor(a, b);
        let s = self.xor(ab, c);
        let t1 = self.and(a, b);
        let t2 = self.and(ab, c);
        (s, self.or(t1, t2))
    }
    /// Ripple add: (sum bits, carry out).
    pub fn add(&mut self, a: &[Lit], b: &[Lit], cin: Lit) -> (Vec<Lit>, Lit) {
        let mut c = cin;
        let mut out = Vec::with_capacity(a.len());
        for i in 0..a.len() {
            let (s, c2) = self.fa(a[i], b[i], c);
            out.push(s);
            c = c2;
        }
        (out, c)
    }
    /// a - b: (difference, borrow) where borrow = a < b (unsigned).
    pub fn sub(&mut self, a: &[Lit], b: &[Lit]) -> (Vec<Lit>, Lit) {
        let nb: Vec<Lit> = b.iter().map(|&x| -x).collect();
        let t = self.tru();
        let (d, c) = self.add(a, &nb, t);
        (d, -c)
    }
    pub fn eq(&mut self, a: &[Lit], b: &[Lit]) -> Lit {
        let mut acc = self.tru();
        for i in 0..a.len() {
            let x = self.xor(a[i], b[i]);
            acc = self.and(acc, -x);
        }
        acc
    }
    pub fn ult(&mut self, a: &[Lit], b: &[Lit]) -> Lit {
        self.sub(a, b).1
    }
    /// Unsigned multiply: (low w bits, overflow).
    pub fn mul(&mut self, a: &[Lit], b: &[Lit]) -> (Vec<Lit>, Lit) {
        let w = a.len();
        let mut acc: Vec<Lit> = vec![self.fls(); 2 * w];
        for (i, &bi) in b.iter().enumerate() {
            if self.is_const(bi) == Some(false) {
                continue;
            }
            let mut row: Vec<Lit> = vec![self.fls(); 2 * w];
            for (j, &aj) in a.iter().enumerate() {
                row[i + j] = self.and(aj, bi);
            }
            let f = self.fls();
            acc = self.add(&acc, &row, f).0;
        }
        let hi = acc[w..].to_vec();
        let ov = self.or_all(&hi);
        acc.truncate(w);
        (acc, ov)
    }
    pub fn constant(&self, v: u64, w: usize) -> Vec<Lit> {
        (0..w)
            .map(|i| self.konst(i < 64 && (v >> i) & 1 == 1))
            .collect()
    }
}

// =============================================================================
// Source language: a typed, loop-free Rust subset
// =============================================================================

/// Value type: `Bool` or an unsigned integer of the given width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Ty {
    Bool,
    U(u8),
}

impl Ty {
    fn width(self) -> usize {
        match self {
            Ty::Bool => 1,
            Ty::U(w) => w as usize,
        }
    }
    fn parse(s: &str) -> Option<Ty> {
        match s {
            "bool" => Some(Ty::Bool),
            "u8" => Some(Ty::U(8)),
            "u16" => Some(Ty::U(16)),
            "u32" => Some(Ty::U(32)),
            "u64" => Some(Ty::U(64)),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Id(String),
    Num(u64, Option<Ty>),
    P(&'static str),
    Doc(String),
}

const PUNCTS: [&str; 34] = [
    "->", "==", "!=", "<=", ">=", "&&", "||", "<<", ">>", "::", "(", ")", "{", "}", "[", "]", ",",
    ";", ":", "+", "-", "*", "/", "%", "<", ">", "=", "!", "&", "|", "^", "#", ".", "?",
];

fn lex(src: &str) -> Result<Vec<Tok>> {
    let b = src.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if src[i..].starts_with("///") {
            let end = src[i..].find('\n').map_or(b.len(), |e| i + e);
            out.push(Tok::Doc(src[i + 3..end].trim().to_string()));
            i = end;
            continue;
        }
        if src[i..].starts_with("//") {
            i = src[i..].find('\n').map_or(b.len(), |e| i + e);
            continue;
        }
        if src[i..].starts_with("/*") {
            i = src[i + 2..].find("*/").map_or(b.len(), |e| i + 2 + e + 2);
            continue;
        }
        if c == b'"' {
            // string literal: skipped as an opaque token (only allowed in assert messages)
            i += 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            i += 1;
            out.push(Tok::Id("\"str\"".into()));
            continue;
        }
        if c.is_ascii_digit() {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let raw: String = src[s..i].chars().filter(|&ch| ch != '_').collect();
            let (digits, suffix) = match raw.find('u') {
                Some(p) if !raw.starts_with("0x") || p > 1 => {
                    (raw[..p].to_string(), Ty::parse(&raw[p..]))
                }
                _ => (raw.clone(), None),
            };
            let v = if let Some(h) = digits.strip_prefix("0x") {
                u64::from_str_radix(h, 16)
            } else if let Some(bn) = digits.strip_prefix("0b") {
                u64::from_str_radix(bn, 2)
            } else {
                digits.parse::<u64>()
            }
            .map_err(|_| bad(format!("bad number {raw}")))?;
            out.push(Tok::Num(v, suffix));
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let s = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            out.push(Tok::Id(src[s..i].to_string()));
            continue;
        }
        if c == b'\'' {
            // lifetimes / chars: unsupported, keep as opaque id
            i += 1;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'\'') {
                i += 1;
            }
            out.push(Tok::Id("'opaque".into()));
            continue;
        }
        let mut matched = false;
        for p in PUNCTS {
            if src[i..].starts_with(p) {
                out.push(Tok::P(p));
                i += p.len();
                matched = true;
                break;
            }
        }
        if !matched {
            // any other byte (non-ASCII etc.) becomes an opaque token; parsing then fails closed
            let ch = src[i..].chars().next().unwrap_or('?');
            out.push(Tok::Id(format!("'{ch}")));
            i += ch.len_utf8();
        }
        if out.len() > 500_000 {
            return Err(bad("source has too many tokens"));
        }
    }
    Ok(out)
}

/// Expression AST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ex {
    Num(u64, Option<Ty>),
    Bool(bool),
    Var(String),
    Not(Box<Ex>),
    Bin(&'static str, Box<Ex>, Box<Ex>),
    If(Box<Ex>, Box<Ex>, Box<Ex>),
    Let(String, Option<Ty>, Box<Ex>, Box<Ex>),
    /// `assert!(c); rest`: panics when `c` is false.
    Assert(Box<Ex>, Box<Ex>),
    Cast(Box<Ex>, Ty),
    Method(Box<Ex>, String, Vec<Ex>),
    Call(String, Vec<Ex>),
}

/// One parsed function with its contract.
#[derive(Debug, Clone)]
pub struct FnDef {
    pub name: String,
    pub params: Vec<(String, Ty)>,
    pub ret: Ty,
    pub requires: Vec<Ex>,
    pub ensures: Vec<Ex>,
    /// `Err(reason)` when the body uses syntax outside the supported subset.
    pub body: std::result::Result<Ex, String>,
    pub requires_text: Vec<String>,
    pub ensures_text: Vec<String>,
    /// Every identifier in the function's tokens. Used for the call graph when the body is
    /// unsupported, so such a function still counts as a caller (fail closed).
    pub raw_idents: BTreeSet<String>,
}

/// One unit assertion from a `#[test]` function.
#[derive(Debug, Clone)]
pub struct UnitAssert {
    pub test: String,
    pub text: String,
    pub expr: std::result::Result<Ex, String>,
}

/// Parsed program: functions by name plus unit assertions.
#[derive(Debug, Clone, Default)]
pub struct Program {
    pub fns: BTreeMap<String, FnDef>,
    pub tests: Vec<UnitAssert>,
}

struct Parser<'a> {
    t: &'a [Tok],
    i: usize,
    depth: usize,
}

type PR<T> = std::result::Result<T, String>;

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&Tok> {
        self.t.get(self.i)
    }
    fn is_p(&self, p: &str) -> bool {
        matches!(self.peek(), Some(Tok::P(q)) if *q == p)
    }
    fn eat_p(&mut self, p: &str) -> bool {
        if self.is_p(p) {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn want_p(&mut self, p: &str) -> PR<()> {
        if self.eat_p(p) {
            Ok(())
        } else {
            Err(format!("expected `{p}` at token {}", self.i))
        }
    }
    fn ident(&mut self) -> PR<String> {
        match self.peek() {
            Some(Tok::Id(s)) if !s.starts_with('\'') && !s.starts_with('"') => {
                let s = s.clone();
                self.i += 1;
                Ok(s)
            }
            other => Err(format!("expected identifier, found {other:?}")),
        }
    }
    fn ty(&mut self) -> PR<Ty> {
        let s = self.ident()?;
        Ty::parse(&s).ok_or_else(|| format!("unsupported type `{s}` (u8/u16/u32/u64/bool only)"))
    }

    fn expr(&mut self) -> PR<Ex> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err("expression nested too deeply".into());
        }
        let r = self.binary(0);
        self.depth -= 1;
        r
    }

    fn binary(&mut self, min_prec: u8) -> PR<Ex> {
        let mut lhs = self.unary()?;
        loop {
            let (op, prec) = match self.peek() {
                Some(Tok::P(p)) => match *p {
                    "||" => ("||", 1),
                    "&&" => ("&&", 2),
                    "==" | "!=" | "<" | ">" | "<=" | ">=" => (*p, 3),
                    "|" => ("|", 4),
                    "^" => ("^", 5),
                    "&" => ("&", 6),
                    "<<" | ">>" => (*p, 7),
                    "+" | "-" => (*p, 8),
                    "*" | "/" | "%" => (*p, 9),
                    _ => break,
                },
                Some(Tok::Id(s)) if s == "as" => {
                    // `as` binds tighter than binary operators
                    self.i += 1;
                    let t = self.ty()?;
                    lhs = Ex::Cast(Box::new(lhs), t);
                    continue;
                }
                _ => break,
            };
            if prec < min_prec {
                break;
            }
            self.i += 1;
            if op == "/" || op == "%" {
                return Err(format!("operator `{op}` is not supported by the encoder"));
            }
            let rhs = self.binary(prec + 1)?;
            lhs = Ex::Bin(op, Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn unary(&mut self) -> PR<Ex> {
        if self.eat_p("!") {
            let e = self.unary()?;
            return Ok(Ex::Not(Box::new(e)));
        }
        if self.is_p("-") {
            return Err("unary minus on unsigned values is not supported".into());
        }
        let mut e = self.atom()?;
        loop {
            if self.eat_p(".") {
                let m = self.ident()?;
                self.want_p("(")?;
                let args = self.args()?;
                e = Ex::Method(Box::new(e), m, args);
            } else if matches!(self.peek(), Some(Tok::Id(s)) if s == "as") {
                self.i += 1;
                let t = self.ty()?;
                e = Ex::Cast(Box::new(e), t);
            } else {
                break;
            }
        }
        Ok(e)
    }

    fn args(&mut self) -> PR<Vec<Ex>> {
        let mut v = Vec::new();
        if self.eat_p(")") {
            return Ok(v);
        }
        loop {
            v.push(self.expr()?);
            if self.eat_p(")") {
                return Ok(v);
            }
            self.want_p(",")?;
        }
    }

    fn atom(&mut self) -> PR<Ex> {
        match self.peek().cloned() {
            Some(Tok::Num(v, t)) => {
                self.i += 1;
                Ok(Ex::Num(v, t))
            }
            Some(Tok::P("(")) => {
                self.i += 1;
                let e = self.expr()?;
                self.want_p(")")?;
                Ok(e)
            }
            Some(Tok::P("{")) => {
                self.i += 1;
                self.block_rest()
            }
            Some(Tok::Id(s)) if s == "true" || s == "false" => {
                self.i += 1;
                Ok(Ex::Bool(s == "true"))
            }
            Some(Tok::Id(s)) if s == "if" => {
                self.i += 1;
                let c = self.expr_no_struct()?;
                self.want_p("{")?;
                let a = self.block_rest()?;
                if !matches!(self.peek(), Some(Tok::Id(s)) if s == "else") {
                    return Err("`if` without `else` is not supported".into());
                }
                self.i += 1;
                let b = if matches!(self.peek(), Some(Tok::Id(s)) if s == "if") {
                    self.atom()?
                } else {
                    self.want_p("{")?;
                    self.block_rest()?
                };
                Ok(Ex::If(Box::new(c), Box::new(a), Box::new(b)))
            }
            Some(Tok::Id(s))
                if matches!(
                    s.as_str(),
                    "return" | "loop" | "while" | "for" | "match" | "unsafe" | "mut"
                ) =>
            {
                Err(format!("`{s}` is not supported by the encoder"))
            }
            Some(Tok::Id(_)) => {
                let name = self.ident()?;
                if self.is_p("::") {
                    return Err("paths are not supported by the encoder".into());
                }
                if self.eat_p("(") {
                    let args = self.args()?;
                    return Ok(Ex::Call(name, args));
                }
                Ok(Ex::Var(name))
            }
            other => Err(format!("unexpected token {other:?}")),
        }
    }

    fn expr_no_struct(&mut self) -> PR<Ex> {
        self.expr()
    }

    /// Parses `stmt* expr }` after an opening brace.
    fn block_rest(&mut self) -> PR<Ex> {
        enum St {
            Let(String, Option<Ty>, Ex),
            Assert(Ex),
        }
        let mut stmts = Vec::new();
        let tail;
        loop {
            if matches!(self.peek(), Some(Tok::Id(s)) if s == "let") {
                self.i += 1;
                let name = self.ident()?;
                let t = if self.eat_p(":") {
                    Some(self.ty()?)
                } else {
                    None
                };
                self.want_p("=")?;
                let e = self.expr()?;
                self.want_p(";")?;
                stmts.push(St::Let(name, t, e));
                continue;
            }
            if matches!(self.peek(), Some(Tok::Id(s)) if s == "assert" || s == "debug_assert") {
                self.i += 1;
                self.want_p("!")?;
                self.want_p("(")?;
                let c = self.expr()?;
                if self.eat_p(",") {
                    // message: skip tokens to the closing paren
                    let mut d = 0;
                    while let Some(t) = self.peek() {
                        if *t == Tok::P("(") {
                            d += 1;
                        } else if *t == Tok::P(")") {
                            if d == 0 {
                                break;
                            }
                            d -= 1;
                        }
                        self.i += 1;
                    }
                }
                self.want_p(")")?;
                self.want_p(";")?;
                stmts.push(St::Assert(c));
                continue;
            }
            let e = self.expr()?;
            self.want_p("}")?;
            tail = e;
            break;
        }
        let mut e = tail;
        for s in stmts.into_iter().rev() {
            e = match s {
                St::Let(n, t, v) => Ex::Let(n, t, Box::new(v), Box::new(e)),
                St::Assert(c) => Ex::Assert(Box::new(c), Box::new(e)),
            };
        }
        Ok(e)
    }
}

fn parse_expr_text(text: &str) -> std::result::Result<Ex, String> {
    let toks = lex(text).map_err(|e| e.to_string())?;
    let mut p = Parser {
        t: &toks,
        i: 0,
        depth: 0,
    };
    let e = p.expr()?;
    if p.i != toks.len() {
        return Err(format!("trailing tokens in `{text}`"));
    }
    Ok(e)
}

/// Parses every top-level `fn` in `src` (other items are skipped by brace matching).
///
/// # Errors
/// Source over [`MAX_SOURCE_BYTES`]; a malformed function SIGNATURE (an unsupported body is not an
/// error: it is recorded and later reported `unsupported`).
pub fn parse_program(src: &str) -> Result<Program> {
    if src.len() > MAX_SOURCE_BYTES {
        return Err(bad("source too large"));
    }
    let toks = lex(src)?;
    let mut prog = Program::default();
    let mut i = 0;
    let mut docs: Vec<String> = Vec::new();
    let mut is_test = false;
    while i < toks.len() {
        match &toks[i] {
            Tok::Doc(d) => {
                docs.push(d.clone());
                i += 1;
            }
            Tok::P("#") => {
                // attribute: #[ ... ]
                let mut j = i + 1;
                let mut depth = 0;
                let mut text = String::new();
                while j < toks.len() {
                    match &toks[j] {
                        Tok::P("[") => depth += 1,
                        Tok::P("]") => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        Tok::Id(s) => text.push_str(s),
                        _ => {}
                    }
                    j += 1;
                }
                if text == "test" {
                    is_test = true;
                }
                i = j + 1;
            }
            Tok::Id(s) if s == "pub" => i += 1,
            Tok::Id(s) if s == "fn" => {
                let start = i;
                // find body extent by brace matching
                let mut j = i;
                while j < toks.len() && toks[j] != Tok::P("{") {
                    j += 1;
                }
                let mut depth = 0;
                let mut k = j;
                while k < toks.len() {
                    match toks[k] {
                        Tok::P("{") => depth += 1,
                        Tok::P("}") => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    k += 1;
                }
                let slice = &toks[start..(k + 1).min(toks.len())];
                if is_test {
                    parse_test(slice, &mut prog.tests);
                } else {
                    let f = parse_fn(slice, &docs)?;
                    prog.fns.insert(f.name.clone(), f);
                }
                docs.clear();
                is_test = false;
                i = k + 1;
            }
            Tok::P("{") => {
                // skip any other braced item (impl/mod/struct bodies are not analysed)
                let mut depth = 0;
                while i < toks.len() {
                    match toks[i] {
                        Tok::P("{") => depth += 1,
                        Tok::P("}") => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
                i += 1;
                docs.clear();
                is_test = false;
            }
            _ => {
                i += 1;
            }
        }
    }
    Ok(prog)
}

fn parse_fn(toks: &[Tok], docs: &[String]) -> Result<FnDef> {
    let raw_idents: BTreeSet<String> = toks
        .iter()
        .filter_map(|t| {
            if let Tok::Id(s) = t {
                Some(s.clone())
            } else {
                None
            }
        })
        .collect();
    let mut p = Parser {
        t: toks,
        i: 1,
        depth: 0,
    };
    let sig = (|| -> PR<(String, Vec<(String, Ty)>, Ty)> {
        let name = p.ident()?;
        p.want_p("(")?;
        let mut params = Vec::new();
        if !p.eat_p(")") {
            loop {
                let n = p.ident()?;
                p.want_p(":")?;
                let t = p.ty()?;
                params.push((n, t));
                if p.eat_p(")") {
                    break;
                }
                p.want_p(",")?;
            }
        }
        p.want_p("->")?;
        let ret = p.ty()?;
        p.want_p("{")?;
        Ok((name, params, ret))
    })();
    let (name, params, ret) = match sig {
        Ok(s) => s,
        Err(e) => {
            // unsupported signature: keep the name so callers get `unsupported`
            let name = match toks.get(1) {
                Some(Tok::Id(n)) => n.clone(),
                _ => return Err(bad(format!("malformed fn: {e}"))),
            };
            return Ok(FnDef {
                name,
                params: vec![],
                ret: Ty::Bool,
                requires: vec![],
                ensures: vec![],
                body: Err(format!("signature: {e}")),
                requires_text: vec![],
                ensures_text: vec![],
                raw_idents,
            });
        }
    };
    let body = p.block_rest().and_then(|e| {
        if p.i == toks.len() {
            Ok(e)
        } else {
            Err("trailing tokens after body".into())
        }
    });
    let mut requires = Vec::new();
    let mut ensures = Vec::new();
    let mut requires_text = Vec::new();
    let mut ensures_text = Vec::new();
    let mut contract_err = None;
    for d in docs {
        for (key, list, texts) in [
            ("requires:", &mut requires, &mut requires_text),
            ("ensures:", &mut ensures, &mut ensures_text),
        ] {
            if let Some(rest) = d.strip_prefix(key) {
                let t = rest
                    .trim()
                    .trim_end_matches('`')
                    .trim_start_matches('`')
                    .to_string();
                match parse_expr_text(&t) {
                    Ok(e) => {
                        list.push(e);
                        texts.push(t);
                    }
                    Err(e) => contract_err = Some(format!("contract `{t}`: {e}")),
                }
            }
        }
    }
    let body = match contract_err {
        Some(e) => Err(e),
        None => body,
    };
    Ok(FnDef {
        name,
        params,
        ret,
        requires,
        ensures,
        body,
        requires_text,
        ensures_text,
        raw_idents,
    })
}

fn parse_test(toks: &[Tok], out: &mut Vec<UnitAssert>) {
    let name = match toks.get(1) {
        Some(Tok::Id(n)) => n.clone(),
        _ => return,
    };
    // scan for assert!(..) / assert_eq!(a, b)
    let mut i = 0;
    while i < toks.len() {
        if let Tok::Id(s) = &toks[i] {
            if (s == "assert" || s == "assert_eq" || s == "assert_ne")
                && toks.get(i + 1) == Some(&Tok::P("!"))
                && toks.get(i + 2) == Some(&Tok::P("("))
            {
                let mut j = i + 3;
                let mut depth = 0;
                let mut parts: Vec<Vec<Tok>> = vec![vec![]];
                while j < toks.len() {
                    match &toks[j] {
                        Tok::P("(") | Tok::P("{") | Tok::P("[") => depth += 1,
                        Tok::P(")") | Tok::P("}") | Tok::P("]") => {
                            if depth == 0 {
                                break;
                            }
                            depth -= 1;
                        }
                        Tok::P(",") if depth == 0 => {
                            parts.push(vec![]);
                            j += 1;
                            continue;
                        }
                        _ => {}
                    }
                    if let Some(last) = parts.last_mut() {
                        last.push(toks[j].clone());
                    }
                    j += 1;
                }
                let parse = |ts: &[Tok]| -> std::result::Result<Ex, String> {
                    let mut p = Parser {
                        t: ts,
                        i: 0,
                        depth: 0,
                    };
                    let e = p.expr()?;
                    if p.i != ts.len() {
                        return Err("trailing tokens".into());
                    }
                    Ok(e)
                };
                let expr = if s == "assert" {
                    parse(&parts[0])
                } else if parts.len() >= 2 {
                    let op = if s == "assert_eq" { "==" } else { "!=" };
                    parse(&parts[0]).and_then(|a| {
                        parse(&parts[1]).map(|b| Ex::Bin(op, Box::new(a), Box::new(b)))
                    })
                } else {
                    Err("assert_eq! needs two arguments".into())
                };
                out.push(UnitAssert {
                    test: name.clone(),
                    text: format!("{s}!(...) #{}", out.len()),
                    expr,
                });
                i = j;
            }
        }
        i += 1;
    }
}

// =============================================================================
// Typing
// =============================================================================

type Env = BTreeMap<String, Ty>;

/// Type of `e` if it is determined without context (unsuffixed literals return None).
fn infer(e: &Ex, env: &Env, prog: &Program) -> PR<Option<Ty>> {
    Ok(match e {
        Ex::Num(_, t) => *t,
        Ex::Bool(_) | Ex::Not(_) => Some(Ty::Bool),
        Ex::Var(v) => Some(
            *env.get(v)
                .ok_or_else(|| format!("unknown variable `{v}`"))?,
        ),
        Ex::Bin(op, a, b) => match *op {
            "==" | "!=" | "<" | ">" | "<=" | ">=" | "&&" | "||" => Some(Ty::Bool),
            "<<" | ">>" => infer(a, env, prog)?,
            _ => match infer(a, env, prog)? {
                Some(t) => Some(t),
                None => infer(b, env, prog)?,
            },
        },
        Ex::If(_, a, b) => match infer(a, env, prog)? {
            Some(t) => Some(t),
            None => infer(b, env, prog)?,
        },
        Ex::Let(n, t, v, body) => {
            let vt = match t {
                Some(t) => *t,
                None => {
                    infer(v, env, prog)?.ok_or("untyped literal in `let` (add a suffix or type)")?
                }
            };
            let mut e2 = env.clone();
            e2.insert(n.clone(), vt);
            infer(body, &e2, prog)?
        }
        Ex::Assert(_, rest) => infer(rest, env, prog)?,
        Ex::Cast(_, t) => Some(*t),
        Ex::Method(r, m, _) => match m.as_str() {
            "is_power_of_two" => Some(Ty::Bool),
            _ => infer(r, env, prog)?,
        },
        Ex::Call(f, _) => Some(
            prog.fns
                .get(f)
                .ok_or_else(|| format!("unknown function `{f}`"))?
                .ret,
        ),
    })
}

// =============================================================================
// Concrete interpreter (Rust debug semantics) — the replay oracle
// =============================================================================

/// Why a concrete run stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Panic {
    Overflow(String),
    AssertFailed,
    /// Callee's `requires` was false at a call site.
    PreconditionViolated(String),
    Unsupported(String),
}

fn mask(w: usize) -> u64 {
    if w >= 64 {
        u64::MAX
    } else {
        (1u64 << w) - 1
    }
}

/// Evaluates `e` concretely. `fuel` bounds recursion.
fn eval(
    e: &Ex,
    env: &BTreeMap<String, (u64, Ty)>,
    want: Option<Ty>,
    prog: &Program,
    fuel: &mut u32,
) -> std::result::Result<(u64, Ty), Panic> {
    let tenv: Env = env.iter().map(|(k, (_, t))| (k.clone(), *t)).collect();
    let uns = |m: String| Panic::Unsupported(m);
    match e {
        Ex::Num(v, t) => {
            let t = t.or(want).ok_or_else(|| uns("untyped literal".into()))?;
            if *v > mask(t.width()) {
                return Err(uns(format!("literal {v} out of range")));
            }
            Ok((*v, t))
        }
        Ex::Bool(b) => Ok((u64::from(*b), Ty::Bool)),
        Ex::Var(v) => env
            .get(v)
            .copied()
            .ok_or_else(|| uns(format!("unknown `{v}`"))),
        Ex::Not(a) => {
            let (x, t) = eval(a, env, None, prog, fuel)?;
            Ok(((!x) & mask(t.width()), t))
        }
        Ex::Bin(op, a, b) => {
            if *op == "&&" || *op == "||" {
                let (x, _) = eval(a, env, Some(Ty::Bool), prog, fuel)?;
                if (*op == "&&" && x == 0) || (*op == "||" && x == 1) {
                    return Ok((x, Ty::Bool));
                }
                return eval(b, env, Some(Ty::Bool), prog, fuel);
            }
            let is_shift = *op == "<<" || *op == ">>";
            let ot = if is_shift {
                infer(a, &tenv, prog).map_err(uns)?.or(want)
            } else {
                let i = infer(a, &tenv, prog)
                    .map_err(uns)?
                    .or(infer(b, &tenv, prog).map_err(uns)?);
                if matches!(*op, "==" | "!=" | "<" | ">" | "<=" | ">=") {
                    i
                } else {
                    i.or(want)
                }
            };
            let ot = ot.ok_or_else(|| uns("cannot infer operand type".into()))?;
            let (x, _) = eval(a, env, Some(ot), prog, fuel)?;
            let (y, _) = if is_shift {
                let bt = infer(b, &tenv, prog).map_err(uns)?.unwrap_or(Ty::U(32));
                eval(b, env, Some(bt), prog, fuel)?
            } else {
                eval(b, env, Some(ot), prog, fuel)?
            };
            let w = ot.width();
            let m = mask(w);
            let r = match *op {
                "+" => {
                    let (s, o) = x.overflowing_add(y);
                    if o || s > m {
                        return Err(Panic::Overflow("add".into()));
                    }
                    s
                }
                "-" => x.checked_sub(y).ok_or(Panic::Overflow("sub".into()))?,
                "*" => {
                    let p = (x as u128) * (y as u128);
                    if p > m as u128 {
                        return Err(Panic::Overflow("mul".into()));
                    }
                    p as u64
                }
                "<<" | ">>" => {
                    if y >= w as u64 {
                        return Err(Panic::Overflow("shift".into()));
                    }
                    if *op == "<<" {
                        (x << y) & m
                    } else {
                        x >> y
                    }
                }
                "&" => x & y,
                "|" => x | y,
                "^" => x ^ y,
                "==" => return Ok((u64::from(x == y), Ty::Bool)),
                "!=" => return Ok((u64::from(x != y), Ty::Bool)),
                "<" => return Ok((u64::from(x < y), Ty::Bool)),
                ">" => return Ok((u64::from(x > y), Ty::Bool)),
                "<=" => return Ok((u64::from(x <= y), Ty::Bool)),
                ">=" => return Ok((u64::from(x >= y), Ty::Bool)),
                _ => return Err(uns(format!("operator {op}"))),
            };
            Ok((r, ot))
        }
        Ex::If(c, a, b) => {
            let (cv, _) = eval(c, env, Some(Ty::Bool), prog, fuel)?;
            let t = infer(e, &tenv, prog).map_err(uns)?.or(want);
            if cv == 1 {
                eval(a, env, t, prog, fuel)
            } else {
                eval(b, env, t, prog, fuel)
            }
        }
        Ex::Let(n, t, v, body) => {
            let vt = t.or(infer(v, &tenv, prog).map_err(uns)?);
            let val = eval(v, env, vt, prog, fuel)?;
            let mut e2 = env.clone();
            e2.insert(n.clone(), val);
            eval(body, &e2, want, prog, fuel)
        }
        Ex::Assert(c, rest) => {
            let (cv, _) = eval(c, env, Some(Ty::Bool), prog, fuel)?;
            if cv == 0 {
                return Err(Panic::AssertFailed);
            }
            eval(rest, env, want, prog, fuel)
        }
        Ex::Cast(a, t) => {
            let at = infer(a, &tenv, prog).map_err(uns)?.unwrap_or(*t);
            let (x, _) = eval(a, env, Some(at), prog, fuel)?;
            Ok((x & mask(t.width()), *t))
        }
        Ex::Method(r, m, args) => {
            let rt = infer(r, &tenv, prog)
                .map_err(uns)?
                .or(want)
                .ok_or_else(|| uns("untyped receiver".into()))?;
            let (x, _) = eval(r, env, Some(rt), prog, fuel)?;
            let w = rt.width();
            let mm = mask(w);
            if m == "is_power_of_two" {
                return Ok((u64::from(x.is_power_of_two()), Ty::Bool));
            }
            if args.len() != 1 {
                return Err(uns(format!("method {m}")));
            }
            let (y, _) = eval(&args[0], env, Some(rt), prog, fuel)?;
            let r = match m.as_str() {
                "wrapping_add" => x.wrapping_add(y) & mm,
                "wrapping_sub" => x.wrapping_sub(y) & mm,
                "wrapping_mul" => ((x as u128 * y as u128) as u64) & mm,
                "saturating_add" => (x as u128 + y as u128).min(mm as u128) as u64,
                "saturating_sub" => x.saturating_sub(y),
                "min" => x.min(y),
                "max" => x.max(y),
                _ => return Err(uns(format!("method {m}"))),
            };
            Ok((r, rt))
        }
        Ex::Call(f, args) => {
            let def = prog
                .fns
                .get(f)
                .ok_or_else(|| uns(format!("unknown fn {f}")))?;
            let body = def.body.as_ref().map_err(|e| uns(e.clone()))?;
            if args.len() != def.params.len() {
                return Err(uns("arity".into()));
            }
            if *fuel == 0 {
                return Err(uns("recursion fuel exhausted".into()));
            }
            *fuel -= 1;
            let mut callee = BTreeMap::new();
            for (a, (pn, pt)) in args.iter().zip(&def.params) {
                callee.insert(pn.clone(), eval(a, env, Some(*pt), prog, fuel)?);
            }
            for r in &def.requires {
                let (ok, _) = eval(r, &callee, Some(Ty::Bool), prog, fuel)?;
                if ok == 0 {
                    return Err(Panic::PreconditionViolated(f.clone()));
                }
            }
            eval(body, &callee, Some(def.ret), prog, fuel)
        }
    }
}

/// Runs `name(args)` concretely; `Ok(value)` or the panic.
pub fn run_concrete(prog: &Program, name: &str, args: &[u64]) -> std::result::Result<u64, Panic> {
    let def = prog
        .fns
        .get(name)
        .ok_or_else(|| Panic::Unsupported(format!("unknown fn {name}")))?;
    let body = def
        .body
        .as_ref()
        .map_err(|e| Panic::Unsupported(e.clone()))?;
    let mut env = BTreeMap::new();
    for ((n, t), v) in def.params.iter().zip(args) {
        env.insert(n.clone(), (*v & mask(t.width()), *t));
    }
    let mut fuel = 10_000;
    eval(body, &env, Some(def.ret), prog, &mut fuel).map(|(v, _)| v)
}

/// Evaluates a contract or unit assertion expression with the given bindings.
pub fn eval_bool(
    prog: &Program,
    e: &Ex,
    env: &BTreeMap<String, (u64, Ty)>,
) -> std::result::Result<bool, Panic> {
    let mut fuel = 10_000;
    eval(e, env, Some(Ty::Bool), prog, &mut fuel).map(|(v, _)| v == 1)
}

// =============================================================================
// Symbolic encoder (bit-blasting with path guards)
// =============================================================================

struct Sym<'a> {
    c: Circuit,
    prog: &'a Program,
    /// (guarded failure literal, label)
    fails: Vec<(Lit, String)>,
}

type BV = (Vec<Lit>, Ty);

impl<'a> Sym<'a> {
    fn fail(&mut self, guard: Lit, cond: Lit, label: String) {
        let f = self.c.and(guard, cond);
        if f != self.c.fls() {
            self.fails.push((f, label));
        }
        if self.c.clauses.len() > MAX_CNF_CLAUSES {
            // checked by the caller after encoding
        }
    }

    fn enc(
        &mut self,
        e: &Ex,
        env: &BTreeMap<String, BV>,
        want: Option<Ty>,
        guard: Lit,
        depth: usize,
    ) -> PR<BV> {
        if depth > MAX_DEPTH * 4 {
            return Err("encoding nested too deeply".into());
        }
        if self.c.nvars > MAX_CNF_VARS || self.c.clauses.len() > MAX_CNF_CLAUSES {
            return Err("CNF size limit reached".into());
        }
        let tenv: Env = env.iter().map(|(k, (_, t))| (k.clone(), *t)).collect();
        match e {
            Ex::Num(v, t) => {
                let t = t.or(want).ok_or("untyped literal")?;
                if *v > mask(t.width()) {
                    return Err(format!("literal {v} out of range"));
                }
                Ok((self.c.constant(*v, t.width()), t))
            }
            Ex::Bool(b) => Ok((vec![if *b { self.c.tru() } else { self.c.fls() }], Ty::Bool)),
            Ex::Var(v) => env
                .get(v)
                .cloned()
                .ok_or_else(|| format!("unknown variable `{v}`")),
            Ex::Not(a) => {
                let (x, t) = self.enc(a, env, None, guard, depth + 1)?;
                Ok((x.iter().map(|&l| -l).collect(), t))
            }
            Ex::Bin(op, a, b) => {
                if *op == "&&" || *op == "||" {
                    let (x, _) = self.enc(a, env, Some(Ty::Bool), guard, depth + 1)?;
                    // short circuit: b evaluated only when needed
                    let g2 = if *op == "&&" {
                        self.c.and(guard, x[0])
                    } else {
                        self.c.and(guard, -x[0])
                    };
                    let (y, _) = self.enc(b, env, Some(Ty::Bool), g2, depth + 1)?;
                    let r = if *op == "&&" {
                        self.c.and(x[0], y[0])
                    } else {
                        self.c.or(x[0], y[0])
                    };
                    return Ok((vec![r], Ty::Bool));
                }
                let is_shift = *op == "<<" || *op == ">>";
                let ot = if is_shift {
                    infer(a, &tenv, self.prog)?.or(want)
                } else {
                    let i = infer(a, &tenv, self.prog)?.or(infer(b, &tenv, self.prog)?);
                    if matches!(*op, "==" | "!=" | "<" | ">" | "<=" | ">=") {
                        i
                    } else {
                        i.or(want)
                    }
                };
                let ot = ot.ok_or("cannot infer operand type")?;
                let (x, _) = self.enc(a, env, Some(ot), guard, depth + 1)?;
                let w = ot.width();
                if is_shift {
                    // shift amounts must be constants (variable shifts are not encoded)
                    let Ex::Num(k, _) = **b else {
                        return Err("variable shift amounts are not supported".into());
                    };
                    if k >= w as u64 {
                        let t = self.c.tru();
                        self.fail(guard, t, format!("shift by {k} overflows {w}-bit value"));
                        return Ok((self.c.constant(0, w), ot));
                    }
                    let k = k as usize;
                    let f = self.c.fls();
                    let r: Vec<Lit> = if *op == "<<" {
                        (0..w).map(|i| if i >= k { x[i - k] } else { f }).collect()
                    } else {
                        (0..w)
                            .map(|i| if i + k < w { x[i + k] } else { f })
                            .collect()
                    };
                    return Ok((r, ot));
                }
                let (y, _) = self.enc(b, env, Some(ot), guard, depth + 1)?;
                let r = match *op {
                    "+" => {
                        let f = self.c.fls();
                        let (s, cout) = self.c.add(&x, &y, f);
                        self.fail(guard, cout, "arithmetic overflow in `+`".into());
                        s
                    }
                    "-" => {
                        let (d, bo) = self.c.sub(&x, &y);
                        self.fail(guard, bo, "arithmetic overflow in `-`".into());
                        d
                    }
                    "*" => {
                        let (p, ov) = self.c.mul(&x, &y);
                        self.fail(guard, ov, "arithmetic overflow in `*`".into());
                        p
                    }
                    "&" => (0..w).map(|i| self.c.and(x[i], y[i])).collect(),
                    "|" => (0..w).map(|i| self.c.or(x[i], y[i])).collect(),
                    "^" => (0..w).map(|i| self.c.xor(x[i], y[i])).collect(),
                    "==" => return Ok((vec![self.c.eq(&x, &y)], Ty::Bool)),
                    "!=" => return Ok((vec![-self.c.eq(&x, &y)], Ty::Bool)),
                    "<" => return Ok((vec![self.c.ult(&x, &y)], Ty::Bool)),
                    ">" => return Ok((vec![self.c.ult(&y, &x)], Ty::Bool)),
                    "<=" => return Ok((vec![-self.c.ult(&y, &x)], Ty::Bool)),
                    ">=" => return Ok((vec![-self.c.ult(&x, &y)], Ty::Bool)),
                    _ => return Err(format!("operator {op}")),
                };
                Ok((r, ot))
            }
            Ex::If(cnd, a, b) => {
                let (cv, _) = self.enc(cnd, env, Some(Ty::Bool), guard, depth + 1)?;
                let t = infer(e, &tenv, self.prog)?.or(want);
                let ga = self.c.and(guard, cv[0]);
                let gb = self.c.and(guard, -cv[0]);
                let (xa, ta) = self.enc(a, env, t, ga, depth + 1)?;
                let (xb, _) = self.enc(b, env, Some(ta), gb, depth + 1)?;
                if xa.len() != xb.len() {
                    return Err("if branches have different types".into());
                }
                let r = (0..xa.len())
                    .map(|i| self.c.mux(cv[0], xa[i], xb[i]))
                    .collect();
                Ok((r, ta))
            }
            Ex::Let(n, t, v, body) => {
                let vt = t.or(infer(v, &tenv, self.prog)?);
                let val = self.enc(v, env, vt, guard, depth + 1)?;
                let mut e2 = env.clone();
                e2.insert(n.clone(), val);
                self.enc(body, &e2, want, guard, depth + 1)
            }
            Ex::Assert(cnd, rest) => {
                let (cv, _) = self.enc(cnd, env, Some(Ty::Bool), guard, depth + 1)?;
                self.fail(guard, -cv[0], "assert! may fail".into());
                let g2 = self.c.and(guard, cv[0]);
                self.enc(rest, env, want, g2, depth + 1)
            }
            Ex::Cast(a, t) => {
                let at = infer(a, &tenv, self.prog)?.unwrap_or(*t);
                let (x, _) = self.enc(a, env, Some(at), guard, depth + 1)?;
                let w = t.width();
                let f = self.c.fls();
                let r = (0..w).map(|i| if i < x.len() { x[i] } else { f }).collect();
                Ok((r, *t))
            }
            Ex::Method(r, m, args) => {
                let rt = infer(r, &tenv, self.prog)?
                    .or(want)
                    .ok_or("untyped receiver")?;
                let (x, _) = self.enc(r, env, Some(rt), guard, depth + 1)?;
                let w = rt.width();
                if m == "is_power_of_two" {
                    // exactly one bit set
                    let mut seen = self.c.fls();
                    let mut two = self.c.fls();
                    for &b in &x {
                        let both = self.c.and(seen, b);
                        two = self.c.or(two, both);
                        seen = self.c.or(seen, b);
                    }
                    let r = self.c.and(seen, -two);
                    return Ok((vec![r], Ty::Bool));
                }
                if args.len() != 1 {
                    return Err(format!("method `{m}` is not supported"));
                }
                let (y, _) = self.enc(&args[0], env, Some(rt), guard, depth + 1)?;
                let f = self.c.fls();
                let out: Vec<Lit> = match m.as_str() {
                    "wrapping_add" => self.c.add(&x, &y, f).0,
                    "wrapping_sub" => self.c.sub(&x, &y).0,
                    "wrapping_mul" => self.c.mul(&x, &y).0,
                    "saturating_add" => {
                        let (s, co) = self.c.add(&x, &y, f);
                        let ones = self.c.constant(u64::MAX, w);
                        (0..w).map(|i| self.c.mux(co, ones[i], s[i])).collect()
                    }
                    "saturating_sub" => {
                        let (d, bo) = self.c.sub(&x, &y);
                        (0..w).map(|i| self.c.mux(bo, f, d[i])).collect()
                    }
                    "min" | "max" => {
                        let lt = self.c.ult(&x, &y);
                        let pick_x = if m == "min" { lt } else { -lt };
                        (0..w).map(|i| self.c.mux(pick_x, x[i], y[i])).collect()
                    }
                    _ => return Err(format!("method `{m}` is not supported")),
                };
                Ok((out, rt))
            }
            Ex::Call(fname, args) => {
                let def = self
                    .prog
                    .fns
                    .get(fname)
                    .ok_or_else(|| format!("unknown function `{fname}`"))?
                    .clone();
                if let Err(e) = &def.body {
                    return Err(format!("callee `{fname}` is unsupported: {e}"));
                }
                if args.len() != def.params.len() {
                    return Err(format!("call to `{fname}` has wrong arity"));
                }
                let mut cenv = BTreeMap::new();
                for (a, (pn, pt)) in args.iter().zip(&def.params) {
                    let v = self.enc(a, env, Some(*pt), guard, depth + 1)?;
                    cenv.insert(pn.clone(), v);
                }
                // obligation: callee requires
                for (r, txt) in def.requires.iter().zip(&def.requires_text) {
                    let (rv, _) = self.enc(r, &cenv, Some(Ty::Bool), guard, depth + 1)?;
                    self.fail(
                        guard,
                        -rv[0],
                        format!("call to `{fname}` may violate its `requires: {txt}`"),
                    );
                }
                // modular: fresh result constrained by callee ensures (under guard)
                let res: Vec<Lit> = (0..def.ret.width()).map(|_| self.c.fresh()).collect();
                cenv.insert("result".into(), (res.clone(), def.ret));
                for en in &def.ensures {
                    // contract arithmetic is evaluated with a false guard for failures: the
                    // callee's own proof already covered its contract's well-formedness
                    let f = self.c.fls();
                    let (ev, _) = self.enc(en, &cenv, Some(Ty::Bool), f, depth + 1)?;
                    self.c.clauses.push(vec![-guard, ev[0]]);
                }
                Ok((res, def.ret))
            }
        }
    }
}

// =============================================================================
// Verification API
// =============================================================================

/// Verdict for one proof obligation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Verdict {
    /// Holds for every input satisfying the pre-condition.
    Proved,
    /// Counterexample inputs (parameter name -> value) and the failure found.
    Violated {
        inputs: BTreeMap<String, u64>,
        failure: String,
        replayed: bool,
    },
    /// Outside the supported subset; NOT a proof.
    Unsupported { reason: String },
    /// Conflict budget ran out; NOT a proof.
    Unknown,
}

impl Verdict {
    pub fn is_proved(&self) -> bool {
        matches!(self, Verdict::Proved)
    }
}

/// One checked obligation in an edit report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Obligation {
    /// `contract`, `old_contract`, `caller` or `unit_assert`.
    pub kind: String,
    pub function: String,
    pub detail: String,
    pub verdict: Verdict,
    pub cnf_vars: usize,
    pub cnf_clauses: usize,
}

/// Proves `{requires} name {ensures}` using `contract_fn`'s contract and `body_fn`'s body (they
/// differ when re-proving an edited body against the OLD contract). Calls inside the body use
/// the contracts in `prog`.
pub fn verify_fn_against(
    prog: &Program,
    body_fn: &FnDef,
    contract_fn: &FnDef,
    budget: u64,
) -> (Verdict, usize, usize) {
    let body = match &body_fn.body {
        Ok(b) => b,
        Err(e) => return (Verdict::Unsupported { reason: e.clone() }, 0, 0),
    };
    if body_fn.params != contract_fn.params || body_fn.ret != contract_fn.ret {
        return (
            Verdict::Unsupported {
                reason: "signature changed: old contract does not apply".into(),
            },
            0,
            0,
        );
    }
    let mut s = Sym {
        c: Circuit::new(),
        prog,
        fails: Vec::new(),
    };
    let mut env: BTreeMap<String, BV> = BTreeMap::new();
    for (n, t) in &body_fn.params {
        let bits: Vec<Lit> = (0..t.width()).map(|_| s.c.fresh()).collect();
        env.insert(n.clone(), (bits, *t));
    }
    let inputs: Vec<(String, Vec<Lit>)> = body_fn
        .params
        .iter()
        .map(|(n, _)| (n.clone(), env[n].0.clone()))
        .collect();
    let t = s.c.tru();
    // Pre
    let mut pre = s.c.tru();
    for r in &contract_fn.requires {
        match s.enc(r, &env, Some(Ty::Bool), t, 0) {
            Ok((x, _)) => pre = s.c.and(pre, x[0]),
            Err(e) => {
                return (
                    Verdict::Unsupported {
                        reason: format!("requires: {e}"),
                    },
                    0,
                    0,
                )
            }
        }
    }
    // failures from evaluating Pre itself are a malformed contract; keep them labelled
    for f in s.fails.iter_mut() {
        f.1 = format!("contract `requires` itself may overflow ({})", f.1);
    }
    let (res, _) = match s.enc(body, &env, Some(body_fn.ret), t, 0) {
        Ok(r) => r,
        Err(e) => return (Verdict::Unsupported { reason: e }, 0, 0),
    };
    let mut env2 = env.clone();
    env2.insert("result".into(), (res, body_fn.ret));
    let mut post = s.c.tru();
    for en in &contract_fn.ensures {
        match s.enc(en, &env2, Some(Ty::Bool), t, 0) {
            Ok((x, _)) => post = s.c.and(post, x[0]),
            Err(e) => {
                return (
                    Verdict::Unsupported {
                        reason: format!("ensures: {e}"),
                    },
                    0,
                    0,
                )
            }
        }
    }
    let fail_lits: Vec<Lit> = s.fails.iter().map(|f| f.0).collect();
    let any_fail = s.c.or_all(&fail_lits);
    let bad_out = s.c.or(any_fail, -post);
    s.c.clauses.push(vec![pre]);
    s.c.clauses.push(vec![bad_out]);
    let (nv, nc) = (s.c.nvars, s.c.clauses.len());
    if nv > MAX_CNF_VARS || nc > MAX_CNF_CLAUSES {
        return (
            Verdict::Unsupported {
                reason: "CNF size limit reached".into(),
            },
            nv,
            nc,
        );
    }
    match solve_cdcl(nv, &s.c.clauses, budget) {
        Ok(SatAnswer::Unsat) => (Verdict::Proved, nv, nc),
        Ok(SatAnswer::Unknown) => (Verdict::Unknown, nv, nc),
        Err(e) => (
            Verdict::Unsupported {
                reason: e.to_string(),
            },
            nv,
            nc,
        ),
        Ok(SatAnswer::Sat(m)) => {
            let val = |l: Lit| -> bool {
                if l > 0 {
                    m[l as usize - 1]
                } else {
                    !m[(-l) as usize - 1]
                }
            };
            let mut ins = BTreeMap::new();
            for (n, bits) in &inputs {
                let mut v = 0u64;
                for (i, &b) in bits.iter().enumerate() {
                    if val(b) {
                        v |= 1 << i;
                    }
                }
                ins.insert(n.clone(), v);
            }
            let failure = s
                .fails
                .iter()
                .find(|f| val(f.0))
                .map(|f| f.1.clone())
                .unwrap_or_else(|| "post-condition `ensures` is false".into());
            // Replay concretely with the REAL callee bodies (modular counterexamples may depend
            // on a callee result the contract allows but the body never returns).
            let mut cprog = prog.clone();
            let mut bf = body_fn.clone();
            bf.requires = contract_fn.requires.clone();
            bf.ensures = contract_fn.ensures.clone();
            cprog.fns.insert(bf.name.clone(), bf.clone());
            let args: Vec<u64> = body_fn.params.iter().map(|(n, _)| ins[n]).collect();
            let mut cenv: BTreeMap<String, (u64, Ty)> = BTreeMap::new();
            for ((n, t), v) in body_fn.params.iter().zip(&args) {
                cenv.insert(n.clone(), (*v, *t));
            }
            let pre_ok = contract_fn
                .requires
                .iter()
                .all(|r| eval_bool(&cprog, r, &cenv) == Ok(true));
            let replayed = pre_ok
                && match run_concrete(&cprog, &bf.name, &args) {
                    Err(_) => true,
                    Ok(v) => {
                        cenv.insert("result".into(), (v, body_fn.ret));
                        contract_fn
                            .ensures
                            .iter()
                            .any(|en| eval_bool(&cprog, en, &cenv) != Ok(true))
                    }
                };
            (
                Verdict::Violated {
                    inputs: ins,
                    failure,
                    replayed,
                },
                nv,
                nc,
            )
        }
    }
}

/// Proves one function against its own contract.
pub fn verify_fn(prog: &Program, name: &str, budget: u64) -> Result<Verdict> {
    let f = prog
        .fns
        .get(name)
        .ok_or_else(|| bad(format!("unknown function `{name}`")))?;
    Ok(verify_fn_against(prog, f, f, budget).0)
}

fn calls_in(e: &Ex, out: &mut BTreeSet<String>) {
    match e {
        Ex::Call(f, a) => {
            out.insert(f.clone());
            a.iter().for_each(|x| calls_in(x, out));
        }
        Ex::Not(a) | Ex::Cast(a, _) => calls_in(a, out),
        Ex::Bin(_, a, b) | Ex::Let(_, _, a, b) | Ex::Assert(a, b) => {
            calls_in(a, out);
            calls_in(b, out);
        }
        Ex::If(a, b, c) => {
            calls_in(a, out);
            calls_in(b, out);
            calls_in(c, out);
        }
        Ex::Method(r, _, a) => {
            calls_in(r, out);
            a.iter().for_each(|x| calls_in(x, out));
        }
        _ => {}
    }
}

/// Transitive callers of `name` in `prog` (the call graph of the project twin).
pub fn transitive_callers(prog: &Program, name: &str) -> BTreeSet<String> {
    let mut graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (n, f) in &prog.fns {
        let mut c = BTreeSet::new();
        match &f.body {
            Ok(b) => calls_in(b, &mut c),
            // SECURITY: an unparsed body may call anything it names (fail closed).
            Err(_) => c.extend(f.raw_idents.iter().filter(|i| **i != f.name).cloned()),
        }
        for r in f.requires.iter().chain(&f.ensures) {
            calls_in(r, &mut c);
        }
        graph.insert(n.clone(), c);
    }
    let mut out = BTreeSet::new();
    let mut frontier = vec![name.to_string()];
    while let Some(x) = frontier.pop() {
        for (caller, callees) in &graph {
            if callees.contains(&x) && caller != name && out.insert(caller.clone()) {
                frontier.push(caller.clone());
            }
        }
    }
    out
}

/// Result of [`check_edit`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EditReport {
    pub function: String,
    pub obligations: Vec<Obligation>,
    /// True only when EVERY obligation is `proved` (unit asserts: passed).
    pub safe: bool,
}

/// Checks an edit of `name` from `old_src` to `new_src` (whole files, the twin's view):
/// 1. the new body against its new contract;
/// 2. the new body against the OLD contract (callers relied on it), when the signature is unchanged;
/// 3. every transitive caller of `name` in the new source against its own contract;
/// 4. every `#[test]` assertion in the new source, concretely.
///
/// # Errors
/// Parse failure of either source or unknown `name`.
pub fn check_edit(old_src: &str, new_src: &str, name: &str, budget: u64) -> Result<EditReport> {
    let old = parse_program(old_src)?;
    let new = parse_program(new_src)?;
    let nf = new
        .fns
        .get(name)
        .ok_or_else(|| bad(format!("`{name}` not in new source")))?;
    let mut obligations = Vec::new();
    let mut push =
        |kind: &str, function: &str, detail: String, (verdict, v, c): (Verdict, usize, usize)| {
            obligations.push(Obligation {
                kind: kind.into(),
                function: function.into(),
                detail,
                verdict,
                cnf_vars: v,
                cnf_clauses: c,
            });
        };
    push(
        "contract",
        name,
        format!(
            "requires {:?} ensures {:?}",
            nf.requires_text, nf.ensures_text
        ),
        verify_fn_against(&new, nf, nf, budget),
    );
    if let Some(of) = old.fns.get(name) {
        if of.requires_text != nf.requires_text || of.ensures_text != nf.ensures_text {
            push(
                "old_contract",
                name,
                format!(
                    "old requires {:?} ensures {:?}",
                    of.requires_text, of.ensures_text
                ),
                verify_fn_against(&new, nf, of, budget),
            );
        }
    }
    for caller in transitive_callers(&new, name) {
        let cf = &new.fns[&caller];
        push(
            "caller",
            &caller,
            format!("calls `{name}` (transitively)"),
            verify_fn_against(&new, cf, cf, budget),
        );
    }
    for ua in &new.tests {
        let verdict = match &ua.expr {
            Err(e) => Verdict::Unsupported { reason: e.clone() },
            Ok(e) => match eval_bool(&new, e, &BTreeMap::new()) {
                Ok(true) => Verdict::Proved,
                Ok(false) => Verdict::Violated {
                    inputs: BTreeMap::new(),
                    failure: "unit assertion is false".into(),
                    replayed: true,
                },
                Err(Panic::Unsupported(r)) => Verdict::Unsupported { reason: r },
                Err(p) => Verdict::Violated {
                    inputs: BTreeMap::new(),
                    failure: format!("unit assertion panics: {p:?}"),
                    replayed: true,
                },
            },
        };
        push("unit_assert", &ua.test, ua.text.clone(), (verdict, 0, 0));
    }
    let safe = obligations.iter().all(|o| o.verdict.is_proved());
    Ok(EditReport {
        function: name.to_string(),
        obligations,
        safe,
    })
}
