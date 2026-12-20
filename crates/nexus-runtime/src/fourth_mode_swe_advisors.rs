// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_swe_advisors.rs
// @security NIST SP 800-53 SI-10 / SI-7 / AU-10 / CM-3 / SA-11, NIST SSDF PW.4 / PW.7 / PW.8,
//           CWE-20 / CWE-22 / CWE-78 / CWE-362 / CWE-400 / CWE-833
// Purpose: Fourth Model Mode Domain XIII rows that rewrite or seal code (thread "Build fourth-mode
//          world state and software agents", 2026-12-07/08). OPT-IN: nothing in the default
//          runtime path calls this module.
//            CAP-503 zero-copy borrowing refactor (String/Vec params -> &str/&[T]) + call sites
//            CAP-504 SIMD vectorization advisor: scalar index loops -> zip form + AVX2 intrinsics
//                    + a generated scalar parity test
//            CAP-506 telemetry instrumentation pass (idempotent span hooks at pub fn boundaries)
//            CAP-514 architectural impact simulator (transitive callers, tests, FFI, docs; Mermaid)
//            CAP-520 600-slice resumable security posture sweep, git-diff re-sweep, ECDSA P-256 seal,
//                    idle-gated background sweeper
//            CAP-484 extension: async cancel-safety auditor + lock-pair extraction from source
//          Every rewrite is text-in / text-out; callers verify it by building and testing the
//          rewritten code in a scratch copy (see the contract tests).
// Inputs:  source maps (path -> text), symbol names, signing keys (PKCS#8 from the caller).
//          All source text is UNTRUSTED.
// Outputs: rewritten source text, findings, impact graphs, signed seals, sweep checkpoints.
// Security controls:
//   - CWE-400: every input goes through `check_caps`; slice counts, symbol lengths and graph sizes
//     are bounded; the background sweeper has a stop flag and only works while the idle probe says so.
//   - CWE-22: checkpoint paths are caller-chosen files; we never join untrusted path text.
//   - CWE-345 / SI-7 / AU-10: the posture seal signs a SHA-256 Merkle root over (path, content hash,
//     findings digest) with ECDSA P-256 (ring); verification recomputes the root.
//   - CWE-78: nothing here runs a process.
// Dependencies: ring, sha2, hex, serde/serde_json (all already in nexus-runtime). No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_swe_audit::{
    audit_alloc_arithmetic, audit_crypto_misuse, audit_portability, audit_toctou, check_caps,
    code_lines, ext, finding, Finding, SourceMap,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

fn is_ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.chars()
            .next()
            .map(|c| c.is_ascii_alphabetic() || c == '_')
            .unwrap_or(false)
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Byte offset of the `}` matching the `{` at `open` (strings and char literals skipped).
fn matching_brace(s: &str, open: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut depth = 0i64;
    let mut i = open;
    let mut in_str = false;
    while i < b.len() {
        let c = b[i];
        if in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == b'"' {
                in_str = false;
            }
        } else if c == b'"' {
            in_str = true;
        } else if c == b'{' {
            depth += 1;
        } else if c == b'}' {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

/// True when `ident` occurs in `s` as a whole word.
fn word_positions(s: &str, ident: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut from = 0;
    while let Some(p) = s[from..].find(ident) {
        let at = from + p;
        let before = at.checked_sub(1).map(|k| b[k]).unwrap_or(b' ');
        let after = b.get(at + ident.len()).copied().unwrap_or(b' ');
        let w = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        if !w(before) && !w(after) {
            out.push(at);
        }
        from = at + ident.len();
    }
    out
}

// =============================================================================
// CAP-503 Zero-copy borrowing refactor
// =============================================================================

/// One parameter rewritten from an owned type to a borrow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BorrowRewrite {
    pub function: String,
    pub param: String,
    pub from_type: String,
    pub to_type: String,
    pub call_sites: usize,
}

/// Uses of a parameter that only read it (so a borrow is enough).
const READ_ONLY_SUFFIXES: [&str; 18] = [
    ".len()",
    ".is_empty()",
    ".iter()",
    ".contains(",
    ".as_str()",
    ".chars()",
    ".starts_with(",
    ".ends_with(",
    ".bytes()",
    ".split(",
    ".lines()",
    ".trim()",
    ".first()",
    ".last()",
    ".get(",
    "[",
    ".to_uppercase()",
    ".to_lowercase()",
];

/// Rewrites functions that take `String` / `Vec<T>` by value but only read them, to take
/// `&str` / `&[T]`, and rewrites their call sites: `f(x.clone())` / `f(x.to_string())` /
/// `f(x.to_owned())` -> `f(&x)`, `f(String::from("lit"))` -> `f("lit")`, other owned
/// arguments `f(e)` -> `f(&e)`. Only free functions with one such parameter are rewritten;
/// anything the analysis cannot prove read-only is left alone.
///
/// # Errors
/// `InvalidInput` when the source is above 8 MiB.
pub fn apply_borrow_refactor(src: &str) -> Result<(String, Vec<BorrowRewrite>)> {
    if src.len() > 8 * 1024 * 1024 {
        return Err(bad("borrow: source too large"));
    }
    let mut out = src.to_string();
    let mut rewrites = Vec::new();
    // Collect candidate signatures first: `fn NAME(PARAM: String)` / `(PARAM: Vec<T>)`.
    let mut cands: Vec<(String, String, String, String)> = Vec::new();
    for l in src.lines() {
        let t = l
            .trim_start()
            .trim_start_matches("pub ")
            .trim_start_matches("pub(crate) ");
        let Some(r) = t.strip_prefix("fn ") else {
            continue;
        };
        let name: String = r
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        let Some(args) = r
            .split_once('(')
            .and_then(|(_, a)| a.split_once(')'))
            .map(|(a, _)| a.trim().to_string())
        else {
            continue;
        };
        if args.contains(',') || args.contains("self") {
            continue;
        }
        let Some((p, ty)) = args.split_once(':') else {
            continue;
        };
        let (p, ty) = (p.trim().to_string(), ty.trim().to_string());
        if !is_ident(&p) || !is_ident(&name) {
            continue;
        }
        let to = if ty == "String" {
            "&str".to_string()
        } else if let Some(inner) = ty.strip_prefix("Vec<").and_then(|x| x.strip_suffix('>')) {
            format!("&[{inner}]")
        } else {
            continue;
        };
        cands.push((name, p, ty, to));
    }
    for (name, p, ty, to) in cands {
        let sig_pat = format!("fn {name}({p}: {ty})");
        let Some(sig_at) = out.find(&sig_pat) else {
            continue;
        };
        let Some(open) = out[sig_at..].find('{').map(|o| sig_at + o) else {
            continue;
        };
        let Some(close) = matching_brace(&out, open) else {
            continue;
        };
        let body = out[open + 1..close].to_string();
        // Every use must be a read-only method / index / borrow.
        let uses = word_positions(&body, &p);
        let read_only = !uses.is_empty()
            && uses.iter().all(|&u| {
                let after = &body[u + p.len()..];
                let before = &body[..u];
                READ_ONLY_SUFFIXES.iter().any(|s| after.starts_with(s))
                    || (before.ends_with('&') && !before.ends_with("&&"))
            });
        if !read_only {
            continue;
        }
        // Rewrite the body: `p.as_str()` -> `p` (already &str).
        let new_body = if to == "&str" {
            body.replace(&format!("{p}.as_str()"), &p)
        } else {
            body.clone()
        };
        out = format!(
            "{}fn {name}({p}: {to}){}{}{}",
            &out[..sig_at],
            &out[sig_at + sig_pat.len()..open + 1],
            new_body,
            &out[close..]
        );
        // Rewrite call sites (not the definition).
        let call = format!("{name}(");
        let mut res = String::with_capacity(out.len());
        let mut rest = out.as_str();
        let mut sites = 0;
        while let Some(pos) = rest.find(&call) {
            let prev = rest[..pos].chars().last().unwrap_or(' ');
            let is_def = rest[..pos].ends_with("fn ");
            res.push_str(&rest[..pos + call.len()]);
            let after = &rest[pos + call.len()..];
            if is_def || prev.is_ascii_alphanumeric() || prev == '_' {
                rest = after;
                continue;
            }
            // Balanced argument text.
            let mut depth = 0i32;
            let mut end = None;
            for (i, c) in after.char_indices() {
                match c {
                    '(' | '[' | '{' => depth += 1,
                    ')' if depth == 0 => {
                        end = Some(i);
                        break;
                    }
                    ')' | ']' | '}' => depth -= 1,
                    _ => {}
                }
            }
            let Some(end) = end else {
                rest = after;
                continue;
            };
            let arg = after[..end].trim();
            let new_arg = if let Some(x) = arg
                .strip_suffix(".clone()")
                .or_else(|| arg.strip_suffix(".to_string()"))
                .or_else(|| arg.strip_suffix(".to_owned()"))
            {
                format!("&{x}")
            } else if let Some(lit) = arg
                .strip_prefix("String::from(")
                .and_then(|x| x.strip_suffix(')'))
                .filter(|x| x.starts_with('"'))
            {
                lit.to_string()
            } else if arg.starts_with('&') || arg.starts_with('"') {
                arg.to_string()
            } else {
                format!("&{arg}")
            };
            res.push_str(&new_arg);
            sites += 1;
            rest = &after[end..];
        }
        res.push_str(rest);
        out = res;
        rewrites.push(BorrowRewrite {
            function: name,
            param: p,
            from_type: ty,
            to_type: to,
            call_sites: sites,
        });
    }
    Ok((out, rewrites))
}

/// Advisory scan: owned parameters that are only read, and `.clone()` passed straight into a
/// call (the clone allocates only to be borrowed). Findings point at the line.
pub fn borrow_advice(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    let mut out = Vec::new();
    for (path, text) in files.iter().filter(|(p, _)| ext(p) == "rs") {
        let (_, rw) = apply_borrow_refactor(text)?;
        for r in rw {
            let line = text
                .lines()
                .position(|l| l.contains(&format!("fn {}(", r.function)))
                .map(|i| i + 1)
                .unwrap_or(0);
            out.push(finding(
                "CAP-503",
                "CWE-1050",
                path,
                line,
                format!(
                    "`{}` takes `{}: {}` by value but only reads it",
                    r.function, r.param, r.from_type
                ),
                "take a borrow and pass `&x` at call sites",
            ));
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-504 SIMD vectorization advisor
// =============================================================================

/// One scalar loop the advisor can vectorize, with the generated code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimdProposal {
    pub file: String,
    pub line: usize,
    /// `out[i] = a[i] OP b[i]` (`fma`: `out[i] = a[i] * b[i] + c[i]`, `axpy`: `out[i] += k * a[i]`).
    pub pattern: String,
    pub arrays: Vec<String>,
    /// Rust source: `fn <name>_zip(...)` (bounds-check free, auto-vectorizes) and
    /// `fn <name>_avx2(...)` (std::arch AVX2 intrinsics behind runtime detection).
    pub vector_code: String,
    /// Rust source of a `#[test]` comparing the scalar loop with both vector forms on random
    /// inputs, including lengths that are not a multiple of 8.
    pub parity_test: String,
}

/// Finds `for i in 0..N { x[i] = a[i] OP b[i]; }` loops over f32 slices (OP in + - *), the
/// fused form `x[i] = a[i] * b[i] + c[i]`, and `x[i] += k * a[i]` (axpy), and proposes vector
/// code plus a parity test. `name` is used to name the generated functions.
pub fn simd_advice(files: &SourceMap, name: &str) -> Result<Vec<SimdProposal>> {
    check_caps(files)?;
    if !is_ident(name) {
        return Err(bad("simd: generated function name must be an identifier"));
    }
    let mut out = Vec::new();
    for (path, text) in files.iter().filter(|(p, _)| ext(p) == "rs") {
        let lines: Vec<(usize, String)> = code_lines(text);
        for w in lines.windows(3) {
            let head = w[0].1.trim();
            let Some(var) = head
                .strip_prefix("for ")
                .and_then(|r| r.split_once(" in 0.."))
                .map(|(v, _)| v.trim().to_string())
            else {
                continue;
            };
            if !is_ident(&var) || !head.ends_with('{') || w[2].1.trim() != "}" {
                continue;
            }
            let body = w[1].1.trim().trim_end_matches(';').replace(' ', "");
            let ix = format!("[{var}]");
            let parse_ref = |s: &str| -> Option<String> {
                s.strip_suffix(&ix)
                    .filter(|a| is_ident(a))
                    .map(String::from)
            };
            let (pattern, arrays, scalar_k) = if let Some((lhs, rhs)) = body.split_once("+=") {
                // axpy: x[i] += k * a[i]
                let Some(x) = parse_ref(lhs) else { continue };
                let Some((k, a)) = rhs.split_once('*') else {
                    continue;
                };
                let Some(a) = parse_ref(a) else { continue };
                if !is_ident(k) {
                    continue;
                }
                ("axpy".to_string(), vec![x, a], Some(k.to_string()))
            } else if let Some((lhs, rhs)) = body.split_once('=') {
                let Some(x) = parse_ref(lhs) else { continue };
                if let Some((ab, c)) = rhs.split_once('+').filter(|(ab, _)| ab.contains('*')) {
                    let Some((a, b)) = ab.split_once('*') else {
                        continue;
                    };
                    let (Some(a), Some(b), Some(c)) = (parse_ref(a), parse_ref(b), parse_ref(c))
                    else {
                        continue;
                    };
                    ("fma".to_string(), vec![x, a, b, c], None)
                } else {
                    let op = ['+', '-', '*'].into_iter().find(|o| rhs.contains(*o));
                    let Some(op) = op else { continue };
                    let Some((a, b)) = rhs.split_once(op) else {
                        continue;
                    };
                    let (Some(a), Some(b)) = (parse_ref(a), parse_ref(b)) else {
                        continue;
                    };
                    (format!("binary{op}"), vec![x, a, b], None)
                }
            } else {
                continue;
            };
            let (vector_code, parity_test) = gen_simd(name, &pattern, scalar_k.is_some());
            out.push(SimdProposal {
                file: path.clone(),
                line: w[0].0,
                pattern,
                arrays,
                vector_code,
                parity_test,
            });
        }
    }
    Ok(out)
}

/// Generates the zip form, the AVX2 form and a parity test for a pattern.
fn gen_simd(name: &str, pattern: &str, _axpy: bool) -> (String, String) {
    let (sig, scalar_expr, zip_body, avx_body, call_args, ins): (&str, &str, &str, String, &str, usize) = match pattern {
        "fma" => (
            "out: &mut [f32], a: &[f32], b: &[f32], c: &[f32]",
            "out[i] = a[i] * b[i] + c[i]",
            "for (((o, x), y), z) in out.iter_mut().zip(a).zip(b).zip(c) { *o = x * y + z; }",
            "let va = _mm256_loadu_ps(a.as_ptr().add(j)); let vb = _mm256_loadu_ps(b.as_ptr().add(j)); let vc = _mm256_loadu_ps(c.as_ptr().add(j)); _mm256_storeu_ps(out.as_mut_ptr().add(j), _mm256_add_ps(_mm256_mul_ps(va, vb), vc));".to_string(),
            "&mut o, &a, &b, &c",
            3,
        ),
        "axpy" => (
            "out: &mut [f32], k: f32, a: &[f32]",
            "out[i] += k * a[i]",
            "for (o, x) in out.iter_mut().zip(a) { *o += k * x; }",
            "let vk = _mm256_set1_ps(k); let va = _mm256_loadu_ps(a.as_ptr().add(j)); let vo = _mm256_loadu_ps(out.as_ptr().add(j)); _mm256_storeu_ps(out.as_mut_ptr().add(j), _mm256_add_ps(vo, _mm256_mul_ps(vk, va)));".to_string(),
            "&mut o, 0.75, &a",
            1,
        ),
        p => {
            let op = p.chars().last().unwrap_or('+');
            let (e, f, ins) = match op {
                '-' => ("out[i] = a[i] - b[i]", "_mm256_sub_ps", 2),
                '*' => ("out[i] = a[i] * b[i]", "_mm256_mul_ps", 2),
                _ => ("out[i] = a[i] + b[i]", "_mm256_add_ps", 2),
            };
            let zip = match op {
                '-' => "for ((o, x), y) in out.iter_mut().zip(a).zip(b) { *o = x - y; }",
                '*' => "for ((o, x), y) in out.iter_mut().zip(a).zip(b) { *o = x * y; }",
                _ => "for ((o, x), y) in out.iter_mut().zip(a).zip(b) { *o = x + y; }",
            };
            let avx = format!("let va = _mm256_loadu_ps(a.as_ptr().add(j)); let vb = _mm256_loadu_ps(b.as_ptr().add(j)); _mm256_storeu_ps(out.as_mut_ptr().add(j), {f}(va, vb));");
            ("out: &mut [f32], a: &[f32], b: &[f32]", e, zip, avx, "&mut o, &a, &b", ins)
        }
    };
    let lens_check = match ins {
        3 => "let n = out.len().min(a.len()).min(b.len()).min(c.len());",
        1 => "let n = out.len().min(a.len());",
        _ => "let n = out.len().min(a.len()).min(b.len());",
    };
    let vector_code = format!(
        "/// Generated by the NEXUS SIMD advisor (CAP-504): bounds-check free form.\n\
pub fn {name}_zip({sig}) {{ {zip_body} }}\n\n\
/// Generated by the NEXUS SIMD advisor (CAP-504): AVX2 form, scalar tail, runtime-detected.\n\
pub fn {name}_avx2({sig}) {{\n    {lens_check}\n    let mut j = 0usize;\n    #[cfg(target_arch = \"x86_64\")]\n    {{\n        if std::is_x86_feature_detected!(\"avx2\") {{\n            use std::arch::x86_64::*;\n            // SAFETY: AVX2 was detected at run time; every load/store is j..j+8 <= n, inside all slices.\n            unsafe {{ while j + 8 <= n {{ {avx_body} j += 8; }} }}\n        }}\n    }}\n    for i in j..n {{ {scalar_expr}; }}\n}}\n"
    );
    let gen_inputs = "let mut s = 0x2545F4914F6CDD1Du64; let mut r = || { s ^= s << 13; s ^= s >> 7; s ^= s << 17; ((s >> 40) as f32 / (1u64 << 24) as f32) * 2.0 - 1.0 };";
    let parity_test = format!(
        "#[test]\nfn {name}_simd_parity() {{\n    {gen_inputs}\n    for n in [0usize, 1, 7, 8, 9, 15, 16, 17, 31, 64, 1003] {{\n        let a: Vec<f32> = (0..n).map(|_| r()).collect();\n        let b: Vec<f32> = (0..n).map(|_| r()).collect();\n        let c: Vec<f32> = (0..n).map(|_| r()).collect();\n        let _ = (&b, &c);\n        let base: Vec<f32> = (0..n).map(|_| r()).collect();\n        let mut want = base.clone();\n        {{ let out = &mut want; let k = 0.75f32; let _ = k; for i in 0..n {{ {scalar} ; }} }}\n        let mut o = base.clone(); {name}_zip({call_args}); assert_eq!(o, want, \"zip n={{n}}\");\n        let mut o = base.clone(); {name}_avx2({call_args}); assert_eq!(o, want, \"avx2 n={{n}}\");\n    }}\n}}\n",
        scalar = scalar_expr
    );
    (vector_code, parity_test)
}

// =============================================================================
// CAP-506 Telemetry instrumentation pass
// =============================================================================

/// Marker comment on inserted hooks; makes the pass idempotent.
pub const SPAN_MARKER: &str = "// nx-telemetry: span";

/// Source of the low-overhead telemetry module the hooks call (workspace schema: span name,
/// call count, total microseconds). Lock-free counters in a fixed-size table.
pub fn telemetry_module_source() -> &'static str {
    r#"//! Generated by the NEXUS instrumentation pass (CAP-506). Schema: name, calls, total_us.
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
static NAMES: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
static CALLS: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
static MICROS: [AtomicU64; 256] = [const { AtomicU64::new(0) }; 256];
pub struct Span { slot: usize, t: std::time::Instant }
pub fn span(name: &'static str) -> Span {
    let slot = { let mut n = NAMES.lock().unwrap_or_else(|e| e.into_inner()); match n.iter().position(|x| *x == name) { Some(i) => i, None => { if n.len() < 256 { n.push(name); } n.len() - 1 } } };
    Span { slot, t: std::time::Instant::now() }
}
impl Drop for Span { fn drop(&mut self) { CALLS[self.slot].fetch_add(1, Ordering::Relaxed); MICROS[self.slot].fetch_add(self.t.elapsed().as_micros() as u64, Ordering::Relaxed); } }
/// (name, calls, total_us) for every span seen.
pub fn snapshot() -> Vec<(&'static str, u64, u64)> {
    let n = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    n.iter().enumerate().map(|(i, s)| (*s, CALLS[i].load(Ordering::Relaxed), MICROS[i].load(Ordering::Relaxed))).collect()
}
"#
}

/// Inserts `let _nx_span = <module_path>::span("<prefix>::<fn>");` as the first statement of
/// every `pub fn` (free or associated) in `src`. Already-instrumented functions and `const fn`
/// are skipped. Returns the new source and the span names added.
pub fn instrument_source(
    src: &str,
    prefix: &str,
    module_path: &str,
) -> Result<(String, Vec<String>)> {
    if src.len() > 8 * 1024 * 1024
        || !prefix.split("::").all(is_ident)
        || !module_path.split("::").all(is_ident)
    {
        return Err(bad("instrument: bad input"));
    }
    let mut out = String::with_capacity(src.len() + 1024);
    let mut added = Vec::new();
    let lines: Vec<&str> = src.lines().collect();
    let mut i = 0;
    while i < lines.len() {
        let l = lines[i];
        out.push_str(l);
        out.push('\n');
        let t = l.trim_start();
        // One-line bodies (`pub fn f() -> u8 { 1 }`) are left alone: there is no line to insert on.
        let one_line = l.contains('{') && !l.trim_end().ends_with('{');
        if let Some(r) = t
            .strip_prefix("pub fn ")
            .or_else(|| t.strip_prefix("pub async fn "))
            .filter(|_| !one_line && !t.starts_with("pub const fn"))
        {
            let name: String = r
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            // The signature may span lines; find the line that opens the body.
            let mut j = i;
            while j < lines.len() && !lines[j].trim_end().ends_with('{') && !lines[j].contains(';')
            {
                j += 1;
                if j < lines.len() && j != i {
                    out.push_str(lines[j]);
                    out.push('\n');
                }
            }
            if j < lines.len() && lines[j].trim_end().ends_with('{') {
                let next = lines
                    .get(j + 1)
                    .map(|x| x.contains(SPAN_MARKER))
                    .unwrap_or(false);
                if !next && is_ident(&name) {
                    let indent: String = l.chars().take_while(|c| c.is_whitespace()).collect();
                    let span = format!("{prefix}::{name}");
                    out.push_str(&format!("{indent}    let _nx_span = {module_path}::span(\"{span}\"); {SPAN_MARKER}\n"));
                    added.push(span);
                }
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    if !src.ends_with('\n') {
        out.pop();
    }
    Ok((out, added))
}

// =============================================================================
// CAP-514 Architectural impact simulator
// =============================================================================

/// Pre-built index of a source tree ("project twin" for impact queries).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ImpactIndex {
    /// function name -> (file, is_test, is_ffi)
    pub functions: BTreeMap<String, (String, bool, bool)>,
    /// function -> identifiers its body mentions (calls and type names)
    pub mentions: BTreeMap<String, BTreeSet<String>>,
    /// reverse: identifier -> functions mentioning it
    pub mentioned_by: BTreeMap<String, BTreeSet<String>>,
    /// type name -> file defining it, `#[repr(C)]`?
    pub types: BTreeMap<String, (String, bool)>,
    /// identifier -> docs files mentioning it
    pub docs: BTreeMap<String, BTreeSet<String>>,
}

/// The blast radius of changing one symbol.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImpactReport {
    pub symbol: String,
    pub functions: BTreeSet<String>,
    pub tests: BTreeSet<String>,
    pub ffi: BTreeSet<String>,
    pub files: BTreeSet<String>,
    pub docs: BTreeSet<String>,
    pub mermaid: String,
}

/// Builds the index from Rust sources and Markdown docs.
pub fn build_impact_index(files: &SourceMap) -> Result<ImpactIndex> {
    check_caps(files)?;
    let mut ix = ImpactIndex::default();
    let idents = |s: &str| -> BTreeSet<String> {
        s.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .filter(|w| is_ident(w) && w.len() > 1)
            .map(String::from)
            .collect()
    };
    for (path, text) in files {
        if ext(path) == "md" {
            for w in idents(text) {
                ix.docs.entry(w).or_default().insert(path.clone());
            }
            continue;
        }
        if ext(path) != "rs" {
            continue;
        }
        let in_tests_dir = path.starts_with("tests/") || path.contains("/tests/");
        let lines: Vec<&str> = text.lines().collect();
        for (k, l) in lines.iter().enumerate() {
            let t = l.trim_start();
            for kw in ["struct ", "enum ", "type ", "trait "] {
                if let Some(r) = t
                    .trim_start_matches("pub ")
                    .trim_start_matches("pub(crate) ")
                    .strip_prefix(kw)
                {
                    let n: String = r
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    let repr_c = k > 0 && lines[k - 1].contains("repr(C)");
                    if is_ident(&n) {
                        ix.types.insert(n, (path.clone(), repr_c));
                    }
                }
            }
        }
        // Functions: name + body text.
        let mut pos = 0;
        while let Some(p) = text[pos..].find("fn ") {
            let at = pos + p;
            pos = at + 3;
            let before_ok = at == 0
                || !text.as_bytes()[at - 1].is_ascii_alphanumeric()
                    && text.as_bytes()[at - 1] != b'_';
            if !before_ok {
                continue;
            }
            let name: String = text[at + 3..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !is_ident(&name) {
                continue;
            }
            let Some(open) = text[at..].find('{').map(|o| at + o) else {
                continue;
            };
            if text[at..open].contains(';') {
                continue; // declaration only (extern block / trait item)
            }
            let Some(close) = matching_brace(text, open) else {
                continue;
            };
            let head_start = text[..at].rfind("\n\n").unwrap_or(0);
            let head = &text[head_start..at];
            let is_test =
                in_tests_dir || head.contains("#[test]") || head.contains("#[tokio::test]");
            let is_ffi = text[at.saturating_sub(16)..at].contains("extern \"C\"")
                || head.contains("no_mangle");
            let sig_and_body = &text[at + 3 + name.len()..close];
            let mut m = idents(sig_and_body);
            m.remove(&name);
            for w in &m {
                ix.mentioned_by
                    .entry(w.clone())
                    .or_default()
                    .insert(name.clone());
            }
            ix.mentions.insert(name.clone(), m);
            ix.functions.insert(name, (path.clone(), is_test, is_ffi));
            pos = close;
        }
    }
    Ok(ix)
}

/// Transitive impact of changing `symbol` (a type or function): every function that mentions it,
/// then every function mentioning those (callers), up to `max_depth`; tests, FFI, files and docs
/// among them; and a Mermaid graph of the edges walked.
pub fn impact_of(ix: &ImpactIndex, symbol: &str, max_depth: usize) -> Result<ImpactReport> {
    if !is_ident(symbol) {
        return Err(bad("impact: symbol must be an identifier"));
    }
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut edges: BTreeSet<(String, String)> = BTreeSet::new();
    let mut q: VecDeque<(String, usize)> = VecDeque::from([(symbol.to_string(), 0)]);
    while let Some((s, d)) = q.pop_front() {
        if d >= max_depth.min(64) {
            continue;
        }
        if let Some(users) = ix.mentioned_by.get(&s) {
            for u in users {
                edges.insert((s.clone(), u.clone()));
                if seen.insert(u.clone()) {
                    q.push_back((u.clone(), d + 1));
                }
            }
        }
        if seen.len() > 100_000 {
            return Err(bad("impact: graph too large"));
        }
    }
    let mut r = ImpactReport {
        symbol: symbol.into(),
        functions: BTreeSet::new(),
        tests: BTreeSet::new(),
        ffi: BTreeSet::new(),
        files: BTreeSet::new(),
        docs: BTreeSet::new(),
        mermaid: String::new(),
    };
    if let Some((f, _)) = ix.types.get(symbol) {
        r.files.insert(f.clone());
    }
    if let Some((f, _, _)) = ix.functions.get(symbol) {
        r.files.insert(f.clone());
    }
    for f in &seen {
        if let Some((file, is_test, is_ffi)) = ix.functions.get(f) {
            r.files.insert(file.clone());
            if *is_test {
                r.tests.insert(f.clone());
            } else {
                r.functions.insert(f.clone());
            }
            if *is_ffi {
                r.ffi.insert(f.clone());
            }
        }
    }
    for s in std::iter::once(&symbol.to_string()).chain(seen.iter()) {
        if let Some(d) = ix.docs.get(s) {
            r.docs.extend(d.iter().cloned());
        }
    }
    let mut m = String::from("graph LR\n");
    for (a, b) in &edges {
        m.push_str(&format!("    {a} --> {b}\n"));
    }
    r.mermaid = m;
    Ok(r)
}

// =============================================================================
// CAP-484 extension: async cancel-safety + lock pairs from source
// =============================================================================

/// Calls documented as NOT cancel-safe in tokio (dropping them mid-way loses data).
pub const NOT_CANCEL_SAFE: [&str; 6] = [
    "read_exact(",
    "read_to_end(",
    "read_to_string(",
    "write_all(",
    "read_line(",
    "read_buf(",
];

/// Audits `async fn` bodies for cancellation hazards:
/// 1. a `std::sync` / `parking_lot` guard (`.lock()` bound with `let`) still alive at a later
///    `.await` in the same function (CWE-833: deadlock / blocked executor);
/// 2. state taken out of `self` (`.take()`, `.pop(`, `.remove(`, `mem::take`) before an `.await`
///    and put back only after it: cancelling at the await loses the state (CWE-362);
/// 3. a non-cancel-safe call used as a `tokio::select!` branch.
pub fn audit_cancel_safety(files: &SourceMap) -> Result<Vec<Finding>> {
    check_caps(files)?;
    let mut out = Vec::new();
    for (path, text) in files.iter().filter(|(p, _)| ext(p) == "rs") {
        let lines = code_lines(text);
        let mut i = 0;
        while i < lines.len() {
            let l = &lines[i].1;
            if !l.contains("async fn ") {
                i += 1;
                continue;
            }
            // Body: lines until brace depth returns to zero.
            let mut depth = 0i64;
            let mut started = false;
            let mut body: Vec<(usize, String)> = Vec::new();
            let mut j = i;
            while j < lines.len() {
                let s = &lines[j].1;
                depth += s.matches('{').count() as i64 - s.matches('}').count() as i64;
                if s.contains('{') {
                    started = true;
                }
                body.push(lines[j].clone());
                j += 1;
                if started && depth <= 0 {
                    break;
                }
            }
            let mut guards: Vec<(String, usize, i64)> = Vec::new(); // (name, line, depth at bind)
            let mut taken: Vec<(String, usize)> = Vec::new(); // (expr, line)
            let mut d = 0i64;
            let mut in_select = false;
            for (ln, s) in &body {
                let t = s.trim();
                if t.contains("select!") {
                    in_select = true;
                }
                if in_select {
                    if let Some(c) = NOT_CANCEL_SAFE.iter().find(|c| t.contains(**c)) {
                        if t.contains("=>") || t.contains("= ") {
                            out.push(finding(
                                "CAP-484",
                                "CWE-362",
                                path,
                                *ln,
                                format!(
                                    "`{}..)` is not cancel-safe but is a select! branch",
                                    c.trim_end_matches('(')
                                ),
                                "move the call into its own task or buffer the partial read",
                            ));
                        }
                    }
                }
                if t.starts_with("let ") && t.contains(".lock()") && !t.contains(".lock().await") {
                    let name: String = t[4..]
                        .trim_start_matches("mut ")
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                        .collect();
                    guards.push((name, *ln, d));
                }
                if t.starts_with("drop(") {
                    let n = t.trim_start_matches("drop(").trim_end_matches(");");
                    guards.retain(|g| g.0 != n);
                }
                for kw in [
                    ".take()",
                    ".pop()",
                    ".pop_front()",
                    ".remove(",
                    "mem::take(",
                ] {
                    if t.contains(kw) && t.contains("self.") {
                        taken.push((t.to_string(), *ln));
                    }
                }
                if t.contains(".await") {
                    for (g, gl, _) in &guards {
                        out.push(finding(
                            "CAP-484",
                            "CWE-833",
                            path,
                            *ln,
                            format!("sync lock guard `{g}` (line {gl}) is held across .await"),
                            "drop the guard before awaiting or use an async mutex",
                        ));
                    }
                    for (e, el) in &taken {
                        out.push(finding("CAP-484", "CWE-362", path, *ln, format!("state taken out of self at line {el} (`{}`) is lost if this .await is cancelled", e.chars().take(60).collect::<String>()), "commit or restore the state before the await, or use a guard that restores on drop"));
                    }
                    taken.clear();
                }
                let opens = s.matches('{').count() as i64;
                let closes = s.matches('}').count() as i64;
                d += opens - closes;
                // A guard bound in a block dies when that block closes.
                guards.retain(|g| g.2 <= d);
                if in_select && t.starts_with('}') {
                    in_select = false;
                }
            }
            i = j.max(i + 1);
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Lock acquisition order pairs from source: within each function, every `X.lock()` taken while
/// an earlier guard of that function is still bound yields the pair (earlier, X). Feed the
/// pairs to `fourth_mode_domains::detect_lock_order_deadlock`.
pub fn extract_lock_pairs(files: &SourceMap) -> Result<Vec<(String, String)>> {
    check_caps(files)?;
    let mut pairs = Vec::new();
    for text in files.values() {
        let mut held: Vec<String> = Vec::new();
        for (_, l) in code_lines(text) {
            let t = l.trim();
            if t.contains("fn ") && t.ends_with('{') {
                held.clear();
            }
            let mut rest = t;
            while let Some(p) = rest.find(".lock()") {
                let before = &rest[..p];
                let lock: String = before
                    .chars()
                    .rev()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.')
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                let lock = lock.trim_start_matches("self.").to_string();
                if !lock.is_empty() {
                    for h in &held {
                        if *h != lock {
                            pairs.push((h.clone(), lock.clone()));
                        }
                    }
                    if t.starts_with("let ") {
                        held.push(lock);
                    }
                }
                rest = &rest[p + 7..];
            }
            if t.starts_with("drop(") || t == "}" {
                held.pop();
            }
        }
    }
    Ok(pairs)
}

// =============================================================================
// CAP-520 600-slice posture sweep, git-diff re-sweep, signed seal, background sweeper
// =============================================================================

/// Per-file audit result kept by the sweep.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilePosture {
    pub content_sha256: String,
    pub findings: Vec<Finding>,
}

/// A resumable sweep over a repository split into `slices` slices.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PostureSweep {
    pub slices: Vec<Vec<String>>,
    /// Next slice to audit.
    pub cursor: usize,
    pub results: BTreeMap<String, FilePosture>,
}

/// The signed posture seal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureSeal {
    pub merkle_root: String,
    pub files: usize,
    pub findings: usize,
    pub by_cwe: BTreeMap<String, usize>,
    pub public_key_hex: String,
    pub signature_hex: String,
}

/// The auditors a posture sweep runs on every file.
pub fn audit_one_file(path: &str, text: &str) -> Result<Vec<Finding>> {
    let mut m = SourceMap::new();
    m.insert(path.to_string(), text.to_string());
    let mut f = audit_alloc_arithmetic(&m)?;
    f.extend(audit_toctou(&m)?);
    f.extend(audit_crypto_misuse(&m)?);
    f.extend(audit_portability(&m)?);
    f.extend(audit_cancel_safety(&m)?);
    f.sort();
    Ok(f)
}

fn leaf(path: &str, p: &FilePosture) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"NEXUS-POSTURE-LEAF-V1\0");
    h.update((path.len() as u64).to_le_bytes());
    h.update(path.as_bytes());
    h.update(p.content_sha256.as_bytes());
    h.update(serde_json::to_vec(&p.findings)?);
    Ok(h.finalize().into())
}

fn merkle(mut level: Vec<[u8; 32]>) -> [u8; 32] {
    if level.is_empty() {
        return Sha256::digest(b"NEXUS-POSTURE-EMPTY").into();
    }
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|c| {
                let mut h = Sha256::new();
                h.update([1u8]);
                h.update(c[0]);
                h.update(c.get(1).unwrap_or(&c[0]));
                h.finalize().into()
            })
            .collect();
    }
    level[0]
}

impl PostureSweep {
    /// Plans `slices` (1..=600) slices over the files, round-robin by path order.
    pub fn plan(files: &SourceMap, slices: usize) -> Result<Self> {
        check_caps(files)?;
        if !(1..=600).contains(&slices) {
            return Err(bad("posture: 1..600 slices"));
        }
        let mut s = vec![Vec::new(); slices.min(files.len().max(1))];
        let n = s.len();
        for (i, p) in files.keys().enumerate() {
            s[i % n].push(p.clone());
        }
        Ok(Self {
            slices: s,
            cursor: 0,
            results: BTreeMap::new(),
        })
    }
    pub fn done(&self) -> bool {
        self.cursor >= self.slices.len()
    }
    /// Audits up to `max_slices` slices; returns how many were done.
    pub fn step(&mut self, files: &SourceMap, max_slices: usize) -> Result<usize> {
        let mut n = 0;
        while n < max_slices && !self.done() {
            for p in self.slices[self.cursor].clone() {
                if let Some(t) = files.get(&p) {
                    self.results.insert(
                        p.clone(),
                        FilePosture {
                            content_sha256: hex::encode(Sha256::digest(t.as_bytes())),
                            findings: audit_one_file(&p, t)?,
                        },
                    );
                }
            }
            self.cursor += 1;
            n += 1;
        }
        Ok(n)
    }
    /// Writes the checkpoint atomically (temp + fsync + rename).
    pub fn save(&self, path: &std::path::Path) -> Result<()> {
        use std::io::Write;
        let tmp = path.with_extension("tmp");
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&serde_json::to_vec(self)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let b = std::fs::read(path)?;
        if b.len() > 256 * 1024 * 1024 {
            return Err(bad("posture: checkpoint too large"));
        }
        Ok(serde_json::from_slice(&b)?)
    }
    /// git-diff re-sweep: re-audits only `changed` paths (deleted ones are dropped). Returns the
    /// number of files re-audited. Unchanged files keep their results.
    pub fn resweep(&mut self, files: &SourceMap, changed: &[String]) -> Result<usize> {
        let mut n = 0;
        for p in changed {
            match files.get(p) {
                Some(t) => {
                    let sha = hex::encode(Sha256::digest(t.as_bytes()));
                    if self
                        .results
                        .get(p)
                        .map(|r| r.content_sha256 != sha)
                        .unwrap_or(true)
                    {
                        self.results.insert(
                            p.clone(),
                            FilePosture {
                                content_sha256: sha,
                                findings: audit_one_file(p, t)?,
                            },
                        );
                        n += 1;
                    }
                }
                None => {
                    self.results.remove(p);
                }
            }
        }
        Ok(n)
    }
    /// Merkle root over every file's (path, content hash, findings).
    pub fn root(&self) -> Result<[u8; 32]> {
        let leaves: Result<Vec<[u8; 32]>> = self.results.iter().map(|(p, r)| leaf(p, r)).collect();
        Ok(merkle(leaves?))
    }
    /// Signs the seal (ECDSA P-256, ring). Refused until the sweep is complete.
    pub fn seal(&self, pkcs8: &[u8]) -> Result<PostureSeal> {
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};
        if !self.done() {
            return Err(bad("posture: sweep not complete"));
        }
        let rng = ring::rand::SystemRandom::new();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8, &rng)
            .map_err(|_| RuntimeError::Security("posture: bad key".into()))?;
        let root = self.root()?;
        let mut by_cwe = BTreeMap::new();
        let mut total = 0;
        for r in self.results.values() {
            for f in &r.findings {
                *by_cwe.entry(f.cwe.clone()).or_insert(0) += 1;
                total += 1;
            }
        }
        let msg = seal_message(&root, self.results.len(), total, &by_cwe)?;
        let sig = kp
            .sign(&rng, &msg)
            .map_err(|_| RuntimeError::Security("posture: sign failed".into()))?;
        Ok(PostureSeal {
            merkle_root: hex::encode(root),
            files: self.results.len(),
            findings: total,
            by_cwe,
            public_key_hex: hex::encode(kp.public_key().as_ref()),
            signature_hex: hex::encode(sig.as_ref()),
        })
    }
}

fn seal_message(
    root: &[u8; 32],
    files: usize,
    findings: usize,
    by_cwe: &BTreeMap<String, usize>,
) -> Result<Vec<u8>> {
    let mut m = b"NEXUS-POSTURE-SEAL-V1\0".to_vec();
    m.extend_from_slice(root);
    m.extend_from_slice(&(files as u64).to_le_bytes());
    m.extend_from_slice(&(findings as u64).to_le_bytes());
    m.extend_from_slice(&serde_json::to_vec(by_cwe)?);
    Ok(m)
}

/// Verifies a seal against the trusted key AND the current sweep state (recomputes the root).
pub fn verify_posture_seal(
    seal: &PostureSeal,
    sweep: &PostureSweep,
    trusted_key_hex: &str,
) -> Result<()> {
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
    if seal.public_key_hex != trusted_key_hex {
        return Err(RuntimeError::Security("posture: untrusted signer".into()));
    }
    let root = sweep.root()?;
    if hex::encode(root) != seal.merkle_root {
        return Err(RuntimeError::Security(
            "posture: repository changed since the seal".into(),
        ));
    }
    let msg = seal_message(&root, seal.files, seal.findings, &seal.by_cwe)?;
    let pk = hex::decode(&seal.public_key_hex).map_err(|_| bad("hex"))?;
    let sig = hex::decode(&seal.signature_hex).map_err(|_| bad("hex"))?;
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, pk)
        .verify(&msg, &sig)
        .map_err(|_| RuntimeError::Security("posture: bad signature".into()))
}

/// Background sweeper: a thread that advances a sweep one slice at a time, only while
/// `is_idle()` returns true, saving the checkpoint after every slice; stops on `stop`.
pub struct BackgroundSweeper {
    pub stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<Result<PostureSweep>>>,
}

impl BackgroundSweeper {
    /// Starts the thread. `pause_ms` is the wait between idle checks (>= 1).
    pub fn start(
        mut sweep: PostureSweep,
        files: SourceMap,
        checkpoint: std::path::PathBuf,
        is_idle: impl Fn() -> bool + Send + 'static,
        pause_ms: u64,
    ) -> Self {
        use std::sync::atomic::Ordering;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = stop.clone();
        let handle = std::thread::spawn(move || {
            while !s2.load(Ordering::Relaxed) && !sweep.done() {
                if is_idle() {
                    sweep.step(&files, 1)?;
                    sweep.save(&checkpoint)?;
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(pause_ms.max(1)));
                }
            }
            Ok(sweep)
        });
        Self {
            stop,
            handle: Some(handle),
        }
    }
    /// Stops (or waits for completion) and returns the sweep state.
    pub fn join(mut self, stop_now: bool) -> Result<PostureSweep> {
        if stop_now {
            self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        self.handle
            .take()
            .ok_or_else(|| bad("sweeper already joined"))?
            .join()
            .map_err(|_| bad("sweeper thread panicked"))?
    }
}

/// Idle probe for Linux: 1-minute load average per CPU below `max_load_per_cpu`.
pub fn linux_idle_probe(max_load_per_cpu: f64) -> bool {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1) as f64;
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|s| {
            s.split_whitespace()
                .next()
                .and_then(|x| x.parse::<f64>().ok())
        })
        .map(|l| l / cpus < max_load_per_cpu)
        .unwrap_or(false)
}
