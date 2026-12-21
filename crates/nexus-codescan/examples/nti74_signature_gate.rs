//! File: crates/nexus-codescan/examples/nti74_signature_gate.rs
//!
//! Purpose: NTI-74 gate (docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md): signature recall of `nexus pack
//! --signatures` against a real Rust parser (syn 2, `full`) over every `.rs` file of a source tree. For each item
//! the parser finds (functions, methods, trait methods, structs, enums, unions, traits, impls, modules, type
//! aliases, consts, statics, macro_rules), the oracle prints its header tokens (visibility, qualifiers, name,
//! generics, parameters, return type, where clause; no body); recall = share of those headers that appear in the
//! signature output with all whitespace and `//` comments removed. Compared: the old line heuristic (a copy of
//! the regex in claude-rust/core/src/pack.rs before NTI-74) and `nexus_codescan::signature_pieces`.
//!
//! Usage: cargo run -p nexus-codescan --example nti74_signature_gate --release -- ROOT [MISSES_OUT]
//! Output: one JSON line with counts and recall per method; optional file listing the misses of the new method.
//! Security: reads files only (no writes except MISSES_OUT); skips target/, node_modules/, .git/ and links.
//!
//! Security: developer probe/benchmark, never shipped or exposed to untrusted input (NIST SP 800-218 PW.8 test tooling).
//!
//! Dependencies: syn, quote (oracle), regex (old heuristic), nexus-codescan.

use quote::ToTokens;
use regex::Regex;
use std::path::{Path, PathBuf};

/// The pre-NTI-74 heuristic from pack.rs (Rust part), kept verbatim for the comparison.
fn old_signatures(text: &str) -> String {
    let re = Regex::new(r"^\s*(?:#\[|///|//!|(?:pub(?:\([^)]*\))?\s+)?(?:async\s+|unsafe\s+|const\s+|extern\s+\S+\s+)*(?:fn|struct|enum|trait|impl|mod|type|const|static|union|macro_rules!|use)\b)").unwrap();
    let mut out = String::new();
    for line in text.lines() {
        if re.is_match(line) {
            let keep = match line.find('{') {
                Some(i)
                    if !line.trim_start().starts_with("//")
                        && !line.trim_start().starts_with('*') =>
                {
                    format!("{} {{ ... }}", line[..i].trim_end())
                }
                _ => line.to_string(),
            };
            out.push_str(&keep);
            out.push('\n');
        }
    }
    out
}

/// Removes `//` comments (outside double-quoted strings) and all whitespace.
fn squash(s: &str) -> String {
    let mut out = String::new();
    for line in s.lines() {
        let mut in_str = false;
        let b = line.as_bytes();
        let mut cut = b.len();
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'\\' if in_str => i += 1,
                b'"' => in_str = !in_str,
                b'/' if !in_str && b.get(i + 1) == Some(&b'/') => {
                    cut = i;
                    break;
                }
                _ => {}
            }
            i += 1;
        }
        out.extend(line[..cut].chars().filter(|c| !c.is_whitespace()));
    }
    out
}

fn toks<T: ToTokens>(t: &T) -> String {
    t.to_token_stream()
        .to_string()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect()
}

fn generics_head(g: &syn::Generics) -> String {
    // Parameters only; the where clause is checked separately where it applies.
    let mut g2 = g.clone();
    g2.where_clause = None;
    toks(&g2)
}

/// Collects header strings for the items (recursing into modules, impls and traits).
fn collect(items: &[syn::Item], out: &mut Vec<(String, String)>) {
    for it in items {
        match it {
            syn::Item::Fn(f) => {
                out.push(("fn".into(), format!("{}{}", toks(&f.vis), toks(&f.sig))))
            }
            syn::Item::Struct(s) => out.push((
                "struct".into(),
                format!(
                    "{}struct{}{}",
                    toks(&s.vis),
                    s.ident,
                    generics_head(&s.generics)
                ),
            )),
            syn::Item::Enum(e) => out.push((
                "enum".into(),
                format!(
                    "{}enum{}{}",
                    toks(&e.vis),
                    e.ident,
                    generics_head(&e.generics)
                ),
            )),
            syn::Item::Union(u) => out.push((
                "union".into(),
                format!(
                    "{}union{}{}",
                    toks(&u.vis),
                    u.ident,
                    generics_head(&u.generics)
                ),
            )),
            syn::Item::Type(t) => out.push((
                "type".into(),
                format!(
                    "{}type{}{}",
                    toks(&t.vis),
                    t.ident,
                    generics_head(&t.generics)
                ),
            )),
            syn::Item::Const(c) => out.push((
                "const".into(),
                format!("{}const{}:{}", toks(&c.vis), c.ident, toks(&c.ty)),
            )),
            syn::Item::Static(s) => out.push((
                "static".into(),
                format!(
                    "{}static{}{}:{}",
                    toks(&s.vis),
                    toks(&s.mutability),
                    s.ident,
                    toks(&s.ty)
                ),
            )),
            syn::Item::Trait(t) => {
                out.push((
                    "trait".into(),
                    format!(
                        "{}{}trait{}{}",
                        toks(&t.vis),
                        toks(&t.unsafety),
                        t.ident,
                        generics_head(&t.generics)
                    ),
                ));
                for ti in &t.items {
                    if let syn::TraitItem::Fn(f) = ti {
                        out.push(("trait-fn".into(), toks(&f.sig)));
                    }
                }
            }
            syn::Item::Impl(i) => {
                let tr = i
                    .trait_
                    .as_ref()
                    .map(|(bang, p, _)| format!("{}{}for", toks(bang), toks(p)))
                    .unwrap_or_default();
                out.push((
                    "impl".into(),
                    format!(
                        "{}impl{}{}{}",
                        toks(&i.unsafety),
                        generics_head(&i.generics),
                        tr,
                        toks(&i.self_ty)
                    ),
                ));
                for ii in &i.items {
                    match ii {
                        syn::ImplItem::Fn(f) => {
                            out.push(("method".into(), format!("{}{}", toks(&f.vis), toks(&f.sig))))
                        }
                        syn::ImplItem::Const(c) => out.push((
                            "assoc-const".into(),
                            format!("{}const{}:{}", toks(&c.vis), c.ident, toks(&c.ty)),
                        )),
                        _ => {}
                    }
                }
            }
            syn::Item::Mod(m) => {
                out.push(("mod".into(), format!("{}mod{}", toks(&m.vis), m.ident)));
                if let Some((_, inner)) = &m.content {
                    collect(inner, out);
                }
            }
            syn::Item::Macro(m) if m.mac.path.is_ident("macro_rules") => {
                if let Some(id) = &m.ident {
                    out.push(("macro".into(), format!("macro_rules!{id}")));
                }
            }
            _ => {}
        }
    }
}

fn walk(dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.path());
    for e in entries {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() {
            continue;
        }
        if ft.is_dir() {
            if !matches!(
                name.as_str(),
                "target" | "node_modules" | ".git" | "HistoryTest"
            ) {
                walk(&p, files);
            }
        } else if name.ends_with(".rs") {
            files.push(p);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let root = PathBuf::from(args.get(1).expect("usage: ROOT [MISSES_OUT]"));
    let mut files = Vec::new();
    walk(&root, &mut files);
    let (mut parsed, mut skipped, mut total) = (0usize, 0usize, 0usize);
    let (mut hit_old, mut hit_new) = (0usize, 0usize);
    let mut by_kind: std::collections::BTreeMap<String, [usize; 3]> = Default::default();
    let mut misses = String::new();
    let (mut bytes_src, mut bytes_old, mut bytes_new) = (0usize, 0usize, 0usize);
    for f in &files {
        let Ok(text) = std::fs::read_to_string(f) else {
            continue;
        };
        if text.len() > 2 << 20 {
            continue;
        }
        let Ok(ast) = syn::parse_file(&text) else {
            skipped += 1;
            continue;
        };
        parsed += 1;
        let mut heads = Vec::new();
        collect(&ast.items, &mut heads);
        let old = old_signatures(&text);
        let new: String =
            nexus_codescan::signature_pieces(text.as_bytes(), nexus_codescan::Lang::Rust)
                .into_iter()
                .map(|p| p.text + "\n")
                .collect();
        bytes_src += text.len();
        bytes_old += old.len();
        bytes_new += new.len();
        let (so, sn) = (squash(&old), squash(&new));
        for (kind, h) in heads {
            total += 1;
            let e = by_kind.entry(kind.clone()).or_default();
            e[0] += 1;
            if so.contains(&h) {
                hit_old += 1;
                e[1] += 1;
            }
            if sn.contains(&h) {
                hit_new += 1;
                e[2] += 1;
            } else if misses.len() < 200_000 {
                misses.push_str(&format!(
                    "{}\t{kind}\t{h}\n",
                    f.strip_prefix(&root).unwrap_or(f).display()
                ));
            }
        }
    }
    if let Some(out) = args.get(2) {
        std::fs::write(out, misses).expect("write misses");
    }
    let kinds: Vec<String> = by_kind
        .iter()
        .map(|(k, v)| {
            format!(
                "\"{k}\":{{\"items\":{},\"old\":{},\"new\":{}}}",
                v[0], v[1], v[2]
            )
        })
        .collect();
    println!(
        "{{\"files\":{},\"parsed\":{parsed},\"unparsed\":{skipped},\"items\":{total},\"old_hits\":{hit_old},\"new_hits\":{hit_new},\"old_recall\":{:.4},\"new_recall\":{:.4},\"bytes\":{{\"source\":{bytes_src},\"old\":{bytes_old},\"new\":{bytes_new}}},\"by_kind\":{{{}}}}}",
        files.len(),
        hit_old as f64 / total.max(1) as f64,
        hit_new as f64 / total.max(1) as f64,
        kinds.join(",")
    );
}
