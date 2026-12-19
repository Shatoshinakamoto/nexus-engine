// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/twin.rs
// Purpose: Holographic codebase digital twin (CAP-246, CAP-247, API CAP-539). Rust source
//          files are parsed with `syn` (a real Rust parser, the one proc-macros use) into
//            - nx_twin_ast      item-level AST nodes (mod/fn/impl/struct/enum/trait/...)
//            - nx_twin_symbols  definitions with qualified names and lines
//            - nx_twin_calls    caller -> callee call edges (incl. calls inside macros)
//            - nx_twin_taint    intra-function source -> sink data flows
//          Each file is SHA-256 hashed; a sync re-parses only files whose hash changed and
//          keeps a Merkle root over (path, hash) leaves. `twin_impact` walks the call graph
//          backwards with a recursive CTE to give the refactor blast radius.
// Inputs:  file paths + contents sent by the caller (never read from disk here), symbol
//          names, depths.
// Outputs: sync reports, symbol info, impact sets, Merkle root.
// Security controls:
//   - CWE-22: paths are relative, allow-listed characters, no `..`, no absolute or drive
//     paths; this module never opens files, it only stores what the caller sent.
//   - CWE-400: per-file size cap (1 MiB), file-count cap per sync (5,000), depth cap (8);
//     proc-macro2's thread-local span map is cleared after every parse.
//   - CWE-89: bound parameters only.
//   - Name-based call resolution over-approximates (no type inference): impact sets are an
//     upper bound, which is the safe direction for blast-radius warnings.
// Dependencies: syn 2.0.119 (full, visit, parsing, printing), proc-macro2 1.0.107
//          (span-locations for line numbers), sha2.
// =============================================================================

use super::{validate_tenant, SqliteNx, MAX_BODY_BYTES};
use crate::StoreError;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;
use syn::spanned::Spanned;
use syn::visit::Visit;

pub const MAX_FILES_PER_SYNC: usize = 5_000;
pub const MAX_IMPACT_DEPTH: usize = 8;

/// Call paths (suffix match on `a::b::c`) whose result is untrusted data.
pub const TAINT_SOURCE_CALLS: &[&str] = &[
    "env::var",
    "env::var_os",
    "env::args",
    "env::args_os",
    "io::stdin",
];
/// Methods that write untrusted data into their `&mut x` argument.
pub const TAINT_SOURCE_FILL_METHODS: &[&str] = &["read_line", "read_to_string", "read_to_end"];
/// Call paths that are dangerous with untrusted arguments.
pub const TAINT_SINK_CALLS: &[&str] = &[
    "Command::new",
    "fs::remove_file",
    "fs::remove_dir_all",
    "fs::write",
    "fs::read_to_string",
    "File::create",
    "File::open",
];
/// Method names that are dangerous with untrusted arguments.
pub const TAINT_SINK_METHODS: &[&str] = &[
    "arg",
    "args",
    "execute",
    "execute_batch",
    "query",
    "prepare",
    "current_dir",
];

/// A file sent to the twin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TwinFile {
    pub path: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AstNode {
    pub node_id: u32,
    pub parent_id: Option<u32>,
    pub kind: String,
    pub name: String,
    pub line_start: usize,
    pub line_end: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Symbol {
    pub path: String,
    pub qual_name: String,
    pub short_name: String,
    pub kind: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CallEdge {
    pub path: String,
    pub caller: String,
    pub callee_short: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TaintFlow {
    pub path: String,
    pub function: String,
    pub variable: String,
    pub source: String,
    pub sink: String,
    pub line: usize,
}

/// Everything extracted from one file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ParsedFile {
    pub ast: Vec<AstNode>,
    pub symbols: Vec<Symbol>,
    pub calls: Vec<CallEdge>,
    pub taint: Vec<TaintFlow>,
    /// Named struct fields with their type text (CAP-275 cross-repo contract checks).
    pub fields: Vec<StructField>,
}

/// One named field of a struct, with its type as written in the source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructField {
    pub struct_name: String,
    pub field: String,
    /// Type text with whitespace removed (e.g. `Option<u64>`).
    pub ty: String,
    pub line: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SyncReport {
    pub parsed: Vec<String>,
    pub unchanged: usize,
    pub removed: Vec<String>,
    /// (path, short reason); the file's previous index is kept.
    pub failed: Vec<(String, String)>,
    pub merkle_root: String,
    pub elapsed_us: u128,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SymbolInfo {
    pub definitions: Vec<Symbol>,
    pub callers: Vec<CallEdge>,
    pub callees: Vec<CallEdge>,
    pub taint: Vec<TaintFlow>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Impact {
    /// (short name, hops from the target); hop 0 = the target itself.
    pub names: Vec<(String, usize)>,
    /// Definitions of the impacted names.
    pub symbols: Vec<Symbol>,
    /// Files holding an impacted definition or call site.
    pub files: Vec<String>,
}

/// Validates a workspace-relative source path.
///
/// # Security
/// Allow-list + no traversal (CWE-22); only `.rs` files are parsed.
pub fn validate_twin_path(p: &str) -> Result<(), StoreError> {
    let ok = !p.is_empty()
        && p.len() <= 512
        && p.ends_with(".rs")
        && !p.starts_with('/')
        && !p.contains('\\')
        && !p.contains(':')
        && p.split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
        && p.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'));
    if ok {
        Ok(())
    } else {
        Err(StoreError::Validation(
            "path must be a relative .rs path of [A-Za-z0-9_./-] without '..'".into(),
        ))
    }
}

fn path_string(p: &syn::Path) -> String {
    p.segments
        .iter()
        .map(|s| s.ident.to_string())
        .collect::<Vec<_>>()
        .join("::")
}

fn suffix_match(path: &str, list: &[&str]) -> Option<String> {
    list.iter()
        .find(|s| {
            path == **s || path.ends_with(&format!("::{s}")) || (!s.contains("::") && path == **s)
        })
        .map(|s| s.to_string())
}

/// Collects every identifier bound by a pattern.
fn pat_idents(p: &syn::Pat, out: &mut Vec<String>) {
    match p {
        syn::Pat::Ident(i) => out.push(i.ident.to_string()),
        syn::Pat::Tuple(t) => t.elems.iter().for_each(|e| pat_idents(e, out)),
        syn::Pat::TupleStruct(t) => t.elems.iter().for_each(|e| pat_idents(e, out)),
        syn::Pat::Struct(s) => s.fields.iter().for_each(|f| pat_idents(&f.pat, out)),
        syn::Pat::Type(t) => pat_idents(&t.pat, out),
        syn::Pat::Reference(r) => pat_idents(&r.pat, out),
        syn::Pat::Slice(s) => s.elems.iter().for_each(|e| pat_idents(e, out)),
        _ => {}
    }
}

/// Finds the first taint reaching an expression: a source call inside it, or a tainted var.
struct TaintProbe<'a> {
    tainted: &'a BTreeMap<String, String>,
    hit: Option<(String, String)>,
}

impl<'ast> Visit<'ast> for TaintProbe<'_> {
    fn visit_expr_call(&mut self, c: &'ast syn::ExprCall) {
        if self.hit.is_none() {
            if let syn::Expr::Path(p) = &*c.func {
                if let Some(s) = suffix_match(&path_string(&p.path), TAINT_SOURCE_CALLS) {
                    self.hit = Some(("<direct>".into(), s));
                }
            }
        }
        syn::visit::visit_expr_call(self, c);
    }
    fn visit_expr_path(&mut self, p: &'ast syn::ExprPath) {
        if self.hit.is_none() && p.path.segments.len() == 1 {
            let id = p.path.segments[0].ident.to_string();
            if let Some(src) = self.tainted.get(&id) {
                self.hit = Some((id, src.clone()));
            }
        }
    }
    fn visit_expr_closure(&mut self, _: &'ast syn::ExprClosure) {}
    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        for e in macro_exprs(m) {
            self.visit_expr(&e);
        }
    }
}

fn expr_taint(e: &syn::Expr, tainted: &BTreeMap<String, String>) -> Option<(String, String)> {
    let mut p = TaintProbe { tainted, hit: None };
    p.visit_expr(e);
    p.hit
}

/// Parses macro arguments as comma-separated expressions (println!, format!, vec!, assert!).
fn macro_exprs(m: &syn::Macro) -> Vec<syn::Expr> {
    use syn::punctuated::Punctuated;
    m.parse_body_with(Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated)
        .map(|p| p.into_iter().collect())
        .unwrap_or_default()
}

/// Walks one function body: call edges + taint flows.
struct FnWalker<'a> {
    path: &'a str,
    caller: String,
    tainted: BTreeMap<String, String>,
    calls: Vec<CallEdge>,
    taint: Vec<TaintFlow>,
}

impl FnWalker<'_> {
    fn edge(&mut self, callee: String, line: usize) {
        self.calls.push(CallEdge {
            path: self.path.to_string(),
            caller: self.caller.clone(),
            callee_short: callee,
            line,
        });
    }
    fn sink(&mut self, sink: String, args: &[&syn::Expr], line: usize) {
        for a in args {
            if let Some((var, source)) = expr_taint(a, &self.tainted) {
                self.taint.push(TaintFlow {
                    path: self.path.to_string(),
                    function: self.caller.clone(),
                    variable: var,
                    source,
                    sink: sink.clone(),
                    line,
                });
                return;
            }
        }
    }
}

impl<'ast> Visit<'ast> for FnWalker<'_> {
    fn visit_local(&mut self, l: &'ast syn::Local) {
        if let Some(init) = &l.init {
            self.visit_expr(&init.expr);
            if let Some(d) = &init.diverge {
                self.visit_expr(&d.1);
            }
            if let Some((_, src)) = expr_taint(&init.expr, &self.tainted) {
                let mut ids = Vec::new();
                pat_idents(&l.pat, &mut ids);
                for id in ids {
                    self.tainted.insert(id, src.clone());
                }
            }
        }
    }
    fn visit_expr_assign(&mut self, a: &'ast syn::ExprAssign) {
        self.visit_expr(&a.right);
        if let (syn::Expr::Path(p), Some((_, src))) =
            (&*a.left, expr_taint(&a.right, &self.tainted))
        {
            if p.path.segments.len() == 1 {
                self.tainted
                    .insert(p.path.segments[0].ident.to_string(), src);
            }
        }
    }
    fn visit_expr_call(&mut self, c: &'ast syn::ExprCall) {
        if let syn::Expr::Path(p) = &*c.func {
            let full = path_string(&p.path);
            let line = c.span().start().line;
            if let Some(last) = p.path.segments.last() {
                self.edge(last.ident.to_string(), line);
            }
            if let Some(s) = suffix_match(&full, TAINT_SINK_CALLS) {
                let args: Vec<&syn::Expr> = c.args.iter().collect();
                self.sink(s, &args, line);
            }
        }
        syn::visit::visit_expr_call(self, c);
    }
    fn visit_expr_method_call(&mut self, m: &'ast syn::ExprMethodCall) {
        let name = m.method.to_string();
        let line = m.method.span().start().line;
        self.edge(name.clone(), line);
        if TAINT_SOURCE_FILL_METHODS.contains(&name.as_str()) {
            for a in &m.args {
                if let syn::Expr::Reference(r) = a {
                    if let syn::Expr::Path(p) = &*r.expr {
                        if p.path.segments.len() == 1 {
                            self.tainted.insert(
                                p.path.segments[0].ident.to_string(),
                                format!("io::{name}"),
                            );
                        }
                    }
                }
            }
        }
        if TAINT_SINK_METHODS.contains(&name.as_str()) {
            let args: Vec<&syn::Expr> = m.args.iter().collect();
            self.sink(format!(".{name}"), &args, line);
        }
        syn::visit::visit_expr_method_call(self, m);
    }
    fn visit_macro(&mut self, m: &'ast syn::Macro) {
        for e in macro_exprs(m) {
            self.visit_expr(&e);
        }
    }
    // Nested items are visited by the item walker, not as part of this body.
    fn visit_item(&mut self, _: &'ast syn::Item) {}
}

/// Walks items: AST nodes, symbols, and one FnWalker per function body.
struct ItemWalker<'a> {
    path: &'a str,
    scope: Vec<String>,
    parents: Vec<u32>,
    out: ParsedFile,
}

impl ItemWalker<'_> {
    fn qual(&self, name: &str) -> String {
        if self.scope.is_empty() {
            name.to_string()
        } else {
            format!("{}::{name}", self.scope.join("::"))
        }
    }
    fn node(&mut self, kind: &str, name: &str, span: proc_macro2::Span) -> u32 {
        let id = self.out.ast.len() as u32 + 1;
        self.out.ast.push(AstNode {
            node_id: id,
            parent_id: self.parents.last().copied(),
            kind: kind.into(),
            name: name.into(),
            line_start: span.start().line,
            line_end: span.end().line,
        });
        id
    }
    fn symbol(&mut self, kind: &str, ident: &syn::Ident) {
        let short = ident.to_string();
        self.out.symbols.push(Symbol {
            path: self.path.to_string(),
            qual_name: self.qual(&short),
            short_name: short,
            kind: kind.into(),
            line: ident.span().start().line,
        });
    }
    fn body(&mut self, ident: &syn::Ident, block: &syn::Block) {
        let mut w = FnWalker {
            path: self.path,
            caller: self.qual(&ident.to_string()),
            tainted: BTreeMap::new(),
            calls: Vec::new(),
            taint: Vec::new(),
        };
        w.visit_block(block);
        self.out.calls.extend(w.calls);
        self.out.taint.extend(w.taint);
        // Items nested in the body (inner fns) are walked as items.
        for st in &block.stmts {
            if let syn::Stmt::Item(it) = st {
                self.visit_item(it);
            }
        }
    }
}

fn type_name(t: &syn::Type) -> String {
    match t {
        syn::Type::Path(p) => p
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_else(|| "_".into()),
        syn::Type::Reference(r) => type_name(&r.elem),
        _ => "_".into(),
    }
}

impl<'ast> Visit<'ast> for ItemWalker<'_> {
    fn visit_item_mod(&mut self, m: &'ast syn::ItemMod) {
        let id = self.node("mod", &m.ident.to_string(), m.span());
        self.symbol("mod", &m.ident);
        self.scope.push(m.ident.to_string());
        self.parents.push(id);
        if let Some((_, items)) = &m.content {
            for it in items {
                self.visit_item(it);
            }
        }
        self.parents.pop();
        self.scope.pop();
    }
    fn visit_item_fn(&mut self, f: &'ast syn::ItemFn) {
        let id = self.node("fn", &f.sig.ident.to_string(), f.span());
        self.symbol("fn", &f.sig.ident);
        self.parents.push(id);
        self.body(&f.sig.ident, &f.block);
        self.parents.pop();
    }
    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        let ty = type_name(&i.self_ty);
        let id = self.node("impl", &ty, i.span());
        self.scope.push(ty);
        self.parents.push(id);
        for it in &i.items {
            if let syn::ImplItem::Fn(f) = it {
                let fid = self.node("method", &f.sig.ident.to_string(), f.span());
                self.symbol("method", &f.sig.ident);
                self.parents.push(fid);
                self.body(&f.sig.ident, &f.block);
                self.parents.pop();
            }
        }
        self.parents.pop();
        self.scope.pop();
    }
    fn visit_item_trait(&mut self, t: &'ast syn::ItemTrait) {
        let id = self.node("trait", &t.ident.to_string(), t.span());
        self.symbol("trait", &t.ident);
        self.scope.push(t.ident.to_string());
        self.parents.push(id);
        for it in &t.items {
            if let syn::TraitItem::Fn(f) = it {
                let fid = self.node("trait_fn", &f.sig.ident.to_string(), f.span());
                self.symbol("trait_fn", &f.sig.ident);
                if let Some(b) = &f.default {
                    self.parents.push(fid);
                    self.body(&f.sig.ident, b);
                    self.parents.pop();
                }
            }
        }
        self.parents.pop();
        self.scope.pop();
    }
    fn visit_item_struct(&mut self, s: &'ast syn::ItemStruct) {
        self.node("struct", &s.ident.to_string(), s.span());
        self.symbol("struct", &s.ident);
        if let syn::Fields::Named(named) = &s.fields {
            for f in named.named.iter().take(512) {
                if let Some(id) = &f.ident {
                    // Type text straight from the source span (span-locations), spaces removed.
                    let ty: String =
                        f.ty.span()
                            .source_text()
                            .unwrap_or_else(|| "_".into())
                            .chars()
                            .filter(|c| !c.is_whitespace())
                            .take(256)
                            .collect();
                    self.out.fields.push(StructField {
                        struct_name: s.ident.to_string(),
                        field: id.to_string(),
                        ty,
                        line: id.span().start().line,
                    });
                }
            }
        }
    }
    fn visit_item_enum(&mut self, e: &'ast syn::ItemEnum) {
        self.node("enum", &e.ident.to_string(), e.span());
        self.symbol("enum", &e.ident);
    }
    fn visit_item_type(&mut self, t: &'ast syn::ItemType) {
        self.node("type", &t.ident.to_string(), t.span());
        self.symbol("type", &t.ident);
    }
    fn visit_item_const(&mut self, c: &'ast syn::ItemConst) {
        self.node("const", &c.ident.to_string(), c.span());
        self.symbol("const", &c.ident);
    }
    fn visit_item_static(&mut self, s: &'ast syn::ItemStatic) {
        self.node("static", &s.ident.to_string(), s.span());
        self.symbol("static", &s.ident);
    }
}

/// Parses one Rust file into AST nodes, symbols, call edges and taint flows.
///
/// # Errors
/// `Validation` for a bad path, oversized content or a syntax error (message only, no source).
pub fn parse_rust(path: &str, content: &str) -> Result<ParsedFile, StoreError> {
    validate_twin_path(path)?;
    if content.len() > MAX_BODY_BYTES {
        return Err(StoreError::Validation("file larger than 1 MiB".into()));
    }
    let result = syn::parse_file(content);
    let out = match result {
        Ok(file) => {
            let mut w = ItemWalker {
                path,
                scope: Vec::new(),
                parents: Vec::new(),
                out: ParsedFile::default(),
            };
            for it in &file.items {
                w.visit_item(it);
            }
            Ok(w.out)
        }
        Err(e) => {
            let line = e.span().start().line;
            Err(StoreError::Validation(format!(
                "syntax error near line {line}"
            )))
        }
    };
    // SECURITY: free proc-macro2's thread-local source map so long-lived servers do not grow
    // without bound (CWE-400); all spans were already turned into line numbers above.
    proc_macro2::extra::invalidate_current_thread_spans();
    out
}

/// Merkle root over sorted (path, sha256) leaves; domain-separated leaf/node hashing.
pub fn merkle_root(files: &BTreeMap<String, String>) -> String {
    let mut level: Vec<[u8; 32]> = files
        .iter()
        .map(|(p, h)| {
            let mut d = Sha256::new();
            d.update(b"nx-twin-leaf\0");
            d.update(p.as_bytes());
            d.update([0u8]);
            d.update(h.as_bytes());
            d.finalize().into()
        })
        .collect();
    if level.is_empty() {
        return hex::encode(Sha256::digest(b"nx-twin-empty"));
    }
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|c| {
                if c.len() == 1 {
                    c[0]
                } else {
                    let mut d = Sha256::new();
                    d.update(b"nx-twin-node\0");
                    d.update(c[0]);
                    d.update(c[1]);
                    d.finalize().into()
                }
            })
            .collect();
    }
    hex::encode(level[0])
}

fn last_segment(q: &str) -> String {
    q.rsplit("::").next().unwrap_or(q).to_string()
}

impl SqliteNx {
    /// Syncs files into the twin. Unchanged files (same SHA-256) are skipped; changed ones are
    /// re-parsed and their rows replaced in one transaction. With `remove_missing`, files the
    /// twin knows but the call did not send are removed (full re-index mode).
    pub fn twin_sync(
        &self,
        tenant: &str,
        files: &[TwinFile],
        remove_missing: bool,
    ) -> Result<SyncReport, StoreError> {
        validate_tenant(tenant)?;
        if files.len() > MAX_FILES_PER_SYNC {
            return Err(StoreError::Validation(format!(
                "at most {MAX_FILES_PER_SYNC} files per sync"
            )));
        }
        let t0 = Instant::now();
        let mut report = SyncReport::default();
        let mut conn = self.lock();
        let tx = crate::conncell::begin_write(&mut conn, TransactionBehavior::Immediate)?;
        let mut sent = BTreeSet::new();
        let total = files.len() as f64;
        for (fi, f) in files.iter().enumerate() {
            // Telemetry (off unless enabled): files processed / total; counts only, no paths (CWE-200).
            crate::telemetry::publish(
                "db.twin_sync",
                "sync",
                crate::telemetry::TelemetryKind::Progress,
                fi as f64,
                Some(total),
                false,
            );
            validate_twin_path(&f.path)?;
            if !sent.insert(f.path.clone()) {
                return Err(StoreError::Validation("duplicate path in one sync".into()));
            }
            let hash = hex::encode(Sha256::digest(f.content.as_bytes()));
            let old: Option<String> = tx
                .query_row(
                    "SELECT sha256 FROM nx_twin_files WHERE tenant = ?1 AND path = ?2",
                    params![tenant, f.path],
                    |r| r.get(0),
                )
                .optional()?;
            if old.as_deref() == Some(hash.as_str()) {
                report.unchanged += 1;
                continue;
            }
            let parsed = match parse_rust(&f.path, &f.content) {
                Ok(p) => p,
                Err(e) => {
                    report.failed.push((f.path.clone(), e.to_string()));
                    continue;
                }
            };
            Self::twin_delete_file(&tx, tenant, &f.path)?;
            Self::twin_insert_file(&tx, tenant, &f.path, &hash, &parsed)?;
            report.parsed.push(f.path.clone());
        }
        if remove_missing {
            let known: Vec<String> = {
                let mut st =
                    tx.prepare("SELECT path FROM nx_twin_files WHERE tenant = ?1 ORDER BY path")?;
                let v = st
                    .query_map(params![tenant], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                v
            };
            for p in known {
                if !sent.contains(&p) {
                    Self::twin_delete_file(&tx, tenant, &p)?;
                    report.removed.push(p);
                }
            }
        }
        report.merkle_root = Self::twin_root_tx(&tx, tenant)?;
        tx.commit()?;
        // Telemetry: done only after the commit succeeded, so a viewer never sees a sync that rolled back as done.
        crate::telemetry::publish(
            "db.twin_sync",
            "sync",
            crate::telemetry::TelemetryKind::Progress,
            total,
            Some(total),
            true,
        );
        report.elapsed_us = t0.elapsed().as_micros();
        Ok(report)
    }

    /// File-save hook (CAP-247): re-index exactly one saved file.
    pub fn twin_on_save(
        &self,
        tenant: &str,
        path: &str,
        content: &str,
    ) -> Result<SyncReport, StoreError> {
        self.twin_sync(
            tenant,
            &[TwinFile {
                path: path.into(),
                content: content.into(),
            }],
            false,
        )
    }

    fn twin_delete_file(
        tx: &rusqlite::Connection,
        tenant: &str,
        path: &str,
    ) -> Result<(), StoreError> {
        for t in [
            "nx_twin_files",
            "nx_twin_ast",
            "nx_twin_symbols",
            "nx_twin_calls",
            "nx_twin_taint",
            "nx_twin_fields",
        ] {
            // Table names come from the fixed list above, never from input.
            // SECURITY: table names are constants from the loop list; values bound (CWE-89).
            tx.execute(
                &format!("DELETE FROM {t} WHERE tenant = ?1 AND path = ?2"),
                params![tenant, path],
            )?;
        }
        Ok(())
    }

    fn twin_insert_file(
        tx: &rusqlite::Connection,
        tenant: &str,
        path: &str,
        hash: &str,
        p: &ParsedFile,
    ) -> Result<(), StoreError> {
        tx.execute(
            "INSERT INTO nx_twin_files (tenant, path, sha256) VALUES (?1,?2,?3)",
            params![tenant, path, hash],
        )?;
        let mut st = tx.prepare_cached(
            "INSERT INTO nx_twin_ast (tenant, path, node_id, parent_id, kind, name, line_start, line_end) VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        )?;
        for n in &p.ast {
            st.execute(params![
                tenant,
                path,
                n.node_id,
                n.parent_id,
                n.kind,
                n.name,
                n.line_start as i64,
                n.line_end as i64
            ])?;
        }
        let mut st = tx.prepare_cached(
            "INSERT INTO nx_twin_symbols (tenant, path, qual_name, short_name, kind, line) VALUES (?1,?2,?3,?4,?5,?6)",
        )?;
        for s in &p.symbols {
            st.execute(params![
                tenant,
                path,
                s.qual_name,
                s.short_name,
                s.kind,
                s.line as i64
            ])?;
        }
        let mut st = tx.prepare_cached(
            "INSERT INTO nx_twin_calls (tenant, path, caller, caller_short, callee_short, line) VALUES (?1,?2,?3,?4,?5,?6)",
        )?;
        for c in &p.calls {
            st.execute(params![
                tenant,
                path,
                c.caller,
                last_segment(&c.caller),
                c.callee_short,
                c.line as i64
            ])?;
        }
        let mut st = tx.prepare_cached(
            "INSERT INTO nx_twin_taint (tenant, path, function, variable, source, sink, line) VALUES (?1,?2,?3,?4,?5,?6,?7)",
        )?;
        for t in &p.taint {
            st.execute(params![
                tenant,
                path,
                t.function,
                t.variable,
                t.source,
                t.sink,
                t.line as i64
            ])?;
        }
        let mut st = tx.prepare_cached(
            "INSERT INTO nx_twin_fields (tenant, path, struct_name, field, ty, line) VALUES (?1,?2,?3,?4,?5,?6)",
        )?;
        for f in &p.fields {
            st.execute(params![
                tenant,
                path,
                f.struct_name,
                f.field,
                f.ty,
                f.line as i64
            ])?;
        }
        Ok(())
    }

    fn twin_root_tx(tx: &rusqlite::Connection, tenant: &str) -> Result<String, StoreError> {
        let mut st = tx.prepare("SELECT path, sha256 FROM nx_twin_files WHERE tenant = ?1")?;
        let files: BTreeMap<String, String> = st
            .query_map(params![tenant], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        Ok(merkle_root(&files))
    }

    /// Current Merkle root of the tenant's twin.
    pub fn twin_merkle_root(&self, tenant: &str) -> Result<String, StoreError> {
        validate_tenant(tenant)?;
        let conn = self.lock();
        Self::twin_root_tx(&conn, tenant)
    }

    /// Definitions, callers, callees and taint flows for a short or qualified name.
    pub fn twin_query(&self, tenant: &str, name: &str) -> Result<SymbolInfo, StoreError> {
        validate_tenant(tenant)?;
        if name.is_empty() || name.len() > 256 {
            return Err(StoreError::Validation("name must be 1..=256 bytes".into()));
        }
        let short = last_segment(name);
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT path, qual_name, short_name, kind, line FROM nx_twin_symbols WHERE tenant = ?1 \
             AND (qual_name = ?2 OR short_name = ?2) ORDER BY path, line",
        )?;
        let definitions = st
            .query_map(params![tenant, name], |r| {
                Ok(Symbol {
                    path: r.get(0)?,
                    qual_name: r.get(1)?,
                    short_name: r.get(2)?,
                    kind: r.get(3)?,
                    line: r.get::<_, i64>(4)? as usize,
                })
            })?
            .collect::<Result<_, _>>()?;
        let edge = |r: &rusqlite::Row<'_>| -> rusqlite::Result<CallEdge> {
            Ok(CallEdge {
                path: r.get(0)?,
                caller: r.get(1)?,
                callee_short: r.get(2)?,
                line: r.get::<_, i64>(3)? as usize,
            })
        };
        let mut st = conn.prepare(
            "SELECT path, caller, callee_short, line FROM nx_twin_calls WHERE tenant = ?1 AND callee_short = ?2 ORDER BY path, line",
        )?;
        let callers = st
            .query_map(params![tenant, short], edge)?
            .collect::<Result<_, _>>()?;
        let mut st = conn.prepare(
            "SELECT path, caller, callee_short, line FROM nx_twin_calls WHERE tenant = ?1 AND (caller = ?2 OR caller_short = ?2) ORDER BY path, line",
        )?;
        let callees = st
            .query_map(params![tenant, name], edge)?
            .collect::<Result<_, _>>()?;
        let mut st = conn.prepare(
            "SELECT path, function, variable, source, sink, line FROM nx_twin_taint WHERE tenant = ?1 \
             AND (function = ?2 OR function LIKE '%::' || ?3) ORDER BY path, line",
        )?;
        let taint = st
            .query_map(params![tenant, name, short], |r| {
                Ok(TaintFlow {
                    path: r.get(0)?,
                    function: r.get(1)?,
                    variable: r.get(2)?,
                    source: r.get(3)?,
                    sink: r.get(4)?,
                    line: r.get::<_, i64>(5)? as usize,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(SymbolInfo {
            definitions,
            callers,
            callees,
            taint,
        })
    }

    /// All taint flows in the tenant's twin.
    pub fn twin_taint_flows(&self, tenant: &str) -> Result<Vec<TaintFlow>, StoreError> {
        validate_tenant(tenant)?;
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT path, function, variable, source, sink, line FROM nx_twin_taint WHERE tenant = ?1 ORDER BY path, line, sink",
        )?;
        let v = st
            .query_map(params![tenant], |r| {
                Ok(TaintFlow {
                    path: r.get(0)?,
                    function: r.get(1)?,
                    variable: r.get(2)?,
                    source: r.get(3)?,
                    sink: r.get(4)?,
                    line: r.get::<_, i64>(5)? as usize,
                })
            })?
            .collect::<Result<_, _>>()?;
        Ok(v)
    }

    /// Blast radius: every function that transitively calls `name` within `depth` hops
    /// (reverse call graph, recursive CTE), their definitions and files.
    pub fn twin_impact(
        &self,
        tenant: &str,
        name: &str,
        depth: usize,
    ) -> Result<Impact, StoreError> {
        validate_tenant(tenant)?;
        if name.is_empty() || name.len() > 256 || depth > MAX_IMPACT_DEPTH {
            return Err(StoreError::Validation(format!(
                "name 1..=256 bytes, depth <= {MAX_IMPACT_DEPTH}"
            )));
        }
        let short = last_segment(name);
        let conn = self.lock();
        let mut st = conn.prepare(
            "WITH RECURSIVE up(name, hop) AS ( SELECT ?2, 0 \
               UNION SELECT c.caller_short, up.hop + 1 FROM up JOIN nx_twin_calls c \
                 ON c.tenant = ?1 AND c.callee_short = up.name WHERE up.hop < ?3) \
             SELECT name, MIN(hop) AS h FROM up GROUP BY name ORDER BY h, name",
        )?;
        let names: Vec<(String, usize)> = st
            .query_map(params![tenant, short, depth as i64], |r| {
                Ok((r.get(0)?, r.get::<_, i64>(1)? as usize))
            })?
            .collect::<Result<_, _>>()?;
        let set: BTreeSet<&str> = names.iter().map(|n| n.0.as_str()).collect();
        let mut symbols = Vec::new();
        let mut files = BTreeSet::new();
        let mut st = conn.prepare(
            "SELECT path, qual_name, short_name, kind, line FROM nx_twin_symbols WHERE tenant = ?1 AND short_name = ?2",
        )?;
        let mut cs = conn.prepare(
            "SELECT DISTINCT path FROM nx_twin_calls WHERE tenant = ?1 AND caller_short = ?2",
        )?;
        for n in &set {
            for s in st.query_map(params![tenant, n], |r| {
                Ok(Symbol {
                    path: r.get(0)?,
                    qual_name: r.get(1)?,
                    short_name: r.get(2)?,
                    kind: r.get(3)?,
                    line: r.get::<_, i64>(4)? as usize,
                })
            })? {
                let s = s?;
                files.insert(s.path.clone());
                symbols.push(s);
            }
            if *n != short {
                for p in cs.query_map(params![tenant, n], |r| r.get::<_, String>(0))? {
                    files.insert(p?);
                }
            }
        }
        symbols.sort();
        // Telemetry (off unless enabled): size of the impact set.
        crate::telemetry::publish(
            "db.twin",
            "impact",
            crate::telemetry::TelemetryKind::Coverage,
            names.len() as f64,
            None,
            true,
        );
        Ok(Impact {
            names,
            symbols,
            files: files.into_iter().collect(),
        })
    }
}
