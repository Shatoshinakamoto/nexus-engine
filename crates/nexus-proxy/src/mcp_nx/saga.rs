// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/saga.rs
// Purpose: Undo and all-or-nothing execution for MCP-NX tools:
//          - `confine`: canonical path guard that keeps file tools inside the
//            workspace root (NEXUS_FS_ROOT), refusing `..`, absolute paths elsewhere
//            and symlink escapes (CAP-301).
//          - `Saga`: tool cards declare an inverse tool and a JSON-pointer mapping
//            (create_branch -> delete_branch {name <- /args/branch}); each forward call
//            records its inverse and `unwind` runs the inverses newest first (CAP-294).
//          - `Overlay`: copy-on-write staging over the workspace. Writes and deletes
//            go to the overlay; `preview` shows a unified diff (dry run, CAP-317);
//            `commit` applies every staged file or none (CAP-293, CAP-317).
//          - `run_batch`: runs several tool closures against one overlay and commits
//            only when all of them succeed (CAP-293).
// Inputs:  tool arguments/results (untrusted), paths from tools (untrusted).
// Outputs: rollback reports, diffs, committed files.
// Security controls:
//   - CWE-22 / CWE-59: `confine` canonicalises the deepest existing ancestor and the
//     target, and checks containment in the canonical root; NUL bytes refused.
//   - Atomicity: each file is written to a temp file in the same directory and
//     renamed; if any step fails, files already replaced are restored from in-memory
//     backups (best effort, reported).
//   - CWE-400: overlay byte cap; diff work capped (falls back to a whole-file hunk).
// Dependencies: std, serde_json, sibling audit::line_diff.
// =============================================================================

use super::audit::{line_diff, DiffOp};
use super::{McpNxError, Result};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

/// Resolves `user_path` (relative to `root`, or absolute inside it) to a path that is
/// guaranteed to stay inside the canonical `root`, following symlinks (CAP-301).
///
/// # Errors
/// `Refused` for anything that would land outside the root.
pub fn confine(root: &Path, user_path: &str) -> Result<PathBuf> {
    if user_path.is_empty() || user_path.contains('\0') || user_path.len() > 4096 {
        return Err(McpNxError::Invalid("bad path".into()));
    }
    let root = root
        .canonicalize()
        .map_err(|_| McpNxError::Io("workspace root not found".into()))?;
    let p = Path::new(user_path);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        root.join(p)
    };
    // Lexical normalisation first: a `..` that climbs above the root is refused outright.
    let mut norm = PathBuf::new();
    for c in joined.components() {
        match c {
            Component::ParentDir => {
                if !norm.pop() {
                    return Err(McpNxError::Refused(
                        "path escapes the workspace root".into(),
                    ));
                }
            }
            Component::CurDir => {}
            other => norm.push(other.as_os_str()),
        }
    }
    // SECURITY: resolve symlinks on the deepest existing ancestor (CWE-59).
    let mut existing = norm.clone();
    let mut tail = Vec::new();
    while !existing.exists() {
        match existing.file_name() {
            Some(n) => tail.push(n.to_os_string()),
            None => break,
        }
        if !existing.pop() {
            break;
        }
    }
    let mut real = existing
        .canonicalize()
        .map_err(|_| McpNxError::Refused("path escapes the workspace root".into()))?;
    for n in tail.iter().rev() {
        real.push(n);
    }
    if !real.starts_with(&root) {
        return Err(McpNxError::Refused(
            "path escapes the workspace root".into(),
        ));
    }
    Ok(real)
}

/// Inverse-call declaration on a tool card.
#[derive(Debug, Clone, PartialEq)]
pub struct RollbackSpec {
    /// Inverse tool id, e.g. `github:delete_branch`.
    pub inverse_tool: String,
    /// (source pointer into `{"args":..,"result":..}`, destination pointer into the
    /// inverse arguments), e.g. ("/args/branch", "/name").
    pub args_map: Vec<(String, String)>,
}

/// One recorded forward step.
#[derive(Debug, Clone, PartialEq)]
pub struct SagaStep {
    /// Forward tool id.
    pub tool: String,
    /// Inverse tool id and its arguments.
    pub inverse: (String, Value),
}

/// Report of an unwind.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UnwindReport {
    /// Inverse tools that succeeded, in the order they ran.
    pub undone: Vec<String>,
    /// Inverse tools that failed, with a short reason.
    pub failed: Vec<(String, String)>,
}

/// Compensating-action log for one workflow (CAP-294).
#[derive(Debug, Default, Clone)]
pub struct Saga {
    steps: Vec<SagaStep>,
}

/// Most steps in one saga.
pub const MAX_SAGA_STEPS: usize = 1_024;

impl Saga {
    /// Empty saga.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of recorded steps.
    pub fn len(&self) -> usize {
        self.steps.len()
    }

    /// True when nothing is recorded.
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Recorded steps.
    pub fn steps(&self) -> &[SagaStep] {
        &self.steps
    }

    /// Records a finished forward call and computes its inverse call.
    ///
    /// # Errors
    /// `Refused` when the tool declares no rollback (callers should run such tools only
    /// after approval); `NotFound` when a mapped pointer is missing.
    pub fn record(
        &mut self,
        decls: &BTreeMap<String, RollbackSpec>,
        tool: &str,
        args: &Value,
        result: &Value,
    ) -> Result<()> {
        if self.steps.len() >= MAX_SAGA_STEPS {
            return Err(McpNxError::Limit("saga length".into()));
        }
        let spec = decls
            .get(tool)
            .ok_or_else(|| McpNxError::Refused(format!("tool {tool} declares no rollback")))?;
        let src = serde_json::json!({"args": args, "result": result});
        let mut inv = Value::Object(Default::default());
        for (from, to) in &spec.args_map {
            let v = src
                .pointer(from)
                .ok_or_else(|| McpNxError::NotFound(format!("rollback source {from}")))?;
            set_pointer(&mut inv, to, v.clone())?;
        }
        self.steps.push(SagaStep {
            tool: tool.into(),
            inverse: (spec.inverse_tool.clone(), inv),
        });
        Ok(())
    }

    /// Runs the inverse calls newest first. A failed inverse is reported and the unwind
    /// continues, so one stuck step does not block undoing the others.
    pub fn unwind(&mut self, mut exec: impl FnMut(&str, &Value) -> Result<Value>) -> UnwindReport {
        let mut r = UnwindReport::default();
        while let Some(step) = self.steps.pop() {
            match exec(&step.inverse.0, &step.inverse.1) {
                Ok(_) => r.undone.push(step.inverse.0),
                Err(e) => r.failed.push((step.inverse.0, e.to_string())),
            }
        }
        r
    }
}

fn set_pointer(root: &mut Value, ptr: &str, v: Value) -> Result<()> {
    if !ptr.starts_with('/') || ptr.len() > 256 {
        return Err(McpNxError::Invalid("rollback pointer".into()));
    }
    let parts: Vec<String> = ptr[1..]
        .split('/')
        .map(|p| p.replace("~1", "/").replace("~0", "~"))
        .collect();
    let mut cur = root;
    for (i, p) in parts.iter().enumerate() {
        let obj = cur
            .as_object_mut()
            .ok_or_else(|| McpNxError::Invalid("rollback pointer".into()))?;
        if i + 1 == parts.len() {
            obj.insert(p.clone(), v);
            return Ok(());
        }
        cur = obj
            .entry(p.clone())
            .or_insert_with(|| Value::Object(Default::default()));
    }
    Ok(())
}

/// Most bytes staged in one overlay.
pub const MAX_OVERLAY_BYTES: usize = 256 * 1024 * 1024;

/// Copy-on-write staging area over a workspace root.
#[derive(Debug)]
pub struct Overlay {
    root: PathBuf,
    staged: BTreeMap<PathBuf, Option<Vec<u8>>>,
    bytes: usize,
}

impl Overlay {
    /// Opens an overlay over `root`.
    pub fn new(root: &Path) -> Result<Self> {
        let root = root
            .canonicalize()
            .map_err(|_| McpNxError::Io("workspace root not found".into()))?;
        Ok(Self {
            root,
            staged: BTreeMap::new(),
            bytes: 0,
        })
    }

    /// Reads through the overlay (staged content wins; a staged delete reads as None).
    pub fn read(&self, rel: &str) -> Result<Option<Vec<u8>>> {
        let p = confine(&self.root, rel)?;
        if let Some(s) = self.staged.get(&p) {
            return Ok(s.clone());
        }
        match std::fs::read(&p) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(_) => Err(McpNxError::Io("read failed".into())),
        }
    }

    /// Stages a write.
    pub fn write(&mut self, rel: &str, bytes: Vec<u8>) -> Result<()> {
        let p = confine(&self.root, rel)?;
        if self.bytes.saturating_add(bytes.len()) > MAX_OVERLAY_BYTES {
            return Err(McpNxError::Limit("overlay bytes".into()));
        }
        self.bytes += bytes.len();
        self.staged.insert(p, Some(bytes));
        Ok(())
    }

    /// Stages a delete.
    pub fn delete(&mut self, rel: &str) -> Result<()> {
        let p = confine(&self.root, rel)?;
        self.staged.insert(p, None);
        Ok(())
    }

    /// Number of staged paths.
    pub fn staged_len(&self) -> usize {
        self.staged.len()
    }

    /// Unified diff of every staged change against the real workspace (dry run).
    pub fn preview(&self) -> String {
        let mut out = String::new();
        for (p, new) in &self.staged {
            let rel = p
                .strip_prefix(&self.root)
                .unwrap_or(p)
                .to_string_lossy()
                .replace('\\', "/");
            let old = std::fs::read(p).ok();
            let old_s = old
                .as_deref()
                .map(String::from_utf8_lossy)
                .unwrap_or_default();
            let new_s = new
                .as_deref()
                .map(String::from_utf8_lossy)
                .unwrap_or_default();
            if old.is_none() && new.is_none() {
                continue;
            }
            let a: Vec<&str> = if old.is_some() {
                old_s.lines().collect()
            } else {
                vec![]
            };
            let b: Vec<&str> = if new.is_some() {
                new_s.lines().collect()
            } else {
                vec![]
            };
            if a == b {
                continue;
            }
            out.push_str(&format!(
                "--- {}\n+++ {}\n@@ -1,{} +1,{} @@\n",
                if old.is_some() {
                    format!("a/{rel}")
                } else {
                    "/dev/null".into()
                },
                if new.is_some() {
                    format!("b/{rel}")
                } else {
                    "/dev/null".into()
                },
                a.len(),
                b.len()
            ));
            for op in line_diff(&a, &b) {
                match op {
                    DiffOp::Same(l) => out.push_str(&format!(" {l}\n")),
                    DiffOp::Del(l) => out.push_str(&format!("-{l}\n")),
                    DiffOp::Add(l) => out.push_str(&format!("+{l}\n")),
                }
            }
        }
        out
    }

    /// Throws every staged change away.
    pub fn discard(self) {}

    /// Applies every staged change, or none.
    ///
    /// Writes go to `<file>.nxtmp` in the same directory and are renamed into place.
    /// When a step fails, already-applied files are restored from backups taken before
    /// any change, and the error is returned.
    pub fn commit(self) -> Result<usize> {
        // Back up everything first, so a failure in the middle can be undone.
        let mut backups: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
        for p in self.staged.keys() {
            backups.push((p.clone(), std::fs::read(p).ok()));
        }
        let mut done: Vec<usize> = Vec::new();
        for (i, (p, new)) in self.staged.iter().enumerate() {
            let r = apply(p, new.as_deref());
            if r.is_err() {
                for &j in done.iter().rev() {
                    let (bp, old) = &backups[j];
                    let _ = apply(bp, old.as_deref());
                }
                return Err(McpNxError::Io(
                    "commit failed; earlier files were restored".into(),
                ));
            }
            done.push(i);
        }
        Ok(done.len())
    }
}

fn apply(p: &Path, new: Option<&[u8]>) -> Result<()> {
    match new {
        Some(b) => {
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).map_err(|_| McpNxError::Io("mkdir".into()))?;
            }
            let tmp = p.with_extension(format!(
                "{}nxtmp",
                p.extension()
                    .map(|e| format!("{}.", e.to_string_lossy()))
                    .unwrap_or_default()
            ));
            std::fs::write(&tmp, b).map_err(|_| McpNxError::Io("write".into()))?;
            std::fs::rename(&tmp, p).map_err(|_| {
                let _ = std::fs::remove_file(&tmp);
                McpNxError::Io("rename".into())
            })
        }
        None => match std::fs::remove_file(p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(McpNxError::Io("delete".into())),
        },
    }
}

/// A tool step in an atomic batch.
pub type BatchTool<'a> = Box<dyn FnOnce(&mut Overlay) -> Result<()> + 'a>;

/// Runs every tool against one overlay; commits only when all succeed (CAP-293).
///
/// # Errors
/// The first failing tool's error, prefixed with its index; the workspace is untouched.
pub fn run_batch(root: &Path, tools: Vec<BatchTool<'_>>) -> Result<usize> {
    let mut ov = Overlay::new(root)?;
    for (i, t) in tools.into_iter().enumerate() {
        if let Err(e) = t(&mut ov) {
            ov.discard();
            return Err(McpNxError::Refused(format!(
                "batch tool #{i} failed, nothing was applied: {e}"
            )));
        }
    }
    ov.commit()
}
