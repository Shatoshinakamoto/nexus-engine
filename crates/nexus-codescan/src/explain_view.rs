//! File: crates/nexus-codescan/src/explain_view.rs
//!
//! Purpose: the "see the change itself" half of the explain outline (NTI-135, from the owner's NTI-PC-53 review:
//! the outline said where to look, not what changed). It splits a unified diff (with context, as `git diff`
//! prints it) into one view per file (status, lines added and removed, the hunks as text) and picks the hunks that
//! touch one symbol's lines, so a person can read the real change next to each outline row, as they would in git.
//!
//! Inputs and trust boundaries: the diff text is untrusted (often written by a model). Nothing is executed or read
//! from disk here. Every view is capped ([`MAX_VIEW_FILE`] per file, [`MAX_VIEW_TOTAL`] in all, [`MAX_VIEW_FILES`]
//! files) and what the caps leave out is flagged (`cut`), never silently dropped (CWE-400). Hunk headers are parsed
//! with plain integer parsing (no regular expressions, CWE-1333) and the hunk line counts decide where a hunk ends,
//! so a removed line that starts with `-- ` cannot be taken for a new file header. Paths are only labels here; any
//! read goes through [`crate::explain::safe_rel`] in the caller (CWE-22). The Markdown writer escapes paths in HTML
//! and picks a code fence longer than any backtick run in the diff, so a crafted line cannot break out of the
//! block (CWE-116, CWE-79 where Markdown is rendered as HTML).
//!
//! Dependencies: serde (views are serialised into `nexus explain --json` and the desktop bridge's answer).

use serde::Serialize;

/// Most characters of one file's hunks kept in a view.
pub const MAX_VIEW_FILE: usize = 256 * 1024;
/// Most characters of all views together.
pub const MAX_VIEW_TOTAL: usize = 4 << 20;
/// Most files with a view.
pub const MAX_VIEW_FILES: usize = 2_000;

/// One file's change as a person reads it in git.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct FileDiff {
    /// The new path, or the old one for a deleted file (diff side prefixes removed).
    pub path: String,
    /// `added`, `deleted`, `changed` or `binary`.
    pub status: &'static str,
    /// Lines added and removed (counted over the whole file even when the text is cut).
    pub added: usize,
    pub removed: usize,
    /// The hunks (`@@ ... @@` header and body lines), at most [`MAX_VIEW_FILE`] characters.
    pub text: String,
    /// True when a cap cut `text` (or left it empty).
    pub cut: bool,
}

/// The views of a diff: one per file in diff order, and how many files got no view because of the caps.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct DiffView {
    pub files: Vec<FileDiff>,
    /// Files past [`MAX_VIEW_FILES`] (not listed).
    pub files_cut: usize,
}

/// `@@ -a,b +c,d @@`: (old count, new start, new count). A missing count means 1 (unified diff rule).
pub(crate) fn hunk_header(line: &str) -> Option<(usize, usize, usize)> {
    let rest = line.strip_prefix("@@ ")?;
    let mut parts = rest.split_whitespace();
    let old = parts.next()?.strip_prefix('-')?;
    let new = parts.next()?.strip_prefix('+')?;
    let pair = |s: &str| -> Option<(usize, usize)> {
        let mut it = s.splitn(2, ',');
        let a = it.next()?.parse().ok()?;
        let b = match it.next() {
            Some(x) => x.parse().ok()?,
            None => 1,
        };
        Some((a, b))
    };
    let (_, old_n) = pair(old)?;
    let (new_start, new_n) = pair(new)?;
    Some((old_n, new_start, new_n))
}

/// Removes the `a/` or `b/` side prefix and a trailing tab + timestamp (`diff -u` style headers).
fn side_path(rest: &str, side: &str) -> String {
    let rest = rest.split('\t').next().unwrap_or(rest);
    rest.strip_prefix(side).unwrap_or(rest).to_string()
}

/// Splits a unified diff into per-file views (see the module notes for the caps).
pub fn split_files(diff: &str) -> DiffView {
    let mut view = DiffView::default();
    let mut total = 0usize;
    // Per-file state while reading.
    let mut cur: Option<FileDiff> = None;
    let mut old_path: Option<String> = None;
    let mut saw_new_header = false;
    let (mut old_left, mut new_left) = (0usize, 0usize);

    // Pushes the current file (if any) into the view, applying the file-count cap.
    fn close(view: &mut DiffView, cur: &mut Option<FileDiff>) {
        if let Some(f) = cur.take() {
            if view.files.len() < MAX_VIEW_FILES {
                view.files.push(f);
            } else {
                view.files_cut += 1;
            }
        }
    }
    // Adds one line to the current file's text within the per-file and total caps.
    let keep = |f: &mut FileDiff, line: &str, total: &mut usize| {
        if f.cut {
            return;
        }
        let n = line.len() + 1;
        if f.text.len() + n > MAX_VIEW_FILE || *total + n > MAX_VIEW_TOTAL {
            f.cut = true;
            return;
        }
        f.text.push_str(line);
        f.text.push('\n');
        *total += n;
    };

    for line in diff.lines() {
        // Inside a hunk the counts decide what each line is, whatever it starts with.
        if old_left > 0 || new_left > 0 {
            if let Some(f) = cur.as_mut() {
                match line.as_bytes().first() {
                    Some(b'+') => {
                        f.added += 1;
                        new_left = new_left.saturating_sub(1);
                    }
                    Some(b'-') => {
                        f.removed += 1;
                        old_left = old_left.saturating_sub(1);
                    }
                    Some(b'\\') => {} // "\ No newline at end of file"
                    _ => {
                        old_left = old_left.saturating_sub(1);
                        new_left = new_left.saturating_sub(1);
                    }
                }
                keep(f, line, &mut total);
                continue;
            }
            old_left = 0;
            new_left = 0;
        }
        if line.starts_with("diff --git ") {
            close(&mut view, &mut cur);
            old_path = None;
            saw_new_header = false;
            // The path comes from the ---/+++ lines; until then, take the b/ side of this header.
            let guess = line
                .rsplit_once(" b/")
                .map(|(_, p)| p.to_string())
                .unwrap_or_default();
            cur = Some(FileDiff {
                path: guess,
                status: "changed",
                added: 0,
                removed: 0,
                text: String::new(),
                cut: false,
            });
        } else if let Some(rest) = line.strip_prefix("--- ") {
            old_path = Some(side_path(rest, "a/"));
        } else if let Some(rest) = line.strip_prefix("+++ ") {
            // A plain `diff -u` patch has no `diff --git` line: a second +++ starts the next file.
            if cur.is_none() || saw_new_header {
                close(&mut view, &mut cur);
                cur = Some(FileDiff {
                    path: String::new(),
                    status: "changed",
                    added: 0,
                    removed: 0,
                    text: String::new(),
                    cut: false,
                });
            }
            saw_new_header = true;
            let new_path = side_path(rest, "b/");
            if let Some(f) = cur.as_mut() {
                let old = old_path.take().unwrap_or_default();
                if new_path == "/dev/null" {
                    f.path = old;
                    f.status = "deleted";
                } else {
                    f.path = new_path;
                    if old == "/dev/null" {
                        f.status = "added";
                    }
                }
            }
        } else if line.starts_with("Binary files ") || line.starts_with("GIT binary patch") {
            if let Some(f) = cur.as_mut() {
                f.status = "binary";
            }
        } else if line.starts_with("new file mode") {
            if let Some(f) = cur.as_mut() {
                f.status = "added";
            }
        } else if line.starts_with("deleted file mode") {
            if let Some(f) = cur.as_mut() {
                f.status = "deleted";
            }
        } else if let Some((o, _, n)) = hunk_header(line) {
            if let Some(f) = cur.as_mut() {
                old_left = o;
                new_left = n;
                keep(f, line, &mut total);
            }
        }
    }
    close(&mut view, &mut cur);
    view
}

/// The hunks of `file` that touch new-side lines `start..=end` (1-based), as diff text. A hunk that only removes
/// lines (`+c,0`) touches the place after line `c`.
pub fn hunks_in(file: &FileDiff, start: usize, end: usize) -> String {
    let mut out = String::new();
    let mut take = false;
    for line in file.text.lines() {
        if let Some((_, c, n)) = hunk_header(line) {
            let (lo, hi) = if n == 0 { (c, c + 1) } else { (c, c + n - 1) };
            take = lo <= end && hi >= start;
        }
        if take {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// The shortest code fence (at least three backticks) longer than every backtick run in `text`.
fn fence_for(text: &str) -> String {
    let (mut run, mut best) = (0usize, 0usize);
    for c in text.chars() {
        if c == '`' {
            run += 1;
            best = best.max(run);
        } else {
            run = 0;
        }
    }
    "`".repeat((best + 1).max(3))
}

/// Escapes text for an HTML context inside Markdown (`<summary>`), CWE-79/CWE-116.
fn html(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '<' => "&lt;".to_string(),
            '>' => "&gt;".to_string(),
            '&' => "&amp;".to_string(),
            '"' => "&quot;".to_string(),
            c if c.is_control() => " ".to_string(),
            c => c.to_string(),
        })
        .collect()
}

/// One file's view as a collapsible Markdown section with a `diff` code block.
pub fn file_markdown(f: &FileDiff) -> String {
    let mut t = format!(
        "<details><summary>{} ({}, +{} -{})</summary>\n\n",
        html(&f.path),
        f.status,
        f.added,
        f.removed
    );
    if f.text.is_empty() {
        t.push_str(if f.status == "binary" {
            "Binary file: no text change to show.\n"
        } else {
            "No line changes to show.\n"
        });
    } else {
        let fence = fence_for(&f.text);
        t.push_str(&format!("{fence}diff\n{}{fence}\n", f.text));
    }
    if f.cut {
        t.push_str("\n(cut: this change is longer than the view shows)\n");
    }
    t.push_str("\n</details>\n");
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIT: &str = "diff --git a/shop/src/lib.rs b/shop/src/lib.rs\nindex 1..2 100644\n--- a/shop/src/lib.rs\n+++ b/shop/src/lib.rs\n@@ -1,3 +1,4 @@\n pub fn add_tax(x: u32) -> u32 {\n-    x\n+    round_cents(x)\n+        + 1\n }\n@@ -10,2 +11,0 @@\n-fn gone() {}\n--- this removed line looks like a header\ndiff --git a/new.rs b/new.rs\nnew file mode 100644\n--- /dev/null\n+++ b/new.rs\n@@ -0,0 +1 @@\n+fn fresh() {}\ndiff --git a/old.rs b/old.rs\ndeleted file mode 100644\n--- a/old.rs\n+++ /dev/null\n@@ -1 +0,0 @@\n-fn old() {}\ndiff --git a/logo.png b/logo.png\nBinary files a/logo.png and b/logo.png differ\n";

    #[test]
    fn splits_files_with_status_and_counts() {
        let v = split_files(GIT);
        let got: Vec<_> = v
            .files
            .iter()
            .map(|f| (f.path.as_str(), f.status, f.added, f.removed))
            .collect();
        assert_eq!(
            got,
            vec![
                ("shop/src/lib.rs", "changed", 2, 3),
                ("new.rs", "added", 1, 0),
                ("old.rs", "deleted", 0, 1),
                ("logo.png", "binary", 0, 0),
            ]
        );
        // The removed line that starts with "-- " stays inside the hunk, not a new file.
        assert!(v.files[0]
            .text
            .contains("--- this removed line looks like a header"));
        assert!(!v.files[0].text.contains("index 1..2"));
    }

    #[test]
    fn plain_patches_without_git_headers_split_too() {
        let p = "--- a/x.rs\n+++ b/x.rs\n@@ -1 +1 @@\n-a\n+b\n--- a/y.rs\n+++ b/y.rs\n@@ -1 +1,2 @@\n a\n+c\n";
        let v = split_files(p);
        assert_eq!(v.files.len(), 2);
        assert_eq!((v.files[1].path.as_str(), v.files[1].added), ("y.rs", 1));
    }

    #[test]
    fn hunks_for_a_symbol_are_the_ones_touching_its_lines() {
        let v = split_files(GIT);
        let f = &v.files[0];
        let h = hunks_in(f, 1, 4);
        assert!(
            h.starts_with("@@ -1,3 +1,4 @@") && !h.contains("gone"),
            "{h}"
        );
        // The removal-only hunk sits after line 11.
        assert!(hunks_in(f, 11, 12).contains("fn gone"));
        assert!(hunks_in(f, 40, 50).is_empty());
    }

    #[test]
    fn caps_cut_and_count_instead_of_dropping() {
        let big = format!(
            "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -0,0 +1,{n} @@\n{body}",
            n = 40_000,
            body = "+0123456789\n".repeat(40_000)
        );
        let v = split_files(&big);
        assert!(v.files[0].cut && v.files[0].text.len() <= MAX_VIEW_FILE);
        assert_eq!(v.files[0].added, 40_000, "counted over the whole file");
    }

    #[test]
    fn markdown_escapes_paths_and_outfences_backticks() {
        let f = FileDiff {
            path: "<img src=x onerror=1>.rs".into(),
            status: "changed",
            added: 1,
            removed: 0,
            text: "@@ -0,0 +1 @@\n+let s = \"````\";\n".into(),
            cut: false,
        };
        let md = file_markdown(&f);
        assert!(md.contains("&lt;img src=x onerror=1&gt;.rs") && !md.contains("<img"));
        assert!(md.contains("`````diff\n"), "{md}");
    }
}
