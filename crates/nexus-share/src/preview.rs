// =============================================================================
// File: crates/nexus-share/src/preview.rs
// Purpose: the Markdown preview text for a listing (plan row CSH-9, section 6). Returns the package's README
//          (capped, UTF-8 checked, control characters removed) or, when the publisher gave none, a plain README
//          built from the signed manifest. The desktop renders the result with its own safe Markdown renderer
//          (claude-ui/src/lib/markdown.tsx: React text nodes only, no raw HTML, link allow-list, no images).
// Inputs / trust boundaries: an installed or fetched content folder plus its verified manifest (UNTRUSTED text).
// Outputs: Markdown text plus flags (generated, truncated); nothing is rendered or fetched here.
// Security controls:
//   - CWE-400: README read capped at `MAX_README` bytes (256 KiB, plan section 6), cut on a char boundary.
//   - CWE-22 / CWE-59: the README path comes from the signed manifest and is re-checked with `rel_path_ok`; the
//     file is opened only when it is a regular file inside the content folder (symlinks refused).
//   - CWE-117 / CWE-150: control characters other than newline and tab are removed so terminal and log views
//     cannot be driven by escape sequences.
//   - CWE-79: no HTML is produced; manifest fields put into the generated README are escaped for Markdown so a
//     title cannot become a link or a heading.
// Dependencies: crate::manifest.
// =============================================================================

//! README preview text for listings.

use std::io::Read;
use std::path::Path;

use serde::Serialize;

use crate::manifest::{rel_path_ok, Manifest};

/// Largest README shown (plan section 6).
pub const MAX_README: usize = 256 * 1024;

/// Preview text for one listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Preview {
    pub markdown: String,
    /// True when built from the manifest because the package has no README.
    pub generated: bool,
    /// True when the README was longer than [`MAX_README`] and was cut.
    pub truncated: bool,
}

/// Removes control characters except `\n` and `\t`, and turns `\r\n` / `\r` into `\n`.
pub fn clean_text(s: &str) -> String {
    let s = s.replace("\r\n", "\n").replace('\r', "\n");
    // SECURITY: no terminal escapes or other control characters reach views or logs (CWE-150, CWE-117).
    s.chars()
        .filter(|c| *c == '\n' || *c == '\t' || !c.is_control())
        .collect()
}

/// Escapes characters that Markdown would treat as markup, so manifest text stays plain text.
fn md_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if "\\`*_[]()#+-!|<>~".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// A plain README built from the manifest.
pub fn generated(m: &Manifest) -> String {
    let mut s = format!("# {}\n\n{}\n\n", md_escape(&m.title), md_escape(&m.summary));
    s.push_str(&format!("- Kind: {}\n", m.kind.as_str()));
    s.push_str(&format!("- Version: {}\n", md_escape(&m.version)));
    s.push_str(&format!("- Licence: {}\n", md_escape(&m.licence)));
    if !m.categories.is_empty() {
        s.push_str(&format!(
            "- Categories: {}\n",
            md_escape(&m.categories.join(", "))
        ));
    }
    if !m.tags.is_empty() {
        s.push_str(&format!("- Tags: {}\n", md_escape(&m.tags.join(", "))));
    }
    let total: u64 = m.files.iter().map(|f| f.bytes).sum();
    s.push_str(&format!("- Files: {} ({} bytes)\n", m.files.len(), total));
    if m.labels.contains_scripts {
        s.push_str("- Contains scripts. They are never run when you install it.\n");
    }
    s.push_str(
        "\n_The publisher did not include a README. This page was made from the signed listing._\n",
    );
    s
}

/// The preview for a package whose content folder is `dir`.
///
/// # Errors
/// `bad_readme_path`, `readme_not_file`, `read_failed`.
pub fn preview(m: &Manifest, dir: &Path) -> Result<Preview, String> {
    let Some(rel) = m.readme.as_deref() else {
        return Ok(Preview {
            markdown: generated(m),
            generated: true,
            truncated: false,
        });
    };
    // SECURITY: the path is re-checked even though the manifest check already did (CWE-22).
    if !rel_path_ok(rel) {
        return Err("bad_readme_path".into());
    }
    let p = dir.join(rel);
    // SECURITY: symlink_metadata does not follow links; only a regular file is read (CWE-59).
    let md = std::fs::symlink_metadata(&p).map_err(|_| "readme_not_file")?;
    if !md.file_type().is_file() {
        return Err("readme_not_file".into());
    }
    let mut buf = Vec::new();
    std::fs::File::open(&p)
        .map_err(|_| "read_failed")?
        .take(MAX_README as u64 + 4)
        .read_to_end(&mut buf)
        .map_err(|_| "read_failed")?;
    let truncated = buf.len() > MAX_README;
    buf.truncate(MAX_README);
    // Cut a partial UTF-8 sequence at the end; any other invalid byte becomes U+FFFD.
    let text = String::from_utf8_lossy(&buf).into_owned();
    let text = if truncated {
        text.trim_end_matches('\u{FFFD}').to_string()
    } else {
        text
    };
    Ok(Preview {
        markdown: clean_text(&text),
        generated: false,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::tests::sample;

    fn dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nxshare-pv-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn readme_is_read_cleaned_and_capped() {
        let d = dir("a");
        std::fs::write(d.join("README.md"), "# Hi\r\nBody \u{1b}[31mred\u{7}\n").unwrap();
        let p = preview(&sample(), &d).unwrap();
        assert_eq!(p.markdown, "# Hi\nBody [31mred\n");
        assert!(!p.generated && !p.truncated);
        let mut big = "é".repeat(MAX_README); // 2 bytes each: cut lands mid-character
        big.push('x');
        std::fs::write(d.join("README.md"), &big).unwrap();
        let p = preview(&sample(), &d).unwrap();
        assert!(p.truncated);
        assert!(p.markdown.len() <= MAX_README);
        assert!(!p.markdown.contains('\u{FFFD}'));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn generated_when_missing_and_escaped() {
        let mut m = sample();
        m.readme = None;
        m.title = "Click [here](https://evil.example)".into();
        let p = preview(&m, Path::new("/nonexistent")).unwrap();
        assert!(p.generated);
        assert!(p
            .markdown
            .starts_with("# Click \\[here\\]\\(https://evil.example\\)"));
        assert!(p.markdown.contains("- Kind: prompt"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_readme_refused() {
        let d = dir("b");
        std::os::unix::fs::symlink("/etc/hostname", d.join("README.md")).unwrap();
        assert_eq!(preview(&sample(), &d).unwrap_err(), "readme_not_file");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
