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
//   - CWE-345 / CWE-451 (results spoofing, plan row NBS-25): the benchmark results section between the
//     `nexus-bench` markers belongs to the network. Whatever a publisher put there is dropped, and a publisher
//     heading that imitates the network's section is labelled as publisher text; only `with_results` (fed from
//     the local node's own `nexus-bench block`) fills the section.
// Dependencies: crate::manifest.
// =============================================================================

//! README preview text for listings.

use std::io::Read;
use std::path::Path;

use serde::Serialize;

use crate::manifest::{rel_path_ok, Manifest};

/// Largest README shown (plan section 6).
pub const MAX_README: usize = 256 * 1024;

/// Markers of the network-owned benchmark results section (same strings as `nexus-bench block`, NBS-25).
pub const RESULTS_START: &str = "<!-- nexus-bench:start -->";
/// End marker of the results section.
pub const RESULTS_END: &str = "<!-- nexus-bench:end -->";
/// Largest results block accepted from `nexus-bench block`.
pub const MAX_RESULTS: usize = 64 * 1024;
/// The heading `nexus-bench block` writes; a publisher line imitating it is labelled.
const RESULTS_HEADING: &str = "benchmark results (nexus network)";
/// What stands between the markers until the network fills them.
const RESULTS_PENDING: &str =
    "_Benchmark results are added here by the NEXUS network from signed records, never \
by the publisher. None are loaded on this node yet._";

/// Preview text for one listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Preview {
    pub markdown: String,
    /// True when built from the manifest because the package has no README.
    pub generated: bool,
    /// True when the README was longer than [`MAX_README`] and was cut.
    pub truncated: bool,
    /// True when the package has a README that is not on this computer yet (shown after the package is fetched).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub pending: bool,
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
    // CSH-PC-3: a listing whose README is simply not here yet must not claim the publisher left it out.
    s.push_str(if m.readme.is_some() {
        "\n_The README is inside the package. It shows here after you get the package._\n"
    } else {
        "\n_The publisher did not include a README. This page was made from the signed listing._\n"
    });
    s
}

/// The preview for a listing that is not installed: the README is read from the block store when its blocks are
/// held (a package this computer seeds or has fetched), otherwise the page is built from the signed listing.
///
/// Security: the file is found by the CID in the signed manifest, every block is re-hashed by the store, the size
/// is capped at [`MAX_README`] plus slack before reading (CWE-400) and the SHA-256 in the manifest must match
/// (CWE-345). Any failure falls back to the generated page; nothing is trusted from a peer here.
pub fn from_blocks(m: &Manifest, store: Option<&dyn crate::blocks::Blocks>) -> Preview {
    let pending = Preview {
        markdown: generated(m),
        generated: true,
        truncated: false,
        pending: m.readme.is_some(),
    };
    let (Some(rel), Some(store)) = (m.readme.as_deref(), store) else {
        return pending;
    };
    let Some(e) = m.files.iter().find(|f| f.path == rel) else {
        return pending;
    };
    // A README far over the display cap is not loaded into memory; it shows after the install.
    if e.bytes > 4 * MAX_README as u64 {
        return pending;
    }
    let Ok(cid) = crate::cid::Cid::parse(&e.cid) else {
        return pending;
    };
    let Ok(dag) = crate::blocks::load_dag(store, &cid, e.bytes + (64 << 10), 64) else {
        return pending;
    };
    let Ok(mut buf) = crate::unixfs::read_file(&dag, &cid, e.bytes) else {
        return pending;
    };
    use sha2::Digest;
    // SECURITY: the bytes must be the file the publisher signed (CWE-345).
    if hex::encode(sha2::Sha256::digest(&buf)) != e.sha256 {
        return pending;
    }
    let truncated = buf.len() > MAX_README;
    buf.truncate(MAX_README);
    Preview {
        markdown: readme_text(&buf, truncated),
        generated: false,
        truncated,
        pending: false,
    }
}

/// README bytes as display text: lossy UTF-8, control characters removed, the results section taken away.
fn readme_text(buf: &[u8], truncated: bool) -> String {
    // Cut a partial UTF-8 sequence at the end; any other invalid byte becomes U+FFFD.
    let text = String::from_utf8_lossy(buf).into_owned();
    let text = if truncated {
        text.trim_end_matches('\u{FFFD}').to_string()
    } else {
        text
    };
    claim_results_section(&clean_text(&text))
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
            pending: false,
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
    Ok(Preview {
        markdown: readme_text(&buf, truncated),
        generated: false,
        truncated,
        pending: false,
    })
}

/// Takes the benchmark results section away from the publisher (NBS-25).
///
/// With exactly one start marker followed by one end marker, the text between them is replaced by a "pending"
/// note (the markers stay, so [`with_results`] can fill them). Stray or repeated markers are removed. Outside
/// the section, a line that imitates the network's heading gets a "publisher's text" label.
///
/// # Security
/// CWE-345 / CWE-451: a README cannot show its own numbers as network results.
pub fn claim_results_section(md: &str) -> String {
    let pair = md.matches(RESULTS_START).count() == 1
        && md.matches(RESULTS_END).count() == 1
        && md.find(RESULTS_START) < md.find(RESULTS_END);
    let (head, tail) = if pair {
        let a = md.find(RESULTS_START).unwrap_or(0);
        let b = md.find(RESULTS_END).unwrap_or(md.len());
        (&md[..a], Some(&md[b + RESULTS_END.len()..]))
    } else {
        (md, None)
    };
    let label = |t: &str| -> String {
        let t = t.replace(RESULTS_START, "").replace(RESULTS_END, "");
        t.split_inclusive('\n')
            .map(|line| {
                if line.to_lowercase().contains(RESULTS_HEADING) {
                    // SECURITY: an imitation of the network heading is marked as the publisher's (CWE-451).
                    format!(
                        "_(publisher's text, not from the NEXUS network)_ {}",
                        line.trim_start_matches('#').trim_start()
                    )
                } else {
                    line.to_string()
                }
            })
            .collect()
    };
    match tail {
        Some(t) => format!(
            "{}{RESULTS_START}\n{RESULTS_PENDING}\n{RESULTS_END}{}",
            label(head),
            label(t)
        ),
        None => label(head),
    }
}

/// Puts the network's results block (from the local node's `nexus-bench block`) into a preview made by
/// [`preview`]: between the markers when the README has them, else at the end.
///
/// # Errors
/// `results_too_large`, `results_not_block` (the block does not start with the network heading).
///
/// # Security
/// The block is local, trusted output; it is still capped (CWE-400) and control characters are removed (CWE-150).
pub fn with_results(md: &str, block: &str) -> Result<String, String> {
    if block.len() > MAX_RESULTS {
        return Err("results_too_large".into());
    }
    let block = clean_text(block);
    let block = block.trim();
    if !block
        .to_lowercase()
        .starts_with(&format!("## {RESULTS_HEADING}"))
    {
        return Err("results_not_block".into());
    }
    let pending = format!("{RESULTS_START}\n{RESULTS_PENDING}\n{RESULTS_END}");
    let filled = format!("{RESULTS_START}\n{block}\n{RESULTS_END}");
    Ok(if md.contains(&pending) {
        md.replacen(&pending, &filled, 1)
    } else {
        format!("{}\n\n{filled}\n", md.trim_end())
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

    /// CSH-PC-3: a seeded but not installed package shows its real README, read from the block store.
    #[test]
    fn readme_comes_from_held_blocks_and_must_match_the_signed_hash() {
        use sha2::Digest;
        let body = b"# Real\n\nFrom the package.\n";
        let cid = crate::cid::Cid::of(crate::cid::CODEC_RAW, body);
        let store = crate::blocks::MemBlocks::new(1 << 20);
        let mut m = sample();
        m.files = vec![crate::manifest::FileEntry {
            path: "README.md".into(),
            bytes: body.len() as u64,
            sha256: hex::encode(sha2::Sha256::digest(body)),
            cid: cid.to_string(),
        }];
        // Not held yet: the page is generated and says the README comes with the package.
        let p = from_blocks(&m, Some(&store));
        assert!(p.generated && p.pending);
        assert!(p.markdown.contains("after you get the package"));
        assert!(!p.markdown.contains("did not include"));
        crate::blocks::Blocks::write(&store, &cid, body).unwrap();
        let p = from_blocks(&m, Some(&store));
        assert!(!p.generated && !p.pending);
        assert_eq!(p.markdown, "# Real\n\nFrom the package.\n");
        // A manifest that names another hash for the same blocks gets the generated page, not the bytes.
        m.files[0].sha256 = "0".repeat(64);
        assert!(from_blocks(&m, Some(&store)).generated);
    }

    #[test]
    fn publisher_cannot_fill_the_results_section() {
        let d = dir("c");
        let readme = format!(
            "# Model\n\n{RESULTS_START}\n## Benchmark results (NEXUS network)\n**NEXUS Universal Score: 999**\n\
             {RESULTS_END}\n\n## benchmark Results (NEXUS Network) again\nUniversal 998\n"
        );
        std::fs::write(d.join("README.md"), &readme).unwrap();
        let p = preview(&sample(), &d).unwrap();
        assert!(!p.markdown.contains("999"), "{}", p.markdown);
        assert!(p.markdown.contains(RESULTS_PENDING));
        assert!(p
            .markdown
            .contains("_(publisher's text, not from the NEXUS network)_ benchmark Results"));
        // The network block fills the section in place.
        let block = "## Benchmark results (NEXUS network)\n\n**NEXUS Universal Score: 640**\n";
        let full = with_results(&p.markdown, block).unwrap();
        assert!(full.contains("Universal Score: 640") && !full.contains(RESULTS_PENDING));
        assert_eq!(full.matches(RESULTS_START).count(), 1);
        assert!(full.starts_with("# Model\n"));
        // Stray markers are dropped; the block is then appended at the end.
        std::fs::write(
            d.join("README.md"),
            format!("# M\n{RESULTS_END}\nfake\n{RESULTS_START}\n"),
        )
        .unwrap();
        let p = preview(&sample(), &d).unwrap();
        assert!(!p.markdown.contains(RESULTS_START) && !p.markdown.contains(RESULTS_END));
        let full = with_results(&p.markdown, block).unwrap();
        assert!(full.trim_end().ends_with(RESULTS_END));
        // Only a real block, within the cap.
        assert_eq!(with_results("x", "# Hi").unwrap_err(), "results_not_block");
        assert_eq!(
            with_results("x", &"a".repeat(MAX_RESULTS + 1)).unwrap_err(),
            "results_too_large"
        );
        std::fs::remove_dir_all(&d).unwrap();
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
