//! File: crates/nexus-catdb/src/chunk.rs (moved from crates/nexus-sitelearn/src/chunk.rs on 2026-12-12,
//! NTI-71, so documents taught directly to catdb are split the same way as learned web pages;
//! `nexus_sitelearn::chunk` re-exports it).
//!
//! Purpose: splits a long page into heading-aware chunks, so each catdb passage is one section
//! (better routing and recall than one capped passage per page, roadmap SL-5). Each chunk starts
//! with a context line `<page title> › <section heading>` so a passage still says where it came
//! from when it is shown alone, and a `Source: <link>` line. The source line also makes every
//! chunk's text unique to its page, so catdb's same-text de-duplication can never make two pages
//! share one passage (forgetting one page must never remove another page's text).
//!
//! Inputs: extracted page text (Markdown-style `#` heading lines from `extract`), the page title,
//! the target size in characters. Outputs: chunks, each at most `max_chars` characters plus the
//! context line, at most [`MAX_CHUNKS`].
//!
//! Security controls: CWE-400 (chunk count capped; one linear pass). The text is inert data.
//!
//! Dependencies: std only.

/// Most chunks taken from one page (the rest of a huge page is dropped).
pub const MAX_CHUNKS: usize = 64;

/// Most chunks taken from one converted document (NTI-71). Documents (manuals, reports) are longer
/// than web pages, so they get a larger cap; it still bounds work and storage per file (CWE-400).
pub const MAX_DOC_CHUNKS: usize = 1024;

/// Splits `text` into chunks of about `max_chars` characters (500..=64,000), at most [`MAX_CHUNKS`].
///
/// Rules: a heading line starts a new chunk once the current one holds at least a quarter of
/// `max_chars`; any chunk that would exceed `max_chars` is closed at a line boundary; a single
/// over-long line is cut at a character boundary.
pub fn chunk(title: &str, source: &str, text: &str, max_chars: usize) -> Vec<String> {
    chunk_capped(title, source, text, max_chars, MAX_CHUNKS)
}

/// Same as [`chunk`] with a chosen chunk cap (1..=[`MAX_DOC_CHUNKS`]); text past the cap is
/// dropped (the caller can tell from `len() == max_chunks`).
pub fn chunk_capped(
    title: &str,
    source: &str,
    text: &str,
    max_chars: usize,
    max_chunks: usize,
) -> Vec<String> {
    let cap = max_chunks.clamp(1, MAX_DOC_CHUNKS);
    let max_chars = max_chars.clamp(500, 64_000);
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut cur_chars = 0usize;
    let mut heading = String::new();
    let mut cur_heading = String::new();
    let flush = |out: &mut Vec<String>, cur: &mut String, cur_chars: &mut usize, h: &str| {
        if cur.trim().is_empty() {
            cur.clear();
            *cur_chars = 0;
            return;
        }
        let ctx = match (title.is_empty(), h.is_empty()) {
            (false, false) if h != title => format!("{title} › {h}\n"),
            (false, _) => format!("{title}\n"),
            (true, false) => format!("{h}\n"),
            (true, true) => String::new(),
        };
        let src = if source.is_empty() {
            String::new()
        } else {
            format!("Source: {source}\n")
        };
        out.push(format!("{ctx}{src}{}", cur.trim_end()));
        cur.clear();
        *cur_chars = 0;
    };
    for line in text.lines() {
        if out.len() >= cap {
            break;
        }
        let is_heading = line.starts_with('#');
        if is_heading {
            let h = line.trim_start_matches('#').trim();
            if cur_chars >= max_chars / 4 {
                flush(&mut out, &mut cur, &mut cur_chars, &cur_heading);
            }
            heading = h.chars().take(200).collect();
            if cur_chars == 0 {
                cur_heading = heading.clone();
            }
        }
        let n = line.chars().count();
        if cur_chars + n + 1 > max_chars && cur_chars > 0 {
            flush(&mut out, &mut cur, &mut cur_chars, &cur_heading);
            cur_heading = heading.clone();
        }
        if n > max_chars {
            // One huge line: cut it into pieces.
            let chars: Vec<char> = line.chars().collect();
            for piece in chars.chunks(max_chars) {
                if out.len() >= cap {
                    break;
                }
                cur.push_str(&piece.iter().collect::<String>());
                cur_chars = piece.len();
                flush(&mut out, &mut cur, &mut cur_chars, &cur_heading);
            }
            continue;
        }
        if cur_chars == 0 {
            cur_heading = heading.clone();
        }
        cur.push_str(line);
        cur.push('\n');
        cur_chars += n + 1;
    }
    if out.len() < cap {
        flush(&mut out, &mut cur, &mut cur_chars, &cur_heading);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_on_headings_and_size() {
        let body = "word ".repeat(150); // 750 chars
        let text = format!("# Intro\n{body}\n## Install\n{body}\n## Use\nshort\n");
        let c = chunk("Guide", "", &text, 1000);
        assert_eq!(c.len(), 3, "{c:#?}");
        assert!(c[0].starts_with("Guide › Intro\n# Intro"));
        assert!(c[1].starts_with("Guide › Install\n## Install"));
        assert!(c[2].starts_with("Guide › Use\n## Use\nshort"));
        // A heading right after a small section does not split it off.
        let small = chunk("G", "", "# A\nshort\n## B\nalso short\n", 1000);
        assert_eq!(small.len(), 1, "{small:#?}");
        assert!(c.iter().all(|x| x.chars().count() <= 1000 + 40));
    }

    #[test]
    fn short_page_is_one_chunk_and_huge_line_is_cut() {
        assert_eq!(
            chunk("T", "https://e.org/a", "one line", 4000),
            vec!["T\nSource: https://e.org/a\none line".to_string()]
        );
        let c = chunk("", "", &"x".repeat(2500), 1000);
        assert_eq!(c.len(), 3);
        assert!(chunk("T", "", &"line\n".repeat(1_000_000), 500).len() <= MAX_CHUNKS);
        assert!(chunk("T", "", "", 4000).is_empty());
    }

    #[test]
    fn capped_variant_takes_more_chunks_for_documents_but_stays_bounded() {
        // About 13 x 20,000 = 260,000 characters: about 527 chunks of 500 (more than 64, fewer than 1024).
        let text = "# H\n".to_string() + &"line of text\n".repeat(20_000);
        assert_eq!(chunk("D", "d.pdf", &text, 500).len(), MAX_CHUNKS);
        let more = chunk_capped("D", "d.pdf", &text, 500, MAX_DOC_CHUNKS);
        assert!(
            more.len() > MAX_CHUNKS && more.len() < MAX_DOC_CHUNKS,
            "{}",
            more.len()
        );
        // Three times that would make about 1,580 chunks: capped at MAX_DOC_CHUNKS, even when asked for more.
        let huge = "line of text\n".repeat(60_000);
        assert_eq!(
            chunk_capped("D", "", &huge, 500, usize::MAX).len(),
            MAX_DOC_CHUNKS
        );
        assert!(more.iter().all(|c| c.starts_with("D › H\nSource: d.pdf\n")));
    }
}
