//! File: crates/nexus-library/src/connectors/gutenberg.rs
//!
//! Purpose: Project Gutenberg through its official offline catalogue. The robot access page
//! (gutenberg.org/policy/robot_access, read 2026-12-26) says the website is for human users and points
//! programs to the offline catalogues, the harvest feed or a mirror. NEXUS downloads `pg_catalog.csv.gz` once
//! (cached in the library folder), searches it locally, and fetches book files only from a mirror link template
//! the person sets. The catalogue data is public domain (same page).
//!
//! Security: the gzip stream is decoded with a hard output cap (zip-bomb guard, CWE-409); the CSV reader is
//! bounded (row count, field length) and handles quoted fields with embedded newlines; mirror links are built
//! from the numeric book id only (CWE-22/CWE-74).

use std::io::Read;

use crate::text::clean;
use crate::{FileRef, Item, LibraryError, Result, MAX_RESULTS, MAX_TITLE_CHARS};

/// Largest decoded catalogue accepted (the real one is about 25 MB decoded at the end of 2026).
pub const MAX_CATALOG_BYTES: u64 = 128 * 1024 * 1024;
/// Most catalogue rows read.
pub const MAX_ROWS: usize = 250_000;
const MAX_FIELD: usize = 16 * 1024;

/// One catalogue row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Book {
    pub id: u32,
    pub kind: String,
    pub issued: String,
    pub title: String,
    pub language: String,
    pub authors: String,
    pub subjects: String,
    pub bookshelves: String,
}

/// Decodes the gzip catalogue with a cap.
///
/// # Errors
/// `catalog_too_large`, `catalog_bad_gzip`.
pub fn gunzip_capped(gz: &[u8]) -> Result<String> {
    let mut d = flate2::read::GzDecoder::new(gz).take(MAX_CATALOG_BYTES + 1);
    let mut out = Vec::new();
    d.read_to_end(&mut out)
        .map_err(|_| LibraryError("catalog_bad_gzip"))?;
    if out.len() as u64 > MAX_CATALOG_BYTES {
        return Err(LibraryError("catalog_too_large"));
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Bounded RFC 4180 reader.
fn records(csv: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = csv.chars().peekable();
    while let Some(c) = chars.next() {
        if quoted {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    if field.len() < MAX_FIELD {
                        field.push('"');
                    }
                } else {
                    quoted = false;
                }
            } else if field.len() < MAX_FIELD {
                field.push(c);
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            ',' => row.push(std::mem::take(&mut field)),
            '\r' => {}
            '\n' => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
                if rows.len() >= MAX_ROWS {
                    return rows;
                }
            }
            _ if field.len() < MAX_FIELD => field.push(c),
            _ => {}
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}

/// Parses the catalogue CSV (`Text#,Type,Issued,Title,Language,Authors,Subjects,LoCC,Bookshelves`).
///
/// # Errors
/// `catalog_bad_header`.
pub fn parse_catalog(csv: &str) -> Result<Vec<Book>> {
    let rows = records(csv);
    let header = rows.first().ok_or(LibraryError("catalog_bad_header"))?;
    let want = [
        "Text#",
        "Type",
        "Issued",
        "Title",
        "Language",
        "Authors",
        "Subjects",
        "LoCC",
        "Bookshelves",
    ];
    if header.len() < want.len()
        || header
            .iter()
            .zip(want)
            .any(|(a, b)| a.trim_start_matches('\u{feff}') != b)
    {
        return Err(LibraryError("catalog_bad_header"));
    }
    let mut out = Vec::new();
    for r in rows.iter().skip(1) {
        if r.len() < 9 {
            continue;
        }
        let Ok(id) = r[0].trim().parse::<u32>() else {
            continue;
        };
        out.push(Book {
            id,
            kind: r[1].clone(),
            issued: r[2].clone(),
            title: r[3].clone(),
            language: r[4].clone(),
            authors: r[5].clone(),
            subjects: r[6].clone(),
            bookshelves: r[8].clone(),
        });
    }
    Ok(out)
}

/// Searches the catalogue: every word of `query` must appear in title, authors, subjects or bookshelves
/// (case-insensitive). `language` filters by ISO code when given.
pub fn search(
    books: &[Book],
    query: &str,
    language: Option<&str>,
    page: u32,
    per_page: u32,
    mirror: Option<&str>,
) -> Vec<Item> {
    let words: Vec<String> = query
        .split_whitespace()
        .map(|w| w.to_lowercase())
        .filter(|w| !w.is_empty())
        .take(16)
        .collect();
    if words.is_empty() {
        return Vec::new();
    }
    let skip = ((page.max(1) - 1) * per_page) as usize;
    books
        .iter()
        .filter(|b| b.kind == "Text")
        .filter(|b| language.is_none_or(|l| b.language.split(';').any(|x| x.trim() == l)))
        .filter(|b| {
            let hay = format!("{} {} {} {}", b.title, b.authors, b.subjects, b.bookshelves)
                .to_lowercase();
            words.iter().all(|w| hay.contains(w.as_str()))
        })
        .skip(skip)
        .take((per_page as usize).min(MAX_RESULTS))
        .map(|b| to_item(b, mirror))
        .collect()
}

/// `true` for a mirror link template NEXUS accepts: HTTPS, no credentials, no query, and both `{id}` and
/// `{file}` placeholders (for example `https://mirror.example.org/gutenberg-epub/{id}/{file}`). Mirrors lay
/// out the generated files differently (the mirroring how-to describes `epub/<id>/` for the generated-content
/// module and `cache/epub` on the main site), so the person gives the layout of the mirror they use.
pub fn mirror_ok(m: &str) -> bool {
    if !m.contains("{id}") || !m.contains("{file}") {
        return false;
    }
    let probe = m.replace("{id}", "1").replace("{file}", "pg1.txt");
    let Ok(u) = url::Url::parse(&probe) else {
        return false;
    };
    u.scheme() == "https"
        && u.username().is_empty()
        && u.password().is_none()
        && u.query().is_none()
        && u.host_str().is_some()
}

/// The item for one book. Files are listed only when a mirror template is set.
pub fn to_item(b: &Book, mirror: Option<&str>) -> Item {
    let mut files = Vec::new();
    let mut flags = Vec::new();
    match mirror.filter(|m| mirror_ok(m)) {
        Some(m) => {
            for (fmt, name) in [
                ("txt", format!("pg{}.txt", b.id)),
                ("epub", format!("pg{}.epub", b.id)),
            ] {
                files.push(FileRef {
                    name: name.clone(),
                    url: m
                        .replace("{id}", &b.id.to_string())
                        .replace("{file}", &name),
                    format: fmt.into(),
                    size: None,
                    checksum: None,
                });
            }
        }
        None => flags.push("needs-mirror".to_string()),
    }
    Item {
        source: "project-gutenberg".into(),
        id: b.id.to_string(),
        title: clean(&b.title, MAX_TITLE_CHARS),
        authors: b
            .authors
            .split(';')
            .take(8)
            .map(|a| clean(a, 120))
            .filter(|a| !a.is_empty())
            .collect(),
        year: None,
        kind: "book".into(),
        landing_url: format!("https://www.gutenberg.org/ebooks/{}", b.id),
        summary: clean(
            &format!("{} | {}", b.subjects, b.bookshelves),
            crate::MAX_SUMMARY_CHARS,
        ),
        licence_raw: String::new(),
        files,
        flags,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../../tests/fixtures/gutenberg_catalog_sample.csv");

    #[test]
    fn parses_and_searches_sample() {
        let books = parse_catalog(SAMPLE).unwrap();
        assert!(books.len() >= 4, "{}", books.len());
        let hits = search(&books, "pride prejudice", Some("en"), 1, 10, None);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, "1342");
        assert_eq!(hits[0].flags, vec!["needs-mirror".to_string()]);
        let hits = search(
            &books,
            "austen",
            None,
            1,
            10,
            Some("https://mirror.example.org/gutenberg-epub/{id}/{file}"),
        );
        assert_eq!(
            hits[0].files[0].url,
            "https://mirror.example.org/gutenberg-epub/1342/pg1342.txt"
        );
        assert!(search(
            &books,
            "austen",
            None,
            1,
            10,
            Some("http://insecure.example/{id}/{file}")
        )
        .first()
        .unwrap()
        .files
        .is_empty());
        assert!(!mirror_ok("https://mirror.example.org/no-placeholders/"));
    }

    #[test]
    fn gzip_cap_and_header() {
        assert_eq!(
            gunzip_capped(b"not gzip").unwrap_err().0,
            "catalog_bad_gzip"
        );
        assert_eq!(
            parse_catalog("a,b\n1,2\n").unwrap_err().0,
            "catalog_bad_header"
        );
        let rows = records("x,\"a\nb\",\"q\"\"q\"\n");
        assert_eq!(
            rows[0],
            vec!["x".to_string(), "a\nb".to_string(), "q\"q".to_string()]
        );
    }
}
