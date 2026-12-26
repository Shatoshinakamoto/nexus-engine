//! File: crates/nexus-library/src/sql_gate.rs
//!
//! Purpose: the read-only gate for queries a person sends to a published public database server (KNOW-20),
//! and the tiny database-name pattern the terms registry uses.
//!
//! Inputs: one SQL text typed by the person (untrusted for this purpose); a pattern from the registry.
//! Outputs: the trimmed query or a fixed refusal code.
//!
//! Security (CWE-89, CWE-400): the gate is lexical and strict on purpose. One statement only, which must start
//! with SELECT, WITH, SHOW, DESCRIBE, DESC or EXPLAIN; no `;`, no comments (`--`, `#`, `/*`), no control
//! characters, at most 8 KiB, and none of the words that write, change sessions, lock, read or write files, or
//! sleep (INSERT, UPDATE, DELETE, REPLACE, DROP, ALTER, CREATE, TRUNCATE, GRANT, REVOKE, SET, USE, CALL, DO,
//! HANDLER, LOAD, LOAD_FILE, OUTFILE, DUMPFILE, INTO, LOCK, UNLOCK, SLEEP, BENCHMARK, GET_LOCK, KILL, SHUTDOWN,
//! PREPARE, EXECUTE, DEALLOCATE, FLUSH, RESET, INSTALL, UNINSTALL, ATTACH, PRAGMA, COPY). The server side adds
//! a READ ONLY transaction, a statement timeout and a LIMIT wrapper (`public_sql`). Words are matched on
//! identifier boundaries outside string literals, so `select 'insert'` is allowed and `selectinto` is not a
//! false match.

/// Longest query accepted.
pub const MAX_SQL_BYTES: usize = 8 * 1024;

const DENIED: &[&str] = &[
    "INSERT",
    "UPDATE",
    "DELETE",
    "REPLACE",
    "DROP",
    "ALTER",
    "CREATE",
    "TRUNCATE",
    "GRANT",
    "REVOKE",
    "SET",
    "USE",
    "CALL",
    "DO",
    "HANDLER",
    "LOAD",
    "LOAD_FILE",
    "OUTFILE",
    "DUMPFILE",
    "INTO",
    "LOCK",
    "UNLOCK",
    "SLEEP",
    "BENCHMARK",
    "GET_LOCK",
    "KILL",
    "SHUTDOWN",
    "PREPARE",
    "EXECUTE",
    "DEALLOCATE",
    "FLUSH",
    "RESET",
    "INSTALL",
    "UNINSTALL",
    "ATTACH",
    "PRAGMA",
    "COPY",
    "RENAME",
    "OPTIMIZE",
    "ANALYZE",
    "REPAIR",
    "CHECKSUM",
];

const FIRST: &[&str] = &["SELECT", "WITH", "SHOW", "DESCRIBE", "DESC", "EXPLAIN"];

/// Checks `sql`; returns it trimmed.
///
/// # Errors
/// `sql_empty`, `sql_too_long`, `sql_control_char`, `sql_comment`, `sql_multiple_statements`,
/// `sql_unterminated_string`, `sql_not_read_only`, `sql_denied_word`.
pub fn check(sql: &str) -> Result<String, &'static str> {
    let t = sql.trim();
    if t.is_empty() {
        return Err("sql_empty");
    }
    if t.len() > MAX_SQL_BYTES {
        return Err("sql_too_long");
    }
    if t.chars()
        .any(|c| c.is_control() && c != ' ' && c != '\n' && c != '\t' && c != '\r')
    {
        return Err("sql_control_char");
    }
    // Walk outside quotes, collecting identifier words.
    let b = t.as_bytes();
    let mut words: Vec<String> = Vec::new();
    let mut i = 0usize;
    let mut cur = String::new();
    while i < b.len() {
        let c = b[i];
        match c {
            b'\'' | b'"' | b'`' => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                let q = c;
                i += 1;
                loop {
                    if i >= b.len() {
                        return Err("sql_unterminated_string");
                    }
                    if b[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if b[i] == q {
                        if i + 1 < b.len() && b[i + 1] == q {
                            i += 2;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
            }
            b';' => return Err("sql_multiple_statements"),
            b'#' => return Err("sql_comment"),
            b'-' if i + 1 < b.len() && b[i + 1] == b'-' => return Err("sql_comment"),
            b'/' if i + 1 < b.len() && b[i + 1] == b'*' => return Err("sql_comment"),
            _ if c.is_ascii_alphanumeric() || c == b'_' || c == b'$' => {
                cur.push(c.to_ascii_uppercase() as char)
            }
            _ => {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
        }
        i += 1;
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    match words.first() {
        Some(w) if FIRST.contains(&w.as_str()) => {}
        _ => return Err("sql_not_read_only"),
    }
    if words.iter().any(|w| DENIED.contains(&w.as_str())) {
        return Err("sql_denied_word");
    }
    Ok(t.to_string())
}

/// `true` when `p` is a supported database-name pattern: `^[CLASS]{MIN,MAX}$` where CLASS holds only `a-z`,
/// `A-Z`, `0-9`, `_` ranges or characters.
pub fn pattern_ok(p: &str) -> bool {
    parse_pattern(p).is_some()
}

fn parse_pattern(p: &str) -> Option<(Vec<(u8, u8)>, usize, usize)> {
    let inner = p.strip_prefix("^[")?.strip_suffix('$')?;
    let (class, rest) = inner.split_once("]{")?;
    let (min, max) = rest.strip_suffix('}')?.split_once(',')?;
    let (min, max): (usize, usize) = (min.parse().ok()?, max.parse().ok()?);
    if min == 0 || max < min || max > 128 {
        return None;
    }
    let cb = class.as_bytes();
    let mut ranges = Vec::new();
    let mut i = 0;
    while i < cb.len() {
        if i + 2 < cb.len() && cb[i + 1] == b'-' {
            ranges.push((cb[i], cb[i + 2]));
            i += 3;
        } else {
            ranges.push((cb[i], cb[i]));
            i += 1;
        }
    }
    let allowed = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    if ranges.is_empty()
        || ranges
            .iter()
            .any(|(a, z)| !allowed(*a) || !allowed(*z) || a > z)
    {
        return None;
    }
    Some((ranges, min, max))
}

/// `true` when `name` matches the registry pattern `p`.
pub fn db_name_ok(p: &str, name: &str) -> bool {
    let Some((ranges, min, max)) = parse_pattern(p) else {
        return false;
    };
    (min..=max).contains(&name.len())
        && name
            .bytes()
            .all(|c| ranges.iter().any(|(a, z)| (*a..=*z).contains(&c)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_only_queries_pass() {
        for q in [
            "SELECT name FROM gene LIMIT 5",
            "show tables",
            "DESCRIBE gene",
            "select 'insert; drop' as x",
            "WITH a AS (SELECT 1) SELECT * FROM a",
        ] {
            assert!(check(q).is_ok(), "{q}");
        }
    }

    #[test]
    fn writes_comments_and_tricks_are_refused() {
        for (q, code) in [
            ("", "sql_empty"),
            ("SELECT 1; DROP TABLE x", "sql_multiple_statements"),
            ("SELECT 1 -- x", "sql_comment"),
            ("SELECT 1 /* x */", "sql_comment"),
            ("SELECT 1 # x", "sql_comment"),
            ("DELETE FROM gene", "sql_not_read_only"),
            (
                "SELECT * INTO OUTFILE '/tmp/x' FROM gene",
                "sql_denied_word",
            ),
            ("SELECT SLEEP(100)", "sql_denied_word"),
            ("SELECT BENCHMARK(1,1)", "sql_denied_word"),
            ("SELECT LOAD_FILE('/etc/passwd')", "sql_denied_word"),
            ("SELECT 'abc", "sql_unterminated_string"),
            ("SELECT 1\u{0}", "sql_control_char"),
        ] {
            assert_eq!(check(q).unwrap_err(), code, "{q}");
        }
        assert_eq!(
            check(&format!("SELECT '{}'", "a".repeat(9000))).unwrap_err(),
            "sql_too_long"
        );
    }

    #[test]
    fn database_patterns() {
        assert!(pattern_ok("^[a-z0-9_]{1,64}$"));
        assert!(!pattern_ok("^.*$"));
        assert!(!pattern_ok("^[a-z;]{1,64}$"));
        assert!(db_name_ok("^[a-z0-9_]{1,64}$", "homo_sapiens_core_115_38"));
        assert!(!db_name_ok("^[a-z0-9_]{1,64}$", "mysql.user"));
        assert!(!db_name_ok("^[a-z0-9_]{1,64}$", ""));
        assert!(db_name_ok("^[A-Za-z0-9_]{1,64}$", "hg38"));
    }
}
