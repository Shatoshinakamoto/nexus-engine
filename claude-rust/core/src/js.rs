//! File: claude-rust/core/src/js.rs
//!
//! Purpose: the few JavaScript rules the shared TypeScript code depends on, written once in Rust so that every
//! ported module (settings validator, endpoint table, approval wording, activity-log chain) gives the same answer
//! as claude-ui and claude-electron for the same input:
//!  - string length and slicing in UTF-16 code units (`s.length`, `s.slice`),
//!  - `String.prototype.trim` and the regular-expression class `\s` (a different set from Rust's `char::is_whitespace`),
//!  - `Number.prototype.toString` and `JSON.stringify` (numbers such as `1` and `1e21` are written like JavaScript
//!    writes them, not like Rust or serde_json),
//!  - `String(value)` and `Number(value)` for JSON values,
//!  - the order in which JavaScript lists object keys (array-index keys first),
//!  - `encodeURIComponent` and `URLSearchParams` encoding.
//!
//! Inputs: JSON values and strings from the bridge (untrusted). Outputs: strings and numbers.
//! Security: these helpers do not decide anything by themselves; they make the callers' allow-list checks and the
//! digests the person approves byte-for-byte identical across the two shells, so a request cannot be approved in
//! one form and sent in another (CWE-347 binding of consent to content, CWE-436 interpretation conflict). The
//! parity test (`tests/parity.rs`) checks them against Node.js output.
//! Dependencies: serde_json (JSON values).

use serde_json::{Map, Value};

/// True for the characters JavaScript's `trim()` removes and its regex class `\s` matches (WhiteSpace and
/// LineTerminator in ECMA-262: TAB, VT, FF, SP, NBSP, ZWNBSP/BOM, every Zs character, LF, CR, LS, PS).
/// Differs from Rust's `char::is_whitespace`: U+FEFF is included and U+0085 (NEL) is not.
pub fn is_js_whitespace(c: char) -> bool {
    matches!(
        c,
        '\u{9}'..='\u{d}'
            | ' '
            | '\u{a0}'
            | '\u{1680}'
            | '\u{2000}'..='\u{200a}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{202f}'
            | '\u{205f}'
            | '\u{3000}'
            | '\u{feff}'
    )
}

/// The body of a regex character class (without brackets) with the same characters as JavaScript's `\s`, for
/// patterns ported from TypeScript. Rust's `\s` would also match U+0085 and miss U+FEFF.
pub const JS_WS_CLASS: &str = r"\t\n\x0B\x0C\r \x{A0}\x{1680}\x{2000}-\x{200A}\x{2028}\x{2029}\x{202F}\x{205F}\x{3000}\x{FEFF}";

/// `s.trim()` with JavaScript's white-space set.
pub fn js_trim(s: &str) -> &str {
    s.trim_matches(is_js_whitespace)
}

/// `s.length`: the number of UTF-16 code units.
pub fn utf16_len(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}

/// `s.slice(0, n)` as UTF-16 code units. JavaScript can cut a surrogate pair in half and keep a lone surrogate;
/// a Rust string cannot hold one, so the cut half becomes U+FFFD, which is what the JavaScript string turns into
/// when it is encoded as UTF-8 (IPC, files, URLSearchParams).
pub fn utf16_prefix(s: &str, n: usize) -> String {
    utf16_prefix_checked(s, n).0
}

/// `n.toLocaleString("en")` for the whole numbers used in messages (thousands separators: 1,048,576).
pub fn grouped(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Like [`utf16_prefix`], and also says whether the cut left half of a surrogate pair (JavaScript functions such
/// as `encodeURIComponent` throw on that string, so callers can do the same).
pub fn utf16_prefix_checked(s: &str, n: usize) -> (String, bool) {
    let mut out = String::new();
    let mut used = 0usize;
    for c in s.chars() {
        let w = c.len_utf16();
        if used + w <= n {
            out.push(c);
            used += w;
        } else {
            if used < n {
                // Only the high surrogate of `c` would fit: JavaScript keeps it as a lone surrogate.
                out.push('\u{fffd}');
                return (out, true);
            }
            break;
        }
    }
    (out, false)
}

/// `text.length > max ? text.slice(0, max - 1) + "…" : text`, the shortening rule every quoted value uses.
pub fn shorten(text: &str, max: usize) -> String {
    if utf16_len(text) > max {
        let mut cut = utf16_prefix(text, max.saturating_sub(1));
        cut.push('…');
        cut
    } else {
        text.to_string()
    }
}

/// `Math.round(x)`: the nearest integer, halves rounded up (towards +Infinity, unlike Rust's `f64::round`).
pub fn js_round(x: f64) -> f64 {
    if !x.is_finite() {
        return x;
    }
    let f = x.floor();
    if x - f >= 0.5 {
        f + 1.0
    } else {
        f
    }
}

/// `Number.prototype.toString()` (radix 10), the ECMA-262 Number::toString algorithm applied to the shortest
/// round-trip digits Rust's own formatter produces (`{:e}`), so `1` → "1", `0.000001` → "0.000001",
/// `1e21` → "1e+21" and `-0` → "0", exactly as Node.js writes them.
pub fn number_to_string(x: f64) -> String {
    if x.is_nan() {
        return "NaN".to_string();
    }
    if x == 0.0 {
        return "0".to_string();
    }
    if x.is_infinite() {
        return if x > 0.0 {
            "Infinity".to_string()
        } else {
            "-Infinity".to_string()
        };
    }
    if x < 0.0 {
        return format!("-{}", number_to_string(-x));
    }
    let sci = format!("{x:e}");
    let (mantissa, exp) = sci.split_once('e').unwrap_or((sci.as_str(), "0"));
    let digits: String = mantissa.chars().filter(|c| *c != '.').collect();
    let k = digits.len() as i64;
    // value = 0.d1d2...dk × 10^n
    let n = exp.parse::<i64>().unwrap_or(0) + 1;
    if k <= n && n <= 21 {
        let mut s = digits;
        s.extend(std::iter::repeat_n('0', (n - k) as usize));
        s
    } else if 0 < n && n <= 21 {
        format!("{}.{}", &digits[..n as usize], &digits[n as usize..])
    } else if -6 < n && n <= 0 {
        format!("0.{}{}", "0".repeat((-n) as usize), digits)
    } else {
        let e = n - 1;
        let sign = if e < 0 { '-' } else { '+' };
        if k == 1 {
            format!("{digits}e{sign}{}", e.abs())
        } else {
            format!("{}.{}e{sign}{}", &digits[..1], &digits[1..], e.abs())
        }
    }
}

/// The f64 a JSON number means in JavaScript (`JSON.parse` turns every number into a double).
pub fn json_f64(n: &serde_json::Number) -> f64 {
    n.as_f64().unwrap_or(f64::NAN)
}

/// True when `key` is an array index (a canonical decimal integer below 2^32 − 1). JavaScript lists such keys
/// first, in ascending numeric order, before all other keys in insertion order.
fn array_index(key: &str) -> Option<u32> {
    if key.is_empty() || key.len() > 10 || !key.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if key.len() > 1 && key.starts_with('0') {
        return None;
    }
    let v: u64 = key.parse().ok()?;
    if v < u64::from(u32::MAX) {
        Some(v as u32)
    } else {
        None
    }
}

/// `Object.entries(o)` order: array-index keys ascending, then the other keys in insertion order.
pub fn js_entries(map: &Map<String, Value>) -> Vec<(&String, &Value)> {
    let mut indexed: Vec<(u32, &String, &Value)> = Vec::new();
    let mut named: Vec<(&String, &Value)> = Vec::new();
    for (k, v) in map {
        match array_index(k) {
            Some(i) => indexed.push((i, k, v)),
            None => named.push((k, v)),
        }
    }
    indexed.sort_by_key(|(i, _, _)| *i);
    indexed
        .into_iter()
        .map(|(_, k, v)| (k, v))
        .chain(named)
        .collect()
}

/// Appends `s` as a JSON string literal exactly as `JSON.stringify` writes it: `"`, `\` and the C0 controls are
/// escaped (`\b \t \n \f \r`, others as lower-case `\u00xx`); everything else, DEL and U+2028/U+2029 included, is
/// written as is.
pub fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{9}' => out.push_str("\\t"),
            '\u{a}' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\u{d}' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// `JSON.stringify(s)` for a string.
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    write_json_string(s, &mut out);
    out
}

fn write_json(v: &Value, out: &mut String) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let f = json_f64(n);
            // JSON.stringify writes non-finite numbers as null (they cannot come from JSON.parse anyway).
            if f.is_finite() {
                out.push_str(&number_to_string(f));
            } else {
                out.push_str("null");
            }
        }
        Value::String(s) => write_json_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            out.push('{');
            for (i, (k, item)) in js_entries(map).into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_json_string(k, out);
                out.push(':');
                write_json(item, out);
            }
            out.push('}');
        }
    }
}

/// `JSON.stringify(v)` without spacing: JavaScript key order and number formatting. Used for every JSON text
/// the app writes (settings file, activity log, environment values), so files from the Electron and Rust
/// variants are interchangeable.
pub fn to_js_json(v: &Value) -> String {
    let mut out = String::new();
    write_json(v, &mut out);
    out
}

/// `JSON.stringify(v, null, 2)`: the indented form used for exported settings files.
pub fn to_js_json_pretty(v: &Value) -> String {
    fn pretty(v: &Value, depth: usize, out: &mut String) {
        let pad = |d: usize, out: &mut String| out.extend(std::iter::repeat_n(' ', d * 2));
        match v {
            Value::Array(items) if !items.is_empty() => {
                out.push_str("[\n");
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    pad(depth + 1, out);
                    pretty(item, depth + 1, out);
                }
                out.push('\n');
                pad(depth, out);
                out.push(']');
            }
            Value::Object(map) if !map.is_empty() => {
                out.push_str("{\n");
                for (i, (k, item)) in js_entries(map).into_iter().enumerate() {
                    if i > 0 {
                        out.push_str(",\n");
                    }
                    pad(depth + 1, out);
                    write_json_string(k, out);
                    out.push_str(": ");
                    pretty(item, depth + 1, out);
                }
                out.push('\n');
                pad(depth, out);
                out.push('}');
            }
            other => write_json(other, out),
        }
    }
    let mut out = String::new();
    pretty(v, 0, &mut out);
    out
}

/// `String(v)` for a JSON value; `None` stands for JavaScript's `undefined`.
pub fn js_to_string(v: Option<&Value>) -> String {
    match v {
        None => "undefined".to_string(),
        Some(Value::Null) => "null".to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => number_to_string(json_f64(n)),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Array(items)) => items
            .iter()
            .map(|i| match i {
                // Array.prototype.join writes null and undefined elements as empty strings.
                Value::Null => String::new(),
                other => js_to_string(Some(other)),
            })
            .collect::<Vec<_>>()
            .join(","),
        Some(Value::Object(_)) => "[object Object]".to_string(),
    }
}

/// JavaScript truthiness of a JSON value (`if (v)`); `None` is `undefined`.
pub fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => {
            let f = json_f64(n);
            f != 0.0 && !f.is_nan()
        }
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(_)) | Some(Value::Object(_)) => true,
    }
}

/// `v ?? fallback`: the value unless it is `undefined` (missing) or `null`.
pub fn nullish_or<'a>(v: Option<&'a Value>, fallback: Option<&'a Value>) -> Option<&'a Value> {
    match v {
        None | Some(Value::Null) => fallback,
        some => some,
    }
}

fn digits_value(digits: &str, radix: u32) -> f64 {
    // Exact for up to 128 bits (then rounded once, to nearest, like JavaScript); longer literals are summed in
    // floating point, which can differ from JavaScript in the last bit for numbers above 2^128.
    if let Ok(v) = u128::from_str_radix(digits, radix) {
        return v as f64;
    }
    digits.chars().fold(0.0, |acc, c| {
        acc * f64::from(radix) + f64::from(c.to_digit(radix).unwrap_or(0))
    })
}

/// `Number(s)` for a string (ECMA-262 StringToNumber): trimmed, empty → 0, `0x`/`0o`/`0b` prefixes,
/// `Infinity`, decimal literals with an optional exponent; anything else is NaN.
pub fn string_to_number(s: &str) -> f64 {
    let t = js_trim(s);
    if t.is_empty() {
        return 0.0;
    }
    let lower2 = t.get(..2).map(str::to_ascii_lowercase);
    if let Some(prefix) = lower2.as_deref() {
        let radix = match prefix {
            "0x" => Some(16),
            "0o" => Some(8),
            "0b" => Some(2),
            _ => None,
        };
        if let Some(radix) = radix {
            let rest = &t[2..];
            if rest.is_empty() || !rest.chars().all(|c| c.is_digit(radix)) {
                return f64::NAN;
            }
            return digits_value(rest, radix);
        }
    }
    match t {
        "Infinity" | "+Infinity" => return f64::INFINITY,
        "-Infinity" => return f64::NEG_INFINITY,
        _ => {}
    }
    // StrDecimalLiteral: [+-]? (digits [. digits?] | . digits) ([eE] [+-]? digits)?
    let b = t.as_bytes();
    let mut i = 0usize;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        i += 1;
    }
    let int_start = i;
    while i < b.len() && b[i].is_ascii_digit() {
        i += 1;
    }
    let int_digits = i - int_start;
    let mut frac_digits = 0usize;
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let f = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        frac_digits = i - f;
    }
    if int_digits == 0 && frac_digits == 0 {
        return f64::NAN;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let e = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == e {
            return f64::NAN;
        }
    }
    if i != b.len() {
        return f64::NAN;
    }
    // The literal was checked above, so Rust's parser (correctly rounded) sees only the shapes JavaScript allows.
    t.parse::<f64>().unwrap_or(f64::NAN)
}

/// `Number(v)` for a JSON value; `None` is `undefined` (NaN).
pub fn js_to_number(v: Option<&Value>) -> f64 {
    match v {
        None => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(b)) => {
            if *b {
                1.0
            } else {
                0.0
            }
        }
        Some(Value::Number(n)) => json_f64(n),
        Some(Value::String(s)) => string_to_number(s),
        Some(Value::Array(_)) => string_to_number(&js_to_string(v)),
        Some(Value::Object(_)) => f64::NAN,
    }
}

/// A JSON number that JavaScript would write the same way: integral values become integers (so serde_json also
/// writes `1`, not `1.0`), others stay doubles.
pub fn number_value(x: f64) -> Value {
    if x.is_finite() && x.fract() == 0.0 && x.abs() < 9_007_199_254_740_992.0 {
        Value::from(x as i64)
    } else {
        serde_json::Number::from_f64(x)
            .map(Value::Number)
            .unwrap_or(Value::Null)
    }
}

/// The UTF-16 code units of `s`.
pub fn utf16_units(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// UTF-16 code units back to a Rust string; lone surrogates become U+FFFD (the WHATWG "USVString" conversion
/// that URLSearchParams and TextEncoder apply).
pub fn units_lossy(units: &[u16]) -> String {
    String::from_utf16_lossy(units)
}

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

fn push_percent(out: &mut String, bytes: &[u8]) {
    for b in bytes {
        out.push('%');
        out.push(HEX_UPPER[(b >> 4) as usize] as char);
        out.push(HEX_UPPER[(b & 15) as usize] as char);
    }
}

/// `encodeURIComponent` on UTF-16 code units. Leaves `A-Z a-z 0-9 - _ . ! ~ * ' ( )` as they are and
/// percent-encodes the UTF-8 bytes of everything else.
/// @returns Err("URI malformed") for a lone surrogate, where JavaScript throws a URIError.
pub fn encode_uri_component_units(units: &[u16]) -> Result<String, String> {
    let mut out = String::new();
    for r in char::decode_utf16(units.iter().copied()) {
        let c = r.map_err(|_| "URI malformed".to_string())?;
        if c.is_ascii_alphanumeric() || "-_.!~*'()".contains(c) {
            out.push(c);
        } else {
            let mut buf = [0u8; 4];
            push_percent(&mut out, c.encode_utf8(&mut buf).as_bytes());
        }
    }
    Ok(out)
}

/// `encodeURIComponent` for a Rust string (which cannot hold a lone surrogate, so it cannot fail).
pub fn encode_uri_component(s: &str) -> String {
    encode_uri_component_units(&utf16_units(s)).unwrap_or_default()
}

/// The application/x-www-form-urlencoded byte serializer (WHATWG URL): space → `+`, `* - . _` and ASCII
/// letters and digits unchanged, every other UTF-8 byte percent-encoded.
pub fn form_urlencode(s: &str) -> String {
    let mut out = String::new();
    for &b in s.as_bytes() {
        match b {
            b' ' => out.push('+'),
            b'*' | b'-' | b'.' | b'_' => out.push(b as char),
            b if b.is_ascii_alphanumeric() => out.push(b as char),
            b => push_percent(&mut out, &[b]),
        }
    }
    out
}

/// `new URLSearchParams(pairs).toString()`.
pub fn url_search_params(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| format!("{}={}", form_urlencode(k), form_urlencode(v)))
        .collect::<Vec<_>>()
        .join("&")
}

/// Compares two strings the way JavaScript's `<` does: by UTF-16 code units (Rust compares code points, which
/// orders characters above U+FFFF differently).
pub fn cmp_utf16(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// Milliseconds in one day, the unit of JavaScript's time value.
const MS_PER_DAY: i64 = 86_400_000;

/// `new Date(ms).toISOString()`: `YYYY-MM-DDTHH:mm:ss.sssZ` in UTC (`±YYYYYY-…` outside years 0-9999).
/// Used for file names and log lines so both variants write the same timestamps.
/// @param ms milliseconds since the Unix epoch; must be finite (JavaScript would throw a RangeError otherwise,
///        this returns "Invalid Date" instead of panicking).
pub fn iso_string(ms: f64) -> String {
    if !ms.is_finite() || ms.abs() > 8.64e15 {
        return "Invalid Date".to_string();
    }
    let t = ms.trunc() as i64;
    let days = t.div_euclid(MS_PER_DAY);
    let in_day = t.rem_euclid(MS_PER_DAY);
    // Civil date from days since 1970-01-01 (H. Hinnant's algorithm, proleptic Gregorian calendar).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    let year_text = if (0..=9999).contains(&year) {
        format!("{year:04}")
    } else if year < 0 {
        format!("-{:06}", -year)
    } else {
        format!("+{year:06}")
    };
    format!(
        "{year_text}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        in_day / 3_600_000,
        in_day / 60_000 % 60,
        in_day / 1000 % 60,
        in_day % 1000
    )
}

/// [`iso_string`] with `:` and `.` replaced by `-`, for file names (`toISOString().replace(/[:.]/g, "-")`).
pub fn iso_file_stamp(ms: f64) -> String {
    iso_string(ms).replace([':', '.'], "-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn dates_print_like_to_iso_string() {
        assert_eq!(iso_string(0.0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_string(1_795_435_483_123.0), "2026-11-23T12:04:43.123Z");
        assert_eq!(iso_string(951_782_400_000.0), "2000-02-29T00:00:00.000Z");
        assert_eq!(iso_string(-1.0), "1969-12-31T23:59:59.999Z");
        assert_eq!(
            iso_string(253_402_300_800_000.0),
            "+010000-01-01T00:00:00.000Z"
        );
        assert_eq!(
            iso_file_stamp(1_795_435_483_123.0),
            "2026-11-23T12-04-43-123Z"
        );
        assert_eq!(iso_string(f64::NAN), "Invalid Date");
    }

    #[test]
    fn numbers_print_like_javascript() {
        let cases: &[(f64, &str)] = &[
            (0.0, "0"),
            (-0.0, "0"),
            (1.0, "1"),
            (-1.5, "-1.5"),
            (0.7, "0.7"),
            (0.1 + 0.2, "0.30000000000000004"),
            (1e21, "1e+21"),
            (1e20, "100000000000000000000"),
            (123456789012345680000.0, "123456789012345680000"),
            (0.000001, "0.000001"),
            (0.0000001, "1e-7"),
            (1.5e-7, "1.5e-7"),
            (5e-324, "5e-324"),
            (1.7976931348623157e308, "1.7976931348623157e+308"),
            (86_400_000.0, "86400000"),
            (f64::NAN, "NaN"),
            (f64::INFINITY, "Infinity"),
        ];
        for (x, want) in cases {
            assert_eq!(number_to_string(*x), *want, "{x}");
        }
    }

    #[test]
    fn utf16_rules() {
        assert_eq!(utf16_len("a😀"), 3);
        assert_eq!(utf16_prefix("a😀b", 2), "a\u{fffd}");
        assert!(utf16_prefix_checked("a😀b", 2).1);
        assert_eq!(utf16_prefix("a😀b", 3), "a😀");
        assert_eq!(shorten("abcdef", 4), "abc…");
        assert_eq!(js_trim("\u{feff} x \u{85}"), "x \u{85}");
    }

    #[test]
    fn json_matches_javascript() {
        let v = json!({"b": 1.0, "2": [true, null, 1e21], "a": "q\"\u{1}\u{2028}", "1": {}});
        // JSON.stringify leaves U+2028 as it is. It is written as an escape here, so the source file holds no
        // raw line separator that an editor could show as a line break (hidden-character hygiene).
        assert_eq!(
            to_js_json(&v),
            concat!(
                r#"{"1":{},"2":[true,null,1e+21],"b":1,"a":"q\"\u0001"#,
                "\u{2028}",
                r#""}"#
            )
        );
        assert_eq!(
            js_to_string(Some(&json!([1, null, [2, 3], {"a": 1}]))),
            "1,,2,3,[object Object]"
        );
    }

    #[test]
    fn number_conversion() {
        assert_eq!(string_to_number(" 0x1F "), 31.0);
        assert_eq!(string_to_number("1e3"), 1000.0);
        assert_eq!(string_to_number(".5"), 0.5);
        assert_eq!(string_to_number("5."), 5.0);
        assert!(string_to_number("-0x10").is_nan());
        assert!(string_to_number("inf").is_nan());
        assert!(string_to_number("1_0").is_nan());
        assert_eq!(string_to_number(""), 0.0);
        assert_eq!(js_to_number(Some(&json!([7]))), 7.0);
        assert!(js_to_number(Some(&json!({}))).is_nan());
    }

    #[test]
    fn uri_encoding() {
        assert_eq!(encode_uri_component("a b/ü!*'()"), "a%20b%2F%C3%BC!*'()");
        assert_eq!(url_search_params(&[("q", "a b&c*~")]), "q=a+b%26c*%7E");
        assert!(encode_uri_component_units(&[0xd800]).is_err());
    }
}
