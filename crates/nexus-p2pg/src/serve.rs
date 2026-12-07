//! Head serve protocol (`--mode serve`), the stdin/stdout contract between `p2pshard` and a resident head
//! (C++ `stage_head.hpp`, "Serve protocol"). Byte-compatible so p2pshard can start either head.
//!
//! - head -> parent once: `P2PHEAD1 READY <layer_begin> <layer_end>\n` (`0 0` until the first plan loads them)
//! - parent -> head per request: `P2PHEAD1 RUN <plan_bytes> <prompt_bytes> <max_new_tokens>\n` + plan + prompt
//! - head -> parent per request: `P2PHEAD1 OK <text_bytes> <tokens> <hit_eos 0|1> <prompt_tokens>\n` + text,
//!   or `P2PHEAD1 ERR <1|2> <detail_bytes>\n` + detail (1 runtime, 2 plan or request)
//!
//! Security: request lines are at most [`MAX_SERVE_LINE`] bytes; numbers are plain decimal (no sign, no leading
//! zero) and range-checked before anything is read (CWE-20, CWE-400, CWE-770); ERR details are reduced to
//! printable ASCII and 300 bytes (CWE-117).

use crate::error::{err, ErrorCode, Result};
use crate::plan::MAX_PLAN_FILE_BYTES;

/// Longest request line (without the newline).
pub const MAX_SERVE_LINE: usize = 128;
/// Largest prompt.
pub const MAX_PROMPT_BYTES: usize = 1024 * 1024;

/// One parsed RUN request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServeRequest {
    /// Plan bytes that follow (1..=32 KiB, base64 text).
    pub plan_bytes: usize,
    /// Prompt bytes that follow (1..=1 MiB).
    pub prompt_bytes: usize,
    /// Tokens to generate (1..=4096).
    pub max_new_tokens: u32,
}

fn dec(s: &str, lo: u64, hi: u64) -> Option<u64> {
    if s.is_empty()
        || s.len() > 10
        || !s.bytes().all(|c| c.is_ascii_digit())
        || (s.len() > 1 && s.starts_with('0'))
    {
        return None;
    }
    let v: u64 = s.parse().ok()?;
    (lo..=hi).contains(&v).then_some(v)
}

/// Parses `P2PHEAD1 RUN <plan> <prompt> <max_new>` (no newline).
///
/// # Errors
/// `InvalidArgument` for anything else.
pub fn parse_serve_request(line: &str) -> Result<ServeRequest> {
    let p: Vec<&str> = line.split(' ').collect();
    if line.len() > MAX_SERVE_LINE || p.len() != 5 || p[0] != "P2PHEAD1" || p[1] != "RUN" {
        return err(ErrorCode::InvalidArgument, "malformed request line");
    }
    let (Some(a), Some(b), Some(c)) = (
        dec(p[2], 1, MAX_PLAN_FILE_BYTES as u64),
        dec(p[3], 1, MAX_PROMPT_BYTES as u64),
        dec(p[4], 1, 4096),
    ) else {
        return err(ErrorCode::InvalidArgument, "request value out of range");
    };
    Ok(ServeRequest {
        plan_bytes: a as usize,
        prompt_bytes: b as usize,
        max_new_tokens: c as u32,
    })
}

/// The READY line.
pub fn ready_line(layer_begin: u32, layer_end: u32) -> String {
    format!("P2PHEAD1 READY {layer_begin} {layer_end}\n")
}

/// The OK line (the text bytes follow).
pub fn ok_line(text_bytes: usize, tokens: usize, hit_eos: bool, prompt_tokens: usize) -> String {
    format!(
        "P2PHEAD1 OK {text_bytes} {tokens} {} {prompt_tokens}\n",
        u8::from(hit_eos)
    )
}

/// The ERR line plus its sanitized detail.
pub fn err_message(code: u8, detail: &str) -> String {
    let d: String = detail
        .bytes()
        .take(300)
        .map(|c| {
            if (0x20..0x7f).contains(&c) {
                c as char
            } else {
                '?'
            }
        })
        .collect();
    format!("P2PHEAD1 ERR {code} {}\n{d}", d.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_lines() {
        assert_eq!(
            parse_serve_request("P2PHEAD1 RUN 10 20 30").unwrap(),
            ServeRequest {
                plan_bytes: 10,
                prompt_bytes: 20,
                max_new_tokens: 30
            }
        );
        for bad in [
            "P2PHEAD1 RUN 0 1 1",
            "P2PHEAD1 RUN 01 1 1",
            "P2PHEAD1 RUN 1 1 4097",
            "P2PHEAD1 RUN +1 1 1",
            "P2PHEAD1 RUN 1 1",
            "P2PHEAD1  RUN 1 1 1",
            "P2PHEAD2 RUN 1 1 1",
            "P2PHEAD1 RUN 32769 1 1",
        ] {
            assert!(parse_serve_request(bad).is_err(), "{bad}");
        }
        assert_eq!(err_message(2, "a\nb"), "P2PHEAD1 ERR 2 3\na?b");
    }
}
