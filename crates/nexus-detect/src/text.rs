// =============================================================================
// File: crates/nexus-detect/src/text.rs
// Purpose: Makes text taken from model files safe to show: removes control,
//          direction-changing and invisible characters and caps the length
//          (page 04 section 4.2 and section 13; page 08 rule UNX-SR-10).
// Inputs:  Untrusted strings from headers and metadata.
// Outputs: Display-safe strings plus a flag that says whether anything changed.
// Security controls:
//   - CWE-150 / CWE-116: control characters removed (no terminal escapes).
//   - Trojan-source class (bidirectional overrides, zero-width characters):
//     removed so a name cannot look like something else (UNX-SR-10).
//   - CWE-400: output capped in characters.
// Dependencies: standard library only.
// =============================================================================

/// Most characters kept from one value for display.
pub const MAX_DISPLAY_CHARS: usize = 1024;

/// True for characters that are never shown from model metadata.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'   // zero-width space/joiners, LRM, RLM
            | '\u{202A}'..='\u{202E}' // LRE, RLE, PDF, LRO, RLO
            | '\u{2060}'..='\u{2064}' // word joiner and invisible operators
            | '\u{2066}'..='\u{2069}' // LRI, RLI, FSI, PDI
            | '\u{061C}'              // Arabic letter mark
            | '\u{FEFF}'              // byte-order mark / zero-width no-break space
        )
}

/// Returns `(display_text, changed)`. `changed` is true when characters were removed
/// or the text was cut at [`MAX_DISPLAY_CHARS`].
pub fn display_safe(raw: &str) -> (String, bool) {
    let mut out = String::with_capacity(raw.len().min(MAX_DISPLAY_CHARS * 4));
    let mut changed = false;
    let mut kept = 0usize;
    for c in raw.chars() {
        if hidden(c) {
            changed = true;
            continue;
        }
        if kept == MAX_DISPLAY_CHARS {
            changed = true;
            break;
        }
        out.push(c);
        kept += 1;
    }
    (out, changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_hidden_characters_and_caps_length() {
        assert_eq!(display_safe("llama"), ("llama".to_string(), false));
        let (s, ch) = display_safe("safe\u{202E}gguf.exe\u{200B}\x1b[31m");
        assert_eq!(s, "safegguf.exe[31m");
        assert!(ch);
        let (s, ch) = display_safe(&"a".repeat(5000));
        assert_eq!(s.len(), MAX_DISPLAY_CHARS);
        assert!(ch);
    }
}
