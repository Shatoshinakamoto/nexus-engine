// =============================================================================
// File: crates/nexus-runtime/src/stream.rs
// Purpose: Buffer generated text so streaming and final output agree on stops.
// Trust Boundaries: Model-generated text and caller-supplied stop sequences.
// Security Controls: CWE-20: Match only complete UTF-8 character boundaries.
// Dependencies: Rust standard library.
// =============================================================================

/// Buffers tokens until neither UTF-8 decoding nor a possible stop is incomplete.
/// Callback text may therefore be associated with a later token in the batch.
/// `Clone` lets a session checkpoint keep its pending text (RCR-6).
#[derive(Clone)]
pub(crate) struct OutputBuffer<'a> {
    stops: std::borrow::Cow<'a, [String]>,
    pending_text: String,
    pending_tokens: Vec<u32>,
    pub(crate) text: String,
    pub(crate) tokens: Vec<u32>,
}

impl<'a> OutputBuffer<'a> {
    /// MPX-13: true while text is held back to check a stop string.
    pub(crate) fn has_pending(&self) -> bool {
        !self.pending_tokens.is_empty() || !self.pending_text.is_empty()
    }

    #[allow(dead_code)] // RRB-071: style lint accepted, rewriting this code is out of scope for a formatting pass
    pub(crate) fn new(stops: &'a [String]) -> Self {
        Self {
            stops: std::borrow::Cow::Borrowed(stops),
            pending_text: String::new(),
            pending_tokens: Vec::new(),
            text: String::new(),
            tokens: Vec::new(),
        }
    }

    /// Owning variant for sessions that outlive the caller's stop list (continuous batching).
    pub(crate) fn new_owned(stops: Vec<String>) -> OutputBuffer<'static> {
        OutputBuffer {
            stops: std::borrow::Cow::Owned(stops),
            pending_text: String::new(),
            pending_tokens: Vec::new(),
            text: String::new(),
            tokens: Vec::new(),
        }
    }

    /// MPX-9: replaces the stop strings from the next token on (a live parameter update). Text already held back
    /// for a possible match is re-checked against the new list at the next push.
    pub(crate) fn set_stops(&mut self, stops: Vec<String>) {
        self.stops = std::borrow::Cow::Owned(stops);
    }

    /// Returns (stop matched, callback cancelled).
    pub(crate) fn push<F>(
        &mut self,
        token: u32,
        piece: &str,
        utf8_pending: bool,
        callback: &mut F,
    ) -> (bool, bool)
    where
        F: FnMut(u32, &str) -> bool,
    {
        self.pending_tokens.push(token);
        self.pending_text.push_str(piece);
        let first_stop = self
            .stops
            .iter()
            .filter(|s| !s.is_empty())
            .filter_map(|s| self.pending_text.find(s))
            .min();
        if let Some(index) = first_stop {
            self.pending_text.truncate(index);
            return (true, !self.flush(callback));
        }
        let partial_stop = self.pending_text.char_indices().any(|(i, _)| {
            let suffix = &self.pending_text[i..];
            self.stops
                .iter()
                .any(|stop| !stop.is_empty() && stop.starts_with(suffix))
        });
        if !utf8_pending && !partial_stop {
            return (false, !self.flush(callback));
        }
        (false, false)
    }

    pub(crate) fn finish<F>(&mut self, trailing: &str, callback: &mut F) -> (bool, bool)
    where
        F: FnMut(u32, &str) -> bool,
    {
        self.pending_text.push_str(trailing);
        let first_stop = self
            .stops
            .iter()
            .filter(|s| !s.is_empty())
            .filter_map(|s| self.pending_text.find(s))
            .min();
        if let Some(index) = first_stop {
            self.pending_text.truncate(index);
        }
        (first_stop.is_some(), !self.flush(callback))
    }

    fn flush<F>(&mut self, callback: &mut F) -> bool
    where
        F: FnMut(u32, &str) -> bool,
    {
        let last = self.pending_tokens.len().saturating_sub(1);
        for (index, &token) in self.pending_tokens.iter().enumerate() {
            let piece = if index == last {
                self.pending_text.as_str()
            } else {
                ""
            };
            self.tokens.push(token);
            self.text.push_str(piece);
            if !callback(token, piece) {
                self.pending_tokens.clear();
                self.pending_text.clear();
                return false;
            }
        }
        self.pending_tokens.clear();
        self.pending_text.clear();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::OutputBuffer;

    #[test]
    fn stops_across_tokens_and_inside_a_piece_without_leaking() {
        let stops = vec!["END".to_string()];
        let mut out = OutputBuffer::new(&stops);
        let mut text = String::new();
        let mut ids = Vec::new();
        let mut cb = |id, piece: &str| {
            ids.push(id);
            text.push_str(piece);
            true
        };
        assert_eq!(out.push(1, "hello E", false, &mut cb), (false, false));
        assert_eq!(out.push(2, "ND ignored", false, &mut cb), (true, false));
        assert_eq!(out.text, "hello ");
        assert_eq!(out.text, text);
        assert_eq!(out.tokens, ids);
    }

    #[test]
    fn source_special_stop_does_not_leak_across_streamed_tokens() {
        let stops = vec!["<|endoftext|>".to_string()];
        let mut out = OutputBuffer::new(&stops);
        let mut text = String::new();
        let mut cb = |_, piece: &str| {
            text.push_str(piece);
            true
        };
        assert_eq!(out.push(1, "42<|end", false, &mut cb), (false, false));
        assert_eq!(
            out.push(2, "oftext|>Human: ", false, &mut cb),
            (true, false)
        );
        assert_eq!(out.text, "42");
        assert_eq!(text, "42");
    }

    #[test]
    fn incomplete_prefix_and_utf8_flush_at_end() {
        let stops = vec!["éclair".to_string()];
        let mut out = OutputBuffer::new(&stops);
        let mut text = String::new();
        let mut cb = |_, piece: &str| {
            text.push_str(piece);
            true
        };
        out.push(1, "", true, &mut cb);
        out.push(2, "éc", false, &mut cb);
        assert_eq!(out.finish("�", &mut cb), (false, false));
        assert_eq!(out.text, "éc�");
        assert_eq!(out.text, text);
        assert_eq!(out.tokens, vec![1, 2]);
    }

    #[test]
    fn stop_can_match_the_replacement_character_on_final_flush() {
        let stops = vec!["�".to_string()];
        let mut out = OutputBuffer::new(&stops);
        let mut text = String::new();
        let mut cb = |_, piece: &str| {
            text.push_str(piece);
            true
        };
        assert_eq!(out.push(1, "safe", true, &mut cb), (false, false));
        assert_eq!(out.finish("�", &mut cb), (true, false));
        assert_eq!(out.text, "safe");
        assert_eq!(out.text, text);
    }

    #[test]
    fn cancellation_never_reports_unsent_buffered_text_or_tokens() {
        let stops = vec!["END".to_string()];
        let mut out = OutputBuffer::new(&stops);
        let mut cb = |_, _: &str| false;
        assert_eq!(out.push(1, "E", false, &mut cb), (false, false));
        assert_eq!(out.push(2, "x", false, &mut cb), (false, true));
        assert_eq!(out.text, "");
        assert_eq!(out.tokens, vec![1]);
    }
}
