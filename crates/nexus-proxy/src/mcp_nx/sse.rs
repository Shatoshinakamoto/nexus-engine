// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/sse.rs
// Purpose: Pre-parser limits for remote SSE MCP servers (CAP-288), the Rust twin of
//          the TypeScript gateway's sse-event-limit.ts / sse-post-limit.ts:
//          - `SseEventByteCounter` counts raw bytes of the current event BEFORE any
//            line parser buffers them, and fails once one event passes the cap
//            (default 2 MiB), so a 10 GB line without a newline cannot exhaust memory.
//          - `PendingPostLimiter` bounds SSE POST requests waiting for response
//            headers (default 64); a permit is released when dropped.
// Inputs:  raw network chunks from an untrusted SSE server.
// Outputs: Ok / Limit errors; permits.
// Security controls:
//   - CWE-400 / CWE-770 / NIST SC-5: byte cap per event, cap on pending requests.
//   - Event boundaries follow the SSE spec: a blank line (LF LF, CR LF CR LF, CR CR).
//   - The counter keeps O(1) state; it never stores the bytes it counts.
// Dependencies: std only.
// =============================================================================

use super::{McpNxError, Result};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Default largest SSE event.
pub const DEFAULT_MAX_EVENT_BYTES: usize = 2 * 1024 * 1024;
/// Default most SSE POSTs awaiting headers.
pub const MAX_PENDING_SSE_POSTS: usize = 64;

/// Counts bytes of the current SSE event across chunk boundaries.
#[derive(Debug, Clone)]
pub struct SseEventByteCounter {
    cap: usize,
    current: usize,
    /// Line-ending state: 0 = mid-line, 1 = just ended a line.
    at_line_start: bool,
    last_cr: bool,
    tripped: bool,
}

impl SseEventByteCounter {
    /// New counter with a cap in bytes.
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            current: 0,
            at_line_start: true,
            last_cr: false,
            tripped: false,
        }
    }

    /// Bytes counted in the current (unfinished) event.
    pub fn current(&self) -> usize {
        self.current
    }

    /// Feeds one raw chunk.
    ///
    /// # Errors
    /// `Limit` as soon as one event passes the cap; the counter then stays tripped and
    /// the caller must drop the connection.
    pub fn feed(&mut self, chunk: &[u8]) -> Result<()> {
        if self.tripped {
            return Err(McpNxError::Limit("SSE event over the byte cap".into()));
        }
        for &b in chunk {
            match b {
                b'\n' if self.last_cr => {
                    // Second half of CRLF: already counted as a line end.
                    self.last_cr = false;
                    continue;
                }
                b'\n' | b'\r' => {
                    self.last_cr = b == b'\r';
                    if self.at_line_start {
                        // Blank line: event ends.
                        self.current = 0;
                        continue;
                    }
                    self.at_line_start = true;
                }
                _ => {
                    self.last_cr = false;
                    self.at_line_start = false;
                }
            }
            self.current += 1;
            if self.current > self.cap {
                self.tripped = true;
                return Err(McpNxError::Limit("SSE event over the byte cap".into()));
            }
        }
        Ok(())
    }
}

/// Bounds in-flight SSE POSTs.
#[derive(Debug, Clone)]
pub struct PendingPostLimiter {
    max: usize,
    n: Arc<AtomicUsize>,
}

/// A held POST slot; dropping it frees the slot.
#[derive(Debug)]
pub struct PostPermit {
    n: Arc<AtomicUsize>,
}

impl Drop for PostPermit {
    fn drop(&mut self) {
        self.n.fetch_sub(1, Ordering::AcqRel);
    }
}

impl PendingPostLimiter {
    /// New limiter.
    pub fn new(max: usize) -> Self {
        Self {
            max,
            n: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Slots in use.
    pub fn in_flight(&self) -> usize {
        self.n.load(Ordering::Acquire)
    }

    /// Takes a slot or refuses when all are in use (no queueing).
    pub fn try_acquire(&self) -> Result<PostPermit> {
        let mut cur = self.n.load(Ordering::Acquire);
        loop {
            if cur >= self.max {
                return Err(McpNxError::Limit("too many pending SSE POSTs".into()));
            }
            match self
                .n
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return Ok(PostPermit { n: self.n.clone() }),
                Err(x) => cur = x,
            }
        }
    }
}
