// =============================================================================
// File: crates/nexus-runtime/src/shard_buffer.rs
// Purpose: Bounded, temporary encoded-weight buffer for one shard.
// Security: Checked lengths, fallible allocation and optional best-effort volatile
//           clearing of owned bytes on drop (CWE-190, CWE-400, CWE-226).
// =============================================================================

//! This bounds one owned encoded shard, not process RSS, allocator overhead,
//! other kernel allocations, mmap pages, OS cache, VRAM, inputs or outputs.

use std::sync::atomic::{compiler_fence, Ordering};

#[cfg(test)]
thread_local! {
    static LIVE_TEST_BUFFERS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Owned temporary copy of the encoded data and optional scale bytes for one shard.
/// A new buffer must not be created until the previous one is dropped if a
/// one-shard working set is desired. Never treats zeroing as a RAM release.
#[derive(Debug)]
pub struct ShardBuffer {
    bytes: Vec<u8>,
    data_len: usize,
    scrub: bool,
}

impl ShardBuffer {
    /// Copy a shard after validating the combined byte budget.
    ///
    /// `max_bytes` covers initialized encoded bytes only; actual allocated capacity
    /// and other memory are not covered. An allocation failure returns an error.
    pub fn new(
        data: &[u8],
        scales: &[u8],
        max_bytes: usize,
        scrub: bool,
    ) -> Result<Self, &'static str> {
        let len = data
            .len()
            .checked_add(scales.len())
            .ok_or("shard size overflow")?;
        if len == 0 || len > max_bytes {
            return Err("shard exceeds temporary encoded-byte budget or is empty");
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(len)
            .map_err(|_| "shard allocation failed")?;
        bytes.extend_from_slice(data);
        bytes.extend_from_slice(scales);
        #[cfg(test)]
        LIVE_TEST_BUFFERS.with(|count| count.set(count.get() + 1));
        Ok(Self {
            bytes,
            data_len: data.len(),
            scrub,
        })
    }

    /// Borrow the data bytes and scale bytes. Both expire when the buffer drops.
    pub fn parts(&self) -> (&[u8], &[u8]) {
        self.bytes.split_at(self.data_len)
    }

    /// Length of initialized encoded bytes; not total RAM or allocator capacity.
    pub fn encoded_len(&self) -> usize {
        self.bytes.len()
    }

    fn clear_owned_bytes(&mut self) {
        // SECURITY: Volatile writes prevent dead-store elimination of clearing
        // this initialized allocation. The reference is valid and exclusive;
        // write_volatile is safe for each live u8. This is best effort and does
        // not clear caches, registers, the source mapping, or copies elsewhere.
        for byte in &mut self.bytes {
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for ShardBuffer {
    fn drop(&mut self) {
        if self.scrub {
            self.clear_owned_bytes();
        }
        #[cfg(test)]
        LIVE_TEST_BUFFERS.with(|count| count.set(count.get() - 1));
        // Vec frees its allocation after Drop; this does not force the OS to
        // return allocator pages or evict the source file's page cache.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_budget_and_separate_parts() {
        let b = ShardBuffer::new(&[1, 2, 3], &[4, 5], 5, true).unwrap();
        assert_eq!(b.encoded_len(), 5);
        assert_eq!(b.parts(), (&[1, 2, 3][..], &[4, 5][..]));
        assert!(ShardBuffer::new(&[1, 2, 3], &[4, 5], 4, true).is_err());
        assert!(ShardBuffer::new(&[], &[], 1, true).is_err());
    }

    #[test]
    fn buffers_drop_on_normal_error_and_unwind_paths() {
        fn one_shard(error: bool) -> Result<(), &'static str> {
            let _buffer = ShardBuffer::new(&[7, 8], &[9], 3, true)?;
            LIVE_TEST_BUFFERS.with(|count| assert_eq!(count.get(), 1));
            if error {
                return Err("kernel failed");
            }
            Ok(())
        }
        for _ in 0..3 {
            one_shard(false).unwrap();
            LIVE_TEST_BUFFERS.with(|count| assert_eq!(count.get(), 0));
        }
        assert!(one_shard(true).is_err());
        LIVE_TEST_BUFFERS.with(|count| assert_eq!(count.get(), 0));
        let _ = std::panic::catch_unwind(|| {
            let _buffer = ShardBuffer::new(&[7], &[], 1, true).unwrap();
            panic!("simulate kernel unwind");
        });
        LIVE_TEST_BUFFERS.with(|count| assert_eq!(count.get(), 0));
    }

    #[test]
    fn clear_writes_every_initialized_byte() {
        let mut b = ShardBuffer::new(&[7, 8], &[9, 10], 4, true).unwrap();
        b.clear_owned_bytes();
        assert_eq!(b.parts(), (&[0, 0][..], &[0, 0][..]));
    }
}
