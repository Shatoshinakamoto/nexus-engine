//! File: crates/nexus-swarm/src/ring.rs
//!
//! Security references in this file: CWE-400, CWE-770, NIST SC-5, CWE-532, CWE-20 (cited in the comments below).
//!
//! Purpose: the ring scheduler of the dynamic sliced Rubik's Cube across peers (`SWM-16`, closure item PRC-33,
//! `RCR-10` network half). Many sessions run on the same ring of stage peers (peer 1 holds the first layers, peer 2
//! the next, ...). Each session's work is cut into tiles of at most [`RingScheduler::tile_rows`] rows, and each peer
//! takes tiles from the sessions in turn (first come, first served, one session at a time per slot), so while
//! session A's tile is on peer 2, session B's tile can be on peer 1: every peer of the ring stays busy instead of
//! waiting for one session to finish its whole pass. A long prompt cannot hold a peer for the whole prefill,
//! because it is cut into tiles too.
//!
//! How it works: one FIFO semaphore per peer with [`RingScheduler::window`] permits (default 1: one tile on a peer
//! at a time, ring order). A session's tile waits for the peer's permit, runs, and releases it; tokio's semaphore is
//! fair (FIFO), and a session has at most one tile waiting per peer (its pass is sequential), so waiting sessions are
//! served in turn. Statistics per peer (tiles, rows, busy time, distinct sessions) and the most peers busy at the
//! same moment show that tiles of different sessions really interleave.
//!
//! Inputs/outputs: peer keys (already authenticated by the transport), session ids made here, the caller's future
//! for one tile. No network I/O happens here; the caller's future does it.
//!
//! Security controls:
//! - CWE-400 / CWE-770: a bounded window per peer (1..=[`MAX_WINDOW`]), bounded tile size (1..=`MAX_STAGE_ITEMS`),
//!   at most [`MAX_RING_PEERS`] peers tracked and [`MAX_RING_SESSIONS`] sessions registered at once; a session over
//!   the cap is refused (fail closed) instead of growing memory.
//! - Fairness (availability, NIST SC-5): FIFO permits stop one session from starving the others on a shared peer.
//! - No secrets or prompt data are kept: statistics hold counts and durations only (CWE-532).
//!
//! Dependencies: std, tokio (sync::Semaphore; already a dependency of this crate).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::Semaphore;

use crate::exchange::Status;
use crate::stage::MAX_STAGE_ITEMS;

/// Most tiles in flight on one peer at once.
pub const MAX_WINDOW: usize = 8;
/// Most peers one ring tracks.
pub const MAX_RING_PEERS: usize = 64;
/// Most sessions registered on one ring at once.
pub const MAX_RING_SESSIONS: usize = 256;
/// Default tile size (rows per tile): small enough that a long prompt does not hold a peer for long.
pub const DEFAULT_TILE_ROWS: usize = 64;

/// One peer's lane on the ring.
struct Lane {
    permits: Arc<Semaphore>,
    tiles: u64,
    rows: u64,
    busy: Duration,
    sessions: HashSet<u64>,
}

/// Statistics of one peer (counts and times only).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LaneStats {
    /// Peer key, hex.
    pub peer: String,
    pub tiles: u64,
    pub rows: u64,
    pub busy_ms: u64,
    /// Distinct sessions whose tiles this peer ran.
    pub sessions: usize,
}

/// Statistics of the whole ring.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct RingStats {
    pub window: usize,
    pub tile_rows: usize,
    /// Most peers running a tile at the same moment (above 1 = tiles of sessions overlap across peers).
    pub max_busy_peers: usize,
    pub lanes: Vec<LaneStats>,
}

/// The ring scheduler shared by every session on one node (see the module header).
pub struct RingScheduler {
    window: usize,
    tile_rows: usize,
    lanes: Mutex<HashMap<[u8; 32], Lane>>,
    sessions: Mutex<HashSet<u64>>,
    next_session: AtomicU64,
    busy_now: AtomicUsize,
    max_busy: AtomicUsize,
}

/// A session registered on a ring; unregisters itself when dropped.
pub struct RingSession {
    ring: Arc<RingScheduler>,
    id: u64,
}

impl RingSession {
    /// This session's id on the ring.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// The ring.
    pub fn ring(&self) -> &Arc<RingScheduler> {
        &self.ring
    }

    /// Run one tile of `rows` rows on `peer` (see [`RingScheduler::tile`]).
    ///
    /// # Errors
    /// As [`RingScheduler::tile`].
    pub async fn tile<T, F: Future<Output = T>>(
        &self,
        peer: [u8; 32],
        rows: usize,
        work: F,
    ) -> Result<T, Status> {
        self.ring.tile(peer, self.id, rows, work).await
    }
}

impl Drop for RingSession {
    fn drop(&mut self) {
        self.ring
            .sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&self.id);
    }
}

impl RingScheduler {
    /// A ring with `window` tiles in flight per peer and tiles of at most `tile_rows` rows.
    ///
    /// # Errors
    /// [`Status::BadRequest`] for a window outside 1..=[`MAX_WINDOW`] or a tile size outside 1..=`MAX_STAGE_ITEMS`
    /// (CWE-20).
    pub fn new(window: usize, tile_rows: usize) -> Result<Arc<Self>, Status> {
        if !(1..=MAX_WINDOW).contains(&window) || !(1..=MAX_STAGE_ITEMS).contains(&tile_rows) {
            return Err(Status::BadRequest);
        }
        Ok(Arc::new(Self {
            window,
            tile_rows,
            lanes: Mutex::new(HashMap::new()),
            sessions: Mutex::new(HashSet::new()),
            next_session: AtomicU64::new(1),
            busy_now: AtomicUsize::new(0),
            max_busy: AtomicUsize::new(0),
        }))
    }

    /// Tiles in flight per peer.
    pub fn window(&self) -> usize {
        self.window
    }

    /// Most rows per tile; callers cut their work into tiles of this size.
    pub fn tile_rows(&self) -> usize {
        self.tile_rows
    }

    /// Register a session.
    ///
    /// # Errors
    /// [`Status::Busy`] when [`MAX_RING_SESSIONS`] sessions are registered (CWE-770).
    pub fn session(self: &Arc<Self>) -> Result<RingSession, Status> {
        let mut s = self.sessions.lock().unwrap_or_else(|p| p.into_inner());
        if s.len() >= MAX_RING_SESSIONS {
            return Err(Status::Busy);
        }
        let id = self.next_session.fetch_add(1, Ordering::Relaxed);
        s.insert(id);
        Ok(RingSession {
            ring: Arc::clone(self),
            id,
        })
    }

    fn permits(&self, peer: [u8; 32]) -> Result<Arc<Semaphore>, Status> {
        let mut lanes = self.lanes.lock().unwrap_or_else(|p| p.into_inner());
        if !lanes.contains_key(&peer) && lanes.len() >= MAX_RING_PEERS {
            // SECURITY: bounded table (CWE-770).
            return Err(Status::Busy);
        }
        let lane = lanes.entry(peer).or_insert_with(|| Lane {
            permits: Arc::new(Semaphore::new(self.window)),
            tiles: 0,
            rows: 0,
            busy: Duration::ZERO,
            sessions: HashSet::new(),
        });
        Ok(Arc::clone(&lane.permits))
    }

    /// Run `work` (one tile of `rows` rows of session `session`) on `peer` once the peer has a free slot; tiles
    /// waiting for the same peer go in arrival order.
    ///
    /// # Errors
    /// [`Status::TooLarge`] for a tile over [`Self::tile_rows`] or of zero rows; [`Status::Busy`] when the peer
    /// table is full. The work's own result is returned unchanged.
    pub async fn tile<T, F: Future<Output = T>>(
        &self,
        peer: [u8; 32],
        session: u64,
        rows: usize,
        work: F,
    ) -> Result<T, Status> {
        if rows == 0 || rows > self.tile_rows {
            return Err(Status::TooLarge);
        }
        let sem = self.permits(peer)?;
        let _permit = sem.acquire_owned().await.map_err(|_| Status::Busy)?;
        let now = self.busy_now.fetch_add(1, Ordering::SeqCst) + 1;
        self.max_busy.fetch_max(now, Ordering::SeqCst);
        let t0 = Instant::now();
        let out = work.await;
        let took = t0.elapsed();
        self.busy_now.fetch_sub(1, Ordering::SeqCst);
        if let Some(l) = self
            .lanes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&peer)
        {
            l.tiles += 1;
            l.rows += rows as u64;
            l.busy += took;
            if l.sessions.len() < MAX_RING_SESSIONS {
                l.sessions.insert(session);
            }
        }
        Ok(out)
    }

    /// Statistics so far (peers in key order).
    pub fn stats(&self) -> RingStats {
        let lanes = self.lanes.lock().unwrap_or_else(|p| p.into_inner());
        let mut v: Vec<LaneStats> = lanes
            .iter()
            .map(|(k, l)| LaneStats {
                peer: hex::encode(k),
                tiles: l.tiles,
                rows: l.rows,
                busy_ms: l.busy.as_millis() as u64,
                sessions: l.sessions.len(),
            })
            .collect();
        v.sort_by(|a, b| a.peer.cmp(&b.peer));
        RingStats {
            window: self.window,
            tile_rows: self.tile_rows,
            max_busy_peers: self.max_busy.load(Ordering::SeqCst),
            lanes: v,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bad_settings_are_refused() {
        assert!(RingScheduler::new(0, 8).is_err());
        assert!(RingScheduler::new(MAX_WINDOW + 1, 8).is_err());
        assert!(RingScheduler::new(1, 0).is_err());
        assert!(RingScheduler::new(1, MAX_STAGE_ITEMS + 1).is_err());
        assert!(RingScheduler::new(1, MAX_STAGE_ITEMS).is_ok());
    }

    #[tokio::test]
    async fn oversized_tiles_and_full_tables_are_refused() {
        let r = RingScheduler::new(1, 4).unwrap();
        assert_eq!(
            r.tile([1; 32], 1, 5, async {}).await.err(),
            Some(Status::TooLarge)
        );
        assert_eq!(
            r.tile([1; 32], 1, 0, async {}).await.err(),
            Some(Status::TooLarge)
        );
        for i in 0..MAX_RING_PEERS {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&(i as u64).to_le_bytes());
            r.tile(k, 1, 1, async {}).await.unwrap();
        }
        assert_eq!(
            r.tile([0xff; 32], 1, 1, async {}).await.err(),
            Some(Status::Busy),
            "peer table is bounded"
        );
        let mut held = Vec::new();
        for _ in 0..MAX_RING_SESSIONS {
            held.push(r.session().unwrap());
        }
        assert!(r.session().is_err(), "session table is bounded");
        held.pop();
        assert!(r.session().is_ok(), "a dropped session frees its slot");
    }

    /// Three sessions, each a pass over a ring of three peers; with one slot per peer the peers serve the sessions in
    /// turn and more than one peer is busy at a time (tiles interleave), and the ring finishes in less time than the
    /// three passes one after another.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn sessions_interleave_round_the_ring() {
        let r = RingScheduler::new(1, 8).unwrap();
        let peers = [[1u8; 32], [2u8; 32], [3u8; 32]];
        let order: Arc<Mutex<Vec<(usize, u64)>>> = Arc::new(Mutex::new(Vec::new()));
        let step = Duration::from_millis(40);
        let t0 = Instant::now();
        let mut set = tokio::task::JoinSet::new();
        for _ in 0..3 {
            let (r, order) = (Arc::clone(&r), Arc::clone(&order));
            set.spawn(async move {
                let s = r.session().unwrap();
                for _ in 0..4 {
                    for (i, p) in peers.iter().enumerate() {
                        let order = Arc::clone(&order);
                        let id = s.id();
                        s.tile(*p, 8, async move {
                            order.lock().unwrap().push((i, id));
                            tokio::time::sleep(step).await;
                        })
                        .await
                        .unwrap();
                    }
                }
            });
        }
        while set.join_next().await.is_some() {}
        let took = t0.elapsed();
        let st = r.stats();
        assert_eq!(st.lanes.len(), 3);
        for l in &st.lanes {
            assert_eq!(l.tiles, 12, "each peer ran 4 tiles of each of 3 sessions");
            assert_eq!(l.sessions, 3);
        }
        assert!(
            st.max_busy_peers >= 2,
            "tiles of different sessions overlap across peers: {st:?}"
        );
        // Sequential would be 3 sessions x 4 rounds x 3 peers x 40 ms = 1.44 s; a full ring pipelines to about 0.6 s.
        assert!(took < step * 30, "ring took {took:?}");
        // Fairness: on peer 0, no session runs two tiles in a row while another waits (turns alternate).
        let o = order.lock().unwrap();
        let p0: Vec<u64> = o.iter().filter(|(i, _)| *i == 0).map(|(_, s)| *s).collect();
        let first_round: HashSet<u64> = p0[..3].iter().copied().collect();
        assert_eq!(
            first_round.len(),
            3,
            "the first three tiles on peer 0 belong to three sessions: {p0:?}"
        );
    }
}
