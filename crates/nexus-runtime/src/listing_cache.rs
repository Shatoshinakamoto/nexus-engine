// =============================================================================
// listing_cache.rs — remembers what a model list says about each container file (2026-12-26)
// =============================================================================
//
// Purpose: `GET /api/tags` and `GET /nexus/models` open every `.nexus` / `.nxm` / `.dbrt` file to read its family and
//          size, and opening a compiled `.nxm` hashes the whole file. NEXUS Desktop and the proxy ask for these lists
//          again and again, so gigabytes were read from the disk (and pulled into the file cache) every time. A file
//          that has not changed now answers from memory.
//
// Inputs:  a file path from the models folder, its length and modification time.
// Outputs: the JSON entry built for that file.
// Trust boundary: none new; the entry was built from the same file by the same bounded readers.
//
// Security controls:
//   - CWE-345 / CWE-353: the cache is for LISTS only. Loading a model still opens and verifies the file every time,
//     so a file changed behind an unchanged date and size cannot be run unverified.
//   - CWE-400: at most `MAX_ENTRIES` entries; when full the cache starts over.
//   - CWE-362: an entry is stored under the size and date read BEFORE the file was opened, so a file that changes
//     while it is read is read again next time.
//
// Dependencies: std, serde_json. Removal: delete this file, its `pub mod` line and the two calls in server.rs.
// =============================================================================

use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::SystemTime;

/// Most files remembered.
const MAX_ENTRIES: usize = 4096;
/// Number of oldest entries evicted when the cache reaches `MAX_ENTRIES` (`HWOPT-01`).
const EVICT_BATCH: usize = MAX_ENTRIES / 4;

/// Which list an entry belongs to (the two lists show different fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum List {
    /// `GET /api/tags`.
    Tags,
    /// `GET /nexus/models`.
    Models,
}

type Stamp = (u64, SystemTime);
static CACHE: Mutex<Option<HashMap<(List, PathBuf), (Stamp, u64, Value)>>> = Mutex::new(None);
static TICK: AtomicU64 = AtomicU64::new(1);

/// The entry of `path` for `list`: remembered while the file keeps its size and date, else built by `build`.
/// A file whose size or date cannot be read is never remembered.
pub fn entry(list: List, path: &Path, build: impl FnOnce() -> Value) -> Value {
    let stamp = std::fs::metadata(path)
        .ok()
        .and_then(|m| Some((m.len(), m.modified().ok()?)));
    let Some(stamp) = stamp else {
        return build();
    };
    let key = (list, path.to_path_buf());
    let now_tick = TICK.fetch_add(1, Ordering::Relaxed);
    {
        let mut g = CACHE.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((s, last_tick, v)) = g.as_mut().and_then(|m| m.get_mut(&key)) {
            if *s == stamp {
                *last_tick = now_tick;
                return v.clone();
            }
        }
    }
    // Built without the lock: reading a large file must not stop the other lists.
    let v = build();
    let mut g = CACHE.lock().unwrap_or_else(|p| p.into_inner());
    let m = g.get_or_insert_with(HashMap::new);
    // SECURITY: bounded (CWE-400); evict oldest quarter instead of wiping all warm entries.
    if m.len() >= MAX_ENTRIES && !m.contains_key(&key) {
        let mut ages: Vec<((List, PathBuf), u64)> =
            m.iter().map(|(k, (_, t, _))| (k.clone(), *t)).collect();
        ages.sort_unstable_by_key(|(_, t)| *t);
        for (old_k, _) in ages.into_iter().take(EVICT_BATCH) {
            m.remove(&old_k);
        }
    }
    m.insert(key, (stamp, now_tick, v.clone()));
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn a_file_is_read_once_until_it_changes() {
        let p = std::env::temp_dir().join(format!("listing_cache_{}.nxm", std::process::id()));
        let reads = Cell::new(0);
        let get = |list| {
            entry(list, &p, || {
                reads.set(reads.get() + 1);
                Value::from(reads.get())
            })
        };
        // Not there: never remembered.
        assert_eq!((get(List::Tags), get(List::Tags)), (1.into(), 2.into()));
        std::fs::write(&p, b"one").unwrap();
        assert_eq!((get(List::Tags), get(List::Tags)), (3.into(), 3.into()));
        assert_eq!(
            get(List::Models),
            Value::from(4),
            "each list has its own entry"
        );
        std::fs::write(&p, b"longer").unwrap();
        assert_eq!((get(List::Tags), get(List::Tags)), (5.into(), 5.into()));
        // Same size, other date.
        let f = std::fs::File::options().write(true).open(&p).unwrap();
        f.set_modified(SystemTime::UNIX_EPOCH).unwrap();
        assert_eq!(get(List::Tags), Value::from(6));
        std::fs::remove_file(&p).unwrap();
    }
}
