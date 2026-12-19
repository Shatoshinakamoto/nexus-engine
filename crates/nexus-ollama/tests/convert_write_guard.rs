// =============================================================================
// File: crates/nexus-ollama/tests/convert_write_guard.rs
// Purpose: DRV-15 (docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md, 2026-12-06):
//          conversions write through the drive write guard of the job that
//          runs them. These tests check that
//            - a guarded conversion writes the same model as an unguarded one
//              (the guard changes when bytes are written, never which bytes),
//            - the guard sees the writes (bytes, windows) for .nexus and .nxm,
//            - the free-space floor stops a conversion before it writes and
//              leaves no partial or staging file behind,
//            - outside a scope nothing is guarded (other callers unchanged).
// Inputs/Outputs: a small synthetic GGUF in a per-test temp folder; no network.
// Security Controls: CWE-400 (stop before the disk fills), CWE-345 (output
//                    digest unchanged by the guard), CWE-459 (no leftovers).
// Dependencies: the crate itself; standard library.
// =============================================================================

use nexus_ollama::nexus_format::NexusFile;
use nexus_ollama::write_guard::{current, enter_scope, WriteGuard, WriteGuardConfig};
use nexus_ollama::{
    build_synthetic_transformer_gguf, compile_auto_format, compile_gguf, CompileOptions,
    OutputContainerFormat,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A fresh, empty folder for one test.
fn temp_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "nexus_drv15_{}_{}_{}",
        std::process::id(),
        id,
        label
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Every file name in `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn guard(cfg: WriteGuardConfig) -> Arc<WriteGuard> {
    Arc::new(WriteGuard::new(cfg).unwrap())
}

#[test]
fn a_guarded_conversion_writes_the_same_model_and_is_measured() {
    let dir = temp_dir("same");
    let src = dir.join("src.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let plain = dir.join("plain.nexus");
    let guarded = dir.join("guarded.nexus");
    compile_gguf(&src, &plain, &CompileOptions::default()).unwrap();

    let g = guard(WriteGuardConfig {
        slowdown_pause: true,
        ..Default::default()
    });
    {
        let _scope = enter_scope(Arc::clone(&g));
        compile_gguf(&src, &guarded, &CompileOptions::default()).unwrap();
    }
    let a = NexusFile::open(&plain).unwrap();
    let b = NexusFile::open(&guarded).unwrap();
    assert!(a.manifest().payload_sha256.is_some());
    assert_eq!(a.manifest().payload_sha256, b.manifest().payload_sha256);
    assert_eq!(a.manifest().tensors.len(), b.manifest().tensors.len());

    // Staging writes the payload once and the final copy writes it again, plus header and manifest.
    let rep = g.report();
    let payload = b.header().payload_len;
    assert!(payload > 0);
    assert!(
        rep.bytes_written >= 2 * payload,
        "{} < 2 x {payload}",
        rep.bytes_written
    );
    assert_eq!(rep.cooldowns, 0);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_free_space_floor_stops_a_conversion_before_it_writes() {
    let dir = temp_dir("floor");
    let src = dir.join("src.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let before = names(&dir);
    // A 64 TiB floor (the largest accepted) cannot be met on a test machine.
    let g = guard(WriteGuardConfig {
        min_free_bytes: Some(64 << 40),
        ..Default::default()
    });
    let err = {
        let _scope = enter_scope(Arc::clone(&g));
        compile_gguf(&src, &dir.join("out.nexus"), &CompileOptions::default()).unwrap_err()
    };
    assert!(err.to_string().contains("disk-floor:"), "{err}");
    // SECURITY (CWE-459): no output and no staging file is left behind.
    assert_eq!(names(&dir), before);
    assert!(g.report().events.iter().any(|e| e.kind == "disk-floor"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_nxm_conversion_is_guarded_too() {
    let dir = temp_dir("nxm");
    let src = dir.join("src.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let out = dir.join("out.nxm");
    let g = guard(WriteGuardConfig::default());
    {
        let _scope = enter_scope(Arc::clone(&g));
        compile_auto_format(
            src.to_str().unwrap(),
            None,
            &out,
            &CompileOptions::default(),
            OutputContainerFormat::NxmV2,
        )
        .unwrap();
    }
    let len = fs::metadata(&out).unwrap().len();
    assert!(
        g.report().bytes_written >= len,
        "{} < {len}",
        g.report().bytes_written
    );

    // The same floor test for the .nxm path: nothing is published.
    let g2 = guard(WriteGuardConfig {
        min_free_bytes: Some(64 << 40),
        ..Default::default()
    });
    let out2 = dir.join("out2.nxm");
    let err = {
        let _scope = enter_scope(g2);
        compile_auto_format(
            src.to_str().unwrap(),
            None,
            &out2,
            &CompileOptions::default(),
            OutputContainerFormat::NxmV2,
        )
        .unwrap_err()
    };
    assert!(err.to_string().contains("disk-floor:"), "{err}");
    assert!(!out2.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scopes_nest_and_end_and_other_threads_are_not_guarded() {
    assert!(current().is_none());
    let outer = guard(WriteGuardConfig::default());
    let inner = guard(WriteGuardConfig::default());
    {
        let _a = enter_scope(Arc::clone(&outer));
        assert!(Arc::ptr_eq(&current().unwrap(), &outer));
        {
            let _b = enter_scope(Arc::clone(&inner));
            assert!(Arc::ptr_eq(&current().unwrap(), &inner));
            // A scope is per thread: a worker thread started here is not guarded by it.
            assert!(std::thread::spawn(|| current().is_none()).join().unwrap());
        }
        assert!(Arc::ptr_eq(&current().unwrap(), &outer));
    }
    assert!(current().is_none());
}

/// DRV-15: copies into the composite component store go through the guard too; a floor refusal happens before
/// any blob or temporary file exists, and a guarded ingest stores the same blob as an unguarded one.
#[test]
fn composite_store_copies_are_guarded() {
    use nexus_ollama::composite_v21::{ComponentStore, DEFAULT_CHUNK_SIZE_BYTES};
    let dir = temp_dir("store");
    let src = dir.join("src.gguf");
    build_synthetic_transformer_gguf(&src).unwrap();
    let store_root = dir.join("store");

    let floor = guard(WriteGuardConfig {
        min_free_bytes: Some(64 << 40),
        ..Default::default()
    });
    let store = ComponentStore::open(&store_root).unwrap();
    let err = {
        let _scope = enter_scope(floor);
        store
            .ingest_file(&src, DEFAULT_CHUNK_SIZE_BYTES)
            .unwrap_err()
    };
    assert!(err.to_string().contains("disk-floor:"), "{err}");
    let leftovers: Vec<_> = walk(&store_root.join("blobs"))
        .into_iter()
        .filter(|p| p.is_file())
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");

    let g = guard(WriteGuardConfig::default());
    let id = {
        let _scope = enter_scope(Arc::clone(&g));
        store.ingest_file(&src, DEFAULT_CHUNK_SIZE_BYTES).unwrap()
    };
    let len = fs::metadata(&src).unwrap().len();
    assert_eq!(g.report().bytes_written, len);
    assert_eq!(
        fs::read(store.blob_path(&id.sha256).unwrap()).unwrap(),
        fs::read(&src).unwrap()
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Every path under `root` (empty when it does not exist).
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(root) else {
        return out;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(walk(&p));
        }
        out.push(p);
    }
    out
}
