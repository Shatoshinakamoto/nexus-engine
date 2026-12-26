// =============================================================================
// File: crates/nexus-runtime/tests/nxdb80_repack_lowbit.rs
// Purpose: Verifies NXDB-80: `repack_nxdb` keeps K-quant and low-bit tensors
//          in place without Q8_0 transcoding when `NEXUS_LOWBIT_NATIVE=1`, while
//          preserving default behavior (`Q8_0` transcode) when unset.
// Security references: NIST SI-7 (chunk SHA-256 + payload SHA-256 verified),
//   CWE-345 (tamper detection), CWE-704 (default compatibility preserved).
// =============================================================================

use nexus_ollama::{GgmlType, NexusFile, NexusTensorDtype, QuantPolicy};
use nexus_runtime::convert_repack::{import_gguf_as_nxdb, repack_nxdb, TargetContainer};
use nexus_runtime::NexusEngine;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    key: &'static str,
    prev: Option<std::ffi::OsString>,
}

impl EnvGuard {
    fn set(key: &'static str, val: Option<&str>) -> Self {
        let prev = std::env::var_os(key);
        match val {
            Some(v) => std::env::set_var(key, v),
            None => std::env::remove_var(key),
        }
        Self { key, prev }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        match &self.prev {
            Some(v) => std::env::set_var(self.key, v),
            None => std::env::remove_var(self.key),
        }
    }
}

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn nxdb80_repack_keeps_kquant_and_lowbit_when_switch_on_and_preserves_default() {
    let _lock = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("nxdb80-repack-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let _scratch = Scratch(root.clone());

    let src_gguf = root.join("lowbit.gguf");
    nexus_ollama::synth::build_synthetic_lowbit_gguf(&src_gguf, GgmlType::Q3_K)
        .expect("build synthetic lowbit gguf");
    let nxdb_dir = root.join("model.nxdbm");
    let staged = root.join("staged-import");
    import_gguf_as_nxdb(&src_gguf, &nxdb_dir, &staged).expect("import nxdb");

    // 1. Default (switches unset): K-quant and low-bit tensors transcode to Q8_0.
    let out_default = root.join("default.nexus");
    let staged_def = root.join("staged-default.nexus");
    {
        let _g1 = EnvGuard::set("NEXUS_LOWBIT_NATIVE", None);
        let _g2 = EnvGuard::set("NEXUS_KQUANT_NATIVE", None);
        let manifest = repack_nxdb(
            &nxdb_dir,
            &out_default,
            TargetContainer::NexusV1,
            &staged_def,
            QuantPolicy::Q8_0,
        )
        .expect("default repack");
        assert!(
            manifest
                .tensors
                .iter()
                .all(|t| matches!(t.dtype, NexusTensorDtype::Q8_0 | NexusTensorDtype::F32)),
            "default repack keeps Q8_0/F32 compatibility"
        );
    }

    // 2. NEXUS_LOWBIT_NATIVE=1: keeps LowBit (Q3_K) and K-quants (Q4_K, Q6_K) in place.
    let out_native = root.join("native.nexus");
    let staged_nat = root.join("staged-native.nexus");
    {
        let _g1 = EnvGuard::set("NEXUS_LOWBIT_NATIVE", Some("1"));
        let _g2 = EnvGuard::set("NEXUS_KQUANT_NATIVE", None);
        let manifest = repack_nxdb(
            &nxdb_dir,
            &out_native,
            TargetContainer::NexusV1,
            &staged_nat,
            QuantPolicy::Q8_0,
        )
        .expect("lowbit-native repack");
        assert!(
            manifest
                .tensors
                .iter()
                .any(|t| t.dtype == NexusTensorDtype::Q4_K),
            "Q4_K tensors must remain in place without Q8_0 transcode"
        );
        assert!(
            manifest
                .tensors
                .iter()
                .any(|t| t.dtype == NexusTensorDtype::Q6_K),
            "Q6_K tensors must remain in place without Q8_0 transcode"
        );
        assert!(
            manifest
                .tensors
                .iter()
                .any(|t| matches!(t.dtype, NexusTensorDtype::LowBit(_))),
            "LowBit tensors must remain in place"
        );
    }

    let default_bytes = fs::metadata(&out_default).unwrap().len();
    let native_bytes = fs::metadata(&out_native).unwrap().len();
    assert!(
        native_bytes * 10 < default_bytes * 7,
        "native repack ({native_bytes} B) should be substantially smaller than Q8_0 repack ({default_bytes} B)"
    );

    // 3. The repacked in-place .nexus file opens and executes forward passes cleanly.
    let nf = NexusFile::open(&out_native).expect("open repacked native.nexus");
    let engine = NexusEngine::from_direct_file(nf, None).expect("load repacked native engine");
    let mut state = engine.new_state().unwrap();
    let logits = engine.forward_token(1, 0, &mut state).unwrap();
    assert!(!logits.is_empty() && logits.iter().all(|v| v.is_finite()));

    // 4. NEXUS_LOWBIT_NATIVE=1 + NEXUS_KQUANT_NATIVE=0: keeps LowBit, opts K-quants back to Q8_0.
    let out_optout = root.join("optout.nexus");
    let staged_optout = root.join("staged-optout.nexus");
    {
        let _g1 = EnvGuard::set("NEXUS_LOWBIT_NATIVE", Some("1"));
        let _g2 = EnvGuard::set("NEXUS_KQUANT_NATIVE", Some("0"));
        let manifest = repack_nxdb(
            &nxdb_dir,
            &out_optout,
            TargetContainer::NexusV1,
            &staged_optout,
            QuantPolicy::Q8_0,
        )
        .expect("opt-out kquant repack");
        assert!(
            manifest
                .tensors
                .iter()
                .any(|t| matches!(t.dtype, NexusTensorDtype::LowBit(_))),
            "LowBit stays in place when NEXUS_LOWBIT_NATIVE=1"
        );
        assert!(
            manifest
                .tensors
                .iter()
                .all(|t| !matches!(t.dtype, NexusTensorDtype::Q4_K | NexusTensorDtype::Q6_K)),
            "explicit NEXUS_KQUANT_NATIVE=0 opts K-quants out"
        );
    }
}
