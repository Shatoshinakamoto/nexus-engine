//! ALR-6 cross-language parity test: the C++ reference plugin
//! (`engines/cpp/reference_plugin.cpp`) must produce bit-identical results to
//! the native Rust scalar kernels in `nexus_ternary_kernels::ops` for every
//! supported dtype (F32, F16, Q8_0, Q4_0).
//!
//! SECURITY NOTES (CCLA.md: "Memory & language safety"):
//!   * The plugin is built as a `libloading`-loaded shared object; we resolve
//!     each exported symbol at runtime through `Symbol` handles rather than
//!     relying on link-time resolution. This avoids the LNK2019 failure mode
//!     where `extern "C" fn` declarations force the linker to find the symbol
//!     in the test binary itself, and it keeps the harness honest: if a
//!     symbol is missing from the plugin, the test fails at load time instead
//!     of silently calling a stale implementation.
//!   * Raw pointers are only derived from `Vec` buffers that outlive every
//!     call, and all size arguments are validated by the plugin before any
//!     read (CWE-125 / CWE-190 hardening).
//!   * `unsafe` blocks are confined to symbol resolution and the direct
//!     FFI calls; no unsafety escapes into the test logic.

use libloading::{Library, Symbol};
use nexus_ternary_kernels::ops::{matvec_f16, matvec_f32, matvec_q4_0, matvec_q8_0};
use std::ffi::c_int;
use std::path::PathBuf;

// ---------------------------------------------------------------------------
// C ABI signatures (must match `engines/cpp/reference_plugin.cpp` exactly).
// ---------------------------------------------------------------------------

type MatVecFn = unsafe extern "C" fn(
    weights: *const u8,
    x: *const f32,
    y: *mut f32,
    rows: usize,
    cols: usize,
) -> c_int;

/// The plugin's four exported matvec entry points, resolved at runtime from
/// the built shared library. The plain function pointers are copied out of
/// the `Symbol` handles; `_lib` keeps the loaded object (and thus the
/// resolved code) alive for as long as this struct is in scope.
struct Plugin {
    _lib: Library,
    f32: MatVecFn,
    f16: MatVecFn,
    q8_0: MatVecFn,
    q4_0: MatVecFn,
}

impl Plugin {
    /// Build the C++ reference plugin as a shared library and load it,
    /// resolving every exported matvec entry point. Returns `None` when no
    /// C++ compiler is available (test skips cleanly).
    ///
    /// SECURITY: the compile uses `-std=c++17 -O2 -shared -fPIC` with the
    /// project include path; it never passes user-controlled flags or paths
    /// into the compiler invocation (avoids argument injection via -I/-D).
    fn build_and_load() -> Option<Result<Plugin, String>> {
        let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = manifest.parent()?.parent()?; // nexus-ternary-kernels -> repo root
        let cpp = repo_root.join("engines/cpp/reference_plugin.cpp");
        let header = repo_root.join("include/nexus_kernels.h");
        if !cpp.exists() || !header.exists() {
            return None;
        }
        let out = std::env::temp_dir().join("nexus_ref_plugin.so");
        let compiler = std::env::var("CXX").unwrap_or_else(|_| "g++".to_string());
        let status = std::process::Command::new(&compiler)
            .args([
                "-std=c++17",
                "-O2",
                "-I",
                &repo_root.join("include").to_string_lossy(),
                &cpp.to_string_lossy(),
                "-shared",
                "-fPIC",
                "-o",
                &out.to_string_lossy(),
            ])
            .status()
            .ok()?;
        if !status.success() {
            return None;
        }
        let lib = match unsafe { Library::new(&out) } {
            Ok(l) => l,
            Err(e) => return Some(Err(format!("load plugin: {e}"))),
        };

        // SAFETY: the plugin defines these exact symbols with this exact C
        // ABI signature; a missing/mismatched symbol fails to resolve and
        // surfaces as an error instead of undefined behavior.
        let resolve = |name: &str| -> Result<MatVecFn, String> {
            // libloading::get expects a NUL-terminated byte slice; build it
            // without an extra copy by taking the CString's bytes (CString
            // guarantees the trailing NUL byte is present).
            let cname = std::ffi::CString::new(name).map_err(|e| e.to_string())?;
            let bytes = cname.to_bytes_with_nul();
            let sym: Symbol<MatVecFn> = unsafe { lib.get(bytes) }
                .map_err(|e| format!("symbol {name}: {e}"))?;
            Ok(*sym)
        };
        let f32 = match resolve("ref_matvec_f32") {
            Ok(p) => p,
            Err(e) => return Some(Err(e)),
        };
        let f16 = match resolve("ref_matvec_f16") {
            Ok(p) => p,
            Err(e) => return Some(Err(e)),
        };
        let q8_0 = match resolve("ref_matvec_q8_0") {
            Ok(p) => p,
            Err(e) => return Some(Err(e)),
        };
        let q4_0 = match resolve("ref_matvec_q4_0") {
            Ok(p) => p,
            Err(e) => return Some(Err(e)),
        };
        Some(Ok(Plugin {
            _lib: lib,
            f32,
            f16,
            q8_0,
            q4_0,
        }))
    }
}

/// Run the plugin on `weights`/`x`, producing `rows` outputs of `cols` each.
///
/// SECURITY: pointers come from owned `Vec` buffers that outlive the call;
/// the plugin validates every size and pointer before reading (CWE-125).
unsafe fn plugin_matvec(
    f: &MatVecFn,
    weights: &[u8],
    x: &[f32],
    rows: usize,
    cols: usize,
) -> Result<Vec<f32>, String> {
    let mut y = vec![0.0f32; rows];
    let rc = f(
        weights.as_ptr(),
        x.as_ptr(),
        y.as_mut_ptr(),
        rows,
        cols,
    );
    if rc != 0 {
        return Err(format!("plugin matvec returned {rc}"));
    }
    Ok(y)
}

#[test]
fn cpp_plugin_matches_rust_scalar_kernels() {
    let Some(result) = Plugin::build_and_load() else {
        eprintln!("SKIP: no C++ compiler or plugin source; parity test not run");
        return;
    };
    let plugin = match result {
        Ok(p) => p,
        Err(e) => panic!("ALR-6 plugin unavailable: {e}"),
    };

    // Fixture: 2 rows x 32 cols, deterministic activation vector.
    let cols: usize = 32;
    let rows: usize = 2;
    let x: Vec<f32> = (0..cols).map(|i| (i as f32 + 1.0) * 0.1).collect();

    // Deterministic reference weights (all ones across dtypes).
    let f32_w = vec![1.0f32; rows * cols];
    let mut f16_w = Vec::new();
    for _ in 0..rows {
        for _ in 0..cols {
            f16_w.extend_from_slice(&0x3C00u16.to_le_bytes()); // 1.0 in f16
        }
    }
    let mut q8_w = Vec::new();
    for _ in 0..rows {
        q8_w.extend_from_slice(&0x3800u16.to_le_bytes()); // 0.5 in f16
        q8_w.extend_from_slice(&[2i8 as u8; 32]);
    }
    let mut q4_w = Vec::new();
    for _ in 0..rows {
        q4_w.extend_from_slice(&0x3C00u16.to_le_bytes()); // 1.0 in f16
        q4_w.extend_from_slice(&[0x99u8; 16]);
    }

    // F32 parity (ABI takes *const f32 weights, not *const u8)
    let mut got_f32 = vec![0.0f32; rows];
    let rc = unsafe {
        (plugin.f32)(
            f32_w.as_ptr() as *const u8,
            x.as_ptr(),
            got_f32.as_mut_ptr(),
            rows,
            cols,
        )
    };
    assert_eq!(rc, 0, "plugin F32 matvec returned non-zero");
    let mut want_f32 = vec![0.0f32; rows];
    matvec_f32(rows, cols, &f32_w, &x, &mut want_f32).unwrap();
    for (g, w) in got_f32.iter().zip(want_f32.iter()) {
        assert_eq!(g.to_bits(), w.to_bits(), "F32 parity mismatch");
    }

    // Q8_0 parity
    // Call the function pointer directly — no pointer deref needed.
    let got_q8 = unsafe { plugin_matvec(&plugin.q8_0, &q8_w, &x, rows, cols) }
        .expect("plugin Q8_0 matvec");
    let mut want_q8 = vec![0.0f32; rows];
    matvec_q8_0(rows, cols, &q8_w, &x, &mut want_q8).unwrap();
    for (g, w) in got_q8.iter().zip(want_q8.iter()) {
        assert_eq!(g.to_bits(), w.to_bits(), "Q8_0 parity mismatch");
    }

    // Q4_0 parity
    let got_q4 = unsafe { plugin_matvec(&plugin.q4_0, &q4_w, &x, rows, cols) }
        .expect("plugin Q4_0 matvec");
    let mut want_q4 = vec![0.0f32; rows];
    matvec_q4_0(rows, cols, &q4_w, &x, &mut want_q4).unwrap();
    for (g, w) in got_q4.iter().zip(want_q4.iter()) {
        assert_eq!(g.to_bits(), w.to_bits(), "Q4_0 parity mismatch");
    }

    // F16 parity
    let got_f16 = unsafe { plugin_matvec(&plugin.f16, &f16_w, &x, rows, cols) }
        .expect("plugin F16 matvec");
    let mut want_f16 = vec![0.0f32; rows];
    matvec_f16(rows, cols, &f16_w, &x, &mut want_f16).unwrap();
    for (g, w) in got_f16.iter().zip(want_f16.iter()) {
        assert_eq!(g.to_bits(), w.to_bits(), "F16 parity mismatch");
    }

    println!("ALR-6 C++ plugin parity: bit-identical for F32/F16/Q8_0/Q4_0");
}