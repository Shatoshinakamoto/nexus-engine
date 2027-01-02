//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! Fourth mode deep-grid column 16: WebGPU / Vulkan host-visible buffer co-execution (opt-in, PC-only evidence).
//!
//! Purpose: the 17th quality column of every domain's deep-expansion grid (`DeepColumn::GpuCoExec`, ids
//! `…877 + 25n`, "x877/x902") says an engine's bytes can be handed to the GPU through host-visible buffers and the
//! GPU's answer agrees with the CPU's. [`check_gpu_coexec`] proves that for one engine copy: the engine's real
//! output, saved state and input are uploaded through a `MAP_WRITE` staging buffer, a bounded WGSL kernel digests
//! them on the GPU while a CPU thread digests the same bytes, the GPU result is read back through a `MAP_READ`
//! buffer and both digests must be equal (and must change when one byte changes). [`GpuIngestor`] is the same
//! upload+digest path as a reusable ingestor for the DMA-BUF profile rows (CAP-1638..1702, Domain XII topic 7).
//!
//! HONEST LIMIT: wgpu cannot import a DMA-BUF file descriptor, so the ingestor takes the host-visible copy path.
//! Zero-copy fd import is NOT built here; rows that promise it stay open.
//!
//! Inputs/outputs/trust boundary: engine bytes are untrusted and size-capped (4 MiB per buffer, CWE-400). Output is a
//! [`DeepEvidence`] record or an error. Nothing here runs unless the caller sets `NEXUS_GPU_CELLS=1` (the owner's
//! consent; the cloud never sets it) and a hardware adapter exists; the tests that call it are `#[ignore]`d so a
//! cloud run shows `ignored`, never `ok` (no false tick).
//!
//! GPU safety (owner rule 2026-12-01, `docs/security/gpu-safety-rules.md`): only `nexus_ternary_kernels::gpu_safety`
//! creates instances/adapters/locks/waits. GS-1 no OpenGL; GS-2 the process-wide one-job lock is held for each
//! upload-to-readback job; GS-3 `check_submission` plus a 1 Mi-word cap, one dispatch of 4 workgroups x 64 threads
//! (far below the Windows 2 s TDR, microseconds in practice); GS-4 `wait_for_map` with the 1.5 s deadline, never
//! `Maintain::Wait`; GS-5 `device_limits`; GS-6 hardware adapters only. `NEXUS_GPU_ADAPTER=<index|name part>` picks the
//! adapter so the owner can keep the display GPU out of it. A job can be cancelled with [`cancel`], checked before each
//! submission; a timeout drops the device (releasing the GPU) and the next job opens a fresh one.
//!
//! Dependencies: wgpu 30 + pollster (already in this crate, chosen because gpu_safety already uses them), sha2.

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_deep_grid::{evidence, DeepColumn, DeepEngine, DeepEvidence};
use nexus_ternary_kernels::gpu_safety;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

/// Threads that digest one buffer (4 workgroups of 64). Each lane folds words `lane, lane+256, ...`.
pub const LANES: usize = 256;
/// SECURITY: cap per uploaded buffer (CWE-400). Keeps one dispatch to <= 4096 words per lane.
pub const MAX_BYTES: usize = 4 << 20;

static CANCEL: AtomicBool = AtomicBool::new(false);

/// Cancels GPU co-execution: every job refuses to submit while set. Call [`resume`] to clear it.
pub fn cancel() {
    CANCEL.store(true, Ordering::SeqCst);
}
/// Clears a [`cancel`].
pub fn resume() {
    CANCEL.store(false, Ordering::SeqCst);
}

fn bad(m: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(m.into())
}
fn sec(m: impl Into<String>) -> RuntimeError {
    RuntimeError::Security(m.into())
}

const SHADER: &str = r#"
struct P { n_words: u32, stride: u32 };
@group(0) @binding(0) var<uniform> p: P;
@group(0) @binding(1) var<storage, read> data: array<u32>;
@group(0) @binding(2) var<storage, read_write> lanes: array<u32>;
@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) gid: vec3<u32>) {
    var h: u32 = 2166136261u ^ gid.x;
    var i: u32 = gid.x;
    loop {
        if (i >= p.n_words) { break; }
        h = (h ^ data[i]) * 16777619u;
        h = h ^ (h >> 15u);
        i = i + p.stride;
    }
    lanes[gid.x] = h;
}
"#;

/// Words the kernel digests: the bytes little-endian, zero padded to 4, then the byte length as a last word.
fn words_of(bytes: &[u8]) -> Vec<u32> {
    let mut w: Vec<u32> = bytes
        .chunks(4)
        .map(|c| {
            let mut b = [0u8; 4];
            b[..c.len()].copy_from_slice(c);
            u32::from_le_bytes(b)
        })
        .collect();
    w.push(bytes.len() as u32);
    w
}

/// The CPU reference of the kernel (wrapping u32 arithmetic is identical in WGSL).
pub fn cpu_lanes(bytes: &[u8]) -> Vec<u32> {
    let w = words_of(bytes);
    (0..LANES as u32)
        .map(|lane| {
            let mut h: u32 = 2166136261 ^ lane;
            let mut i = lane as usize;
            while i < w.len() {
                h = (h ^ w[i]).wrapping_mul(16777619);
                h ^= h >> 15;
                i += LANES;
            }
            h
        })
        .collect()
}

struct Ctx {
    device: wgpu::Device,
    queue: wgpu::Queue,
    pipeline: wgpu::ComputePipeline,
    adapter: String,
}

static CTX: OnceLock<Mutex<Option<Ctx>>> = OnceLock::new();

/// True when the owner's consent variable is set (`NEXUS_GPU_CELLS=1`).
pub fn consent_given() -> bool {
    std::env::var("NEXUS_GPU_CELLS")
        .map(|v| v == "1")
        .unwrap_or(false)
}

/// Opens the device on a hardware adapter. Caller holds the gpu_safety lock.
fn open_ctx() -> Result<Ctx> {
    // SECURITY (GS-1): enumeration goes through gpu_safety (Vulkan/DX12/Metal only). Listing creates no device.
    let adapters = gpu_safety::enumerate_adapters().map_err(bad)?;
    let hw: Vec<&wgpu::Adapter> = adapters
        .iter()
        .filter(|a| gpu_safety::is_hardware(&a.get_info()))
        .collect();
    // NEXUS_GPU_ADAPTER: small number = index, otherwise a name part (gpu_safety::pick_adapter_index).
    let names: Vec<String> = hw.iter().map(|a| a.get_info().name).collect();
    let pick = std::env::var("NEXUS_GPU_ADAPTER").ok();
    let adapter = gpu_safety::pick_adapter_index(&names, pick.as_deref())
        .map(|i| hw[i])
        .ok_or_else(|| {
            // FM-PC-GPU-2 (2026-12-20): name what each backend listed so a PC run shows why nothing qualified.
            bad(format!(
                "no hardware GPU adapter (software rasterizers are never used); listed: {}",
                gpu_safety::adapter_report()
            ))
        })?;
    let info = adapter.get_info();
    let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
        label: Some("nexus-gpu-coexec"),
        required_features: wgpu::Features::empty(),
        // SECURITY (GS-5): downlevel limits raised only for buffer sizes and workgroup counts.
        required_limits: gpu_safety::device_limits(adapter),
        experimental_features: wgpu::ExperimentalFeatures::disabled(),
        memory_hints: wgpu::MemoryHints::Performance,
        trace: wgpu::Trace::Off,
    }))
    .map_err(|e| bad(format!("WGPU request_device failed: {e}")))?;
    let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
        label: Some("coexec-digest"),
        source: wgpu::ShaderSource::Wgsl(SHADER.into()),
    });
    let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
        label: Some("coexec-digest-pipeline"),
        layout: None,
        module: &shader,
        entry_point: Some("main"),
        compilation_options: Default::default(),
        cache: None,
    });
    Ok(Ctx {
        device,
        queue,
        pipeline,
        adapter: format!("{} ({:?})", info.name, info.backend),
    })
}

/// What one host-visible GPU digest job produced.
#[derive(Debug, Clone, PartialEq)]
pub struct GpuDigest {
    pub lanes: Vec<u32>,
    pub adapter: String,
    pub bytes: usize,
    pub micros: u128,
}

/// Uploads `bytes` through a host-visible staging buffer, digests them on the GPU, reads the lanes back.
///
/// Preconditions: consent given, hardware adapter present. Security: bounded size, one job under the process lock,
/// bounded wait, cancellable, device dropped on any GPU error (CWE-400, CWE-835).
pub fn gpu_digest(bytes: &[u8]) -> Result<GpuDigest> {
    if !consent_given() {
        return Err(sec("GPU co-execution needs the owner's yes: set NEXUS_GPU_CELLS=1 (GPU work can disturb the display)"));
    }
    if bytes.len() > MAX_BYTES {
        return Err(sec("GPU co-execution: buffer over the 4 MiB cap"));
    }
    let words = words_of(bytes);
    // SECURITY (GS-3): the work is words/LANES iterations per lane; also check against the shared MAC cap.
    gpu_safety::check_submission(words.len(), 1).map_err(sec)?;
    // SECURITY (GS-2): one NEXUS GPU job at a time, device creation to readback.
    let _gpu = gpu_safety::lock();
    if CANCEL.load(Ordering::SeqCst) {
        return Err(sec("GPU co-execution cancelled"));
    }
    let slot = CTX.get_or_init(|| Mutex::new(None));
    let mut guard = slot.lock().unwrap_or_else(|p| p.into_inner());
    if guard.is_none() {
        *guard = Some(open_ctx()?);
    }
    let started = Instant::now();
    let res = run_job(guard.as_ref().ok_or_else(|| bad("no GPU context"))?, &words);
    match res {
        Ok((lanes, adapter)) => Ok(GpuDigest {
            lanes,
            adapter,
            bytes: bytes.len(),
            micros: started.elapsed().as_micros(),
        }),
        Err(e) => {
            // SECURITY (GS-4): a failed or timed-out job drops the device, which releases the GPU.
            *guard = None;
            Err(e)
        }
    }
}

fn run_job(c: &Ctx, words: &[u32]) -> Result<(Vec<u32>, String)> {
    let data_bytes = (words.len() * 4) as u64;
    let lanes_bytes = (LANES * 4) as u64;
    // Host-visible upload buffer, mapped at creation (CPU writes straight into it).
    let upload = c.device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("coexec-upload"),
        size: data_bytes,
        usage: wgpu::BufferUsages::MAP_WRITE | wgpu::BufferUsages::COPY_SRC,
        mapped_at_creation: true,
    });
    {
        let mut view = upload
            .slice(..)
            .get_mapped_range_mut()
            .map_err(|e| bad(format!("upload map failed: {e}")))?;
        view.copy_from_slice(bytemuck::cast_slice(words));
    }
    upload.unmap();
    let data = c.device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("coexec-data"),
        size: data_bytes,
        usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    let lanes = c.device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("coexec-lanes"),
        size: lanes_bytes,
        usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
        mapped_at_creation: false,
    });
    // Host-visible readback buffer.
    let readback = c.device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("coexec-readback"),
        size: lanes_bytes,
        usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    let params = c.device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("coexec-params"),
        size: 8,
        usage: wgpu::BufferUsages::UNIFORM | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    c.queue.write_buffer(
        &params,
        0,
        bytemuck::cast_slice(&[words.len() as u32, LANES as u32]),
    );
    let group = c.device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("coexec-bindings"),
        layout: &c.pipeline.get_bind_group_layout(0),
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: params.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 1,
                resource: data.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 2,
                resource: lanes.as_entire_binding(),
            },
        ],
    });
    if CANCEL.load(Ordering::SeqCst) {
        return Err(sec("GPU co-execution cancelled"));
    }
    let mut enc = c
        .device
        .create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("coexec-encoder"),
        });
    enc.copy_buffer_to_buffer(&upload, 0, &data, 0, data_bytes);
    {
        let mut pass = enc.begin_compute_pass(&wgpu::ComputePassDescriptor {
            label: Some("coexec-pass"),
            timestamp_writes: None,
        });
        pass.set_pipeline(&c.pipeline);
        pass.set_bind_group(0, &group, &[]);
        pass.dispatch_workgroups((LANES / 64) as u32, 1, 1);
    }
    enc.copy_buffer_to_buffer(&lanes, 0, &readback, 0, lanes_bytes);
    c.queue.submit(Some(enc.finish()));
    let slice = readback.slice(..);
    let (tx, rx) = std::sync::mpsc::channel();
    slice.map_async(wgpu::MapMode::Read, move |r| {
        let _ = tx.send(r);
    });
    // SECURITY (GS-4): bounded poll instead of Maintain::Wait.
    gpu_safety::wait_for_map(&c.device, &rx, gpu_safety::SUBMISSION_TIMEOUT).map_err(bad)?;
    let out = {
        let view = slice
            .get_mapped_range()
            .map_err(|e| bad(format!("readback map failed: {e}")))?;
        bytemuck::try_cast_slice::<u8, u32>(&view)
            .map(|v| v.to_vec())
            .map_err(|e| bad(format!("readback alignment: {e}")))?
    };
    readback.unmap();
    Ok((out, c.adapter.clone()))
}

/// Reusable host-visible ingestor (Domain XII DMA-BUF rows use it for screen/image/trace buffers).
///
/// `ingest` uploads the bytes, digests them on the GPU and checks the lanes against the CPU reference computed on a
/// second thread at the same time. NOT a DMA-BUF fd import (wgpu has none); see the module's honest limit.
pub struct GpuIngestor;

/// Receipt of one ingest.
#[derive(Debug, Clone, PartialEq)]
pub struct IngestReceipt {
    pub bytes: usize,
    pub adapter: String,
    pub micros: u128,
    pub lanes_sha256: String,
}

impl GpuIngestor {
    /// Ingests `bytes`; fails closed when the GPU lanes differ from the CPU lanes.
    pub fn ingest(bytes: &[u8]) -> Result<IngestReceipt> {
        use sha2::{Digest, Sha256};
        let (gpu, cpu) = std::thread::scope(|s| {
            let cpu = s.spawn(|| cpu_lanes(bytes));
            let gpu = gpu_digest(bytes);
            (gpu, cpu.join())
        });
        let gpu = gpu?;
        let cpu = cpu.map_err(|_| bad("CPU digest thread panicked"))?;
        if gpu.lanes != cpu {
            return Err(sec(
                "GPU co-execution: GPU digest differs from the CPU digest (fail closed)",
            ));
        }
        let mut h = Sha256::new();
        for l in &gpu.lanes {
            h.update(l.to_le_bytes());
        }
        let hex: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
        Ok(IngestReceipt {
            bytes: gpu.bytes,
            adapter: gpu.adapter,
            micros: gpu.micros,
            lanes_sha256: hex,
        })
    }
}

/// Column 16: the engine's input, real output and saved state are co-executed on the GPU and must digest equally on
/// both sides; a one-byte change must change the GPU digest. The engine is left exactly as it started.
pub fn check_gpu_coexec(e: &mut dyn DeepEngine, input: &[u8]) -> Result<DeepEvidence> {
    let s0 = e.save_state();
    let out = e.run(input)?;
    e.load_state(&s0)?;
    let mut parts = Vec::new();
    for (name, b) in [("input", input), ("output", &out[..]), ("state", &s0[..])] {
        if b.is_empty() || b.len() > MAX_BYTES {
            return Err(bad(format!(
                "gpu co-execution: {name} must be 1..=4 MiB bytes"
            )));
        }
        let r = GpuIngestor::ingest(b)?;
        parts.push(format!("{name} {} B", r.bytes));
    }
    // Sensitivity: flipping one bit of the engine output must change the GPU lanes.
    let mut flipped = out.clone();
    flipped[out.len() / 2] ^= 1;
    let a = gpu_digest(&out)?;
    let b = gpu_digest(&flipped)?;
    if a.lanes == b.lanes {
        return Err(sec(
            "GPU co-execution: a flipped byte did not change the GPU digest",
        ));
    }
    // The engine is deterministic: running it again must give GPU-equal output.
    let again = e.run(input)?;
    e.load_state(&s0)?;
    if gpu_digest(&again)?.lanes != a.lanes {
        return Err(bad("gpu co-execution: second run's GPU digest differs"));
    }
    evidence(
        e,
        DeepColumn::GpuCoExec,
        format!(
            "{} verified GPU==CPU on {} ({} us)",
            parts.join(", "),
            a.adapter,
            a.micros
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_reference_is_sensitive_and_deterministic() {
        let a = cpu_lanes(b"hello gpu");
        assert_eq!(a, cpu_lanes(b"hello gpu"));
        assert_ne!(a, cpu_lanes(b"hello gpv"));
        assert_ne!(cpu_lanes(b""), cpu_lanes(b"\0"));
        assert_eq!(a.len(), LANES);
    }

    #[test]
    fn gpu_work_is_refused_without_consent_or_over_the_cap() {
        // Runs on every machine: no GPU is touched (consent absent in cloud and CI).
        if !consent_given() {
            assert!(matches!(gpu_digest(b"x"), Err(RuntimeError::Security(_))));
        }
        let r = gpu_digest(&vec![0u8; MAX_BYTES + 1]);
        assert!(matches!(r, Err(RuntimeError::Security(_))));
    }
}
