// =============================================================================
// File: crates/nexus-gpu-backends/src/cubecl_backend.rs
// Purpose: The CubeCL kernels (Q8_0 matvec, single-head decode attention) written once in Rust and run on whichever
//          CubeCL runtime the person chose: wgpu 30 (Vulkan / D3D12 / Metal), CUDA or ROCm HIP.
// Inputs: a validated `Q8Matrix`, f32 vectors; a backend and device index. Outputs: f32 results and per-call times.
// Security:
//   - Kernels use CubeCL's checked `launch` (bounds-checked indexing), never `launch_unchecked` (CWE-125, CWE-787).
//   - GS-3/CWE-400: a matvec is split into row chunks of at most MAX_SUBMISSION_MACS multiply-adds; attention is
//     refused above the cap. Each chunk is synced before the next is launched, and every sync is a deadline-bounded
//     step of `worker::Worker` (GS-4).
//   - All device work happens on the worker thread; the caller only sees results or errors (GS-7).
// Dependencies: cubecl 0.11.4.
// =============================================================================

use crate::q8::Q8Matrix;
use crate::worker::{Msg, Worker};
use crate::{
    BackendKind, GpuError, OpenOptions, MAX_SUBMISSION_MACS, PREPARE_TIMEOUT, SUBMISSION_TIMEOUT,
};
use cubecl::prelude::*;
use std::sync::mpsc::Sender;
use std::time::{Duration, Instant};

/// Units per cube (workgroup) for both kernels.
const CUBE_UNITS: u32 = 64;

/// `out[row] = sum_b scale[row, b] * sum_i q[row, b, i] * x[b*32 + i]` for rows `row_start..row_end`.
/// Quants arrive four per i32; an arithmetic shift recovers each signed byte.
#[allow(clippy::needless_range_loop)]
#[cube(launch)]
fn q8_matvec_kernel(
    scales: &[f32],
    quants: &[i32],
    x: &[f32],
    out: &mut [f32],
    row_start: usize,
    row_end: usize,
    cols: usize,
) {
    let row = row_start + ABSOLUTE_POS;
    if row < row_end {
        let nb = cols / 32;
        let mut acc = f32::new(0.0f32);
        for b in 0..nb {
            let qbase = (row * cols + b * 32) / 4;
            let xbase = b * 32;
            let mut bsum = f32::new(0.0f32);
            for w in 0..8usize {
                let word = quants[qbase + w];
                let xi = xbase + w * 4;
                bsum += f32::cast_from((word << 24i32) >> 24i32) * x[xi];
                bsum += f32::cast_from((word << 16i32) >> 24i32) * x[xi + 1];
                bsum += f32::cast_from((word << 8i32) >> 24i32) * x[xi + 2];
                bsum += f32::cast_from(word >> 24i32) * x[xi + 3];
            }
            acc += bsum * scales[row * nb + b];
        }
        out[row] = acc;
    }
}

/// `s[i] = scale * dot(k[i, :], q)` for each cached position `i < n`.
#[allow(clippy::needless_range_loop)]
#[cube(launch)]
fn attn_scores_kernel(q: &[f32], k: &[f32], s: &mut [f32], n: usize, d: usize, scale: f32) {
    let i = ABSOLUTE_POS;
    if i < n {
        let mut acc = f32::new(0.0f32);
        for j in 0..d {
            acc += k[i * d + j] * q[j];
        }
        s[i] = acc * scale;
    }
}

/// `out[j] = sum_i softmax(s)_i * v[i, j]`; each unit recomputes the max and the sum (n is small in decode).
#[allow(clippy::needless_range_loop)]
#[cube(launch)]
fn attn_mix_kernel(s: &[f32], v: &[f32], out: &mut [f32], n: usize, d: usize) {
    let j = ABSOLUTE_POS;
    if j < d {
        let mut m = s[0];
        for i in 1..n {
            let si = s[i];
            if si > m {
                m = si;
            }
        }
        let mut total = f32::new(0.0f32);
        let mut acc = f32::new(0.0f32);
        for i in 0..n {
            let w = f32::exp(s[i] - m);
            total += w;
            acc += w * v[i * d + j];
        }
        out[j] = acc / total;
    }
}

fn cubes(units: usize) -> Result<CubeCount, GpuError> {
    let n = units.div_ceil(CUBE_UNITS as usize);
    let n = u32::try_from(n).map_err(|_| GpuError::Config("too many workgroups".into()))?;
    if n > 65_535 {
        return Err(GpuError::Config(
            "too many workgroups for one launch".into(),
        ));
    }
    Ok(CubeCount::Static(n.max(1), 1, 1))
}

/// Open a CubeCL client for `opts` on the current (worker) thread.
fn client_for(opts: OpenOptions) -> Result<Client, GpuError> {
    match opts.kind {
        #[cfg(feature = "cubecl-wgpu")]
        BackendKind::CubeclWgpu => {
            let device = crate::cubecl_setup::open(opts.device_index, opts.allow_software)?;
            Ok(cubecl::Device::Wgpu(device).client())
        }
        #[cfg(feature = "cubecl-cuda")]
        BackendKind::CubeclCuda => {
            if opts.device_index >= list_cuda().len() {
                return Err(GpuError::NoDevice(format!(
                    "CUDA has no device {}",
                    opts.device_index
                )));
            }
            let dev = cubecl::Device::cuda(opts.device_index)
                .map_err(|e| GpuError::NoDevice(format!("{e:?}")))?;
            Ok(dev.client())
        }
        #[cfg(feature = "cubecl-hip")]
        BackendKind::CubeclHip => {
            if opts.device_index >= list_hip().len() {
                return Err(GpuError::NoDevice(format!(
                    "HIP has no device {}",
                    opts.device_index
                )));
            }
            let dev = cubecl::Device::rocm(opts.device_index)
                .map_err(|e| GpuError::NoDevice(format!("{e:?}")))?;
            Ok(dev.client())
        }
        other => Err(GpuError::NotCompiled(other)),
    }
}

/// Count-only listing for CUDA: the runtime checks for the driver library before calling it (no device opened).
#[cfg(feature = "cubecl-cuda")]
pub fn list_cuda() -> Vec<crate::DeviceInfo> {
    let n = std::panic::catch_unwind(|| {
        cubecl::Device::cuda(0)
            .map(|d| cubecl::Device::enumerate(d.to_id()).len())
            .unwrap_or(0)
    })
    .unwrap_or(0);
    (0..n)
        .map(|index| crate::DeviceInfo {
            backend: BackendKind::CubeclCuda,
            index,
            name: format!("CUDA device {index} (name read when opened)"),
            api: "CUDA".into(),
            device_type: "Gpu".into(),
            hardware: true,
        })
        .collect()
}

/// Count-only listing for HIP (no device opened; no HIP runtime installed = no devices).
#[cfg(feature = "cubecl-hip")]
pub fn list_hip() -> Vec<crate::DeviceInfo> {
    let n = std::panic::catch_unwind(|| {
        cubecl::Device::rocm(0)
            .map(|d| cubecl::Device::enumerate(d.to_id()).len())
            .unwrap_or(0)
    })
    .unwrap_or(0);
    (0..n)
        .map(|index| crate::DeviceInfo {
            backend: BackendKind::CubeclHip,
            index,
            name: format!("HIP device {index} (name read when opened)"),
            api: "ROCm HIP".into(),
            device_type: "Gpu".into(),
            hardware: true,
        })
        .collect()
}

/// Wait for all launched work with the worker's deadline, reporting one step.
fn sync(client: &Client, step: &Sender<Msg>) -> Result<(), GpuError> {
    cubecl::future::block_on(client.sync()).map_err(|e| GpuError::Backend(format!("{e:?}")))?;
    let _ = step.send(Msg::Step);
    Ok(())
}

fn read_f32(client: &Client, h: cubecl::server::Handle) -> Result<Vec<f32>, GpuError> {
    let bytes = client
        .read_one(h)
        .map_err(|e| GpuError::Backend(format!("{e:?}")))?;
    Ok(f32::from_bytes(&bytes).to_vec())
}

struct Q8State {
    client: Client,
    scales: cubecl::server::Handle,
    quants: cubecl::server::Handle,
    out: cubecl::server::Handle,
    n_scales: usize,
    n_quants: usize,
    rows: usize,
    cols: usize,
}

/// A Q8_0 matrix resident on a CubeCL device.
pub struct CubeclQ8 {
    worker: Worker<Q8State>,
    compiled: bool,
}

impl CubeclQ8 {
    /// Upload the matrix on a new worker (device creation counts as GPU work: GS-1 consent is the caller's job).
    pub fn open(opts: OpenOptions, m: &Q8Matrix) -> Result<Self, GpuError> {
        let (rows, cols) = (m.rows(), m.cols());
        if (cols as u64) > MAX_SUBMISSION_MACS {
            return Err(GpuError::Config(
                "one row is larger than the per-launch cap".into(),
            ));
        }
        let scales = m.scales_f32();
        let quants = m.quants_packed();
        let worker = Worker::start(opts.kind.as_str(), PREPARE_TIMEOUT, move || {
            let client = client_for(opts)?;
            let s = client.create_from_slice(f32::as_bytes(&scales));
            let q = client.create_from_slice(i32::as_bytes(&quants));
            let out = client.empty(rows * std::mem::size_of::<f32>());
            Ok(Q8State {
                client,
                scales: s,
                quants: q,
                out,
                n_scales: scales.len(),
                n_quants: quants.len(),
                rows,
                cols,
            })
        })?;
        Ok(Self {
            worker,
            compiled: false,
        })
    }

    /// Bounded, chunked matvec on the worker.
    pub fn matvec(&mut self, x: &[f32]) -> Result<Vec<f32>, GpuError> {
        let x = x.to_vec();
        // First call compiles the kernel on the CPU inside the first launch: allow PREPARE_TIMEOUT once.
        let first = if self.compiled {
            SUBMISSION_TIMEOUT
        } else {
            PREPARE_TIMEOUT
        };
        let r = self.worker.run(first, move |st, step| {
            let c = &st.client;
            let xh = c.create_from_slice(f32::as_bytes(&x));
            // SECURITY (GS-3): rows per launch so rows * cols <= MAX_SUBMISSION_MACS.
            let per = ((MAX_SUBMISSION_MACS / st.cols as u64) as usize).clamp(1, st.rows);
            let mut start = 0;
            while start < st.rows {
                let end = (start + per).min(st.rows);
                q8_matvec_kernel::launch(
                    c,
                    cubes(end - start)?,
                    CubeDim::new_1d(CUBE_UNITS),
                    unsafe { BufferArg::from_raw_parts(st.scales.clone(), st.n_scales) },
                    unsafe { BufferArg::from_raw_parts(st.quants.clone(), st.n_quants) },
                    unsafe { BufferArg::from_raw_parts(xh.clone(), x.len()) },
                    unsafe { BufferArg::from_raw_parts(st.out.clone(), st.rows) },
                    start,
                    end,
                    st.cols,
                );
                sync(c, step)?;
                start = end;
            }
            Ok((read_f32(c, st.out.clone())?, vec![]))
        });
        if r.is_ok() {
            self.compiled = true;
        }
        r.map(|(v, _)| v)
    }
}

/// Decode attention: one upload, `iterations` timed runs (each two bounded launches), result of the last run.
pub fn attention_decode(
    opts: OpenOptions,
    q: &[f32],
    k: &[f32],
    v: &[f32],
    n: usize,
    d: usize,
    iterations: usize,
) -> Result<(Vec<f32>, Vec<Duration>), GpuError> {
    // SECURITY (GS-3): both kernels together are 2 * n * d multiply-adds.
    if (2 * n * d) as u64 > MAX_SUBMISSION_MACS {
        return Err(GpuError::Config(
            "attention context exceeds the per-launch cap".into(),
        ));
    }
    let (q, k, v) = (q.to_vec(), k.to_vec(), v.to_vec());
    let iterations = iterations.clamp(1, 1000);
    let mut w = Worker::start(opts.kind.as_str(), PREPARE_TIMEOUT, move || {
        client_for(opts)
    })?;
    w.run(PREPARE_TIMEOUT, move |c, step| {
        let qh = c.create_from_slice(f32::as_bytes(&q));
        let kh = c.create_from_slice(f32::as_bytes(&k));
        let vh = c.create_from_slice(f32::as_bytes(&v));
        let sh = c.empty(n * 4);
        let oh = c.empty(d * 4);
        let scale = 1.0 / (d as f32).sqrt();
        let mut times = Vec::with_capacity(iterations);
        for _ in 0..iterations {
            let t = Instant::now();
            attn_scores_kernel::launch(
                c,
                cubes(n)?,
                CubeDim::new_1d(CUBE_UNITS),
                unsafe { BufferArg::from_raw_parts(qh.clone(), d) },
                unsafe { BufferArg::from_raw_parts(kh.clone(), n * d) },
                unsafe { BufferArg::from_raw_parts(sh.clone(), n) },
                n,
                d,
                scale,
            );
            sync(c, step)?;
            attn_mix_kernel::launch(
                c,
                cubes(d)?,
                CubeDim::new_1d(CUBE_UNITS),
                unsafe { BufferArg::from_raw_parts(sh.clone(), n) },
                unsafe { BufferArg::from_raw_parts(vh.clone(), n * d) },
                unsafe { BufferArg::from_raw_parts(oh.clone(), d) },
                n,
                d,
            );
            sync(c, step)?;
            times.push(t.elapsed());
        }
        Ok((read_f32(c, oh)?, times))
    })
}
