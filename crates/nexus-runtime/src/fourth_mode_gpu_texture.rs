//! Fourth mode Domain XII: GPU texture-to-tensor ingestion and SEG 6 patch projection (CAP-470, extended
//! XII topic 7 rows CAP-1638..1702, deep XII topic 4 CAP-13661..13860).
//!
//! Purpose: an image frame is uploaded ONCE into a WGPU texture; two compute passes on the same device then
//! turn that texture into (1) a normalized CHW f32 tensor in a storage buffer and (2) SEG 6 patch embeddings
//! (patch x patch x 3 pixels projected through a ternary {-1, 0, +1} matrix). Between the texture and the
//! tensor there is no host round trip (no GPU -> CPU -> Base64 -> GPU copy): that is the "zero-copy
//! texture-to-tensor" step of CAP-470. The results are read back only to prove them against an independent
//! CPU reference, bit for bit.
//!
//! Exactness: both passes are designed so the GPU and the CPU must give identical bits. The tensor value is
//! `f32(v - mean) * 2^s` (an integer converted exactly, times a power of two) and each embedding is
//! `f32(sum of (v - mean) * w) * 2^e` with an integer accumulator (|sum| < 2^24, so the conversion is exact).
//! Any difference is a GPU fault and the job fails closed.
//!
//! NOT built here (honest limits, see docs/features/fourth-mode-gpu-texture-tensor.md):
//! * Linux DMA-BUF file-descriptor import and Windows DXGI shared-handle import of OS window surfaces. wgpu 30
//!   has no portable API for them; the frame comes from host memory (one upload) or from another WGPU texture.
//!
//! Trust boundaries: frame bytes and job parameters are untrusted. The GPU is a shared resource that also
//! draws the owner's screen (owner rule 2026-12-01).
//! Security / safety controls:
//! * Opt-in only: nothing touches a GPU unless `NEXUS_GPU_CELLS=1` (owner rule: no GPU work without a yes).
//! * `nexus_ternary_kernels::gpu_safety`: primary backends only (never OpenGL), hardware adapters only, the
//!   process-wide GPU lock, bounded submissions (`check_submission`, far below the 2 s Windows TDR) and
//!   bounded waits (`wait_for_map`, never `PollType::Wait`) (CWE-400, CWE-835).
//! * Size caps: sides 8..=1024, multiples of the patch, patch 8 or 16, dim 1..=64, exact frame length
//!   (CWE-20, CWE-400, CWE-131). Integer math is overflow-checked before it is used for sizes (CWE-190).
//! * Cancellation: `cancel()` makes every later job refuse before upload and before submit; `resume()` clears it.
//! * Fail closed: a GPU result that differs from the CPU reference is a `Security` error (NIST SI-7).
//! Dependencies: wgpu 30 + pollster + bytemuck (already nexus-runtime dependencies), sha2. No new crates.

use crate::error::{Result, RuntimeError};
use nexus_ternary_kernels::gpu_safety;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

fn bad(m: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(m.into())
}
fn sec(m: impl Into<String>) -> RuntimeError {
    RuntimeError::Security(m.into())
}

/// Largest frame side accepted (pixels).
pub const MAX_SIDE: u32 = 1024;
/// Largest embedding width.
pub const MAX_DIM: u32 = 64;
/// Opt-in switch for every GPU job in this module (shared with the GPU-column cells).
pub const OPT_IN_ENV: &str = "NEXUS_GPU_CELLS";
/// Optional adapter choice: an index into the hardware adapters or a case-insensitive name fragment.
pub const ADAPTER_ENV: &str = "NEXUS_GPU_ADAPTER";

static CANCELLED: AtomicBool = AtomicBool::new(false);

/// True when the owner opted in to GPU work for this process (`NEXUS_GPU_CELLS=1`).
pub fn gpu_cells_enabled() -> bool {
    std::env::var(OPT_IN_ENV).map(|v| v == "1").unwrap_or(false)
}

/// Makes every later GPU job refuse (before its upload and before its submit) until [`resume`].
pub fn cancel() {
    CANCELLED.store(true, Ordering::SeqCst);
}

/// Clears a [`cancel`].
pub fn resume() {
    CANCELLED.store(false, Ordering::SeqCst);
}

fn check_cancel() -> Result<()> {
    if CANCELLED.load(Ordering::SeqCst) {
        return Err(bad("GPU texture job cancelled"));
    }
    Ok(())
}

/// One texture-to-tensor job. Every number is an integer so a JSON round trip is exact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextureJob {
    /// Frame width and height in pixels (8..=1024, multiples of `patch`).
    pub w: u32,
    pub h: u32,
    /// SEG 6 patch side: 8 or 16.
    pub patch: u32,
    /// Embedding width (1..=64).
    pub dim: u32,
    /// Per-channel integer mean (0..=255) subtracted before scaling.
    pub mean: [u32; 3],
    /// Tensor scale exponent: value = (v - mean) * 2^scale_log2 (-16..=0).
    pub scale_log2: i32,
    /// Embedding scale exponent: embed = sum * 2^embed_log2 (-24..=0).
    pub embed_log2: i32,
    /// Seed of the ternary projection matrix.
    pub weight_seed: u64,
}

impl TextureJob {
    /// Reads a job from JSON (`w`, `h`, `patch`, `dim`, `mean`, `scale_log2`, `embed_log2`, `weight_seed`).
    pub fn from_json(v: &Value) -> Result<Self> {
        let g = |k: &str| {
            v.get(k)
                .cloned()
                .ok_or_else(|| bad(format!("gpu texture: `{k}` missing")))
        };
        let de = |k: &str| -> Result<Value> { g(k) };
        let j = TextureJob {
            w: serde_json::from_value(de("w")?)
                .map_err(|_| bad("gpu texture: `w` must be an integer"))?,
            h: serde_json::from_value(de("h")?)
                .map_err(|_| bad("gpu texture: `h` must be an integer"))?,
            patch: serde_json::from_value(de("patch")?)
                .map_err(|_| bad("gpu texture: `patch` must be an integer"))?,
            dim: serde_json::from_value(de("dim")?)
                .map_err(|_| bad("gpu texture: `dim` must be an integer"))?,
            mean: serde_json::from_value(de("mean")?)
                .map_err(|_| bad("gpu texture: `mean` must be 3 integers"))?,
            scale_log2: serde_json::from_value(de("scale_log2")?)
                .map_err(|_| bad("gpu texture: `scale_log2` must be an integer"))?,
            embed_log2: serde_json::from_value(de("embed_log2")?)
                .map_err(|_| bad("gpu texture: `embed_log2` must be an integer"))?,
            weight_seed: serde_json::from_value(de("weight_seed")?)
                .map_err(|_| bad("gpu texture: `weight_seed` must be an integer"))?,
        };
        j.validate()?;
        Ok(j)
    }

    /// SECURITY: allow-list every field before any allocation or GPU call (CWE-20, CWE-400).
    pub fn validate(&self) -> Result<()> {
        if !(self.patch == 8 || self.patch == 16) {
            return Err(bad("gpu texture: patch must be 8 or 16"));
        }
        if !(8..=MAX_SIDE).contains(&self.w)
            || !(8..=MAX_SIDE).contains(&self.h)
            || !self.w.is_multiple_of(self.patch)
            || !self.h.is_multiple_of(self.patch)
        {
            return Err(bad(format!(
                "gpu texture: sides must be 8..={MAX_SIDE} and multiples of the patch"
            )));
        }
        if !(1..=MAX_DIM).contains(&self.dim) {
            return Err(bad(format!("gpu texture: dim must be 1..={MAX_DIM}")));
        }
        if self.mean.iter().any(|m| *m > 255) {
            return Err(bad("gpu texture: mean must be 0..=255"));
        }
        if !(-16..=0).contains(&self.scale_log2) || !(-24..=0).contains(&self.embed_log2) {
            return Err(bad(
                "gpu texture: scale_log2 in -16..=0 and embed_log2 in -24..=0",
            ));
        }
        Ok(())
    }

    pub fn pixels(&self) -> usize {
        self.w as usize * self.h as usize
    }
    pub fn patches(&self) -> usize {
        (self.w / self.patch) as usize * (self.h / self.patch) as usize
    }
    /// Values per patch (patch * patch * 3 channels).
    pub fn k(&self) -> usize {
        (self.patch * self.patch * 3) as usize
    }
    fn scale(&self) -> f32 {
        // Exact: a power of two in the normal range.
        2f32.powi(self.scale_log2)
    }
    fn embed_scale(&self) -> f32 {
        2f32.powi(self.embed_log2)
    }
}

/// The two results of a job: the CHW tensor (3 * h * w) and the patch embeddings (patches * dim).
#[derive(Debug, Clone, PartialEq)]
pub struct TextureTensor {
    pub tensor: Vec<f32>,
    pub embed: Vec<f32>,
}

impl TextureTensor {
    fn digest(v: &[f32]) -> String {
        let mut h = Sha256::new();
        for x in v {
            h.update(x.to_bits().to_le_bytes());
        }
        hex::encode(h.finalize())
    }
    pub fn tensor_sha256(&self) -> String {
        Self::digest(&self.tensor)
    }
    pub fn embed_sha256(&self) -> String {
        Self::digest(&self.embed)
    }
}

/// A deterministic RGBA8 test frame: gradients plus a bright box whose place depends on `seed`.
pub fn seeded_rgba(w: u32, h: u32, seed: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(w as usize * h as usize * 4);
    let (bx, by) = (
        (seed as u32).wrapping_mul(37) % w.max(1),
        (seed as u32).wrapping_mul(23) % h.max(1),
    );
    for y in 0..h {
        for x in 0..w {
            let inbox = x >= bx && x < bx + 24 && y >= by && y < by + 16;
            if inbox {
                v.extend_from_slice(&[250, 250, 30, 255]);
            } else {
                let g = ((x + 2 * y + seed as u32 * 7) % 256) as u8;
                v.extend_from_slice(&[g, (x * 3 % 256) as u8, 255 - g, 255]);
            }
        }
    }
    v
}

/// The ternary projection matrix (`dim` rows x `k` columns, values -1, 0, +1), from `seed` (xorshift).
pub fn ternary_weights(seed: u64, dim: usize, k: usize) -> Vec<i32> {
    let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
    if s == 0 {
        s = 1;
    }
    (0..dim * k)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s % 3) as i32 - 1
        })
        .collect()
}

fn check_frame(job: &TextureJob, rgba: &[u8]) -> Result<()> {
    job.validate()?;
    // SECURITY: exact length, computed with checked math (CWE-131, CWE-190).
    let want = job
        .pixels()
        .checked_mul(4)
        .ok_or_else(|| bad("gpu texture: size overflow"))?;
    if rgba.len() != want {
        return Err(bad("gpu texture: frame length is not w * h * 4"));
    }
    Ok(())
}

/// The independent CPU reference: same math, same order, plain loops.
pub fn texture_to_tensor_cpu(job: &TextureJob, rgba: &[u8]) -> Result<TextureTensor> {
    check_frame(job, rgba)?;
    let (w, h, p, n) = (
        job.w as usize,
        job.h as usize,
        job.patch as usize,
        job.pixels(),
    );
    let (scale, escale) = (job.scale(), job.embed_scale());
    let mut tensor = vec![0f32; 3 * n];
    for y in 0..h {
        for x in 0..w {
            let i = y * w + x;
            for c in 0..3 {
                let d = rgba[i * 4 + c] as i32 - job.mean[c] as i32;
                tensor[c * n + i] = d as f32 * scale;
            }
        }
    }
    let (k, dim, pw) = (job.k(), job.dim as usize, w / p);
    let wts = ternary_weights(job.weight_seed, dim, k);
    let mut embed = vec![0f32; job.patches() * dim];
    for pi in 0..job.patches() {
        let (px, py) = (pi % pw, pi / pw);
        for j in 0..dim {
            let mut acc: i32 = 0;
            for c in 0..3 {
                for dy in 0..p {
                    for dx in 0..p {
                        let (x, y) = (px * p + dx, py * p + dy);
                        let d = rgba[(y * w + x) * 4 + c] as i32 - job.mean[c] as i32;
                        acc += d * wts[j * k + c * p * p + dy * p + dx];
                    }
                }
            }
            embed[pi * dim + j] = acc as f32 * escale;
        }
    }
    Ok(TextureTensor { tensor, embed })
}

const SHADER: &str = r#"
struct Params { w: u32, h: u32, psz: u32, dim: u32, m0: u32, m1: u32, m2: u32, pad: u32,
                k0: f32, k1: f32, k2: f32, ks: f32 };
@group(0) @binding(0) var tex: texture_2d<u32>;
@group(0) @binding(1) var<storage, read_write> ten_out: array<f32>;
@group(0) @binding(2) var<storage, read> wts: array<i32>;
@group(0) @binding(3) var<uniform> p: Params;
@group(0) @binding(4) var<storage, read_write> emb_out: array<f32>;

fn px(x: u32, y: u32) -> vec3<i32> {
    let v = textureLoad(tex, vec2<i32>(i32(x), i32(y)), 0);
    return vec3<i32>(i32(v.r) - i32(p.m0), i32(v.g) - i32(p.m1), i32(v.b) - i32(p.m2));
}

// Pass 1: texture -> CHW tensor, on the device (no host round trip).
@compute @workgroup_size(8, 8)
fn to_tensor(@builtin(global_invocation_id) g: vec3<u32>) {
    if (g.x >= p.w || g.y >= p.h) { return; }
    let d = px(g.x, g.y);
    let n = p.w * p.h;
    let i = g.y * p.w + g.x;
    ten_out[i] = f32(d.x) * p.k0;
    ten_out[n + i] = f32(d.y) * p.k1;
    ten_out[2u * n + i] = f32(d.z) * p.k2;
}

// Pass 2: SEG 6 patch projection, integer accumulator (exact), one output per invocation.
@compute @workgroup_size(64)
fn embed_patches(@builtin(global_invocation_id) g: vec3<u32>) {
    let pw = p.w / p.psz;
    let total = pw * (p.h / p.psz) * p.dim;
    if (g.x >= total) { return; }
    let pi = g.x / p.dim;
    let j = g.x % p.dim;
    let bx = (pi % pw) * p.psz;
    let by = (pi / pw) * p.psz;
    let pp = p.psz * p.psz;
    let k = pp * 3u;
    var acc: i32 = 0;
    for (var dy: u32 = 0u; dy < p.psz; dy = dy + 1u) {
        for (var dx: u32 = 0u; dx < p.psz; dx = dx + 1u) {
            let d = px(bx + dx, by + dy);
            let o = j * k + dy * p.psz + dx;
            acc = acc + d.x * wts[o] + d.y * wts[o + pp] + d.z * wts[o + 2u * pp];
        }
    }
    emb_out[g.x] = f32(acc) * p.ks;
}
"#;

struct Ctx {
    device: wgpu::Device,
    queue: wgpu::Queue,
    adapter: String,
    backend: String,
    to_tensor: wgpu::ComputePipeline,
    embed: wgpu::ComputePipeline,
}

/// Picks the adapter: `NEXUS_GPU_ADAPTER` (index into the hardware adapters, or a name fragment), else the
/// first hardware adapter. Software rasterizers are never used (GS-6).
fn pick_adapter() -> Result<wgpu::Adapter> {
    let all = gpu_safety::enumerate_adapters().map_err(|e| bad(format!("gpu texture: {e}")))?;
    let hw: Vec<wgpu::Adapter> = all
        .into_iter()
        .filter(|a| gpu_safety::is_hardware(&a.get_info()))
        .collect();
    if hw.is_empty() {
        // FM-PC-GPU-1 (2026-12-20): say what each backend listed so a PC run shows why nothing qualified.
        return Err(bad(format!(
            "gpu texture: no hardware GPU adapter; listed: {}",
            gpu_safety::adapter_report()
        )));
    }
    match std::env::var(ADAPTER_ENV) {
        Ok(sel) if !sel.trim().is_empty() => {
            let sel = sel.trim();
            if let Ok(i) = sel.parse::<usize>() {
                return hw
                    .into_iter()
                    .nth(i)
                    .ok_or_else(|| bad("gpu texture: NEXUS_GPU_ADAPTER index out of range"));
            }
            let lower = sel.to_lowercase();
            hw.into_iter()
                .find(|a| a.get_info().name.to_lowercase().contains(&lower))
                .ok_or_else(|| bad("gpu texture: no adapter matches NEXUS_GPU_ADAPTER"))
        }
        _ => Ok(hw.into_iter().next().expect("checked non-empty")),
    }
}

fn build_ctx() -> Result<Ctx> {
    let adapter = pick_adapter()?;
    let info = adapter.get_info();
    // SECURITY (GS-5): no extra features, downlevel limits raised only for buffer sizes and dispatch counts,
    // no API trace.
    let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
        label: Some("nexus-xii-texture-tensor"),
        required_features: wgpu::Features::empty(),
        required_limits: gpu_safety::device_limits(&adapter),
        experimental_features: wgpu::ExperimentalFeatures::disabled(),
        memory_hints: wgpu::MemoryHints::Performance,
        trace: wgpu::Trace::Off,
    }))
    .map_err(|e| bad(format!("gpu texture: request_device failed: {e}")))?;
    let module = device.create_shader_module(wgpu::ShaderModuleDescriptor {
        label: Some("xii-texture-tensor"),
        source: wgpu::ShaderSource::Wgsl(SHADER.into()),
    });
    let mk = |entry: &str| {
        device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
            label: Some(entry),
            layout: None,
            module: &module,
            entry_point: Some(entry),
            compilation_options: Default::default(),
            cache: None,
        })
    };
    let (to_tensor, embed) = (mk("to_tensor"), mk("embed_patches"));
    Ok(Ctx {
        device,
        queue,
        adapter: info.name.clone(),
        backend: format!("{:?}", info.backend),
        to_tensor,
        embed,
    })
}

fn ctx() -> &'static Mutex<Option<Ctx>> {
    static C: OnceLock<Mutex<Option<Ctx>>> = OnceLock::new();
    C.get_or_init(|| Mutex::new(None))
}

/// What the GPU job ran on (not part of any deterministic output).
#[derive(Debug, Clone, PartialEq)]
pub struct GpuRunInfo {
    pub adapter: String,
    pub backend: String,
    pub millis: f64,
}

/// Runs the job on the GPU: one texture upload, two compute passes in ONE bounded submission, one bounded
/// readback (for the proof only).
///
/// # Errors
/// Not opted in, cancelled, no hardware adapter, a job over the GPU safety cap or the device limits, or a
/// submission that does not finish within `gpu_safety::SUBMISSION_TIMEOUT` (the device is then dropped).
pub fn texture_to_tensor_gpu(job: &TextureJob, rgba: &[u8]) -> Result<(TextureTensor, GpuRunInfo)> {
    if !gpu_cells_enabled() {
        return Err(bad(
            "GPU work is opt-in: set NEXUS_GPU_CELLS=1 (owner's yes) to run GPU texture jobs",
        ));
    }
    check_frame(job, rgba)?;
    // SECURITY (GS-3): the projection is the big pass: patches * dim outputs x k multiply-adds each.
    gpu_safety::check_submission(job.patches() * job.dim as usize, job.k()).map_err(bad)?;
    check_cancel()?;
    // SECURITY (GS-2): one NEXUS GPU job at a time, from device creation to readback.
    let _gpu = gpu_safety::lock();
    let mut guard = ctx().lock().unwrap_or_else(|p| p.into_inner());
    if guard.is_none() {
        *guard = Some(build_ctx()?);
    }
    let c = guard.as_ref().expect("set above");
    let t0 = std::time::Instant::now();
    let (n, dimn) = (job.pixels(), job.patches() * job.dim as usize);
    let (tensor_bytes, embed_bytes) = ((3 * n * 4) as u64, (dimn * 4) as u64);
    let lim = c.device.limits();
    let max_sto = lim.max_buffer_size.min(lim.max_storage_buffer_binding_size);
    if tensor_bytes > max_sto
        || embed_bytes > max_sto
        || job.w > lim.max_texture_dimension_2d
        || job.h > lim.max_texture_dimension_2d
    {
        return Err(bad("gpu texture: job exceeds the device limits"));
    }
    let size = wgpu::Extent3d {
        width: job.w,
        height: job.h,
        depth_or_array_layers: 1,
    };
    let tex = c.device.create_texture(&wgpu::TextureDescriptor {
        label: Some("xii-frame"),
        size,
        mip_level_count: 1,
        sample_count: 1,
        dimension: wgpu::TextureDimension::D2,
        format: wgpu::TextureFormat::Rgba8Uint,
        usage: wgpu::TextureUsages::TEXTURE_BINDING | wgpu::TextureUsages::COPY_DST,
        view_formats: &[],
    });
    // The single host -> device transfer: the frame into the texture.
    c.queue.write_texture(
        wgpu::TexelCopyTextureInfo {
            texture: &tex,
            mip_level: 0,
            origin: wgpu::Origin3d::ZERO,
            aspect: wgpu::TextureAspect::All,
        },
        rgba,
        wgpu::TexelCopyBufferLayout {
            offset: 0,
            bytes_per_row: Some(4 * job.w),
            rows_per_image: Some(job.h),
        },
        size,
    );
    let view = tex.create_view(&wgpu::TextureViewDescriptor::default());
    use wgpu::util::DeviceExt;
    let mut params = [0u32; 12];
    params[..7].copy_from_slice(&[
        job.w,
        job.h,
        job.patch,
        job.dim,
        job.mean[0],
        job.mean[1],
        job.mean[2],
    ]);
    let s = job.scale().to_bits();
    params[8..12].copy_from_slice(&[s, s, s, job.embed_scale().to_bits()]);
    let ubuf = c
        .device
        .create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("xii-params"),
            contents: bytemuck::cast_slice(&params),
            usage: wgpu::BufferUsages::UNIFORM,
        });
    let wts = ternary_weights(job.weight_seed, job.dim as usize, job.k());
    let wbuf = c
        .device
        .create_buffer_init(&wgpu::util::BufferInitDescriptor {
            label: Some("xii-ternary"),
            contents: bytemuck::cast_slice(&wts),
            usage: wgpu::BufferUsages::STORAGE,
        });
    let tbuf = c.device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("xii-tensor"),
        size: tensor_bytes,
        usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
        mapped_at_creation: false,
    });
    let ebuf = c.device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("xii-embed"),
        size: embed_bytes,
        usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
        mapped_at_creation: false,
    });
    let staging = c.device.create_buffer(&wgpu::BufferDescriptor {
        label: Some("xii-readback"),
        size: tensor_bytes + embed_bytes,
        usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
        mapped_at_creation: false,
    });
    let g1 = c.device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("xii-tensor-bind"),
        layout: &c.to_tensor.get_bind_group_layout(0),
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: wgpu::BindingResource::TextureView(&view),
            },
            wgpu::BindGroupEntry {
                binding: 1,
                resource: tbuf.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 3,
                resource: ubuf.as_entire_binding(),
            },
        ],
    });
    let g2 = c.device.create_bind_group(&wgpu::BindGroupDescriptor {
        label: Some("xii-embed-bind"),
        layout: &c.embed.get_bind_group_layout(0),
        entries: &[
            wgpu::BindGroupEntry {
                binding: 0,
                resource: wgpu::BindingResource::TextureView(&view),
            },
            wgpu::BindGroupEntry {
                binding: 2,
                resource: wbuf.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 3,
                resource: ubuf.as_entire_binding(),
            },
            wgpu::BindGroupEntry {
                binding: 4,
                resource: ebuf.as_entire_binding(),
            },
        ],
    });
    let mut enc = c
        .device
        .create_command_encoder(&wgpu::CommandEncoderDescriptor {
            label: Some("xii-texture-tensor"),
        });
    {
        let mut pass = enc.begin_compute_pass(&wgpu::ComputePassDescriptor {
            label: Some("xii-to-tensor"),
            timestamp_writes: None,
        });
        pass.set_pipeline(&c.to_tensor);
        pass.set_bind_group(0, &g1, &[]);
        pass.dispatch_workgroups(job.w.div_ceil(8), job.h.div_ceil(8), 1);
        pass.set_pipeline(&c.embed);
        pass.set_bind_group(0, &g2, &[]);
        pass.dispatch_workgroups((dimn as u32).div_ceil(64), 1, 1);
    }
    enc.copy_buffer_to_buffer(&tbuf, 0, &staging, 0, tensor_bytes);
    enc.copy_buffer_to_buffer(&ebuf, 0, &staging, tensor_bytes, embed_bytes);
    check_cancel()?;
    c.queue.submit(Some(enc.finish()));
    let slice = staging.slice(..);
    let (tx, rx) = std::sync::mpsc::channel();
    slice.map_async(wgpu::MapMode::Read, move |r| {
        let _ = tx.send(r);
    });
    // SECURITY (GS-4): bounded wait; on timeout the cached device is dropped, which releases the GPU.
    if let Err(e) = gpu_safety::wait_for_map(&c.device, &rx, gpu_safety::SUBMISSION_TIMEOUT) {
        *guard = None;
        return Err(bad(format!("gpu texture: {e}")));
    }
    let mapped = slice
        .get_mapped_range()
        .map_err(|e| bad(format!("gpu texture: readback map failed: {e}")))?;
    let all: &[f32] = bytemuck::try_cast_slice(&mapped)
        .map_err(|e| bad(format!("gpu texture: readback alignment: {e}")))?;
    let out = TextureTensor {
        tensor: all[..3 * n].to_vec(),
        embed: all[3 * n..].to_vec(),
    };
    drop(mapped);
    staging.unmap();
    Ok((
        out,
        GpuRunInfo {
            adapter: c.adapter.clone(),
            backend: c.backend.clone(),
            millis: t0.elapsed().as_secs_f64() * 1e3,
        },
    ))
}

/// The topic primitive (XII topic 7 / deep topic 4 "gpu" op): runs the job on the GPU, proves every bit
/// against the CPU reference and returns a deterministic summary (no adapter name or timing, so the same
/// input always gives the same output on any GPU).
///
/// Input: the job fields plus `seed` (frame content, [`seeded_rgba`]).
pub fn ingest(input: &Value) -> Result<Value> {
    let job = TextureJob::from_json(input)?;
    let seed: u64 = input
        .get("seed")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("gpu texture: `seed` missing"))?;
    let rgba = seeded_rgba(job.w, job.h, seed);
    let (gpu, _info) = texture_to_tensor_gpu(&job, &rgba)?;
    let cpu = texture_to_tensor_cpu(&job, &rgba)?;
    // SECURITY: fail closed on any bit difference from the independent reference (NIST SI-7).
    if gpu
        .tensor
        .iter()
        .map(|x| x.to_bits())
        .ne(cpu.tensor.iter().map(|x| x.to_bits()))
        || gpu
            .embed
            .iter()
            .map(|x| x.to_bits())
            .ne(cpu.embed.iter().map(|x| x.to_bits()))
    {
        return Err(sec(
            "gpu texture: GPU result differs from the CPU reference",
        ));
    }
    Ok(summary(&job, &cpu))
}

/// `path` text of records produced by the Linux DMA-BUF import path (`fourth_mode_dmabuf`).
pub const DMABUF_PATH: &str =
    "dma-buf fd imported into Vulkan memory, compute reads it in place (no host copy)";

/// `path` text of records produced by the WebGPU texture path.
pub const PATH: &str = "texture->storage on one device (no host round trip)";

/// The deterministic summary of a verified result (also what the gate re-derives on the CPU).
pub fn summary(job: &TextureJob, r: &TextureTensor) -> Value {
    summary_with_path(job, r, PATH)
}

/// [`summary`] with the ingestion path named (WebGPU texture or Linux DMA-BUF import).
pub fn summary_with_path(job: &TextureJob, r: &TextureTensor, path: &str) -> Value {
    json!({"w": job.w, "h": job.h, "patch": job.patch, "dim": job.dim, "patches": job.patches(),
           "tensor_len": r.tensor.len(), "tensor_sha256": r.tensor_sha256(), "embed_sha256": r.embed_sha256(),
           "gpu_equals_cpu": true, "path": path})
}

/// The gate's independent check: recompute the summary on the CPU only and compare (no GPU needed).
pub fn verify_summary(input: &Value, output: &Value) -> Result<()> {
    verify_summary_path(input, output, PATH)
}

/// [`verify_summary`] for a named ingestion path.
pub fn verify_summary_path(input: &Value, output: &Value, path: &str) -> Result<()> {
    let job = TextureJob::from_json(input)?;
    let seed: u64 = input
        .get("seed")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("gpu texture: `seed` missing"))?;
    let cpu = texture_to_tensor_cpu(&job, &seeded_rgba(job.w, job.h, seed))?;
    if &summary_with_path(&job, &cpu, path) != output {
        return Err(sec(
            "gpu texture: recorded summary does not match the CPU reference",
        ));
    }
    Ok(())
}

/// A small deterministic job for fixtures and tests.
pub fn fixture_job(seed: u64) -> Value {
    json!({"w": 64 + 16 * (seed % 3), "h": 48, "patch": 16, "dim": 16 + 8 * (seed % 2), "mean": [128, 120, 110],
           "scale_log2": -7, "embed_log2": -10, "weight_seed": 7 + seed, "seed": seed})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpu_reference_is_exact_and_validates() {
        let j = TextureJob::from_json(&fixture_job(1)).unwrap();
        let rgba = seeded_rgba(j.w, j.h, 1);
        let r = texture_to_tensor_cpu(&j, &rgba).unwrap();
        assert_eq!(r.tensor.len(), 3 * j.pixels());
        assert_eq!(r.embed.len(), j.patches() * j.dim as usize);
        // Spot check: pixel 0, channel 0 = (v - 128) / 128.
        assert_eq!(r.tensor[0], (rgba[0] as f32 - 128.0) / 128.0);
        assert!(texture_to_tensor_cpu(&j, &rgba[..rgba.len() - 1]).is_err());
        for bad in [
            json!({"w": 7}),
            json!({"w": 64, "h": 48, "patch": 12, "dim": 8, "mean": [0,0,0], "scale_log2": 0, "embed_log2": 0, "weight_seed": 1}),
        ] {
            assert!(TextureJob::from_json(&bad).is_err());
        }
        let mut big = fixture_job(0);
        big["w"] = json!(2048);
        assert!(TextureJob::from_json(&big).is_err());
    }

    /// The WGSL compiles and validates (naga, the same front end wgpu uses) without any GPU, so shader
    /// mistakes are caught in the cloud before the PC run (a reserved word slipped through once).
    #[cfg(target_os = "linux")]
    #[test]
    fn shader_validates_without_a_gpu() {
        let m = naga::front::wgsl::parse_str(SHADER).unwrap_or_else(|e| panic!("{e}"));
        naga::valid::Validator::new(
            naga::valid::ValidationFlags::all(),
            naga::valid::Capabilities::default(),
        )
        .validate(&m)
        .unwrap();
        let names: Vec<&str> = m.entry_points.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["to_tensor", "embed_patches"]);
    }

    #[test]
    fn gpu_refuses_without_opt_in_or_when_cancelled() {
        if !gpu_cells_enabled() {
            assert!(ingest(&fixture_job(0))
                .unwrap_err()
                .to_string()
                .contains("opt-in"));
        }
        cancel();
        assert!(check_cancel().is_err());
        resume();
        assert!(check_cancel().is_ok());
    }
}
