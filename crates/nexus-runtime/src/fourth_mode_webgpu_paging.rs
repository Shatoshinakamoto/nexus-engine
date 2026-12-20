// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_webgpu_paging.rs
// @security NIST SP 800-53 SC-5 / CM-7 / AC-3 / SI-10, CWE-400 / CWE-770 / CWE-835 / CWE-129,
//           docs/security/gpu-safety-rules.md (GS-1..GS-9)
// Purpose: Fourth Model Mode grid A topic 11 (CAP-781..800): "WebGPU / Vulkan storage-buffer zero-copy page
//          mapping". 4 KiB weight pages are written once into a host-visible (MAP_WRITE) upload buffer, copied into
//          slots of one device storage-buffer page pool, and read by a compute kernel THROUGH a page table
//          (logical page -> slot), so cells are never repacked into a dense tensor. Only pages that are not resident
//          are uploaded (lazy paging, LRU slot reuse). Built 2026-12-12 after the owner's GPU yes; opt-in.
// Opt-in:  nothing runs unless `NEXUS_GPU_CELLS=1` is set AND a hardware adapter exists (`NEXUS_GPU_ADAPTER`
//          picks one by name substring). Without them every GPU call returns an error; nothing is created.
// GPU safety: instance/adapters only via nexus_ternary_kernels::gpu_safety; one job at a time (lock); each
//          submission <= MAX_GATHER_WORDS words (far under the 2 s Windows TDR); bounded map waits; minimal device
//          limits, no features; cancel flag checked between submissions; on any GPU error we stop (no retry).
// Inputs:  page bytes from the caller (sizes capped), page ids (bounds-checked before they reach the kernel).
// Dependencies: wgpu 30 + pollster + bytemuck (already in this crate for MDC-7). No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use wgpu::util::DeviceExt;

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// Page size in bytes (one cell-major micro-cell).
pub const PAGE_BYTES: usize = 4096;
const PAGE_WORDS: usize = PAGE_BYTES / 4;
/// Most slots a pool may hold (64 MiB of device memory).
pub const MAX_SLOTS: usize = 16 * 1024;
/// Most u32 words one gather submission may move (4 MiB): far below the TDR on a small integrated GPU.
pub const MAX_GATHER_WORDS: usize = 1 << 20;

/// True when the person opted in to GPU cell work for this process.
pub fn gpu_cells_enabled() -> bool {
    std::env::var("NEXUS_GPU_CELLS")
        .map(|v| v == "1")
        .unwrap_or(false)
}

/// CPU side of the page table: which logical page sits in which pool slot, with LRU reuse.
/// Pure logic, unit-tested without a GPU.
#[derive(Debug, Clone)]
pub struct PageTable {
    slots: usize,
    resident: HashMap<u32, u32>,
    last_use: HashMap<u32, u64>,
    clock: u64,
    pub uploads: u64,
}

impl PageTable {
    pub fn new(slots: usize) -> Result<Self> {
        if slots == 0 || slots > MAX_SLOTS {
            return Err(bad("page pool slots must be 1..=MAX_SLOTS"));
        }
        Ok(Self {
            slots,
            resident: HashMap::new(),
            last_use: HashMap::new(),
            clock: 0,
            uploads: 0,
        })
    }
    /// Makes `pages` resident. Returns the (page, slot) pairs that must be uploaded now; resident pages cost
    /// nothing. Refuses a request that needs more distinct pages than the pool has slots.
    pub fn plan(&mut self, pages: &[u32]) -> Result<Vec<(u32, u32)>> {
        let mut distinct: Vec<u32> = pages.to_vec();
        distinct.sort_unstable();
        distinct.dedup();
        if distinct.len() > self.slots {
            return Err(bad("request needs more pages than the pool holds"));
        }
        let mut uploads = Vec::new();
        for &p in &distinct {
            self.clock += 1;
            if self.resident.contains_key(&p) {
                self.last_use.insert(p, self.clock);
                continue;
            }
            let slot = if self.resident.len() < self.slots {
                // first free slot
                let used: std::collections::HashSet<u32> =
                    self.resident.values().copied().collect();
                (0..self.slots as u32)
                    .find(|s| !used.contains(s))
                    .ok_or_else(|| bad("no free slot"))?
            } else {
                // evict the least recently used page that this request does not need
                let victim = *self
                    .resident
                    .keys()
                    .filter(|k| distinct.binary_search(k).is_err())
                    .min_by_key(|k| (self.last_use.get(k).copied().unwrap_or(0), **k))
                    .ok_or_else(|| bad("no evictable slot"))?;
                let s = self.resident.remove(&victim).unwrap_or(0);
                self.last_use.remove(&victim);
                s
            };
            self.resident.insert(p, slot);
            self.last_use.insert(p, self.clock);
            uploads.push((p, slot));
        }
        self.uploads += uploads.len() as u64;
        Ok(uploads)
    }
    /// Drops a page from the table (its slot becomes free).
    pub fn forget(&mut self, page: u32) -> bool {
        self.last_use.remove(&page);
        self.resident.remove(&page).is_some()
    }
    pub fn slot_of(&self, page: u32) -> Option<u32> {
        self.resident.get(&page).copied()
    }
    pub fn resident_pages(&self) -> usize {
        self.resident.len()
    }
}

const SHADER: &str = r#"
struct Params { base: u32, words: u32, page_words: u32, _pad: u32 };
@group(0) @binding(0) var<uniform> p: Params;
@group(0) @binding(1) var<storage, read> pool: array<u32>;
@group(0) @binding(2) var<storage, read> table: array<u32>;
@group(0) @binding(3) var<storage, read_write> outw: array<u32>;
@compute @workgroup_size(64)
fn main(@builtin(global_invocation_id) id: vec3<u32>) {
    let i = id.x;
    if (i >= p.words) { return; }
    let g = p.base + i;
    let slot = table[g / p.page_words];
    outw[i] = pool[slot * p.page_words + (g % p.page_words)];
}
"#;

#[repr(C)]
#[derive(Clone, Copy, bytemuck::Pod, bytemuck::Zeroable)]
struct Params {
    base: u32,
    words: u32,
    page_words: u32,
    _pad: u32,
}

/// A device page pool plus its page table. Holds the device for its lifetime; drop it to release the GPU.
pub struct GpuPagePool {
    device: wgpu::Device,
    queue: wgpu::Queue,
    pool: wgpu::Buffer,
    pipeline: wgpu::ComputePipeline,
    pub table: PageTable,
    pub adapter_name: String,
    cancel: Arc<AtomicBool>,
}

impl GpuPagePool {
    /// Opens a pool of `slots` 4 KiB pages on the chosen hardware adapter. Refuses unless the person opted in.
    pub fn open(slots: usize) -> Result<Self> {
        // SECURITY (GS rule 1, NIST AC-3): no GPU work without the person's yes for this process.
        if !gpu_cells_enabled() {
            return Err(bad("GPU cell work is off: set NEXUS_GPU_CELLS=1 to allow it (the GPU may draw the screen)"));
        }
        let table = PageTable::new(slots)?;
        // SECURITY (GS-2): adapters only from the shared helper (primary backends, never GL).
        let adapters = nexus_ternary_kernels::gpu_safety::enumerate_adapters().map_err(bad)?;
        // NEXUS_GPU_ADAPTER: small number = index, otherwise a name part (gpu_safety::pick_adapter_index).
        let hw: Vec<wgpu::Adapter> = adapters
            .into_iter()
            .filter(|a| nexus_ternary_kernels::gpu_safety::is_hardware(&a.get_info()))
            .collect();
        let names: Vec<String> = hw.iter().map(|a| a.get_info().name).collect();
        let pick = std::env::var("NEXUS_GPU_ADAPTER").ok();
        let adapter =
            nexus_ternary_kernels::gpu_safety::pick_adapter_index(&names, pick.as_deref())
                .and_then(|i| hw.into_iter().nth(i))
                .ok_or_else(|| {
                    // FM-PC-GPU-1 (2026-12-20): name what each backend listed so a PC run shows why nothing qualified.
                    bad(format!(
                        "no hardware GPU adapter (or none matches NEXUS_GPU_ADAPTER); listed: {}",
                        nexus_ternary_kernels::gpu_safety::adapter_report()
                    ))
                })?;
        let adapter_name = adapter.get_info().name;
        // SECURITY (GS-5): one NEXUS GPU job at a time, from device creation on.
        let _gpu = nexus_ternary_kernels::gpu_safety::lock();
        let (device, queue) = pollster::block_on(adapter.request_device(&wgpu::DeviceDescriptor {
            label: Some("nexus-fm-page-pool"),
            required_features: wgpu::Features::empty(),
            // SECURITY (GS-6): downlevel limits raised only for buffer sizes and workgroup counts.
            required_limits: nexus_ternary_kernels::gpu_safety::device_limits(&adapter),
            experimental_features: wgpu::ExperimentalFeatures::disabled(),
            memory_hints: wgpu::MemoryHints::Performance,
            trace: wgpu::Trace::Off,
        }))
        .map_err(|e| bad(format!("WGPU request_device failed: {e}")))?;
        let pool_bytes = (slots * PAGE_BYTES) as u64;
        let lim = device.limits();
        if pool_bytes > lim.max_buffer_size.min(lim.max_storage_buffer_binding_size) {
            return Err(bad("page pool exceeds the device's storage buffer limit"));
        }
        let pool = device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("fm-page-pool"),
            size: pool_bytes,
            usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let shader = device.create_shader_module(wgpu::ShaderModuleDescriptor {
            label: Some("fm-page-gather"),
            source: wgpu::ShaderSource::Wgsl(SHADER.into()),
        });
        let pipeline = device.create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
            label: Some("fm-page-gather"),
            layout: None,
            module: &shader,
            entry_point: Some("main"),
            compilation_options: Default::default(),
            cache: None,
        });
        Ok(Self {
            device,
            queue,
            pool,
            pipeline,
            table,
            adapter_name,
            cancel: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Stop flag: set it from another thread to stop between submissions (GS-7).
    pub fn cancel_handle(&self) -> Arc<AtomicBool> {
        self.cancel.clone()
    }

    /// Makes `pages` resident: each missing page is written into a host-visible MAP_WRITE upload buffer and copied
    /// into its pool slot. `source(page)` returns that page's bytes (exactly 4 KiB). Returns how many pages moved.
    pub fn page_in(
        &mut self,
        pages: &[u32],
        source: &dyn Fn(u32) -> Result<Vec<u8>>,
    ) -> Result<usize> {
        let uploads = self.table.plan(pages)?;
        if uploads.is_empty() {
            return Ok(0);
        }
        let mut bytes = Vec::with_capacity(uploads.len() * PAGE_BYTES);
        for (p, _) in &uploads {
            let b = source(*p)?;
            // SECURITY: fixed-size pages only, so a slot write can never spill into a neighbour (CWE-787).
            if b.len() != PAGE_BYTES {
                return Err(bad("a page must be exactly 4096 bytes"));
            }
            bytes.extend_from_slice(&b);
        }
        let _gpu = nexus_ternary_kernels::gpu_safety::lock();
        // Host-visible upload buffer: the CPU writes straight into mapped memory, then one copy per page.
        let upload = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("fm-page-upload"),
            size: bytes.len() as u64,
            usage: wgpu::BufferUsages::MAP_WRITE | wgpu::BufferUsages::COPY_SRC,
            mapped_at_creation: true,
        });
        {
            let mut view = upload
                .slice(..)
                .get_mapped_range_mut()
                .map_err(|e| bad(format!("upload map failed: {e}")))?;
            view.copy_from_slice(&bytes);
        }
        upload.unmap();
        let mut enc = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("fm-page-in"),
            });
        for (i, (_, slot)) in uploads.iter().enumerate() {
            enc.copy_buffer_to_buffer(
                &upload,
                (i * PAGE_BYTES) as u64,
                &self.pool,
                u64::from(*slot) * PAGE_BYTES as u64,
                PAGE_BYTES as u64,
            );
        }
        self.queue.submit(Some(enc.finish()));
        Ok(uploads.len())
    }

    /// Reads logical words `[first_word, first_word + words)` of the paged model THROUGH the page table on the GPU.
    /// Every page the range touches must already be resident (call [`page_in`] first).
    pub fn gather(&mut self, first_word: usize, words: usize) -> Result<Vec<u32>> {
        if words == 0 {
            return Ok(Vec::new());
        }
        let last_page = (first_word + words - 1) / PAGE_WORDS;
        let first_page = first_word / PAGE_WORDS;
        // SECURITY: the kernel indexes the pool through this table, so every entry is checked here (CWE-129).
        let mut table = vec![0u32; last_page + 1];
        for p in first_page..=last_page {
            table[p] = self
                .table
                .slot_of(p as u32)
                .ok_or_else(|| bad(format!("page {p} is not resident")))?;
        }
        let table_buf = self
            .device
            .create_buffer_init(&wgpu::util::BufferInitDescriptor {
                label: Some("fm-page-table"),
                contents: bytemuck::cast_slice(&table),
                usage: wgpu::BufferUsages::STORAGE,
            });
        let mut out = Vec::with_capacity(words);
        let mut done = 0usize;
        while done < words {
            // SECURITY (GS-7): stop between submissions when asked; never retry after a GPU error.
            if self.cancel.load(Ordering::Relaxed) {
                return Err(bad("cancelled"));
            }
            let n = (words - done).min(MAX_GATHER_WORDS);
            // SECURITY (GS-3): one bounded submission (n words, 1 load + 1 store each).
            nexus_ternary_kernels::gpu_safety::check_submission(n, 1).map_err(bad)?;
            out.extend(self.gather_chunk(&table_buf, first_word + done, n)?);
            done += n;
        }
        Ok(out)
    }

    fn gather_chunk(&self, table_buf: &wgpu::Buffer, base: usize, n: usize) -> Result<Vec<u32>> {
        let _gpu = nexus_ternary_kernels::gpu_safety::lock();
        let params = Params {
            base: base as u32,
            words: n as u32,
            page_words: PAGE_WORDS as u32,
            _pad: 0,
        };
        let uniform = self
            .device
            .create_buffer_init(&wgpu::util::BufferInitDescriptor {
                label: Some("fm-gather-params"),
                contents: bytemuck::bytes_of(&params),
                usage: wgpu::BufferUsages::UNIFORM,
            });
        let out = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("fm-gather-out"),
            size: (n * 4) as u64,
            usage: wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC,
            mapped_at_creation: false,
        });
        let staging = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("fm-gather-readback"),
            size: (n * 4) as u64,
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });
        let group = self.device.create_bind_group(&wgpu::BindGroupDescriptor {
            label: Some("fm-gather"),
            layout: &self.pipeline.get_bind_group_layout(0),
            entries: &[
                wgpu::BindGroupEntry {
                    binding: 0,
                    resource: uniform.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 1,
                    resource: self.pool.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 2,
                    resource: table_buf.as_entire_binding(),
                },
                wgpu::BindGroupEntry {
                    binding: 3,
                    resource: out.as_entire_binding(),
                },
            ],
        });
        let mut enc = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("fm-gather"),
            });
        {
            let mut pass = enc.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("fm-gather"),
                timestamp_writes: None,
            });
            pass.set_pipeline(&self.pipeline);
            pass.set_bind_group(0, &group, &[]);
            pass.dispatch_workgroups(n.div_ceil(64) as u32, 1, 1);
        }
        enc.copy_buffer_to_buffer(&out, 0, &staging, 0, (n * 4) as u64);
        self.queue.submit(Some(enc.finish()));
        let slice = staging.slice(..);
        let (tx, rx) = std::sync::mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |r| {
            let _ = tx.send(r);
        });
        // SECURITY (GS-4): bounded wait; on timeout the caller drops the pool and with it the device.
        nexus_ternary_kernels::gpu_safety::wait_for_map(
            &self.device,
            &rx,
            nexus_ternary_kernels::gpu_safety::SUBMISSION_TIMEOUT,
        )
        .map_err(bad)?;
        let view = slice
            .get_mapped_range()
            .map_err(|e| bad(format!("readback map failed: {e}")))?;
        let words: Vec<u32> = bytemuck::try_cast_slice::<u8, u32>(&view)
            .map_err(|e| bad(format!("readback alignment: {e}")))?
            .to_vec();
        drop(view);
        staging.unmap();
        Ok(words)
    }
}

/// Splits bytes into 4 KiB pages (last page zero-padded).
pub fn split_pages(bytes: &[u8]) -> Vec<Vec<u8>> {
    bytes
        .chunks(PAGE_BYTES)
        .map(|c| {
            let mut p = c.to_vec();
            p.resize(PAGE_BYTES, 0);
            p
        })
        .collect()
}

/// Grid topic 11 tile source: pages `bytes` into a GPU pool (two slots fewer than pages, so slots are reused),
/// reads the whole range back through the page table and returns the first `bytes.len()` bytes as read by the GPU.
/// Errors (and creates nothing) unless the person opted in with NEXUS_GPU_CELLS=1 and a hardware adapter exists.
pub fn gpu_paged_bytes(bytes: &[u8]) -> Result<Vec<u8>> {
    if bytes.is_empty() || bytes.len() > 16 * 1024 * 1024 || !bytes.len().is_multiple_of(4) {
        return Err(bad(
            "paged payload must be 4..=16 MiB and a whole number of words",
        ));
    }
    let pages = split_pages(bytes);
    let mut pool = GpuPagePool::open(pages.len().max(1))?;
    let src = |p: u32| -> Result<Vec<u8>> {
        pages
            .get(p as usize)
            .cloned()
            .ok_or_else(|| bad("page out of range"))
    };
    let ids: Vec<u32> = (0..pages.len() as u32).collect();
    pool.page_in(&ids, &src)?;
    // A second page-in of the same pages moves nothing (lazy paging).
    if pool.page_in(&ids, &src)? != 0 {
        return Err(bad("resident pages were uploaded again"));
    }
    let words = pool.gather(0, bytes.len() / 4)?;
    Ok(words.iter().flat_map(|w| w.to_le_bytes()).collect())
}

/// Waterfall-cache L1 tier kept in a real GPU storage-buffer page pool (one 4 KiB page per cell). Cells are written
/// through the host-visible upload path and read back through the page-table gather kernel. PC only (opt-in).
pub struct GpuTier {
    pool: GpuPagePool,
    lens: HashMap<u32, usize>,
}

/// Highest cell id the GPU tier accepts (the gather table is sized by the id).
pub const MAX_TIER_ID: u32 = 1 << 16;

impl GpuTier {
    pub fn open(slots: usize) -> Result<Self> {
        Ok(Self {
            pool: GpuPagePool::open(slots)?,
            lens: HashMap::new(),
        })
    }
    pub fn adapter_name(&self) -> &str {
        &self.pool.adapter_name
    }
}

impl crate::fourth_mode_pcie::DeviceTier for GpuTier {
    fn contains(&self, id: u32) -> bool {
        self.lens.contains_key(&id)
    }
    fn read(&mut self, id: u32) -> Result<Vec<u8>> {
        let n = *self
            .lens
            .get(&id)
            .ok_or_else(|| bad("cell not in GPU tier"))?;
        let words = self.pool.gather(id as usize * PAGE_WORDS, PAGE_WORDS)?;
        let mut b: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        b.truncate(n);
        Ok(b)
    }
    fn write(&mut self, id: u32, bytes: &[u8]) -> Result<()> {
        // SECURITY: one page per cell and a bounded id, so the gather table stays small (CWE-770).
        if bytes.is_empty() || bytes.len() > PAGE_BYTES || id >= MAX_TIER_ID {
            return Err(bad("GPU tier cells are 1..=4096 bytes with id < 65536"));
        }
        let mut page = bytes.to_vec();
        page.resize(PAGE_BYTES, 0);
        self.pool.table.forget(id);
        self.pool.page_in(&[id], &|_| Ok(page.clone()))?;
        self.lens.insert(id, bytes.len());
        Ok(())
    }
    fn take(&mut self, id: u32) -> Result<Vec<u8>> {
        let b = self.read(id)?;
        self.pool.table.forget(id);
        self.lens.remove(&id);
        Ok(b)
    }
    fn ids(&self) -> Vec<u32> {
        let mut v: Vec<u32> = self.lens.keys().copied().collect();
        v.sort_unstable();
        v
    }
    fn len(&self) -> usize {
        self.lens.len()
    }
}
