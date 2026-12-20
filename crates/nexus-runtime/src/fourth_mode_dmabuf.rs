//! Fourth mode Domain XII: true Linux DMA-BUF import into Vulkan for texture-to-tensor and SEG 6 patch
//! projection (CAP-470, XII topic 7 rows CAP-1638..1702, deep XII topic 4 CAP-13661..13860).
//!
//! Security references in this file: CWE-125, CWE-787, CWE-20, CWE-400, CWE-775, NIST SI-7, CWE-367 (cited in the comments below).
//!
//! Purpose: the lead ruled on 2026-12-12 that rows whose titles promise DMA-BUF import do not tick on the
//! WebGPU texture path (`fourth_mode_gpu_texture`). This module does the real thing on Linux: a frame lives in a
//! DMA-BUF (a Linux file descriptor shared between drivers, e.g. a compositor's window surface or a camera
//! frame). The fd is imported into Vulkan memory with `VK_EXT_external_memory_dma_buf` +
//! `VK_KHR_external_memory_fd`. The compute shader then reads the pixels straight out of that imported memory
//! and writes the CHW tensor and the SEG 6 patch embeddings. No CPU copy of the frame happens between the
//! DMA-BUF and the tensor. The results are read back only to prove them bit for bit against
//! `fourth_mode_gpu_texture::texture_to_tensor_cpu`.
//!
//! Where the fd comes from: [`import_and_project`] takes any DMA-BUF fd (the production entry point). For tests,
//! [`export_frame_dmabuf`] makes one by allocating exportable Vulkan memory, writing the frame into it and
//! exporting it as a DMA-BUF fd. That fd then goes through the same import path as an outside fd.
//!
//! NOT covered: Windows (no DMA-BUF; the owner's Windows PC cannot verify this module) and wgpu (no fd import
//! API). Verification needs a Linux machine with a hardware Vulkan GPU (FM-PC-XII-7).
//!
//! Trust boundaries: the fd, its size and the job fields are untrusted. The GPU may also drive a display.
//! Security / safety controls (owner GPU rule 2026-12-01, docs/security/gpu-safety-rules.md):
//! * Opt-in: nothing touches Vulkan unless `NEXUS_GPU_CELLS=1`. Software Vulkan devices (llvmpipe/lavapipe) are
//!   refused unless `NEXUS_DMABUF_ALLOW_SOFTWARE=1` (developer self-check only; the CAP tests refuse to run with it,
//!   so a software run can never tick an id).
//! * One NEXUS GPU job at a time (`gpu_safety::lock`). One submission per job, capped by
//!   `gpu_safety::check_submission` (far below the 2 s TDR). The fence wait is bounded by
//!   `gpu_safety::SUBMISSION_TIMEOUT` (never an unbounded wait). On timeout the device is deliberately leaked
//!   (destroying a device with work in flight is undefined behaviour), and the job fails.
//! * The imported fd's real size (lseek) must cover the Vulkan allocation. Smaller fds are refused before import
//!   (CWE-125, CWE-787). The job fields are allow-listed by `TextureJob::validate` (CWE-20, CWE-400).
//! * The shader is compiled with naga's `ReadZeroSkipWrite` bounds checks (CWE-125/787 on the GPU side).
//! * fd ownership: Vulkan owns the fd only after a successful import. On failure it is closed here (CWE-775).
//! * Fail closed: any bit difference from the CPU reference is a `Security` error (NIST SI-7).
//! Dependencies: ash 0.38 (raw Vulkan, "loaded" = libvulkan opened at run time) and naga 30 (WGSL -> SPIR-V).
//! Both are the exact versions wgpu already locks; OSV 2026-12-12: no advisories.

use crate::error::{Result, RuntimeError};
use crate::fourth_mode_gpu_texture::{
    gpu_cells_enabled, seeded_rgba, summary_with_path, ternary_weights, texture_to_tensor_cpu,
    TextureJob, TextureTensor, ADAPTER_ENV,
};
use ash::vk;
use nexus_ternary_kernels::gpu_safety;
use serde_json::Value;
use std::io::{Seek, SeekFrom};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

fn bad(m: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(m.into())
}
fn sec(m: impl Into<String>) -> RuntimeError {
    RuntimeError::Security(m.into())
}
fn vkerr(what: &str) -> impl Fn(vk::Result) -> RuntimeError + '_ {
    move |e| bad(format!("dmabuf: {what} failed: {e}"))
}

/// Developer-only switch that allows a software Vulkan device (cloud self-check). Never set for evidence runs.
pub const ALLOW_SOFTWARE_ENV: &str = "NEXUS_DMABUF_ALLOW_SOFTWARE";
/// SECURITY: largest frame buffer accepted (64 MiB, CWE-400).
pub const MAX_FRAME_BYTES: u64 = 64 << 20;
const DMA: vk::ExternalMemoryHandleTypeFlags = vk::ExternalMemoryHandleTypeFlags::DMA_BUF_EXT;
/// Summary `path` text for records produced through this module.
pub const PATH: &str = crate::fourth_mode_gpu_texture::DMABUF_PATH;

/// True when software Vulkan devices are allowed (developer self-check only).
pub fn software_allowed() -> bool {
    std::env::var(ALLOW_SOFTWARE_ENV)
        .map(|v| v == "1")
        .unwrap_or(false)
}

const SHADER: &str = r#"
struct Params { w: u32, h: u32, psz: u32, dim: u32, m0: u32, m1: u32, m2: u32, pad: u32,
                k0: f32, k1: f32, k2: f32, ks: f32 };
@group(0) @binding(0) var<storage, read> src: array<u32>;
@group(0) @binding(1) var<storage, read_write> ten_out: array<f32>;
@group(0) @binding(2) var<storage, read> wts: array<i32>;
@group(0) @binding(3) var<uniform> p: Params;
@group(0) @binding(4) var<storage, read_write> emb_out: array<f32>;

fn px(x: u32, y: u32) -> vec3<i32> {
    let v = src[y * p.w + x];
    return vec3<i32>(i32(v & 255u) - i32(p.m0), i32((v >> 8u) & 255u) - i32(p.m1), i32((v >> 16u) & 255u) - i32(p.m2));
}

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

/// Compiles one entry point of [`SHADER`] to SPIR-V with bounds checks on every buffer access.
fn spirv(entry: &str) -> Result<Vec<u32>> {
    let module =
        naga::front::wgsl::parse_str(SHADER).map_err(|e| bad(format!("dmabuf shader: {e}")))?;
    let info = naga::valid::Validator::new(
        naga::valid::ValidationFlags::all(),
        naga::valid::Capabilities::default(),
    )
    .validate(&module)
    .map_err(|e| bad(format!("dmabuf shader validation: {e}")))?;
    let mut opts = naga::back::spv::Options::default();
    // SECURITY: out-of-range reads give 0 and writes are dropped (CWE-125, CWE-787 on the GPU).
    opts.bounds_check_policies.index = naga::proc::BoundsCheckPolicy::ReadZeroSkipWrite;
    opts.bounds_check_policies.buffer = naga::proc::BoundsCheckPolicy::ReadZeroSkipWrite;
    opts.flags.remove(naga::back::spv::WriterFlags::DEBUG);
    let po = naga::back::spv::PipelineOptions {
        shader_stage: naga::ShaderStage::Compute,
        entry_point: entry.to_string(),
    };
    naga::back::spv::write_vec(&module, &info, &opts, Some(&po))
        .map_err(|e| bad(format!("dmabuf SPIR-V: {e}")))
}

/// What the import ran on (not part of any deterministic output).
#[derive(Debug, Clone, PartialEq)]
pub struct DmabufInfo {
    pub device: String,
    pub hardware: bool,
    pub fd_bytes: u64,
    pub millis: f64,
}

/// Instance + device + everything created on it; destroyed in reverse order on drop, unless a fence wait timed
/// out (then the device is leaked on purpose: destroying it with work in flight is undefined behaviour).
struct Vk {
    _entry: ash::Entry,
    instance: ash::Instance,
    pd: vk::PhysicalDevice,
    device: Option<ash::Device>,
    queue_family: u32,
    name: String,
    hardware: bool,
    buffers: Vec<vk::Buffer>,
    memories: Vec<vk::DeviceMemory>,
    shaders: Vec<vk::ShaderModule>,
    pipelines: Vec<vk::Pipeline>,
    layout: vk::PipelineLayout,
    set_layout: vk::DescriptorSetLayout,
    pool: vk::DescriptorPool,
    cmd_pool: vk::CommandPool,
    fence: vk::Fence,
    leak: bool,
}

impl Drop for Vk {
    fn drop(&mut self) {
        // SAFETY: every handle below was created on this device/instance and is destroyed once; when `leak` is set
        // (fence wait timed out) nothing is destroyed, because work may still be in flight.
        unsafe {
            if let Some(d) = self.device.take() {
                if self.leak {
                    // Leak on purpose: never run a destructor while GPU work may still be in flight. The type has
                    // no Drop today, but forget() keeps that guarantee if one is added.
                    #[allow(clippy::forget_non_drop)]
                    std::mem::forget(d);
                    return;
                }
                let _ = d.device_wait_idle();
                if self.fence != vk::Fence::null() {
                    d.destroy_fence(self.fence, None);
                }
                if self.cmd_pool != vk::CommandPool::null() {
                    d.destroy_command_pool(self.cmd_pool, None);
                }
                for p in self.pipelines.drain(..) {
                    d.destroy_pipeline(p, None);
                }
                if self.pool != vk::DescriptorPool::null() {
                    d.destroy_descriptor_pool(self.pool, None);
                }
                if self.layout != vk::PipelineLayout::null() {
                    d.destroy_pipeline_layout(self.layout, None);
                }
                if self.set_layout != vk::DescriptorSetLayout::null() {
                    d.destroy_descriptor_set_layout(self.set_layout, None);
                }
                for s in self.shaders.drain(..) {
                    d.destroy_shader_module(s, None);
                }
                for b in self.buffers.drain(..) {
                    d.destroy_buffer(b, None);
                }
                for m in self.memories.drain(..) {
                    d.free_memory(m, None);
                }
                d.destroy_device(None);
            }
            self.instance.destroy_instance(None);
        }
    }
}

fn is_hw(t: vk::PhysicalDeviceType) -> bool {
    matches!(
        t,
        vk::PhysicalDeviceType::DISCRETE_GPU
            | vk::PhysicalDeviceType::INTEGRATED_GPU
            | vk::PhysicalDeviceType::VIRTUAL_GPU
    )
}

impl Vk {
    /// Opens a Vulkan 1.1 instance and a device that has both DMA-BUF extensions and a compute queue.
    fn open() -> Result<Self> {
        if !gpu_cells_enabled() {
            return Err(bad(
                "GPU work is opt-in: set NEXUS_GPU_CELLS=1 (owner's yes) to import DMA-BUF frames",
            ));
        }
        // SAFETY: loads the system libvulkan; failure is reported, not a panic.
        let entry = unsafe { ash::Entry::load() }
            .map_err(|e| bad(format!("dmabuf: no Vulkan loader: {e}")))?;
        let app = vk::ApplicationInfo::default()
            .application_name(c"nexus-xii-dmabuf")
            .api_version(vk::API_VERSION_1_1);
        // SECURITY (GS-5): no layers, no instance extensions.
        let instance = unsafe {
            entry.create_instance(
                &vk::InstanceCreateInfo::default().application_info(&app),
                None,
            )
        }
        .map_err(vkerr("create_instance"))?;
        let mut me = Vk {
            _entry: entry,
            instance,
            pd: vk::PhysicalDevice::null(),
            device: None,
            queue_family: 0,
            name: String::new(),
            hardware: false,
            buffers: vec![],
            memories: vec![],
            shaders: vec![],
            pipelines: vec![],
            layout: vk::PipelineLayout::null(),
            set_layout: vk::DescriptorSetLayout::null(),
            pool: vk::DescriptorPool::null(),
            cmd_pool: vk::CommandPool::null(),
            fence: vk::Fence::null(),
            leak: false,
        };
        let need = [
            ash::khr::external_memory_fd::NAME,
            ash::ext::external_memory_dma_buf::NAME,
        ];
        let mut cands = Vec::new();
        for pd in unsafe { me.instance.enumerate_physical_devices() }
            .map_err(vkerr("enumerate_physical_devices"))?
        {
            let props = unsafe { me.instance.get_physical_device_properties(pd) };
            let hw = is_hw(props.device_type);
            // SECURITY (GS-6): hardware only, unless the developer self-check switch is set.
            if !hw && !software_allowed() {
                continue;
            }
            let exts = unsafe { me.instance.enumerate_device_extension_properties(pd) }
                .unwrap_or_default();
            let has = |n: &std::ffi::CStr| {
                exts.iter()
                    .any(|e| e.extension_name_as_c_str().map(|x| x == n).unwrap_or(false))
            };
            if !need.iter().all(|n| has(n)) {
                continue;
            }
            let qf = unsafe { me.instance.get_physical_device_queue_family_properties(pd) };
            let Some(q) = qf
                .iter()
                .position(|f| f.queue_flags.contains(vk::QueueFlags::COMPUTE))
            else {
                continue;
            };
            let name = props
                .device_name_as_c_str()
                .map(|c| c.to_string_lossy().into_owned())
                .unwrap_or_default();
            cands.push((pd, q as u32, name, hw));
        }
        if cands.is_empty() {
            return Err(bad(
                "dmabuf: no hardware Vulkan device with VK_EXT_external_memory_dma_buf",
            ));
        }
        let pick = match std::env::var(ADAPTER_ENV) {
            Ok(sel) if !sel.trim().is_empty() => {
                let sel = sel.trim().to_lowercase();
                match sel.parse::<usize>() {
                    Ok(i) => cands.get(i).cloned(),
                    Err(_) => cands
                        .iter()
                        .find(|c| c.2.to_lowercase().contains(&sel))
                        .cloned(),
                }
                .ok_or_else(|| bad("dmabuf: no Vulkan device matches NEXUS_GPU_ADAPTER"))?
            }
            _ => cands[0].clone(),
        };
        (me.pd, me.queue_family, me.name, me.hardware) = pick;
        let prio = [1.0f32];
        let qci = [vk::DeviceQueueCreateInfo::default()
            .queue_family_index(me.queue_family)
            .queue_priorities(&prio)];
        let ext_ptrs: Vec<*const std::ffi::c_char> = need.iter().map(|n| n.as_ptr()).collect();
        let dci = vk::DeviceCreateInfo::default()
            .queue_create_infos(&qci)
            .enabled_extension_names(&ext_ptrs);
        me.device = Some(
            unsafe { me.instance.create_device(me.pd, &dci, None) }
                .map_err(vkerr("create_device"))?,
        );
        Ok(me)
    }

    fn dev(&self) -> &ash::Device {
        self.device.as_ref().expect("device is set by open()")
    }

    /// External-memory features of a DMA-BUF storage buffer on this device (exportable / importable).
    fn dmabuf_features(&self, usage: vk::BufferUsageFlags) -> vk::ExternalMemoryFeatureFlags {
        let info = vk::PhysicalDeviceExternalBufferInfo::default()
            .usage(usage)
            .handle_type(DMA);
        let mut out = vk::ExternalBufferProperties::default();
        unsafe {
            self.instance
                .get_physical_device_external_buffer_properties(self.pd, &info, &mut out)
        };
        out.external_memory_properties.external_memory_features
    }

    fn mem_type(&self, bits: u32, want: vk::MemoryPropertyFlags) -> Option<u32> {
        let mp = unsafe { self.instance.get_physical_device_memory_properties(self.pd) };
        (0..mp.memory_type_count).find(|i| {
            bits & (1 << i) != 0 && mp.memory_types[*i as usize].property_flags.contains(want)
        })
    }

    /// A plain host-visible, coherent buffer (params, weights, outputs).
    fn host_buffer(
        &mut self,
        size: u64,
        usage: vk::BufferUsageFlags,
    ) -> Result<(vk::Buffer, vk::DeviceMemory)> {
        let d = self.dev().clone();
        let b = unsafe {
            d.create_buffer(
                &vk::BufferCreateInfo::default()
                    .size(size.max(4))
                    .usage(usage)
                    .sharing_mode(vk::SharingMode::EXCLUSIVE),
                None,
            )
        }
        .map_err(vkerr("create_buffer"))?;
        self.buffers.push(b);
        let req = unsafe { d.get_buffer_memory_requirements(b) };
        let t = self
            .mem_type(
                req.memory_type_bits,
                vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT,
            )
            .ok_or_else(|| bad("dmabuf: no host-visible memory"))?;
        let m = unsafe {
            d.allocate_memory(
                &vk::MemoryAllocateInfo::default()
                    .allocation_size(req.size)
                    .memory_type_index(t),
                None,
            )
        }
        .map_err(vkerr("allocate_memory"))?;
        self.memories.push(m);
        unsafe { d.bind_buffer_memory(b, m, 0) }.map_err(vkerr("bind_buffer_memory"))?;
        Ok((b, m))
    }

    fn write(&self, m: vk::DeviceMemory, bytes: &[u8]) -> Result<()> {
        let d = self.dev();
        // SAFETY: `m` is host-visible, at least `bytes.len()` long (allocated for it) and not in use by the GPU.
        unsafe {
            let p = d
                .map_memory(m, 0, bytes.len() as u64, vk::MemoryMapFlags::empty())
                .map_err(vkerr("map_memory"))?;
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), p as *mut u8, bytes.len());
            d.unmap_memory(m);
        }
        Ok(())
    }

    fn read_f32(&self, m: vk::DeviceMemory, n: usize) -> Result<Vec<f32>> {
        let d = self.dev();
        let mut out = vec![0f32; n];
        // SAFETY: `m` is host-visible, holds `n` f32 written by the finished (fenced) submission.
        unsafe {
            let p = d
                .map_memory(m, 0, (n * 4) as u64, vk::MemoryMapFlags::empty())
                .map_err(vkerr("map_memory"))?;
            std::ptr::copy_nonoverlapping(p as *const f32, out.as_mut_ptr(), n);
            d.unmap_memory(m);
        }
        Ok(out)
    }

    /// Imports a DMA-BUF fd as the storage buffer the shader reads. Takes ownership of `fd`.
    fn import(&mut self, fd: OwnedFd, size: u64) -> Result<(vk::Buffer, u64)> {
        let usage = vk::BufferUsageFlags::STORAGE_BUFFER;
        if !self
            .dmabuf_features(usage)
            .contains(vk::ExternalMemoryFeatureFlags::IMPORTABLE)
        {
            return Err(bad(
                "dmabuf: this device cannot import DMA-BUF storage buffers",
            ));
        }
        // SECURITY: the fd's real size must cover what Vulkan will address (CWE-125, CWE-787).
        let mut file = std::fs::File::from(fd);
        let fd_bytes = file
            .seek(SeekFrom::End(0))
            .map_err(|e| bad(format!("dmabuf: fd size unknown: {e}")))?;
        let _ = file.seek(SeekFrom::Start(0));
        if fd_bytes < size || size == 0 || size > MAX_FRAME_BYTES {
            return Err(sec(format!(
                "dmabuf: fd has {fd_bytes} bytes, the frame needs {size} (cap {MAX_FRAME_BYTES})"
            )));
        }
        let d = self.dev().clone();
        let mut ext = vk::ExternalMemoryBufferCreateInfo::default().handle_types(DMA);
        let b = unsafe {
            d.create_buffer(
                &vk::BufferCreateInfo::default()
                    .size(size)
                    .usage(usage)
                    .sharing_mode(vk::SharingMode::EXCLUSIVE)
                    .push_next(&mut ext),
                None,
            )
        }
        .map_err(vkerr("create_buffer (import)"))?;
        self.buffers.push(b);
        let req = unsafe { d.get_buffer_memory_requirements(b) };
        if req.size > fd_bytes {
            return Err(sec(format!(
                "dmabuf: the buffer needs {} bytes but the fd has {fd_bytes}",
                req.size
            )));
        }
        let fdx = ash::khr::external_memory_fd::Device::new(&self.instance, &d);
        let mut fp = vk::MemoryFdPropertiesKHR::default();
        unsafe { fdx.get_memory_fd_properties(DMA, file.as_raw_fd(), &mut fp) }
            .map_err(vkerr("get_memory_fd_properties"))?;
        let t = self
            .mem_type(
                req.memory_type_bits & fp.memory_type_bits,
                vk::MemoryPropertyFlags::empty(),
            )
            .ok_or_else(|| bad("dmabuf: no memory type fits both the buffer and the fd"))?;
        let raw = std::os::fd::OwnedFd::from(file).into_raw_fd();
        let mut imp = vk::ImportMemoryFdInfoKHR::default()
            .handle_type(DMA)
            .fd(raw);
        let m = match unsafe {
            d.allocate_memory(
                &vk::MemoryAllocateInfo::default()
                    .allocation_size(req.size)
                    .memory_type_index(t)
                    .push_next(&mut imp),
                None,
            )
        } {
            Ok(m) => m, // Vulkan now owns `raw`.
            Err(e) => {
                // SECURITY: on failure the fd is still ours; close it (CWE-775).
                drop(unsafe { OwnedFd::from_raw_fd(raw) });
                return Err(bad(format!("dmabuf: import allocate_memory failed: {e}")));
            }
        };
        self.memories.push(m);
        unsafe { d.bind_buffer_memory(b, m, 0) }.map_err(vkerr("bind_buffer_memory (import)"))?;
        Ok((b, fd_bytes))
    }

    /// Makes a DMA-BUF holding `bytes` by exporting host-visible Vulkan memory (test and self-check source).
    fn export(&mut self, bytes: &[u8]) -> Result<OwnedFd> {
        let usage = vk::BufferUsageFlags::STORAGE_BUFFER;
        let f = self.dmabuf_features(usage);
        if !f.contains(vk::ExternalMemoryFeatureFlags::EXPORTABLE) {
            return Err(bad(format!(
                "dmabuf: this device cannot export DMA-BUF storage buffers (features {f:?})"
            )));
        }
        let d = self.dev().clone();
        let mut ext = vk::ExternalMemoryBufferCreateInfo::default().handle_types(DMA);
        let b = unsafe {
            d.create_buffer(
                &vk::BufferCreateInfo::default()
                    .size(bytes.len() as u64)
                    .usage(usage)
                    .sharing_mode(vk::SharingMode::EXCLUSIVE)
                    .push_next(&mut ext),
                None,
            )
        }
        .map_err(vkerr("create_buffer (export)"))?;
        self.buffers.push(b);
        let req = unsafe { d.get_buffer_memory_requirements(b) };
        let t = self
            .mem_type(
                req.memory_type_bits,
                vk::MemoryPropertyFlags::HOST_VISIBLE | vk::MemoryPropertyFlags::HOST_COHERENT,
            )
            .ok_or_else(|| bad("dmabuf: no host-visible exportable memory"))?;
        let mut exp = vk::ExportMemoryAllocateInfo::default().handle_types(DMA);
        let m = unsafe {
            d.allocate_memory(
                &vk::MemoryAllocateInfo::default()
                    .allocation_size(req.size)
                    .memory_type_index(t)
                    .push_next(&mut exp),
                None,
            )
        }
        .map_err(vkerr("allocate_memory (export)"))?;
        self.memories.push(m);
        unsafe { d.bind_buffer_memory(b, m, 0) }.map_err(vkerr("bind_buffer_memory (export)"))?;
        self.write(m, bytes)?;
        let fdx = ash::khr::external_memory_fd::Device::new(&self.instance, &d);
        let fd = unsafe {
            fdx.get_memory_fd(&vk::MemoryGetFdInfoKHR::default().memory(m).handle_type(DMA))
        }
        .map_err(vkerr("get_memory_fd"))?;
        // SAFETY: vkGetMemoryFdKHR returns a new fd owned by the caller.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn pipeline(&mut self, entry: &str) -> Result<vk::Pipeline> {
        let d = self.dev().clone();
        let code = spirv(entry)?;
        let sm = unsafe {
            d.create_shader_module(&vk::ShaderModuleCreateInfo::default().code(&code), None)
        }
        .map_err(vkerr("create_shader_module"))?;
        self.shaders.push(sm);
        let name = std::ffi::CString::new(entry).map_err(|_| bad("entry name"))?;
        let stage = vk::PipelineShaderStageCreateInfo::default()
            .stage(vk::ShaderStageFlags::COMPUTE)
            .module(sm)
            .name(&name);
        let ci = [vk::ComputePipelineCreateInfo::default()
            .stage(stage)
            .layout(self.layout)];
        let p = unsafe { d.create_compute_pipelines(vk::PipelineCache::null(), &ci, None) }
            .map_err(|(_, e)| bad(format!("dmabuf: create_compute_pipelines failed: {e}")))?;
        self.pipelines.extend(&p);
        Ok(p[0])
    }

    /// Runs both passes reading from the imported buffer `src`; returns the tensor and embeddings.
    fn project(&mut self, job: &TextureJob, src: vk::Buffer) -> Result<TextureTensor> {
        let d = self.dev().clone();
        let bindings: Vec<vk::DescriptorSetLayoutBinding> = (0..5u32)
            .map(|i| {
                vk::DescriptorSetLayoutBinding::default()
                    .binding(i)
                    .descriptor_type(if i == 3 {
                        vk::DescriptorType::UNIFORM_BUFFER
                    } else {
                        vk::DescriptorType::STORAGE_BUFFER
                    })
                    .descriptor_count(1)
                    .stage_flags(vk::ShaderStageFlags::COMPUTE)
            })
            .collect();
        self.set_layout = unsafe {
            d.create_descriptor_set_layout(
                &vk::DescriptorSetLayoutCreateInfo::default().bindings(&bindings),
                None,
            )
        }
        .map_err(vkerr("create_descriptor_set_layout"))?;
        let sl = [self.set_layout];
        self.layout = unsafe {
            d.create_pipeline_layout(
                &vk::PipelineLayoutCreateInfo::default().set_layouts(&sl),
                None,
            )
        }
        .map_err(vkerr("create_pipeline_layout"))?;
        let (p_tensor, p_embed) = (self.pipeline("to_tensor")?, self.pipeline("embed_patches")?);
        let (n, dimn) = (job.pixels(), job.patches() * job.dim as usize);
        let st = vk::BufferUsageFlags::STORAGE_BUFFER;
        let (tb, tm) = self.host_buffer((3 * n * 4) as u64, st)?;
        let (eb, em) = self.host_buffer((dimn * 4) as u64, st)?;
        let wts = ternary_weights(job.weight_seed, job.dim as usize, job.k());
        let wbytes: Vec<u8> = wts.iter().flat_map(|x| x.to_le_bytes()).collect();
        let (wb, wm) = self.host_buffer(wbytes.len() as u64, st)?;
        self.write(wm, &wbytes)?;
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
        let s = 2f32.powi(job.scale_log2).to_bits();
        params[8..12].copy_from_slice(&[s, s, s, 2f32.powi(job.embed_log2).to_bits()]);
        let pbytes: Vec<u8> = params.iter().flat_map(|x| x.to_le_bytes()).collect();
        let (ub, um) = self.host_buffer(48, vk::BufferUsageFlags::UNIFORM_BUFFER)?;
        self.write(um, &pbytes)?;
        let sizes = [
            vk::DescriptorPoolSize {
                ty: vk::DescriptorType::STORAGE_BUFFER,
                descriptor_count: 4,
            },
            vk::DescriptorPoolSize {
                ty: vk::DescriptorType::UNIFORM_BUFFER,
                descriptor_count: 1,
            },
        ];
        self.pool = unsafe {
            d.create_descriptor_pool(
                &vk::DescriptorPoolCreateInfo::default()
                    .max_sets(1)
                    .pool_sizes(&sizes),
                None,
            )
        }
        .map_err(vkerr("create_descriptor_pool"))?;
        let set = unsafe {
            d.allocate_descriptor_sets(
                &vk::DescriptorSetAllocateInfo::default()
                    .descriptor_pool(self.pool)
                    .set_layouts(&sl),
            )
        }
        .map_err(vkerr("allocate_descriptor_sets"))?[0];
        let infos: Vec<[vk::DescriptorBufferInfo; 1]> = [src, tb, wb, ub, eb]
            .iter()
            .map(|b| {
                [vk::DescriptorBufferInfo::default()
                    .buffer(*b)
                    .offset(0)
                    .range(vk::WHOLE_SIZE)]
            })
            .collect();
        let writes: Vec<vk::WriteDescriptorSet> = infos
            .iter()
            .enumerate()
            .map(|(i, info)| {
                vk::WriteDescriptorSet::default()
                    .dst_set(set)
                    .dst_binding(i as u32)
                    .descriptor_type(if i == 3 {
                        vk::DescriptorType::UNIFORM_BUFFER
                    } else {
                        vk::DescriptorType::STORAGE_BUFFER
                    })
                    .buffer_info(info)
            })
            .collect();
        unsafe { d.update_descriptor_sets(&writes, &[]) };
        self.cmd_pool = unsafe {
            d.create_command_pool(
                &vk::CommandPoolCreateInfo::default().queue_family_index(self.queue_family),
                None,
            )
        }
        .map_err(vkerr("create_command_pool"))?;
        let cb = unsafe {
            d.allocate_command_buffers(
                &vk::CommandBufferAllocateInfo::default()
                    .command_pool(self.cmd_pool)
                    .level(vk::CommandBufferLevel::PRIMARY)
                    .command_buffer_count(1),
            )
        }
        .map_err(vkerr("allocate_command_buffers"))?[0];
        // SAFETY: standard one-shot recording of two dispatches on handles created above.
        unsafe {
            d.begin_command_buffer(
                cb,
                &vk::CommandBufferBeginInfo::default()
                    .flags(vk::CommandBufferUsageFlags::ONE_TIME_SUBMIT),
            )
            .map_err(vkerr("begin_command_buffer"))?;
            d.cmd_bind_descriptor_sets(
                cb,
                vk::PipelineBindPoint::COMPUTE,
                self.layout,
                0,
                &[set],
                &[],
            );
            d.cmd_bind_pipeline(cb, vk::PipelineBindPoint::COMPUTE, p_tensor);
            d.cmd_dispatch(cb, job.w.div_ceil(8), job.h.div_ceil(8), 1);
            d.cmd_bind_pipeline(cb, vk::PipelineBindPoint::COMPUTE, p_embed);
            d.cmd_dispatch(cb, (dimn as u32).div_ceil(64), 1, 1);
            let mb = [vk::MemoryBarrier::default()
                .src_access_mask(vk::AccessFlags::SHADER_WRITE)
                .dst_access_mask(vk::AccessFlags::HOST_READ)];
            d.cmd_pipeline_barrier(
                cb,
                vk::PipelineStageFlags::COMPUTE_SHADER,
                vk::PipelineStageFlags::HOST,
                vk::DependencyFlags::empty(),
                &mb,
                &[],
                &[],
            );
            d.end_command_buffer(cb)
                .map_err(vkerr("end_command_buffer"))?;
        }
        self.fence = unsafe { d.create_fence(&vk::FenceCreateInfo::default(), None) }
            .map_err(vkerr("create_fence"))?;
        let queue = unsafe { d.get_device_queue(self.queue_family, 0) };
        let cbs = [cb];
        unsafe {
            d.queue_submit(
                queue,
                &[vk::SubmitInfo::default().command_buffers(&cbs)],
                self.fence,
            )
        }
        .map_err(vkerr("queue_submit"))?;
        // SECURITY (GS-4): bounded wait, below the Windows/Linux GPU watchdogs; never an unbounded wait.
        let ns = gpu_safety::SUBMISSION_TIMEOUT.as_nanos() as u64;
        match unsafe { d.wait_for_fences(&[self.fence], true, ns) } {
            Ok(()) => {}
            Err(e) => {
                self.leak = true;
                return Err(bad(format!(
                    "dmabuf: the GPU did not finish within {} ms ({e}); NEXUS stopped waiting",
                    gpu_safety::SUBMISSION_TIMEOUT.as_millis()
                )));
            }
        }
        Ok(TextureTensor {
            tensor: self.read_f32(tm, 3 * n)?,
            embed: self.read_f32(em, dimn)?,
        })
    }
}

/// Checks the job against the GPU caps before any Vulkan call.
fn check_job(job: &TextureJob) -> Result<u64> {
    job.validate()?;
    gpu_safety::check_submission(job.patches() * job.dim as usize, job.k()).map_err(bad)?;
    let bytes = (job.pixels() as u64)
        .checked_mul(4)
        .ok_or_else(|| bad("dmabuf: size overflow"))?;
    if bytes > MAX_FRAME_BYTES {
        return Err(bad("dmabuf: frame over the 64 MiB cap"));
    }
    Ok(bytes)
}

/// Production entry point: imports a DMA-BUF fd that holds a packed RGBA8 frame (`w * h * 4` bytes, row-major,
/// no padding) and returns the tensor and SEG 6 embeddings computed on the GPU straight from the imported memory.
///
/// # Errors
/// Not opted in, no hardware Vulkan device with the DMA-BUF extensions, an fd smaller than the frame, a job over
/// the caps, or a submission that does not finish in time.
pub fn import_and_project(job: &TextureJob, fd: OwnedFd) -> Result<(TextureTensor, DmabufInfo)> {
    let bytes = check_job(job)?;
    let _gpu = gpu_safety::lock();
    let t0 = std::time::Instant::now();
    let mut v = Vk::open()?;
    let (src, fd_bytes) = v.import(fd, bytes)?;
    let out = v.project(job, src)?;
    Ok((
        out,
        DmabufInfo {
            device: v.name.clone(),
            hardware: v.hardware,
            fd_bytes,
            millis: t0.elapsed().as_secs_f64() * 1e3,
        },
    ))
}

/// Test / self-check path: the frame is put into a DMA-BUF made by exporting Vulkan memory, the fd is imported
/// into a second allocation and projected. Exporter and importer run on the same device (one lock, one job).
pub fn export_frame_dmabuf(job: &TextureJob, rgba: &[u8]) -> Result<(TextureTensor, DmabufInfo)> {
    let bytes = check_job(job)?;
    if rgba.len() as u64 != bytes {
        return Err(bad("dmabuf: frame length is not w * h * 4"));
    }
    let _gpu = gpu_safety::lock();
    let t0 = std::time::Instant::now();
    let mut v = Vk::open()?;
    let fd = match v.export(rgba) {
        Ok(fd) => fd,
        // SECURITY-WARNING: developer self-check only (software Vulkan such as llvmpipe can import but not export
        // DMA-BUF). The frame goes into a sealed memfd instead; hardware drivers refuse such an fd, and the CAP
        // tests refuse to run with the software switch, so this path can never produce evidence.
        Err(e) if software_allowed() && !v.hardware => {
            let _ = e;
            memfd_frame(rgba)?
        }
        Err(e) => return Err(e),
    };
    let (src, fd_bytes) = v.import(fd, bytes)?;
    let out = v.project(job, src)?;
    Ok((
        out,
        DmabufInfo {
            device: v.name.clone(),
            hardware: v.hardware,
            fd_bytes,
            millis: t0.elapsed().as_secs_f64() * 1e3,
        },
    ))
}

/// Dev-only frame source for software Vulkan: an anonymous, size-sealed memfd holding the frame.
fn memfd_frame(rgba: &[u8]) -> Result<OwnedFd> {
    use std::io::Write;
    // SAFETY: memfd_create with a static C name; the returned fd is owned by us.
    let raw = unsafe {
        libc::memfd_create(
            c"nexus-xii-frame".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if raw < 0 {
        return Err(bad("dmabuf self-check: memfd_create failed"));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut f = std::fs::File::from(fd);
    f.write_all(rgba)
        .map_err(|e| bad(format!("dmabuf self-check: memfd write: {e}")))?;
    // SECURITY: seal the size so the importer's length check cannot be raced (CWE-367).
    unsafe {
        libc::fcntl(
            f.as_raw_fd(),
            libc::F_ADD_SEALS,
            libc::F_SEAL_SHRINK | libc::F_SEAL_GROW,
        )
    };
    Ok(OwnedFd::from(f))
}

/// The DMA-BUF topic primitive: export + import + project, then a bit-exact CPU proof; returns the deterministic
/// summary (same fields as the WebGPU path, `path` names the DMA-BUF import).
pub fn ingest(input: &Value) -> Result<Value> {
    let job = TextureJob::from_json(input)?;
    let seed: u64 = input
        .get("seed")
        .and_then(Value::as_u64)
        .ok_or_else(|| bad("dmabuf: `seed` missing"))?;
    let rgba = seeded_rgba(job.w, job.h, seed);
    let (gpu, _info) = export_frame_dmabuf(&job, &rgba)?;
    let cpu = texture_to_tensor_cpu(&job, &rgba)?;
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
        return Err(sec("dmabuf: GPU result differs from the CPU reference"));
    }
    Ok(summary_with_path(&job, &cpu, PATH))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shader_compiles_to_spirv_with_bounds_checks() {
        for e in ["to_tensor", "embed_patches"] {
            let w = spirv(e).unwrap();
            assert_eq!(w[0], 0x0723_0203, "SPIR-V magic");
        }
        assert!(spirv("nope").is_err());
    }

    #[test]
    fn refuses_without_opt_in_and_over_caps() {
        if !gpu_cells_enabled() {
            let r = ingest(&crate::fourth_mode_gpu_texture::fixture_job(0));
            assert!(r.unwrap_err().to_string().contains("opt-in"));
        }
        let mut j = TextureJob::from_json(&crate::fourth_mode_gpu_texture::fixture_job(0)).unwrap();
        j.w = 4096;
        assert!(check_job(&j).is_err());
    }

    /// Developer self-check on ANY Vulkan device (also llvmpipe). Not evidence: lib unit tests are not in the FM-V
    /// TEST_FILES, and the CAP tests refuse to run with the software switch.
    #[test]
    #[ignore = "dev self-check: NEXUS_GPU_CELLS=1 NEXUS_DMABUF_ALLOW_SOFTWARE=1 cargo test -p nexus-runtime --lib dmabuf -- --ignored"]
    fn selfcheck_export_import_project_bit_exact() {
        use std::io::Write;
        for seed in 0..3u64 {
            let job =
                TextureJob::from_json(&crate::fourth_mode_gpu_texture::fixture_job(seed)).unwrap();
            let rgba = seeded_rgba(job.w, job.h, seed);
            let (gpu, info) = export_frame_dmabuf(&job, &rgba).unwrap();
            let cpu = texture_to_tensor_cpu(&job, &rgba).unwrap();
            assert!(info.fd_bytes >= rgba.len() as u64);
            assert!(
                gpu.tensor
                    .iter()
                    .zip(&cpu.tensor)
                    .all(|(a, b)| a.to_bits() == b.to_bits()),
                "tensor"
            );
            assert!(
                gpu.embed
                    .iter()
                    .zip(&cpu.embed)
                    .all(|(a, b)| a.to_bits() == b.to_bits()),
                "embed"
            );
            eprintln!(
                "dmabuf self-check seed {seed}: {:.1} ms on {} (hardware {})",
                info.millis, info.device, info.hardware
            );
        }
        // A plain 16-byte file is refused before import: too small for the frame (and not a DMA-BUF).
        let path = std::env::temp_dir().join(format!("nexus_dmabuf_small_{}", std::process::id()));
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&[0u8; 16])
            .unwrap();
        let f = std::fs::File::open(&path).unwrap();
        let job = TextureJob::from_json(&crate::fourth_mode_gpu_texture::fixture_job(0)).unwrap();
        let e = import_and_project(&job, OwnedFd::from(f))
            .unwrap_err()
            .to_string();
        let _ = std::fs::remove_file(&path);
        assert!(e.contains("fd has 16 bytes"), "{e}");
    }
}
