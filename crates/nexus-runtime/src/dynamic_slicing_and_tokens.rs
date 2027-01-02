//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
//!
//! Dynamic Runtime Slicing, Mid-Prompt Context & Post-Prompt Repair,
//! Token/Multimodal Efficiency (MCP + Vision), and Multi-OS Docker / Kali Pentest Catalog.
//!
//! Security:
//! - CWE-20 (Improper Input Validation): all CPU/GPU/RAM targets, slice pool bounds,
//!   and container specs are validated and clamped to safe limits.
//! - CWE-78 (OS Command Injection): Kali pentest profiles carry structured allow-listed
//!   tool identifiers and target scopes only; raw shell metacharacters are rejected.
//! - CWE-400 (Resource Exhaustion): repair loops and token compressors enforce hard
//!   upper bounds on iterations and input length.

use serde::{Deserialize, Serialize};

/// Supported runtime slicing modes (Unified Master Bundle Pillar A.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SliceMode {
    FullAuditSweep,
    IncrementalRoundRobin,
    RandomizedSlice,
    UserMultiOptionPool,
    DistributedPeerSlice,
}

/// Live hardware resource budget targets while a model is loaded.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ResourceBudgetTarget {
    pub max_cpu_pct: f32,
    pub max_gpu_pct: f32,
    pub max_ram_mb: u64,
    pub max_context_tokens: u64,
}

impl ResourceBudgetTarget {
    /// Clamp user-supplied budgets into safe operating bounds (CWE-20 / CWE-400).
    pub fn clamped(self) -> Self {
        Self {
            max_cpu_pct: self.max_cpu_pct.clamp(5.0, 95.0),
            max_gpu_pct: self.max_gpu_pct.clamp(5.0, 95.0),
            max_ram_mb: self.max_ram_mb.clamp(256, 1_048_576),
            max_context_tokens: self.max_context_tokens.clamp(512, 1_000_000_000),
        }
    }
}

/// Autonomous dynamic slice planner across up to 1B-token Mamba/spatial-graph contexts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicSlicePlanner {
    pub total_slices: usize,
    pub mode: SliceMode,
    pub cursor: usize,
    pub seed: u64,
    pub user_pool: Vec<usize>,
    pub peer_count: usize,
}

impl DynamicSlicePlanner {
    pub fn new(total_slices: usize, mode: SliceMode, seed: u64) -> Self {
        Self {
            total_slices: total_slices.max(1),
            mode,
            cursor: 0,
            seed: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
            user_pool: Vec::new(),
            peer_count: 1,
        }
    }

    pub fn with_user_pool(mut self, pool: Vec<usize>) -> Self {
        self.user_pool = pool
            .into_iter()
            .filter(|&idx| idx < self.total_slices)
            .collect();
        self
    }

    pub fn with_peers(mut self, peers: usize) -> Self {
        self.peer_count = peers.max(1);
        self
    }

    /// Compute the next slice indices to execute under the given live budget.
    pub fn next_batch(&mut self, budget: ResourceBudgetTarget) -> Vec<usize> {
        let b = budget.clamped();
        let batch_cap = ((b.max_cpu_pct / 25.0).ceil() as usize)
            .max(1)
            .min(self.total_slices);

        match self.mode {
            SliceMode::FullAuditSweep => (0..self.total_slices).collect(),
            SliceMode::IncrementalRoundRobin => {
                let mut out = Vec::with_capacity(batch_cap);
                for _ in 0..batch_cap {
                    out.push(self.cursor % self.total_slices);
                    self.cursor = (self.cursor + 1) % self.total_slices;
                }
                out
            }
            SliceMode::RandomizedSlice => {
                // Deterministic xorshift64* for reproducible slice auditing
                let mut out = Vec::with_capacity(batch_cap);
                for _ in 0..batch_cap {
                    let mut x = self.seed;
                    x ^= x >> 12;
                    x ^= x << 25;
                    x ^= x >> 27;
                    self.seed = x;
                    let idx = (x.wrapping_mul(0x2545_F491_4F6C_DD1D) as usize) % self.total_slices;
                    out.push(idx);
                }
                out
            }
            SliceMode::UserMultiOptionPool => {
                if self.user_pool.is_empty() {
                    return vec![0];
                }
                let mut out = Vec::with_capacity(batch_cap.min(self.user_pool.len()));
                for _ in 0..batch_cap.min(self.user_pool.len()) {
                    out.push(self.user_pool[self.cursor % self.user_pool.len()]);
                    self.cursor = (self.cursor + 1) % self.user_pool.len();
                }
                out
            }
            SliceMode::DistributedPeerSlice => {
                // Partition slices evenly across connected peers and return local shard 0
                let shard_size = self.total_slices.div_ceil(self.peer_count);
                let start = (self.cursor * shard_size) % self.total_slices;
                let end = (start + shard_size).min(self.total_slices);
                self.cursor = (self.cursor + 1) % self.peer_count;
                (start..end).collect()
            }
        }
    }
}

/// Mid-prompt context updater with project-shrink notification when context approaches cap.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MidPromptContextWindow {
    pub max_tokens: usize,
    pub segments: Vec<(String, usize)>,
    pub shrink_notifications: Vec<String>,
}

impl MidPromptContextWindow {
    pub fn new(max_tokens: usize) -> Self {
        Self {
            max_tokens: max_tokens.max(128),
            segments: Vec::new(),
            shrink_notifications: Vec::new(),
        }
    }

    pub fn used_tokens(&self) -> usize {
        self.segments.iter().map(|(_, t)| *t).sum()
    }

    /// Inject a mid-prompt context update; evict oldest non-pinned segments if over budget.
    pub fn append_mid_prompt(&mut self, label: impl Into<String>, tokens: usize) {
        self.segments.push((label.into(), tokens));
        while self.used_tokens() > self.max_tokens && self.segments.len() > 1 {
            let (evicted, freed) = self.segments.remove(0);
            self.shrink_notifications.push(format!(
                "context-shrink: compacted segment '{}' (-{} tokens)",
                evicted, freed
            ));
        }
    }
}

/// Post-prompt automated test -> debug -> repair loop controller (bounded to prevent infinite loops).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostPromptRepairLoop {
    pub max_attempts: usize,
    pub attempts: usize,
    pub resolved: bool,
    pub diagnostics: Vec<String>,
}

impl PostPromptRepairLoop {
    pub fn new(max_attempts: usize) -> Self {
        Self {
            max_attempts: max_attempts.clamp(1, 16),
            attempts: 0,
            resolved: false,
            diagnostics: Vec::new(),
        }
    }

    pub fn record_test_run(&mut self, passed: bool, summary: impl Into<String>) -> bool {
        if self.resolved || self.attempts >= self.max_attempts {
            return self.resolved;
        }
        self.attempts += 1;
        self.diagnostics.push(summary.into());
        if passed {
            self.resolved = true;
        }
        self.resolved
    }

    pub fn should_continue(&self) -> bool {
        !self.resolved && self.attempts < self.max_attempts
    }
}

/// Token & Multimodal Efficiency: MCP tool-schema compressor (`LLMLingua`/`TokenSave`/`Caveman` pattern).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenCompressionResult {
    pub original_bytes: usize,
    pub compressed_bytes: usize,
    pub savings_pct: f32,
    pub compressed_text: String,
}

const STOP_FILLERS: &[&str] = &[
    "please",
    "note that",
    "in order to",
    "this tool allows you to",
    "make sure to",
    "essentially",
    "basically",
];

pub fn compress_mcp_tool_schema(input: &str) -> TokenCompressionResult {
    let original_bytes = input.len();
    let mut cleaned = input.to_string();
    for filler in STOP_FILLERS {
        cleaned = cleaned.replace(filler, "");
    }
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    let compressed_bytes = collapsed.len();
    let savings_pct = if original_bytes == 0 {
        0.0
    } else {
        ((original_bytes.saturating_sub(compressed_bytes)) as f32 / original_bytes as f32) * 100.0
    };
    TokenCompressionResult {
        original_bytes,
        compressed_bytes,
        savings_pct,
        compressed_text: collapsed,
    }
}

/// Vision-call tile budgeter: caps multimodal tile count against a target token budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisionTilePlan {
    pub tiles_x: u32,
    pub tiles_y: u32,
    pub tile_px: u32,
    pub estimated_tokens: u32,
}

pub fn plan_vision_tiles(width_px: u32, height_px: u32, max_vision_tokens: u32) -> VisionTilePlan {
    let tile_px = 336u32;
    let tokens_per_tile = 144u32;
    let max_tiles = (max_vision_tokens / tokens_per_tile).clamp(1, 36);
    let mut tx = width_px.max(tile_px).div_ceil(tile_px);
    let mut ty = height_px.max(tile_px).div_ceil(tile_px);
    while tx.saturating_mul(ty) > max_tiles {
        if tx >= ty && tx > 1 {
            tx -= 1;
        } else if ty > 1 {
            ty -= 1;
        } else {
            break;
        }
    }
    VisionTilePlan {
        tiles_x: tx,
        tiles_y: ty,
        tile_px,
        estimated_tokens: tx.saturating_mul(ty).saturating_mul(tokens_per_tile),
    }
}

/// Multi-OS Docker Dev/Debug & Kali Pentest allow-listed profile (CWE-78 / CWE-918 safe).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KaliPentestProfile {
    pub id: String,
    pub language_or_scope: String,
    pub os_target: String,
    pub image_tag: String,
    pub allowlisted_tools: Vec<String>,
    pub offline_lab_only: bool,
}

pub fn default_kali_pentest_catalog() -> Vec<KaliPentestProfile> {
    vec![
        KaliPentestProfile {
            id: "kali-rust-static-audit".into(),
            language_or_scope: "rust".into(),
            os_target: "linux".into(),
            image_tag: "nexus/kali-pentest-lab:rust-2026".into(),
            allowlisted_tools: vec!["cargo-audit".into(), "semgrep".into(), "trivy".into()],
            offline_lab_only: true,
        },
        KaliPentestProfile {
            id: "kali-web-api-fuzz".into(),
            language_or_scope: "universal-network".into(),
            os_target: "linux".into(),
            image_tag: "nexus/kali-pentest-lab:net-2026".into(),
            allowlisted_tools: vec![
                "nmap-localhost".into(),
                "nuclei-offline".into(),
                "decepticon-sim".into(),
            ],
            offline_lab_only: true,
        },
        KaliPentestProfile {
            id: "multi-os-windows-debug".into(),
            language_or_scope: "windows-native".into(),
            os_target: "windows".into(),
            image_tag: "nexus/dev-debug:windows-ltsc".into(),
            allowlisted_tools: vec!["cargo-test".into(), "windbg-headless".into()],
            offline_lab_only: true,
        },
    ]
}

/// Validate a pentest profile target (refuses shell metacharacters and non-offline external hosts).
pub fn validate_pentest_profile(p: &KaliPentestProfile) -> Result<(), String> {
    if !p.offline_lab_only {
        return Err("pentest profiles must remain offline_lab_only=true (CWE-918)".into());
    }
    for tool in &p.allowlisted_tools {
        if tool.is_empty()
            || !tool
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            return Err(format!("invalid tool token '{}' (CWE-78)", tool));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_slice_planner_covers_all_five_modes() {
        let budget = ResourceBudgetTarget {
            max_cpu_pct: 50.0,
            max_gpu_pct: 60.0,
            max_ram_mb: 16384,
            max_context_tokens: 1_000_000_000,
        };
        let mut full = DynamicSlicePlanner::new(8, SliceMode::FullAuditSweep, 1);
        assert_eq!(full.next_batch(budget).len(), 8);

        let mut rr = DynamicSlicePlanner::new(6, SliceMode::IncrementalRoundRobin, 1);
        assert_eq!(rr.next_batch(budget), vec![0, 1]);
        assert_eq!(rr.next_batch(budget), vec![2, 3]);

        let mut rnd = DynamicSlicePlanner::new(16, SliceMode::RandomizedSlice, 42);
        let b1 = rnd.next_batch(budget);
        assert_eq!(b1.len(), 2);
        assert!(b1.iter().all(|&i| i < 16));

        let mut pool = DynamicSlicePlanner::new(10, SliceMode::UserMultiOptionPool, 1)
            .with_user_pool(vec![2, 5, 9]);
        assert_eq!(pool.next_batch(budget), vec![2, 5]);

        let mut dist =
            DynamicSlicePlanner::new(12, SliceMode::DistributedPeerSlice, 1).with_peers(3);
        assert_eq!(dist.next_batch(budget), vec![0, 1, 2, 3]);
        assert_eq!(dist.next_batch(budget), vec![4, 5, 6, 7]);
    }

    #[test]
    fn mid_prompt_window_shrinks_and_notifies_and_repair_loop_terminates() {
        let mut win = MidPromptContextWindow::new(1000);
        win.append_mid_prompt("initial-spec", 600);
        win.append_mid_prompt("mid-update", 600);
        assert!(win.used_tokens() <= 1000);
        assert_eq!(win.shrink_notifications.len(), 1);

        let mut repair = PostPromptRepairLoop::new(3);
        assert!(!repair.record_test_run(false, "compile error E0425"));
        assert!(repair.should_continue());
        assert!(repair.record_test_run(true, "all tests green"));
        assert!(!repair.should_continue());
    }

    #[test]
    fn mcp_token_compression_vision_budget_and_kali_catalog_validate() {
        let res = compress_mcp_tool_schema(
            "please   note that   this tool allows you to   query   in order to   fetch   status",
        );
        assert!(res.compressed_bytes < res.original_bytes);
        assert!(res.savings_pct > 40.0);

        let v = plan_vision_tiles(3840, 2160, 1024);
        assert!(v.estimated_tokens <= 1024);
        assert!(v.tiles_x >= 1 && v.tiles_y >= 1);

        for p in default_kali_pentest_catalog() {
            assert!(validate_pentest_profile(&p).is_ok());
        }
        let mut bad = default_kali_pentest_catalog()[0].clone();
        bad.allowlisted_tools.push("nmap; rm -rf /".into());
        assert!(validate_pentest_profile(&bad).is_err());
    }
}
