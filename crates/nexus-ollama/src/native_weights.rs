// =============================================================================
// File: crates/nexus-ollama/src/native_weights.rs
// Security: the decision only picks between two load paths that check every size again (CWE-125); switch values are
//          matched against a fixed list (CWE-20) and counts saturate (CWE-190); see "Security controls" below.
// Purpose: says which GGUF tensors a direct load keeps in place, exactly as they are stored. F32, F16, Q8_0 and Q4_0
//          always stay in place; the K-quants, BF16 and the low-bit types either run on their own kernels or are
//          copied to Q8_0 in RAM. This file is the only place for that decision: the loader (`compiler::emit_gguf`)
//          and the memory prediction (`nexus-runtime` `fit_facts.rs`) both ask it, so they always agree.
// The rule (BML-1, default since 2026-12-22): a file whose main type is `Q2_K` keeps all its low-bit, K-quant and BF16
//          tensors in place when the CPU has AVX2. That is exactly the setting measured on the owner's PC (BML-PC-1):
//          decode 2.1x as fast as from the Q8_0 copy, a third of the memory, first token somewhat later. Files of
//          every other main type are copied to Q8_0 as before, until they have a PC measurement of their own.
//          `NEXUS_LOWBIT_NATIVE=0` goes back to the copy for every file.
// The memory rule (BML-12, 2026-12-22): a file whose copy this computer cannot hold keeps the same tensors in place,
//          whatever its main type and CPU. Slower kernels are better than a load that fails or pages all the time. The
//          limit comes from the installed memory, so a file gets the same answer at every start on a computer.
// Inputs: tensor types and weight counts from an untrusted GGUF header; the environment variables
//          `NEXUS_LOWBIT_NATIVE` and `NEXUS_KQUANT_NATIVE`; the size of the installed memory; the user's own cap.
// Outputs: a `NativeWeights` value. It changes speed, memory and rounding, never which tensors are loaded.
// Trust boundaries: a hostile header can only choose between the two paths; it cannot skip a check.
// Security controls:
//   - CWE-20: a switch is on, off or automatic by exact comparison; any unknown value means off (the older path).
//   - CWE-190: weight counts are summed with saturating arithmetic, so absurd sizes cannot wrap.
//   - CWE-400 / NIST SC-5: a copy that would push the computer into paging is not made when the kernels can do without.
//   - CWE-704: conversions ask for the switches only, so files they write keep the types older readers know.
//   - CWE-1105: the default asks for the CPU feature its fast kernels need, checked at run time.
// Dependencies: `nexus-ternary-kernels` for the CPU check every other AVX2 kernel uses; `paging_guard` and
//          `big_model::mem_sample` (this crate) for the memory limit; no new crate.
// =============================================================================

use crate::compiler::QuantPolicy;
use crate::nexus_format::{LowBitKind, NexusTensorDtype};
use crate::quant::GgmlType;
use std::collections::BTreeMap;

/// Switch for the low-bit block types (Q2_K, Q3_K, IQ1_S .. IQ4_XS).
pub const LOWBIT_SWITCH: &str = "NEXUS_LOWBIT_NATIVE";
/// Switch for Q4_K, Q5_K, Q6_K and BF16.
pub const KQUANT_SWITCH: &str = "NEXUS_KQUANT_NATIVE";

/// Main types whose files run in place by default. Add a type only with a PC measurement of a file of that type
/// (speed, memory, answers) that beats the Q8_0 copy; the open checks are listed in
/// `docs/research/tpu-big-model-lessons.md`.
const MEASURED_IN_PLACE: [GgmlType; 1] = [GgmlType::Q2_K];

/// State of one environment switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Switch {
    /// Not set, empty or `auto`: the rule for the file decides.
    Auto,
    /// Exactly `1`: these types stay in place in every file, on every CPU.
    On,
    /// Any other value, for example `0`: these types are copied in every file.
    Off,
}

impl Switch {
    /// Reads a switch value. Spaces around it are ignored (`set NAME=1 && program` in cmd.exe leaves one behind).
    ///
    /// # Security
    /// Allow-list (CWE-20): a value nobody defined never turns a load path on.
    fn parse(value: Option<&str>) -> Self {
        match value.map(str::trim) {
            None | Some("" | "auto") => Self::Auto,
            Some("1") => Self::On,
            Some(_) => Self::Off,
        }
    }

    /// The switch as it is set in this process. A value that is not Unicode counts as unknown, so it means off.
    fn read(name: &str) -> Self {
        match std::env::var(name) {
            Ok(v) => Self::parse(Some(&v)),
            Err(std::env::VarError::NotPresent) => Self::Auto,
            Err(std::env::VarError::NotUnicode(_)) => Self::Off,
        }
    }

    /// The answer when the rule for the file says `default`.
    fn or(self, default: bool) -> bool {
        match self {
            Self::Auto => default,
            Self::On => true,
            Self::Off => false,
        }
    }
}

/// What a load that runs the model does with the tensors it copies. Conversions have no plan (CWE-704).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopyPlan {
    /// Storage type of the copies.
    pub policy: QuantPolicy,
    /// Most bytes all copies of one file may take together; `None` when nobody knows.
    pub limit: Option<u64>,
}

/// Pure decision helper for `NXDB-80`: repacking an NXDB model folder follows the runtime's
/// native low-bit switch so K-quant tensors (`Q4_K`/`Q5_K`/`Q6_K`/`BF16`) stay in place when
/// `NEXUS_LOWBIT_NATIVE=1` is active (unless `NEXUS_KQUANT_NATIVE=0` explicitly turns K-quants
/// off), while preserving the default (`Switch::Auto` -> transcode to the chosen policy) unchanged.
fn decide_nxdb_repack(lowbit: Switch, kquant: Switch) -> NativeWeights {
    let lowbit_on = lowbit == Switch::On;
    let kquant_on = if lowbit_on {
        kquant != Switch::Off
    } else {
        kquant == Switch::On
    };
    NativeWeights {
        lowbit: lowbit_on,
        kquant: kquant_on,
        oversized_copy: None,
    }
}

/// `NXDB-80`: Native weight policy used when repacking an NXDB model folder to `.nexus`/`.nxm`/`.dbrt`.
/// Follows `NEXUS_LOWBIT_NATIVE=1` (keeping K-quant tensors without Q8_0 transcoding) and
/// `NEXUS_KQUANT_NATIVE`, leaving default behavior unchanged when unset.
pub fn for_nxdb_repack() -> NativeWeights {
    decide_nxdb_repack(Switch::read(LOWBIT_SWITCH), Switch::read(KQUANT_SWITCH))
}

impl CopyPlan {
    /// The plan for this computer: what its installed memory can hold ([`crate::paging_guard::idle_room`]).
    /// `cap` is the user's own limit (`max_transcoded_mb`); it can lower the limit, never raise it.
    pub fn here(policy: QuantPolicy, cap: Option<u64>) -> Self {
        let room = crate::paging_guard::idle_room(crate::big_model::mem_sample().total_phys);
        Self {
            policy,
            limit: [cap, room].into_iter().flatten().min(),
        }
    }
}

/// Which types a direct GGUF load keeps in place beyond F32, F16, Q8_0 and Q4_0. The default value keeps none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NativeWeights {
    /// Q2_K, Q3_K, IQ1_S, IQ1_M, IQ2_XXS, IQ2_XS, IQ2_S, IQ3_XXS, IQ3_S and IQ4_XS, on the kernels in
    /// `nexus-runtime` `lowbit.rs` (BML-1).
    pub lowbit: bool,
    /// Q4_K, Q5_K, Q6_K and BF16, on the kernels in `nexus-ternary-kernels` `kquant.rs` (NFL-2).
    pub kquant: bool,
    /// Bytes of the copy that was over the plan's limit, when the types above stay in place because of it (BML-12).
    pub oversized_copy: Option<u64>,
}

impl NativeWeights {
    /// The decision for one GGUF file.
    ///
    /// # Parameters
    /// - `tensors`: `(GGML type id, number of weights)` of every tensor of the file, all shards included.
    /// - `run`: the copy plan of a load that runs the model; `None` for one that writes a new file.
    ///
    /// # Security
    /// The header only picks a path (CWE-20); sizes are checked by the loader and the kernels (CWE-125).
    pub fn for_file(tensors: impl IntoIterator<Item = (u32, u64)>, run: Option<CopyPlan>) -> Self {
        Self::rule(
            &weights_by_type(tensors),
            run,
            nexus_ternary_kernels::mount_probe::avx2_trusted(),
            Switch::read(LOWBIT_SWITCH),
            Switch::read(KQUANT_SWITCH),
        )
    }

    /// The decision for a safetensors checkpoint (NFL-3): `(dtype, canonical name, shape)` of every tensor. BF16
    /// matrices, the usual type of published checkpoints, run as stored when their copy would not fit in memory, so a
    /// model larger than RAM loads at once and only the layers being swept are paged in. Every other rule and both
    /// switches are those of [`NativeWeights::for_file`].
    pub fn for_safetensors<'a>(
        tensors: impl IntoIterator<Item = (&'a str, &'a str, &'a [usize])>,
        run: Option<CopyPlan>,
    ) -> Self {
        let typed = tensors.into_iter().map(|(dtype, name, shape)| {
            // SECURITY: saturating product; an absurd shape cannot wrap to a small copy (CWE-190).
            let n = shape.iter().fold(1u64, |a, &d| a.saturating_mul(d as u64));
            let ty = match dtype {
                "F32" => GgmlType::F32.id(),
                "F16" => GgmlType::F16.id(),
                "BF16" if bf16_matrix(name, shape) => GgmlType::BF16.id(),
                // No kernel takes it as stored, so it always counts as a copy.
                _ => u32::MAX,
            };
            (ty, n)
        });
        Self::for_file(typed, run)
    }

    /// [`NativeWeights::for_file`] with the CPU and the switches as inputs, so that tests can state every case.
    fn rule(
        weights: &BTreeMap<u32, u64>,
        run: Option<CopyPlan>,
        fast_cpu: bool,
        lowbit: Switch,
        kquant: Switch,
    ) -> Self {
        let Some(plan) = run else {
            return Self::decide(lowbit, kquant, false, false);
        };
        // The low-bit kernels are 5 to 8 times slower without AVX2, so other CPUs keep the Q8_0 copy.
        let measured = fast_cpu
            && main_type(weights).is_some_and(|t| MEASURED_IN_PLACE.iter().any(|m| m.id() == t));
        let chosen = Self::decide(lowbit, kquant, measured, false);
        let copy = chosen.copied_bytes(weights, plan.policy);
        if plan.limit.is_none_or(|limit| copy <= limit) {
            return chosen;
        }
        let in_place = Self::decide(lowbit, kquant, measured, true);
        // Nothing to win: a switch forbids it, or the file holds only types without a kernel. The loader then copies
        // what it must and applies the user's cap as before.
        if in_place.copied_bytes(weights, plan.policy) == copy {
            return chosen;
        }
        Self {
            oversized_copy: Some(copy),
            ..in_place
        }
    }

    /// Combines the switches with the rule's answers for the file: `measured` = its main type is faster in place,
    /// `too_big` = its copy is over the limit.
    fn decide(lowbit: Switch, kquant: Switch, measured: bool, too_big: bool) -> Self {
        // One switch goes back: with the low-bit types off, the K-quants of a measured file are copied again too.
        let measured = measured && lowbit != Switch::Off;
        Self {
            lowbit: lowbit.or(measured || too_big),
            kquant: kquant.or(measured || too_big),
            oversized_copy: None,
        }
    }

    /// Bytes of private memory the tensors of one file take as copies under this decision.
    pub fn planned_copy(
        self,
        tensors: impl IntoIterator<Item = (u32, u64)>,
        policy: QuantPolicy,
    ) -> u64 {
        self.copied_bytes(&weights_by_type(tensors), policy)
    }

    /// Bytes that the tensors which do not stay in place take as copies. An estimate for the memory rule: the few
    /// tensors a policy stores wider than the rest (norm vectors, the embedding under Q4_0) count at the common rate.
    fn copied_bytes(self, weights: &BTreeMap<u32, u64>, policy: QuantPolicy) -> u64 {
        let bytes_per_32_weights = match policy {
            QuantPolicy::Q8_0 => 34,
            QuantPolicy::Q4_0 => 18,
            QuantPolicy::F16 => 64,
            // Two bits per weight and one 4-byte scale for each group of 128.
            QuantPolicy::TernaryHybrid | QuantPolicy::TernaryAll => 9,
        };
        // SECURITY: saturating sum and product; an absurd header cannot wrap to a small copy (CWE-190).
        weights
            .iter()
            .filter(|(&ty, _)| !self.keeps_type_id(ty))
            .fold(0u64, |sum, (_, &n)| sum.saturating_add(n))
            .div_ceil(32)
            .saturating_mul(bytes_per_32_weights)
    }

    /// The engine's storage type for `ty` when the tensor stays in place; `None` means it is copied.
    pub fn dtype_for(self, ty: GgmlType) -> Option<NexusTensorDtype> {
        match ty {
            GgmlType::F32 => Some(NexusTensorDtype::F32),
            GgmlType::F16 => Some(NexusTensorDtype::F16),
            GgmlType::Q8_0 => Some(NexusTensorDtype::Q8_0),
            GgmlType::Q4_0 => Some(NexusTensorDtype::Q4_0),
            GgmlType::Q4_K if self.kquant => Some(NexusTensorDtype::Q4_K),
            GgmlType::Q5_K if self.kquant => Some(NexusTensorDtype::Q5_K),
            GgmlType::Q6_K if self.kquant => Some(NexusTensorDtype::Q6_K),
            GgmlType::BF16 if self.kquant => Some(NexusTensorDtype::BF16),
            other if self.lowbit => LowBitKind::from_ggml(other).map(NexusTensorDtype::LowBit),
            _ => None,
        }
    }

    /// [`NativeWeights::dtype_for`] by GGML type id, for header-only predictions. Unknown ids are never in place.
    pub fn keeps_type_id(self, ggml_type_id: u32) -> bool {
        GgmlType::from_id(ggml_type_id).is_ok_and(|t| self.dtype_for(t).is_some())
    }
}

/// True when the BF16 kernels can run this safetensors tensor as stored: a matrix with whole blocks of 8 columns that
/// the engine does not need as F32 (norms, biases and the recurrent layers' small tensors are always copied).
pub fn bf16_matrix(canonical_name: &str, shape: &[usize]) -> bool {
    matches!(shape, [rows, cols] if *rows > 0 && *cols > 0 && cols % 8 == 0)
        && !canonical_name.contains("_norm")
        && !canonical_name.contains("ssm")
        && !canonical_name.ends_with(".bias")
}

/// Number of weights per GGML type id.
///
/// # Security
/// Saturating sums (CWE-190). The map has at most one entry per tensor, which the header reader already limits.
fn weights_by_type(tensors: impl IntoIterator<Item = (u32, u64)>) -> BTreeMap<u32, u64> {
    let mut weights = BTreeMap::<u32, u64>::new();
    for (ty, n) in tensors {
        let sum = weights.entry(ty).or_default();
        *sum = sum.saturating_add(n);
    }
    weights
}

/// The GGML type that holds more weights than any other type of the file; `None` for no tensors or a tie.
///
/// Publishers name a file after this type, but every such file is a mixture: the measured `Q2_K` file holds 55 %
/// Q2_K, 29 % Q3_K and 16 % K-quant weights. Counting weights needs no trust in the file's name or metadata.
fn main_type(weights: &BTreeMap<u32, u64>) -> Option<u32> {
    let (&ty, &most) = weights.iter().max_by_key(|(_, &n)| n)?;
    let tied = weights.values().filter(|&&n| n == most).count() > 1;
    (!tied).then_some(ty)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NFL-3: BF16 matrices stay in the file only when the copy is over the limit; vectors never do.
    #[test]
    fn a_bf16_checkpoint_stays_in_place_only_when_its_copy_does_not_fit() {
        let (matrix, vector) = ([4096usize, 1024], [1024usize]);
        let tensors = || {
            [
                ("BF16", "blk.0.attn_q.weight", &matrix[..]),
                ("BF16", "blk.0.attn_norm.weight", &vector[..]),
            ]
        };
        let plan = |limit| {
            Some(CopyPlan {
                policy: QuantPolicy::Q8_0,
                limit: Some(limit),
            })
        };
        assert!(!NativeWeights::for_safetensors(tensors(), plan(1 << 30)).kquant);
        let tight = NativeWeights::for_safetensors(tensors(), plan(1 << 20));
        assert!(tight.kquant && tight.oversized_copy.is_some());
        // Conversions (no plan) never keep the type (CWE-704).
        assert!(!NativeWeights::for_safetensors(tensors(), None).kquant);
        assert!(bf16_matrix("token_embd.weight", &[10, 8]));
        for (name, shape) in [
            ("blk.0.attn_norm.weight", &[8usize, 8][..]),
            ("blk.0.ssm_conv1d.weight", &[8, 8]),
            ("x.weight", &[8, 12]),
            ("x.weight", &[0, 8]),
            ("x.weight", &[2, 8, 8]),
        ] {
            assert!(!bf16_matrix(name, shape), "{name} {shape:?}");
        }
    }

    /// Security: only the defined values turn a path on (CWE-20); a typo or an odd value is the older path.
    #[test]
    fn switch_values_are_an_allow_list() {
        for auto in [None, Some(""), Some("  "), Some("auto")] {
            assert_eq!(Switch::parse(auto), Switch::Auto, "{auto:?}");
        }
        for on in ["1", " 1", "1 "] {
            assert_eq!(Switch::parse(Some(on)), Switch::On, "{on:?}");
        }
        for off in [
            "0", "off", "false", "no", "on", "true", "2", "11", "-1", "1;", "AUTO", "\u{ff11}",
        ] {
            assert_eq!(Switch::parse(Some(off)), Switch::Off, "{off:?}");
        }
    }

    /// Every combination of both switches, for a file inside the rule and for one outside it.
    #[test]
    fn switches_win_over_the_rule_and_one_switch_goes_back() {
        use Switch::{Auto, Off, On};
        let d = |l, k, m| {
            let n = NativeWeights::decide(l, k, m, false);
            (n.lowbit, n.kquant)
        };
        // No switch: the rule decides for both groups together.
        assert_eq!(d(Auto, Auto, true), (true, true));
        assert_eq!(d(Auto, Auto, false), (false, false));
        // The low-bit switch off: the load is the old one, unless the K-quants are asked for by name.
        assert_eq!(d(Off, Auto, true), (false, false));
        assert_eq!(d(Off, On, true), (false, true));
        assert_eq!(d(Off, Off, true), (false, false));
        // The K-quant switch alone never touches the low-bit types.
        assert_eq!(d(Auto, Off, true), (true, false));
        assert_eq!(d(Auto, On, true), (true, true));
        // Outside the rule both switches mean what they meant before it existed.
        assert_eq!(d(On, Auto, false), (true, false));
        assert_eq!(d(On, On, false), (true, true));
        assert_eq!(d(Auto, On, false), (false, true));
        assert_eq!(d(Off, Auto, false), (false, false));
        assert_eq!(d(On, Auto, true), (true, true));
    }

    /// The mixture of the measured file (Qwen2.5-Coder-1.5B-Instruct Q2_K), smallest group first.
    fn measured_file() -> [(u32, u64); 5] {
        [
            (GgmlType::F32.id(), 144_896),
            (GgmlType::Q4_K.id(), 11_010_048),
            (GgmlType::Q6_K.id(), 233_373_696),
            (GgmlType::Q3_K.id(), 451_411_968),
            (GgmlType::Q2_K.id(), 847_773_696),
        ]
    }

    /// BML-12: a copy over the limit is not made. This holds for every main type and CPU; the switches still win.
    #[test]
    fn a_copy_over_the_limit_is_not_made() {
        use Switch::{Auto, Off, On};
        const GIB: u64 = 1 << 30;
        let rule = |tensors: &[(u32, u64)], limit, fast_cpu, lowbit, kquant| {
            let plan = CopyPlan {
                policy: QuantPolicy::Q8_0,
                limit,
            };
            let weights = weights_by_type(tensors.iter().copied());
            let n = NativeWeights::rule(&weights, Some(plan), fast_cpu, lowbit, kquant);
            (n.lowbit, n.kquant, n.oversized_copy)
        };
        // A 16 billion weight Q4_K_M file on a 16 GiB computer (limit 12 GiB): 17 billion bytes do not fit.
        let (q4, q6) = (GgmlType::Q4_K.id(), GgmlType::Q6_K.id());
        let big = [(q4, 14_000_000_000), (q6, 2_000_000_000)];
        let over = Some(17_000_000_000);
        assert_eq!(
            rule(&big, Some(12 * GIB), true, Auto, Auto),
            (true, true, over)
        );
        assert_eq!(
            rule(&big, Some(12 * GIB), false, Auto, Auto),
            (true, true, over)
        );
        // The limit itself still fits; so does everything on a computer whose memory is unknown.
        let copied = (false, false, None);
        assert_eq!(rule(&big, over, true, Auto, Auto), copied);
        assert_eq!(
            rule(&big, Some(17_000_000_000 - 1), true, Auto, Auto),
            (true, true, over)
        );
        assert_eq!(rule(&big, None, true, Auto, Auto), copied);
        // Asking for the copy by name wins, also when nothing else in the file could stay in place.
        assert_eq!(rule(&big, Some(GIB), true, Auto, Off), copied);
        assert_eq!(rule(&big, Some(GIB), true, On, Off), (true, false, None));
        // The low-bit switch speaks for the low-bit types only: this file has none, so its K-quants stay in place.
        assert_eq!(rule(&big, Some(GIB), true, Off, Auto), (false, true, over));
        // A measured file needs no copy, so its size does not matter. With the low-bit types off, only the K-quants
        // can be spared, and the message names the whole copy that was too big.
        let q2k = measured_file();
        assert_eq!(rule(&q2k, Some(0), true, Auto, Auto), (true, true, None));
        assert_eq!(
            rule(&q2k, Some(GIB), true, Off, Auto),
            (false, true, Some(1_640_042_496))
        );
        // Types without a kernel are copied whatever the limit says; the loader's own cap then refuses the load.
        let no_kernel = [(GgmlType::Q5_0.id(), 16_000_000_000)];
        assert_eq!(rule(&no_kernel, Some(GIB), true, Auto, Auto), copied);
        // SECURITY: an absurd size is a big copy, never a small one after a wrap (CWE-190).
        let absurd = [(q4, u64::MAX), (q6, u64::MAX)];
        assert!(rule(&absurd, Some(12 * GIB), true, Auto, Auto).1);
    }

    /// Conversions have no plan: neither rule applies to them, only the switches (CWE-704).
    #[test]
    fn conversions_follow_the_switches_only() {
        let weights = weights_by_type(measured_file());
        let rule = |l, k| NativeWeights::rule(&weights, None, true, l, k);
        assert_eq!(rule(Switch::Auto, Switch::Auto), NativeWeights::default());
        assert!(rule(Switch::On, Switch::Auto).lowbit && !rule(Switch::On, Switch::Auto).kquant);
    }

    /// NXDB-80: repacking an NXDB model folder keeps K-quants when `NEXUS_LOWBIT_NATIVE=1` is on,
    /// unless `NEXUS_KQUANT_NATIVE=0` explicitly turns K-quants off; default stays unchanged.
    #[test]
    fn repack_follows_lowbit_switch_for_kquants_and_keeps_default_unchanged() {
        use Switch::{Auto, Off, On};
        assert_eq!(decide_nxdb_repack(Auto, Auto), NativeWeights::default());
        assert_eq!(
            decide_nxdb_repack(Auto, On),
            NativeWeights {
                lowbit: false,
                kquant: true,
                oversized_copy: None,
            }
        );
        assert_eq!(
            decide_nxdb_repack(On, Auto),
            NativeWeights {
                lowbit: true,
                kquant: true,
                oversized_copy: None,
            }
        );
        assert_eq!(
            decide_nxdb_repack(On, On),
            NativeWeights {
                lowbit: true,
                kquant: true,
                oversized_copy: None,
            }
        );
        assert_eq!(
            decide_nxdb_repack(On, Off),
            NativeWeights {
                lowbit: true,
                kquant: false,
                oversized_copy: None,
            }
        );
        assert_eq!(decide_nxdb_repack(Off, Auto), NativeWeights::default());
    }

    /// The copy is sized by the policy, and the user's cap can only lower the limit of the computer.
    #[test]
    fn copy_sizes_and_the_limit_of_this_computer() {
        let none = NativeWeights::default();
        let weights = weights_by_type([(GgmlType::Q4_K.id(), 3_200), (GgmlType::Q8_0.id(), 9_999)]);
        for (policy, bytes) in [
            (QuantPolicy::Q8_0, 3_400),
            (QuantPolicy::Q4_0, 1_800),
            (QuantPolicy::F16, 6_400),
            (QuantPolicy::TernaryAll, 900),
        ] {
            assert_eq!(none.copied_bytes(&weights, policy), bytes, "{policy}");
        }
        let here = CopyPlan::here(QuantPolicy::Q8_0, None).limit;
        assert_eq!(
            CopyPlan::here(QuantPolicy::Q8_0, Some(7)).limit,
            Some(7.min(here.unwrap_or(7)))
        );
        assert_eq!(
            CopyPlan::here(QuantPolicy::Q8_0, Some(u64::MAX)).limit,
            here.or(Some(u64::MAX))
        );
    }

    /// The main type is counted by weights, needs a clear winner, and cannot be faked by a wrapping sum (CWE-190).
    #[test]
    fn main_type_is_the_clear_winner_by_weights() {
        let (q2, q3, q6) = (
            GgmlType::Q2_K.id(),
            GgmlType::Q3_K.id(),
            GgmlType::Q6_K.id(),
        );
        let main_type =
            |tensors: &[(u32, u64)]| main_type(&weights_by_type(tensors.iter().copied()));
        assert_eq!(main_type(&measured_file()), Some(q2));
        // Many small tensors of one type lose against one large tensor of another.
        let many: Vec<_> = std::iter::repeat_n((q3, 10), 9).chain([(q2, 91)]).collect();
        assert_eq!(main_type(&many), Some(q2));
        // Several tensors of one type add up.
        assert_eq!(main_type(&[(q3, 60), (q2, 40), (q2, 40)]), Some(q2));
        // A tie has no main type, whichever order the tensors come in.
        assert_eq!(main_type(&[(q2, 5), (q3, 5)]), None);
        assert_eq!(main_type(&[(q3, 5), (q2, 5), (q6, 1)]), None);
        assert_eq!(main_type(&[]), None);
        // Absurd sizes saturate instead of wrapping to a small number.
        assert_eq!(
            main_type(&[(q3, u64::MAX), (q3, u64::MAX), (q2, 7)]),
            Some(q3)
        );
    }

    /// Without a switch only the four always-supported types stay in place; each switch adds exactly its own group.
    #[test]
    fn each_group_holds_exactly_its_types() {
        let always = [GgmlType::F32, GgmlType::F16, GgmlType::Q8_0, GgmlType::Q4_0];
        let kquants = [
            GgmlType::Q4_K,
            GgmlType::Q5_K,
            GgmlType::Q6_K,
            GgmlType::BF16,
        ];
        let none = NativeWeights::default();
        let low = NativeWeights {
            lowbit: true,
            ..none
        };
        let k = NativeWeights {
            kquant: true,
            ..none
        };
        for ty in crate::quant::ALL_TYPES {
            let (a, kq) = (always.contains(&ty), kquants.contains(&ty));
            let lb = LowBitKind::from_ggml(ty).is_some();
            assert!(!(kq && lb), "{ty:?} is in two groups");
            assert_eq!(none.dtype_for(ty).is_some(), a, "{ty:?}");
            assert_eq!(low.dtype_for(ty).is_some(), a || lb, "{ty:?}");
            assert_eq!(k.dtype_for(ty).is_some(), a || kq, "{ty:?}");
            // The id form (header-only prediction) gives the same answer, and the name survives the mapping.
            assert_eq!(low.keeps_type_id(ty.id()), a || lb, "{ty:?}");
            if let Some(d) = low.dtype_for(ty).or(k.dtype_for(ty)) {
                assert_eq!(d.as_str(), ty.name());
            }
        }
        // SECURITY: an id no table knows is never treated as an in-place type (CWE-20).
        assert!(!low.keeps_type_id(u32::MAX) && !k.keeps_type_id(9_999));
    }
}
