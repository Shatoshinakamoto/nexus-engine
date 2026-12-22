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
// Inputs: tensor types and weight counts from an untrusted GGUF header; the environment variables
//          `NEXUS_LOWBIT_NATIVE` and `NEXUS_KQUANT_NATIVE`.
// Outputs: a `NativeWeights` value. It changes speed, memory and rounding, never which tensors are loaded.
// Trust boundaries: a hostile header can only choose between the two paths; it cannot skip a check.
// Security controls:
//   - CWE-20: a switch is on, off or automatic by exact comparison; any unknown value means off (the older path).
//   - CWE-190: weight counts are summed with saturating arithmetic, so absurd sizes cannot wrap.
//   - CWE-704: conversions ask for the switches only, so files they write keep the types older readers know.
//   - CWE-1105: the default asks for the CPU feature its fast kernels need, checked at run time.
// Dependencies: `nexus-ternary-kernels` for the CPU check every other AVX2 kernel uses; no new crate.
// =============================================================================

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

/// Which types a direct GGUF load keeps in place beyond F32, F16, Q8_0 and Q4_0. The default value keeps none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NativeWeights {
    /// Q2_K, Q3_K, IQ1_S, IQ1_M, IQ2_XXS, IQ2_XS, IQ2_S, IQ3_XXS, IQ3_S and IQ4_XS, on the kernels in
    /// `nexus-runtime` `lowbit.rs` (BML-1).
    pub lowbit: bool,
    /// Q4_K, Q5_K, Q6_K and BF16, on the kernels in `nexus-ternary-kernels` `kquant.rs` (NFL-2).
    pub kquant: bool,
}

impl NativeWeights {
    /// The decision for one GGUF file.
    ///
    /// # Parameters
    /// - `tensors`: `(GGML type id, number of weights)` of every tensor of the file, all shards included.
    /// - `measured_defaults`: `true` for a load that runs the model, `false` for one that writes a new file.
    ///
    /// # Security
    /// The header only picks a path (CWE-20); sizes are checked by the loader and the kernels (CWE-125).
    pub fn for_file(
        tensors: impl IntoIterator<Item = (u32, u64)>,
        measured_defaults: bool,
    ) -> Self {
        let measured = measured_defaults
            // The low-bit kernels are 5 to 8 times slower without AVX2, so other CPUs keep the Q8_0 copy.
            && nexus_ternary_kernels::mount_probe::avx2_trusted()
            && main_type(tensors)
                .is_some_and(|t| MEASURED_IN_PLACE.iter().any(|m| m.id() == t));
        Self::decide(
            Switch::read(LOWBIT_SWITCH),
            Switch::read(KQUANT_SWITCH),
            measured,
        )
    }

    /// Combines the switches with the rule's answer for the file.
    fn decide(lowbit: Switch, kquant: Switch, measured: bool) -> Self {
        // One switch goes back: with the low-bit types off, the file's K-quants are copied again too.
        let measured = measured && lowbit != Switch::Off;
        Self {
            lowbit: lowbit.or(measured),
            kquant: kquant.or(measured),
        }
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

/// The GGML type that holds more weights than any other type of the file; `None` for no tensors or a tie.
///
/// Publishers name a file after this type, but every such file is a mixture: the measured `Q2_K` file holds 55 %
/// Q2_K, 29 % Q3_K and 16 % K-quant weights. Counting weights needs no trust in the file's name or metadata.
///
/// # Security
/// Saturating sums (CWE-190). The map has at most one entry per tensor, which the header reader already limits.
fn main_type(tensors: impl IntoIterator<Item = (u32, u64)>) -> Option<u32> {
    let mut weights = BTreeMap::<u32, u64>::new();
    for (ty, n) in tensors {
        let sum = weights.entry(ty).or_default();
        *sum = sum.saturating_add(n);
    }
    let (&ty, &most) = weights.iter().max_by_key(|(_, &n)| n)?;
    let tied = weights.values().filter(|&&n| n == most).count() > 1;
    (!tied).then_some(ty)
}

#[cfg(test)]
mod tests {
    use super::*;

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
            let n = NativeWeights::decide(l, k, m);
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

    /// The main type is counted by weights, needs a clear winner, and cannot be faked by a wrapping sum (CWE-190).
    #[test]
    fn main_type_is_the_clear_winner_by_weights() {
        let (q2, q3, q6) = (
            GgmlType::Q2_K.id(),
            GgmlType::Q3_K.id(),
            GgmlType::Q6_K.id(),
        );
        // The mixture of the measured file (Qwen2.5-Coder-1.5B-Instruct Q2_K), smallest group first.
        let measured = [
            (GgmlType::F32.id(), 144_896),
            (GgmlType::Q4_K.id(), 11_010_048),
            (q6, 233_373_696),
            (q3, 451_411_968),
            (q2, 847_773_696),
        ];
        assert_eq!(main_type(measured), Some(q2));
        // Many small tensors of one type lose against one large tensor of another.
        let many = std::iter::repeat_n((q3, 10), 9).chain([(q2, 91)]);
        assert_eq!(main_type(many), Some(q2));
        // Several tensors of one type add up.
        assert_eq!(main_type([(q3, 60), (q2, 40), (q2, 40)]), Some(q2));
        // A tie has no main type, whichever order the tensors come in.
        assert_eq!(main_type([(q2, 5), (q3, 5)]), None);
        assert_eq!(main_type([(q3, 5), (q2, 5), (q6, 1)]), None);
        assert_eq!(main_type([]), None);
        // Absurd sizes saturate instead of wrapping to a small number.
        assert_eq!(
            main_type([(q3, u64::MAX), (q3, u64::MAX), (q2, 7)]),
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
