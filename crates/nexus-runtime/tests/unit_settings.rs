//! File: crates/nexus-runtime/tests/unit_settings.rs
//!
//! Purpose: size and time settings carry their unit (plan `OMS-E4`): a bare number keeps its old meaning, `8GiB` or
//! `10min` is converted, and a value of the wrong kind (a time where a size belongs) is refused, never reinterpreted.
//! Inputs: environment variables set by this test process only. Outputs: assertions.
//! Security: wrong units fail to the documented default or to an error (CWE-1284, CWE-20, NIST SI-10).
//! Everything is one test, because environment variables belong to the whole process.

use nexus_runtime::{
    direct_load::DirectLoadSettings, expert_tier::TierConfig, idle_suspend,
    residency::ResidencyPolicy, xiv_pin,
};
use std::time::Duration;

/// Runs `f` with one variable set and takes the variable away again.
fn with<T>(name: &str, value: &str, f: impl Fn() -> T) -> T {
    std::env::set_var(name, value);
    let r = f();
    std::env::remove_var(name);
    r
}

#[test]
fn settings_read_units_and_refuse_wrong_ones() {
    // Residency budget: MiB. A refused value means the default budget, never none.
    let budget = |v: &str| {
        with("NEXUS_RESIDENCY_BUDGET_MB", v, || {
            ResidencyPolicy::from_env().budget_bytes
        })
    };
    assert_eq!(budget("8192"), Some(8 << 30));
    assert_eq!(budget("8GiB"), Some(8 << 30));
    let default_budget = ResidencyPolicy::from_env().budget_bytes;
    assert_eq!(budget("0"), None);
    for bad in ["8s", "8tok", "8GiB/s", "-8", "1MiB", "8 potatoes", "1e99"] {
        assert_eq!(budget(bad), default_budget, "{bad}");
    }

    // Idle time: seconds. A refused value means the default.
    let idle = |v: &str| with("NEXUS_IDLE_SUSPEND_SECS", v, idle_suspend::configured_idle);
    let default = idle_suspend::configured_idle();
    assert_eq!(idle("300"), Some(Duration::from_secs(300)));
    assert_eq!(idle("5min"), Some(Duration::from_secs(300)));
    assert_eq!(idle("0"), None);
    for bad in ["5GiB", "25h", "-1", "soon"] {
        assert_eq!(idle(bad), default, "{bad}");
    }

    // Transcoding memory of direct loading: MiB. A refused value leaves the default.
    let ram = |v: &str| {
        with("NEXUS_DIRECT_MAX_RAM_MB", v, || {
            DirectLoadSettings::from_env().max_transcoded_mb
        })
    };
    let default = DirectLoadSettings::from_env().max_transcoded_mb;
    assert_eq!(ram("2048"), Some(2048));
    assert_eq!(ram("2GiB"), Some(2048));
    for bad in ["2h", "0", "2GiB*GiB"] {
        assert_eq!(ram(bad), default, "{bad}");
    }

    // Pinned slices: bytes.
    let pin = |v: &str| with("NEXUS_PIN_MAX_BYTES", v, xiv_pin::max_pin_bytes);
    let default = xiv_pin::max_pin_bytes();
    assert_eq!(pin("512MiB"), 512 << 20);
    assert_eq!(pin("536870912"), 512 << 20);
    assert_eq!(pin("5min"), default);

    // Expert tier: MiB, with an error that names the setting and shows an example.
    let tier =
        |v: &str| TierConfig::parse(Some(v), None, None, None, 64 << 30).map(|c| c.budget_bytes);
    assert_eq!(tier("8GiB"), Ok(8 << 30));
    assert_eq!(tier("8192"), Ok(8 << 30));
    for bad in ["8s", "8GB/s", "1MiB", ""] {
        assert!(
            tier(bad).unwrap_err().contains("NEXUS_EXPERT_TIER_MB"),
            "{bad}"
        );
    }
}
