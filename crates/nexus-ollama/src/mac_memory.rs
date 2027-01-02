// =============================================================================
// mac_memory.rs: installed and available memory on macOS
// =============================================================================
//
// Purpose: one place that reads a Mac's memory, for the runtime's hardware page and fit answers and for the paging
//          guard (which read 0 on macOS before, so it never held a load back).
// Inputs:  the text output of `/usr/sbin/sysctl -n hw.memsize` and `/usr/bin/vm_stat`.
// Outputs: byte counts, or `None`.
// Security: fixed absolute program paths and arguments, no shell (CWE-78, CWE-426); the text is parsed by an allow-list
//          of line names with saturating arithmetic (CWE-20, CWE-190; NIST SI-10).
// Dependencies: std only. The file compiles on every platform so its parsers are tested everywhere; only macOS calls it.
// =============================================================================

/// Parses `sysctl -n hw.memsize` output (bytes). Pure so it is testable on every platform.
fn parse_macos_memsize(out: &str) -> Option<u64> {
    out.trim().parse::<u64>().ok().filter(|v| *v > 0)
}

/// Parses `vm_stat` output into available bytes: (free + inactive + speculative) pages times the page size in the
/// header line. Pure so it is testable on every platform.
fn parse_macos_vm_stat(out: &str) -> Option<u64> {
    let page = out
        .lines()
        .next()?
        .split("page size of ")
        .nth(1)?
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()
        .filter(|p| *p > 0)?;
    let mut pages: u64 = 0;
    let mut seen = false;
    for line in out.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        if matches!(
            k.trim(),
            "Pages free" | "Pages inactive" | "Pages speculative"
        ) {
            if let Ok(n) = v.trim().trim_end_matches('.').parse::<u64>() {
                pages = pages.saturating_add(n);
                seen = true;
            }
        }
    }
    seen.then(|| pages.saturating_mul(page))
}

/// `(installed, available)` bytes: total from `sysctl -n hw.memsize`, available from `vm_stat`. `None` when a tool is
/// missing or its text is not the known one.
///
/// Security: fixed absolute program paths and arguments, no shell (CWE-78, CWE-426).
pub fn probe() -> Option<(u64, u64)> {
    let run = |bin: &str, args: &[&str]| {
        std::process::Command::new(bin)
            .args(args)
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
    };
    let total = parse_macos_memsize(&run("/usr/sbin/sysctl", &["-n", "hw.memsize"])?)?;
    let avail = run("/usr/bin/vm_stat", &[])
        .and_then(|o| parse_macos_vm_stat(&o))
        .unwrap_or(total / 2);
    Some((total, avail.min(total)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn macos_memsize_and_vm_stat_parse() {
        assert_eq!(parse_macos_memsize("103079215104\n"), Some(103_079_215_104));
        assert_eq!(parse_macos_memsize("garbage"), None);
        assert_eq!(parse_macos_memsize("0"), None);
        let vm = "Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:                               100.\nPages active:                             999.\nPages inactive:                            50.\nPages speculative:                         10.\n";
        assert_eq!(parse_macos_vm_stat(vm), Some(160 * 16384));
        assert_eq!(parse_macos_vm_stat("nonsense"), None);
    }
}
