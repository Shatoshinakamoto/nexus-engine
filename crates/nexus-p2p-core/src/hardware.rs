//! hardware -- what this computer has, and which setup choices it can run (Pheonix 2026-12-06: the Setup page shows
//! Docker/Podman and the other options properly only when this computer meets their minimum hardware; otherwise it
//! greys them out and says which requirement fails and why). Feature page: docs/features/hardware-gating.md.
//!
//! Purpose: [`probe`] reads a few facts (operating system, logical CPUs, total memory, free disk at the setup folder,
//! hardware virtualization, GPUs and their memory). [`Need`] is a minimum-hardware entry from
//! `deploy/volunteer/options.json` (the list's top-level `hardware` for any container setup, and `hardware` on an
//! option or on one of its choices). [`shortfalls`] compares the two and returns plain sentences; [`check_request`]
//! refuses a setup request that turns on something this computer cannot run (the Rust core stays the authority; the
//! webview only greys the controls out).
//!
//! Inputs and trust boundaries:
//! * The options list: already checked by [`crate::options::Catalog::from_json`], which also checks every [`Need`]
//!   with [`Need::validate`] (bounded numbers, known ids, plain text).
//! * Facts: the output of fixed local programs (`powershell.exe` with a fixed script, `nvidia-smi`, `sysctl`, `df`)
//!   and of `/proc` and `/sys`. Treated as untrusted text: bounded reads, reduced to digits or matched words, never
//!   echoed raw (CWE-20, CWE-117).
//! * The setup folder path given to `df`: passed as one argument after `--`, never through a shell (CWE-78, CWE-88).
//!   On Windows only its drive letter is used, checked to be one ASCII letter.
//!
//! Security controls: fixed programs and argument lists (CWE-78); bounded output (CWE-400); a fact that cannot be
//! read is "unknown" and never blocks, so a probe failure cannot lock a person out (fail-open is acceptable here
//! because this is a usability gate, not an access control; setup.sh makes its own checks, e.g. KVM for the VM);
//! messages are fixed text plus numbers (CWE-79, CWE-209).
//!
//! Dependencies: the standard library and serde only.

use crate::args::Request;
use crate::options::{Catalog, OptionDef};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::process::{Command, Stdio};

/// One GPU this computer has.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Gpu {
    /// `nvidia`, `amd`, `intel`, `apple` or `other`.
    pub vendor: String,
    /// Memory in whole GiB, 0 when unknown.
    pub vram_gib: u32,
}

/// What [`probe`] found. `None` means "could not read it": such a fact never blocks a choice.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct Facts {
    /// `windows`, `linux` or `macos`.
    pub os: String,
    /// Logical processors.
    pub cpus: Option<u32>,
    /// Total memory, whole GiB.
    pub ram_gib: Option<u32>,
    /// Free disk where the setup folder is, whole GiB.
    pub disk_free_gib: Option<u32>,
    /// Hardware virtualization usable (firmware VT-x/AMD-V on, or a hypervisor already running).
    pub virtualization: Option<bool>,
    /// True when the GPU shares the main memory (Apple Silicon).
    pub unified_memory: bool,
    /// The GPUs found; empty when none or unknown (see `gpus_known`).
    pub gpus: Vec<Gpu>,
    /// True when the GPU probe ran (so an empty list means "no GPU", not "unknown").
    pub gpus_known: bool,
    /// Linux only: /dev/kfd exists (the AMD ROCm driver that setup.sh --gpu amd needs).
    pub rocm: Option<bool>,
}

impl Facts {
    /// The largest GPU memory a model can use, in GiB. On unified memory, three quarters of the main memory (the
    /// share macOS lets the GPU wire by default); otherwise the largest GPU's own memory.
    pub fn vram_gib(&self) -> Option<u32> {
        if self.unified_memory {
            return self.ram_gib.map(|r| r * 3 / 4);
        }
        if !self.gpus_known {
            return None;
        }
        Some(self.gpus.iter().map(|g| g.vram_gib).max().unwrap_or(0))
    }
}

/// A minimum-hardware entry of the options list (format: docs/files/volunteer-options.md, "hardware").
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct Need {
    /// Plain sentence: why this needs the hardware below. Shown with the shortfall.
    pub why: String,
    /// Operating systems that can run it (`windows`, `linux`, `macos`); empty = any.
    #[serde(default)]
    pub os: Vec<String>,
    /// Least logical CPUs.
    #[serde(default)]
    pub cpus: Option<u32>,
    /// Least total memory in GiB...
    #[serde(default)]
    pub ram_gib: Option<u32>,
    /// ...plus the value of this number option (e.g. the Windows VM's memory).
    #[serde(default)]
    pub ram_plus_option: Option<String>,
    /// Least free disk at the setup folder in GiB...
    #[serde(default)]
    pub disk_gib: Option<u32>,
    /// ...plus the value of this number option (e.g. the Windows VM's disk).
    #[serde(default)]
    pub disk_plus_option: Option<String>,
    /// Hardware virtualization must be on, on these operating systems (`windows`, `linux`, `macos`). Docker Desktop
    /// and Podman's machine need it on Windows and macOS; Docker Engine on Linux does not, but a VM inside it does.
    #[serde(default)]
    pub virtualization: Vec<String>,
    /// Least GPU memory in GiB (unified memory counts three quarters of the main memory).
    #[serde(default)]
    pub vram_gib: Option<u32>,
    /// Least number of GPUs.
    #[serde(default)]
    pub gpus: Option<u32>,
    /// A GPU of this vendor (`nvidia`, `amd`, `apple`).
    #[serde(default)]
    pub gpu_vendor: Option<String>,
    /// Linux /dev/kfd (AMD ROCm driver) must exist.
    #[serde(default)]
    pub rocm: bool,
}

/// The operating systems a [`Need`] may name.
pub const OS_NAMES: [&str; 3] = ["windows", "linux", "macos"];
/// The GPU vendors a [`Need`] may name.
pub const VENDORS: [&str; 3] = ["nvidia", "amd", "apple"];

/// One unmet requirement, for the page.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Shortfall {
    /// `os`, `cpus`, `ram`, `disk`, `virtualization`, `vram`, `gpus`, `gpu_vendor` or `rocm`.
    pub what: &'static str,
    /// Plain sentence: what is needed and what this computer has.
    pub text: String,
}

fn os_label(os: &str) -> &'static str {
    match os {
        "windows" => "Windows",
        "linux" => "Linux",
        "macos" => "macOS",
        _ => "this system",
    }
}

fn vendor_label(v: &str) -> &'static str {
    match v {
        "nvidia" => "NVIDIA",
        "amd" => "AMD",
        "apple" => "Apple",
        _ => "matching",
    }
}

impl Need {
    /// Checks one entry of the list. `numbers` are the ids of `number` options (for the `*_plus_option` keys).
    ///
    /// Security: bounded numbers and short plain text, rendered as React text (CWE-20, CWE-79).
    pub fn validate(&self, numbers: &[&str]) -> Result<(), String> {
        let plain = !self.why.is_empty()
            && self.why.len() <= 300
            && !self.why.contains(['<', '>', '&', '`']);
        if !plain {
            return Err("why".into());
        }
        if self
            .os
            .iter()
            .chain(&self.virtualization)
            .any(|o| !OS_NAMES.contains(&o.as_str()))
        {
            return Err("os".into());
        }
        let small = |v: Option<u32>, max: u32| v.is_none_or(|n| (1..=max).contains(&n));
        if !small(self.cpus, 256)
            || !small(self.ram_gib, 1024)
            || !small(self.disk_gib, 4096)
            || !small(self.vram_gib, 1024)
            || !small(self.gpus, 16)
        {
            return Err("a number".into());
        }
        for o in [&self.ram_plus_option, &self.disk_plus_option]
            .into_iter()
            .flatten()
        {
            if !numbers.contains(&o.as_str()) {
                return Err("a *_plus_option".into());
            }
        }
        if self
            .gpu_vendor
            .as_deref()
            .is_some_and(|v| !VENDORS.contains(&v))
        {
            return Err("gpu_vendor".into());
        }
        Ok(())
    }
}

/// The unmet parts of `need` on this computer. `values` are the chosen values (for `*_plus_option`), `cat` gives
/// those options' defaults. A fact that is unknown is skipped.
pub fn shortfalls(need: &Need, facts: &Facts, cat: &Catalog, req: &Request) -> Vec<Shortfall> {
    let num = |id: &Option<String>| -> u32 {
        id.as_deref()
            .and_then(|i| cat.get(i))
            .map(|o| req.values.get(&o.id).unwrap_or(&o.default))
            .and_then(Value::as_u64)
            .map_or(0, |n| u32::try_from(n).unwrap_or(u32::MAX))
    };
    let mut out = Vec::new();
    if !need.os.is_empty() && !need.os.contains(&facts.os) {
        let names: Vec<&str> = need.os.iter().map(|o| os_label(o)).collect();
        out.push(Shortfall {
            what: "os",
            text: format!(
                "Runs on {} only; this computer runs {}.",
                names.join(" or "),
                os_label(&facts.os)
            ),
        });
    }
    if let (Some(min), Some(have)) = (need.cpus, facts.cpus) {
        if have < min {
            out.push(Shortfall {
                what: "cpus",
                text: format!("Needs {min} or more processor threads; this computer has {have}."),
            });
        }
    }
    if let Some(base) = need.ram_gib {
        let min = base.saturating_add(num(&need.ram_plus_option));
        if let Some(have) = facts.ram_gib {
            if have < min {
                out.push(Shortfall {
                    what: "ram",
                    text: format!("Needs {min} GB of memory or more; this computer has {have} GB."),
                });
            }
        }
    }
    if let Some(base) = need.disk_gib {
        let min = base.saturating_add(num(&need.disk_plus_option));
        if let Some(have) = facts.disk_free_gib {
            if have < min {
                out.push(Shortfall {
                    what: "disk",
                    text: format!(
                        "Needs {min} GB of free disk; the setup folder's drive has {have} GB free."
                    ),
                });
            }
        }
    }
    if need.virtualization.contains(&facts.os) && facts.virtualization == Some(false) {
        out.push(Shortfall {
            what: "virtualization",
            text: "Needs hardware virtualization (Intel VT-x or AMD-V), which is off or missing on this computer. \
                   It is usually a firmware (BIOS/UEFI) setting; see Turn on virtualization."
                .into(),
        });
    }
    if let (Some(min), Some(have)) = (need.vram_gib, facts.vram_gib()) {
        if have < min {
            out.push(Shortfall {
                what: "vram",
                text: format!(
                    "Needs a GPU with {min} GB of memory or more; the largest here has {have} GB."
                ),
            });
        }
    }
    if let Some(min) = need.gpus {
        if facts.gpus_known && (facts.gpus.len() as u32) < min {
            out.push(Shortfall {
                what: "gpus",
                text: format!(
                    "Needs {min} or more GPUs; this computer has {}.",
                    facts.gpus.len()
                ),
            });
        }
    }
    if let Some(v) = &need.gpu_vendor {
        if facts.gpus_known && !facts.gpus.iter().any(|g| g.vendor == *v) {
            out.push(Shortfall {
                what: "gpu_vendor",
                text: format!(
                    "Needs an {} GPU; none was found on this computer.",
                    vendor_label(v)
                ),
            });
        }
    }
    if need.rocm && facts.rocm == Some(false) {
        out.push(Shortfall {
            what: "rocm",
            text: "Needs the AMD ROCm driver (/dev/kfd is missing).".into(),
        });
    }
    out
}

/// True when `o` is switched on (a value other than its default) in `req`.
fn on(o: &OptionDef, req: &Request) -> bool {
    req.values.get(&o.id).is_some_and(|v| *v != o.default)
}

/// Refuses a request that turns on something this computer cannot run: the list's baseline (any container setup),
/// an option set away from its default whose `hardware` fails, or a chosen value whose choice `hardware` fails.
///
/// # Errors
/// A plain sentence naming the option and the first shortfall (fixed text and numbers only, CWE-209).
///
/// Security: the same rules the page shows, checked again here, so a changed webview cannot set up what this computer
/// was shown it cannot run (defence in depth, NIST SI-10).
pub fn check_request(cat: &Catalog, req: &Request, facts: &Facts) -> Result<(), String> {
    if let Some(base) = &cat.hardware {
        if let Some(s) = shortfalls(base, facts, cat, req).into_iter().next() {
            return Err(format!(
                "this computer cannot run the container setup: {}",
                s.text
            ));
        }
    }
    for o in &cat.options {
        if !o.offered_in(&req.role) {
            continue;
        }
        if let Some(n) = &o.hardware {
            if on(o, req) {
                if let Some(s) = shortfalls(n, facts, cat, req).into_iter().next() {
                    return Err(format!("{}: {}", o.id, s.text));
                }
            }
        }
        if let Some(v) = req.values.get(&o.id).and_then(Value::as_str) {
            if let Some(n) = o
                .choices
                .iter()
                .find(|c| c.value == v)
                .and_then(|c| c.hardware.as_ref())
            {
                if let Some(s) = shortfalls(n, facts, cat, req).into_iter().next() {
                    return Err(format!("{}: {}", o.id, s.text));
                }
            }
        }
    }
    Ok(())
}

// ---- Probe ------------------------------------------------------------------------------------------------------

/// Most bytes kept from a probe program. SECURITY: bounds memory (CWE-400).
const MAX_OUT: usize = 16 << 10;

/// Runs a fixed program and returns its stdout when it exits 0. SECURITY: argument list, no shell (CWE-78).
fn run(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut b = out.stdout;
    b.truncate(MAX_OUT);
    Some(String::from_utf8_lossy(&b).into_owned())
}

/// The first run of digits in `s` (at most 15), as a number.
fn first_number(s: &str) -> Option<u64> {
    let d: String = s
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .take(15)
        .collect();
    d.parse().ok()
}

/// Bytes to whole GiB, rounded to the nearest (so 15.6 GiB of usable memory on a 16 GB machine counts as 16).
fn gib(bytes: u64) -> u32 {
    u32::try_from((bytes + (1 << 29)) >> 30).unwrap_or(u32::MAX)
}

/// MemTotal of `/proc/meminfo` in GiB.
pub fn parse_meminfo(text: &str) -> Option<u32> {
    let line = text.lines().find(|l| l.starts_with("MemTotal:"))?;
    first_number(line).map(|kib| gib(kib.saturating_mul(1024)))
}

/// Free space in GiB from `df -Pk` output (the "Available" column of the second line, in KiB).
pub fn parse_df(text: &str) -> Option<u32> {
    let line = text.lines().nth(1)?;
    let avail: u64 = line.split_whitespace().nth(3)?.parse().ok()?;
    Some(gib(avail.saturating_mul(1024)))
}

/// `nvidia-smi --query-gpu=memory.total --format=csv,noheader,nounits` lines (MiB) to GPUs.
pub fn parse_nvidia(text: &str) -> Vec<Gpu> {
    text.lines()
        .filter_map(first_number)
        .take(16)
        .map(|mib| Gpu {
            vendor: "nvidia".into(),
            vram_gib: gib(mib.saturating_mul(1 << 20)),
        })
        .collect()
}

/// The Windows probe script's output: `key=value` lines (`cpu`, `ram`, `virt`, `free`, and `gpu=<provider>|<bytes>`).
pub fn parse_windows(text: &str) -> (Option<u64>, Option<bool>, Option<u64>, Vec<Gpu>) {
    let (mut ram, mut virt, mut free, mut gpus) = (None, None, None, Vec::new());
    for line in text.lines().take(64) {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        match k {
            "ram" => ram = first_number(v),
            "virt" => virt = Some(v.split_whitespace().any(|w| w.eq_ignore_ascii_case("true"))),
            "free" => free = first_number(v),
            "gpu" if gpus.len() < 16 => {
                let (prov, bytes) = v.split_once('|').unwrap_or((v, "0"));
                let p = prov.to_ascii_lowercase();
                let vendor = if p.contains("nvidia") {
                    "nvidia"
                } else if p.contains("amd") || p.contains("advanced micro") || p.contains("ati ") {
                    "amd"
                } else if p.contains("intel") {
                    "intel"
                } else if p.contains("microsoft") || p.is_empty() {
                    // The Basic Display Adapter and remote-desktop adapters are not GPUs a model can use.
                    continue;
                } else {
                    "other"
                };
                gpus.push(Gpu {
                    vendor: vendor.into(),
                    vram_gib: gib(first_number(bytes).unwrap_or(0)),
                });
            }
            _ => {}
        }
    }
    (ram, virt, free, gpus)
}

/// The drive letter of a Windows path (`D:\...`), checked to be one ASCII letter. SECURITY: the only part of the path
/// that reaches the fixed PowerShell script, so nothing else can be injected (CWE-78).
pub fn drive_letter(dir: &Path) -> Option<char> {
    let s = dir.to_string_lossy();
    let s = s.strip_prefix(r"\\?\").unwrap_or(&s);
    let mut c = s.chars();
    let l = c.next()?;
    (l.is_ascii_alphabetic() && c.next() == Some(':')).then(|| l.to_ascii_uppercase())
}

/// Reads this computer's facts. `dir` is the setup folder (for free disk). Takes about a second on Windows
/// (one PowerShell start); call it off the UI thread.
pub fn probe(dir: &Path) -> Facts {
    let mut f = Facts {
        os: if cfg!(windows) {
            "windows"
        } else if cfg!(target_os = "macos") {
            "macos"
        } else {
            "linux"
        }
        .into(),
        cpus: std::thread::available_parallelism()
            .ok()
            .and_then(|n| u32::try_from(n.get()).ok()),
        ..Facts::default()
    };
    if cfg!(windows) {
        let drive = drive_letter(dir).unwrap_or('C');
        // SECURITY: a fixed script; the only variable part is one checked ASCII letter (CWE-78).
        // `exit 0`: the display class key holds a "Properties" subkey that ordinary users may not read; that error
        // made PowerShell exit 1 and every fact read as unknown (found in the PC click-through, 2026-12-06).
        let script = format!(
            "$ErrorActionPreference='SilentlyContinue';\
             \"ram=\"+(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory;\
             $p=(Get-CimInstance Win32_Processor|Select -First 1).VirtualizationFirmwareEnabled;\
             $h=(Get-CimInstance Win32_ComputerSystem).HypervisorPresent;\"virt=$p $h\";\
             \"free=\"+(Get-PSDrive -Name {drive}).Free;\
             Get-ChildItem 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Class\\{{4d36e968-e325-11ce-bfc1-08002be10318}}'|\
             ForEach-Object {{$i=Get-ItemProperty $_.PSPath; if ($i.DriverDesc) {{\"gpu=\"+$i.ProviderName+' '+$i.DriverDesc+'|'+$i.'HardwareInformation.qwMemorySize'}}}};\
             exit 0"
        );
        if let Some(out) = run(
            "powershell.exe",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        ) {
            let (ram, virt, free, gpus) = parse_windows(&out);
            f.ram_gib = ram.map(gib);
            f.virtualization = virt;
            f.disk_free_gib = free.map(gib);
            f.gpus = gpus;
            f.gpus_known = true;
        }
    } else if cfg!(target_os = "macos") {
        f.ram_gib = run("sysctl", &["-n", "hw.memsize"])
            .and_then(|s| first_number(&s))
            .map(gib);
        let arm = cfg!(target_arch = "aarch64");
        f.unified_memory = arm;
        // Apple Silicon always has the Hypervisor framework; an Intel Mac reports it in kern.hv_support.
        f.virtualization = if arm {
            Some(true)
        } else {
            run("sysctl", &["-n", "kern.hv_support"])
                .and_then(|s| first_number(&s))
                .map(|n| n == 1)
        };
        if arm {
            f.gpus = vec![Gpu {
                vendor: "apple".into(),
                vram_gib: f.ram_gib.map_or(0, |r| r * 3 / 4),
            }];
            f.gpus_known = true;
        }
    } else {
        f.ram_gib = std::fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|t| parse_meminfo(&t));
        f.virtualization = std::fs::read_to_string("/proc/cpuinfo")
            .ok()
            .map(|c| c.split_whitespace().any(|w| w == "vmx" || w == "svm"));
        f.rocm = Some(Path::new("/dev/kfd").exists());
        f.gpus = linux_gpus();
        f.gpus_known = true;
    }
    if !cfg!(windows) {
        // SECURITY: the folder is one argument after `--`, so it can never be read as an option (CWE-88).
        let d = dir.to_string_lossy();
        let target = if d.is_empty() { "." } else { d.as_ref() };
        f.disk_free_gib = run("df", &["-Pk", "--", target]).and_then(|t| parse_df(&t));
    }
    // NVIDIA memory from nvidia-smi is exact on every OS (the Windows registry value is too); Linux sysfs has no
    // memory size for NVIDIA cards, so fill it in from nvidia-smi.
    if let Some(t) = run(
        "nvidia-smi",
        &["--query-gpu=memory.total", "--format=csv,noheader,nounits"],
    ) {
        let nv = parse_nvidia(&t);
        let mut it = nv.iter();
        for g in f.gpus.iter_mut().filter(|g| g.vendor == "nvidia") {
            if let Some(n) = it.next() {
                g.vram_gib = g.vram_gib.max(n.vram_gib);
            }
        }
        if !f.gpus.iter().any(|g| g.vendor == "nvidia") {
            f.gpus.extend(nv);
        }
        f.gpus_known = true;
    }
    f
}

/// GPUs from `/sys/class/drm/card*/device` (vendor id and, for AMD, `mem_info_vram_total`).
fn linux_gpus() -> Vec<Gpu> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/class/drm") else {
        return out;
    };
    let mut names: Vec<String> = rd
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        // card0, card1 ... only; card0-DP-1 and the like are connectors of the same card.
        .filter(|n| {
            n.strip_prefix("card")
                .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect();
    names.sort();
    for n in names.into_iter().take(16) {
        let dev = Path::new("/sys/class/drm").join(&n).join("device");
        let vendor = match std::fs::read_to_string(dev.join("vendor"))
            .map(|s| s.trim().to_ascii_lowercase())
        {
            Ok(v) if v == "0x10de" => "nvidia",
            Ok(v) if v == "0x1002" => "amd",
            Ok(v) if v == "0x8086" => "intel",
            Ok(_) => "other",
            Err(_) => continue,
        };
        let vram = std::fs::read_to_string(dev.join("mem_info_vram_total"))
            .ok()
            .and_then(|s| first_number(&s))
            .map_or(0, gib);
        out.push(Gpu {
            vendor: vendor.into(),
            vram_gib: vram,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(extra_top: &str, opts: &str) -> Catalog {
        let text = format!(
            r#"{{"schema":"p2p-volunteer-options/1",{extra_top}"groups":[{{"id":"g","label":"G"}}],"patterns":{{}},
            "options":[{{"id":"role","flag":"--role","type":"choice","group":"g","default":"both","label":"R","hint":"h",
            "roles":["both","node","gateway"],"choices":[{{"value":"both","label":"b"}},{{"value":"node","label":"n"}},{{"value":"gateway","label":"g"}}]}}{opts}],
            "internal_flags":[]}}"#
        );
        Catalog::from_json(&text).expect("valid list")
    }

    fn pc() -> Facts {
        Facts {
            os: "windows".into(),
            cpus: Some(32),
            ram_gib: Some(64),
            disk_free_gib: Some(500),
            virtualization: Some(true),
            unified_memory: false,
            gpus: vec![
                Gpu {
                    vendor: "amd".into(),
                    vram_gib: 20,
                },
                Gpu {
                    vendor: "amd".into(),
                    vram_gib: 8,
                },
            ],
            gpus_known: true,
            rocm: None,
        }
    }

    fn req(pairs: &[(&str, Value)]) -> Request {
        Request {
            role: "both".into(),
            values: pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
            ..Request::default()
        }
    }

    const VM: &str = r#",{"id":"windows","flag":"--windows-auto","type":"bool","group":"g","default":false,"label":"W","hint":"h","roles":["both"],
        "hardware":{"why":"A Windows VM.","os":["windows","linux"],"virtualization":["windows","linux"],"ram_gib":4,"ram_plus_option":"windows-ram","disk_gib":10,"disk_plus_option":"windows-disk","cpus":4}},
        {"id":"windows-ram","flag":"--windows-ram","type":"number","group":"g","default":8,"range":{"min":4,"max":256},"label":"R","hint":"h","roles":["both"]},
        {"id":"windows-disk","flag":"--windows-disk","type":"number","group":"g","default":64,"range":{"min":64,"max":2048},"label":"D","hint":"h","roles":["both"]},
        {"id":"gpu","flag":"--gpu","type":"choice","group":"g","default":"auto","label":"G","hint":"h","roles":["both"],
         "choices":[{"value":"auto","label":"a"},{"value":"nvidia","label":"n","hardware":{"why":"CUDA.","gpu_vendor":"nvidia"}},{"value":"amd","label":"m","hardware":{"why":"ROCm.","os":["linux"],"gpu_vendor":"amd","rocm":true}}]}"#;

    #[test]
    fn vm_fits_a_big_pc_and_not_a_small_one() {
        let cat = list("", VM);
        assert!(check_request(&cat, &req(&[("windows", Value::Bool(true))]), &pc()).is_ok());
        let mut small = pc();
        small.ram_gib = Some(8);
        let e = check_request(&cat, &req(&[("windows", Value::Bool(true))]), &small).unwrap_err();
        assert!(e.contains("12 GB"), "{e}");
        // The VM's own memory raises the need.
        let e = check_request(
            &cat,
            &req(&[
                ("windows", Value::Bool(true)),
                ("windows-ram", Value::from(64)),
            ]),
            &pc(),
        )
        .unwrap_err();
        assert!(e.contains("68 GB"), "{e}");
    }

    #[test]
    fn off_options_and_unknown_facts_never_block() {
        let cat = list("", VM);
        let mut mac = pc();
        mac.os = "macos".into();
        assert!(
            check_request(&cat, &req(&[]), &mac).is_ok(),
            "the VM is off"
        );
        assert!(check_request(&cat, &req(&[("windows", Value::Bool(true))]), &mac).is_err());
        let unknown = Facts {
            os: "linux".into(),
            ..Facts::default()
        };
        assert!(check_request(&cat, &req(&[("windows", Value::Bool(true))]), &unknown).is_ok());
    }

    #[test]
    fn virtualization_off_is_named() {
        let cat = list("", VM);
        let mut f = pc();
        f.virtualization = Some(false);
        let e = check_request(&cat, &req(&[("windows", Value::Bool(true))]), &f).unwrap_err();
        assert!(e.contains("virtualization"), "{e}");
    }

    #[test]
    fn choice_needs() {
        let cat = list("", VM);
        assert!(
            check_request(&cat, &req(&[("gpu", Value::from("nvidia"))]), &pc()).is_err(),
            "AMD only"
        );
        assert!(
            check_request(&cat, &req(&[("gpu", Value::from("amd"))]), &pc()).is_err(),
            "Linux only"
        );
        let mut lin = pc();
        lin.os = "linux".into();
        lin.rocm = Some(true);
        assert!(check_request(&cat, &req(&[("gpu", Value::from("amd"))]), &lin).is_ok());
        lin.rocm = Some(false);
        assert!(check_request(&cat, &req(&[("gpu", Value::from("amd"))]), &lin).is_err());
    }

    #[test]
    fn baseline_blocks_everything() {
        let cat = list(
            r#""hardware":{"why":"Docker.","ram_gib":4,"virtualization":["windows","macos"]},"#,
            VM,
        );
        let mut f = pc();
        f.ram_gib = Some(2);
        let e = check_request(&cat, &req(&[]), &f).unwrap_err();
        assert!(e.contains("container setup"), "{e}");
        // Docker Engine on Linux needs no virtualization; Docker Desktop on Windows does.
        let mut lin = pc();
        lin.os = "linux".into();
        lin.virtualization = Some(false);
        assert!(check_request(&cat, &req(&[]), &lin).is_ok());
        let mut win = pc();
        win.virtualization = Some(false);
        assert!(check_request(&cat, &req(&[]), &win).is_err());
    }

    #[test]
    fn bad_needs_are_refused() {
        for bad in [
            r#"{"why":""}"#,
            r#"{"why":"<b>x</b>"}"#,
            r#"{"why":"x","os":["beos"]}"#,
            r#"{"why":"x","ram_gib":0}"#,
            r#"{"why":"x","ram_plus_option":"nope"}"#,
            r#"{"why":"x","gpu_vendor":"3dfx"}"#,
            r#"{"why":"x","virtualization":true}"#,
            r#"{"why":"x","virtualization":["amiga"]}"#,
            r#"{"why":"x","shell":"rm"}"#,
        ] {
            let o = format!(
                r#",{{"id":"x","flag":"--x","type":"bool","group":"g","default":false,"label":"X","hint":"h","roles":["both"],"hardware":{bad}}}"#
            );
            let text = format!(
                r#"{{"schema":"p2p-volunteer-options/1","groups":[{{"id":"g","label":"G"}}],"patterns":{{}},
                "options":[{{"id":"role","flag":"--role","type":"choice","group":"g","default":"both","label":"R","hint":"h",
                "roles":["both","node","gateway"],"choices":[{{"value":"both","label":"b"}}]}}{o}],"internal_flags":[]}}"#
            );
            assert!(Catalog::from_json(&text).is_err(), "{bad} must be refused");
        }
    }

    #[test]
    fn a_default_choice_may_not_need_hardware() {
        let o = r#",{"id":"x","flag":"--x","type":"choice","group":"g","default":"a","label":"X","hint":"h","roles":["both"],
            "choices":[{"value":"a","label":"a","hardware":{"why":"x","ram_gib":4}},{"value":"b","label":"b"}]}"#;
        let text = format!(
            r#"{{"schema":"p2p-volunteer-options/1","groups":[{{"id":"g","label":"G"}}],"patterns":{{}},
            "options":[{{"id":"role","flag":"--role","type":"choice","group":"g","default":"both","label":"R","hint":"h",
            "roles":["both","node","gateway"],"choices":[{{"value":"both","label":"b"}}]}}{o}],"internal_flags":[]}}"#
        );
        assert!(Catalog::from_json(&text).is_err());
    }

    #[test]
    fn parsers() {
        assert_eq!(
            parse_meminfo("MemTotal:       16303456 kB\nMemFree: 1 kB\n"),
            Some(16)
        );
        assert_eq!(parse_df("Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100 50 52428800 50% /\n"), Some(50));
        assert_eq!(parse_df("garbage"), None);
        assert_eq!(
            parse_nvidia("24564\n8192\n"),
            vec![
                Gpu {
                    vendor: "nvidia".into(),
                    vram_gib: 24
                },
                Gpu {
                    vendor: "nvidia".into(),
                    vram_gib: 8
                },
            ]
        );
        let (ram, virt, free, gpus) = parse_windows(
            "ram=68719476736\nvirt=False True\nfree=536870912000\n\
             gpu=Advanced Micro Devices, Inc. AMD Radeon RX 7900 XT|21458059264\n\
             gpu=Microsoft Microsoft Basic Display Adapter|\ngpu=NVIDIA NVIDIA GeForce|8589934592\n",
        );
        assert_eq!(ram.map(gib), Some(64));
        assert_eq!(virt, Some(true), "a running hypervisor counts");
        assert_eq!(free.map(gib), Some(500));
        assert_eq!(gpus.len(), 2, "the basic display adapter is skipped");
        assert_eq!(
            gpus[0],
            Gpu {
                vendor: "amd".into(),
                vram_gib: 20
            }
        );
        assert_eq!(drive_letter(Path::new(r"D:\p2p")), Some('D'));
        assert_eq!(drive_letter(Path::new(r"\\?\e:\x")), Some('E'));
        assert_eq!(drive_letter(Path::new("/home/x")), None);
        assert_eq!(drive_letter(Path::new("$(x):")), None);
    }

    #[test]
    fn unified_memory_counts_as_vram() {
        let f = Facts {
            os: "macos".into(),
            ram_gib: Some(64),
            unified_memory: true,
            ..Facts::default()
        };
        assert_eq!(f.vram_gib(), Some(48));
        assert_eq!(
            Facts {
                gpus_known: false,
                ..Facts::default()
            }
            .vram_gib(),
            None
        );
    }
}
