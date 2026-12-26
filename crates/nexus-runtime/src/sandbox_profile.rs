// =============================================================================
// File: crates/nexus-runtime/src/sandbox_profile.rs
// Purpose: Names of the Windows AppContainer profiles in which this runtime starts its helper programs
//          (sandbox_windows.rs). One helper run has one profile, and the name says which kind of helper it is, which
//          process made it, and holds 128 random bits.
// Inputs:  the helper kind (fixed in the code), a process id, random bytes; on clean-up, folder names of the user's
//          `Packages` folder, which any program of the user can write (untrusted).
// Outputs: a name, or None. This file calls no Windows function, so its rules are tested on every platform.
// Security controls:
//   - one identity per run: a right given for one run (a store, a memory folder) says nothing for another run
//     (NIST AC-6, SC-4; CWE-732).
//   - only names of exactly this form are ever read as "ours", because a match lets the clean-up delete that profile
//     (CWE-73, CWE-22).
// Dependencies: getrandom (the operating system's random source, already used by this crate), hex.
// =============================================================================

/// Start of every profile name of this runtime.
const PREFIX: &str = "nexus.rt.";
/// Random bytes in a name.
const RANDOM_BYTES: usize = 16;
/// The longest name that `CreateAppContainerProfile` takes, in characters.
pub const MAX_NAME: usize = 64;

/// The helper programs that run in a profile of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelperKind {
    /// The converter of PyTorch files (`nexus-s2-converter`).
    Converter,
    /// The document parser (`nexus-docconv`).
    DocParser,
    /// The writer of one change in an NXDB store.
    StoreWriter,
    /// The writer of the embodied memory.
    BodyWriter,
}

impl HelperKind {
    /// Every kind, for the clean-up and the tests.
    pub const ALL: [HelperKind; 4] = [
        HelperKind::Converter,
        HelperKind::DocParser,
        HelperKind::StoreWriter,
        HelperKind::BodyWriter,
    ];

    /// The word in the profile name.
    fn word(self) -> &'static str {
        match self {
            HelperKind::Converter => "converter",
            HelperKind::DocParser => "docparser",
            HelperKind::StoreWriter => "store",
            HelperKind::BodyWriter => "body",
        }
    }

    /// The text that Windows shows for the profile.
    pub fn display_name(self) -> &'static str {
        match self {
            HelperKind::Converter => "NEXUS sandboxed converter",
            HelperKind::DocParser => "NEXUS document converter",
            HelperKind::StoreWriter => "NEXUS NXDB store writer",
            HelperKind::BodyWriter => "NEXUS NXDB body writer",
        }
    }

    /// Start of the name of the run's own folder in the temp folder.
    pub fn folder_prefix(self) -> &'static str {
        match self {
            HelperKind::Converter => "nexus-converter",
            HelperKind::DocParser => "nexus-docconv",
            HelperKind::StoreWriter => "nexus-nxdb-writer",
            HelperKind::BodyWriter => "nexus-nxdb-body",
        }
    }

    /// The one shared profile that versions before 2026-12-27 used for every run of this helper. No program is
    /// started in it any more; it is only removed, and its rights are taken off the folders that had them.
    pub fn old_shared_name(self) -> &'static str {
        match self {
            HelperKind::Converter => "nexus.s2.converter",
            HelperKind::DocParser => "nexus.docconv.parser",
            HelperKind::StoreWriter => "nexus.nxdb.store-writer",
            HelperKind::BodyWriter => "nexus.nxdb.body-writer",
        }
    }
}

/// The name for `kind`, the process `pid` and `random`.
fn compose(kind: HelperKind, pid: u32, random: &[u8; RANDOM_BYTES]) -> String {
    format!("{PREFIX}{}.{pid}-{}", kind.word(), hex::encode(random))
}

/// A new name for one run of `kind` in this process.
///
/// # Errors
/// The random source of the operating system failed. The caller then starts no helper (fail closed, CWE-636).
pub fn new_name(kind: HelperKind) -> Result<String, getrandom::Error> {
    let mut random = [0u8; RANDOM_BYTES];
    // SECURITY: the system's random source, so nobody can prepare a profile of this name in advance (CWE-338, CWE-377).
    getrandom::getrandom(&mut random)?;
    Ok(compose(kind, std::process::id(), &random))
}

/// The process id in a name that [`new_name`] made; None for every other text.
///
/// SECURITY: the name is written again and compared, so another spelling of the number (`+7`, `007`), upper-case
/// digits, a path separator or extra text never match (CWE-22, CWE-73).
pub fn owner(name: &str) -> Option<u32> {
    let rest = name.strip_prefix(PREFIX)?;
    let kind = HelperKind::ALL
        .into_iter()
        .find(|k| rest.starts_with(k.word()) && rest[k.word().len()..].starts_with('.'))?;
    let (pid, random) = rest[kind.word().len() + 1..].split_once('-')?;
    let pid: u32 = pid.parse().ok()?;
    let random: [u8; RANDOM_BYTES] = hex::decode(random).ok()?.try_into().ok()?;
    (compose(kind, pid, &random) == name).then_some(pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_run_has_its_own_name() {
        for kind in HelperKind::ALL {
            let (a, b) = (new_name(kind).unwrap(), new_name(kind).unwrap());
            assert_ne!(a, b);
            assert_eq!(owner(&a), Some(std::process::id()));
            assert_ne!(a, kind.old_shared_name());
            // The longest process id still gives a name that Windows takes.
            let longest = compose(kind, u32::MAX, &[0xff; RANDOM_BYTES]);
            assert!(longest.len() <= MAX_NAME, "{longest}");
            assert_eq!(owner(&longest), Some(u32::MAX));
        }
    }

    #[test]
    fn names_of_other_programs_are_never_ours() {
        let r = "0123456789abcdef0123456789abcdef";
        assert_eq!(owner(&format!("nexus.rt.store.7-{r}")), Some(7));
        for bad in [
            String::new(),
            "Microsoft.WindowsCalculator_8wekyb3d8bbwe".into(),
            "nexus.nxdb.store-writer".into(),
            format!("nexus.code.7-{r}"),
            format!("nexus.rt.other.7-{r}"),
            format!("nexus.rt.store.+7-{r}"),
            format!("nexus.rt.store.007-{r}"),
            format!("nexus.rt.store.7-{}", r.to_uppercase()),
            format!("nexus.rt.store.7-{r}0"),
            format!("nexus.rt.store.7-{r}\\..\\x"),
            format!("..\\nexus.rt.store.7-{r}"),
            format!("nexus.rt.store.4294967296-{r}"),
        ] {
            assert_eq!(owner(&bad), None, "{bad}");
        }
    }
}
