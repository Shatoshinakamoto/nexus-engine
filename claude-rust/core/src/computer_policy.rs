//! File: claude-rust/core/src/computer_policy.rs
//!
//! Purpose: roles on a shared computer (easy-use plan row UIX-21, step 3; docs/features/shared-computer.md). A file
//! that only an administrator of the computer can write names the managers. Everybody else is a member: a member uses
//! NEXUS as always, but does not download or remove models, change safeguards, open extra features, connect outside
//! tools or share this computer, unless the file allows it.
//!
//! Inputs: the policy file at one fixed place, the account that runs this program, and the name of an action or of a
//! changed setting. Outputs: "go on", or the area that the manager decides about. Trust boundary: the file is trusted
//! only when its owner and its rights show that no ordinary account could have written it.
//!
//! Security controls (NIST SP 800-53 AC-2, AC-3, AC-6, CM-5):
//! - No file means one person, as before. A file that is there but damaged, unreadable or writable by others makes
//!   everyone a member (fail closed, CWE-636, CWE-732).
//! - The place is fixed. An environment variable cannot move it, or a member could point it at a file of their own
//!   (CWE-426, CWE-15).
//! - An action that nobody sorted into an area counts as managed, so a new one is closed for members at first (CWE-862).
//! - What this does not do: stop a person who may start other programs. They can run another model program. The roles
//!   hold inside NEXUS, and the page says so.
//!
//! Dependencies: serde_json, crate::winacl on Windows.

use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

/// Largest policy file that is read (CWE-400).
const MAX_BYTES: u64 = 64 * 1024;
/// Most accounts in one list.
const MAX_NAMES: usize = 256;

/// What a manager decides about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Area {
    /// Downloading, adding, changing and removing models.
    Models,
    /// Safety rules, mature content, checks of the proxy.
    Safeguards,
    /// Extra features, programs and their arguments.
    Features,
    /// Outside tools, connectors and other services.
    Tools,
    /// Letting other computers use this one, and joining networks.
    Sharing,
}

impl Area {
    pub const ALL: [Area; 5] = [Area::Models, Area::Safeguards, Area::Features, Area::Tools, Area::Sharing];

    /// The word in the policy file.
    pub fn as_str(self) -> &'static str {
        match self {
            Area::Models => "models",
            Area::Safeguards => "safeguards",
            Area::Features => "features",
            Area::Tools => "tools",
            Area::Sharing => "sharing",
        }
    }
}

/// What the file says about the person who runs this program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Role {
    /// No policy file: the computer has one person.
    Single,
    Manager,
    Member {
        /// Areas that the manager opened for members.
        may: Vec<Area>,
        /// Why the file could not be used; None when it was.
        problem: Option<&'static str>,
    },
}

impl Role {
    /// May this person decide about `area`?
    pub fn may(&self, area: Area) -> bool {
        match self {
            Role::Single | Role::Manager => true,
            Role::Member { may, .. } => may.contains(&area),
        }
    }

    /// The answer for a member who asks for something in `area`.
    pub fn refusal(&self, area: Area) -> String {
        let what = match area {
            Area::Models => "models",
            Area::Safeguards => "safeguards",
            Area::Features => "programs and extra features",
            Area::Tools => "outside tools",
            Area::Sharing => "sharing with other computers",
        };
        let why = match self {
            Role::Member { problem: Some(p), .. } => {
                format!(" The file with the roles cannot be used, because {p}. An administrator can repair it.")
            }
            _ => String::new(),
        };
        format!("The manager of this computer decides about {what}. Nothing was changed.{why}")
    }

    /// For the window: `{role, may, problem, file, account}`.
    pub fn to_value(&self) -> Value {
        let (role, may, problem) = match self {
            Role::Single => ("single", Area::ALL.to_vec(), None),
            Role::Manager => ("manager", Area::ALL.to_vec(), None),
            Role::Member { may, problem } => ("member", may.clone(), *problem),
        };
        json!({
            "role": role,
            "may": may.iter().map(|a| a.as_str()).collect::<Vec<_>>(),
            "problem": problem,
            "file": policy_path().map(|p| p.display().to_string()),
            "account": account(),
        })
    }
}

/// A confirmed action that only concerns the person's own things. Everything else belongs to an area.
/// Kept in the order of crate::methods, so that a reviewer can compare.
const OWN: &[&str] = &[
    // The proxy's stored memories and runs of this person.
    "proxy.statePrune",
    "proxy.memoriesDelete",
    "proxy.failuresClear",
    "proxy.toolsExecute",
    "proxy.workflowsExecute",
    "proxy.workflowV1Submit",
    "proxy.workflowV1Cancel",
    "proxy.workflowV1Approve",
    "proxy.workflowV1Verify",
    "proxy.r9BenchStart",
    // Answers, notes and work of this person in the runtime.
    "runtime.quorumsSave",
    "runtime.quorumsDelete",
    "runtime.stateFork",
    "runtime.retrievalSettingsSet",
    "runtime.retrievalModelDefaultsSet",
    "runtime.productionRecordCreate",
    "runtime.diagnosticsDelete",
    "runtime.sliceRunStart",
    "runtime.gpuCheckStart",
    "runtime.gpuBenchStart",
    "runtime.catdbConfigSet",
    "runtime.embodbConfigSet",
    "runtime.nxdbConfigSet",
    "runtime.privacyBrokerDraft",
    "runtime.galleryRemove",
    "runtime.mediaConsentRevoke",
    "runtime.p2pAccountSignOut",
    "runtime.p2pAccountEndSession",
    // This window: the person's own folders, tasks, keys, voice and settings. Settings are looked at one by one.
    "app.openExternal",
    "config.set",
    "config.reset",
    "config.importJson",
    "settings.import",
    "settings.exportSecrets",
    "secrets.remove",
    "workspace.attach",
    "workspace.apply",
    "workspace.pack",
    "voice.arm",
    "voice.transcribe",
    "voice.speak",
    "code.run",
    "schedules.add",
    "schedules.change",
    "schedules.run",
    "catdb.teachFile",
    "gateway.approve",
    "gateway.decline",
    "ide.open",
    "ide.select",
    "ide.pickPath",
    "ide.setShowOther",
    "coord.export",
    "github.file",
];
/// Every confirmed step of the Develop tab works in a folder that this person attached.
const OWN_PREFIX: &str = "develop.";

/// The areas of all other confirmed actions.
const MANAGED: &[(&str, Area)] = &[
    ("proxy.configSet", Area::Safeguards),
    ("proxy.configReset", Area::Safeguards),
    ("proxy.sessionRootSet", Area::Features),
    ("proxy.r9ConfigSet", Area::Tools),
    ("proxy.artexCreateEngagement", Area::Tools),
    ("proxy.r9PoolApply", Area::Tools),
    ("proxy.r9PoolRelease", Area::Tools),
    ("runtime.safeguardsToggle", Area::Safeguards),
    ("runtime.mediaSafeguardsToggle", Area::Safeguards),
    ("runtime.safeguardsProfile", Area::Safeguards),
    ("runtime.mediaConsentAdd", Area::Safeguards),
    ("runtime.uaclPolicySet", Area::Safeguards),
    ("runtime.governorSet", Area::Features),
    ("runtime.tuneForDeviceApply", Area::Features),
    ("runtime.runtimeConfigReset", Area::Features),
    ("runtime.autoConfigureApply", Area::Features),
    ("runtime.autoPlanApply", Area::Features),
    ("runtime.growthLimitsSet", Area::Features),
    ("runtime.sitesSettingsSet", Area::Features),
    ("runtime.offlineSet", Area::Sharing),
    ("runtime.modelLabelSet", Area::Models),
    ("runtime.compositeCreate", Area::Models),
    ("runtime.compositeAdd", Area::Models),
    ("runtime.compositeRemove", Area::Models),
    ("runtime.compositeRelink", Area::Models),
    ("runtime.compositeUndo", Area::Models),
    ("runtime.compositeCompact", Area::Models),
    ("runtime.modelsConvert", Area::Models),
    ("runtime.modelsFuse", Area::Models),
    ("runtime.sliceFuseStart", Area::Models),
    ("runtime.directLoadSet", Area::Models),
    ("runtime.loraTrain", Area::Models),
    ("runtime.adapterSet", Area::Models),
    ("runtime.adapterLibraryAdd", Area::Models),
    ("runtime.growStart", Area::Models),
    ("runtime.passiveSet", Area::Models),
    ("runtime.aggregateStart", Area::Models),
    ("runtime.neuroSet", Area::Models),
    ("runtime.lessonsSet", Area::Models),
    ("runtime.generationsSet", Area::Models),
    ("runtime.trainingRowsRemove", Area::Models),
    ("runtime.networkTrainingSet", Area::Sharing),
    ("runtime.p2pNodePrepare", Area::Sharing),
    ("runtime.p2pNodeStart", Area::Sharing),
    ("runtime.p2pNodeStop", Area::Sharing),
    ("runtime.p2pGatewayApprove", Area::Sharing),
    ("runtime.p2pGatewayRevoke", Area::Sharing),
    ("runtime.p2pGatewayKeyCreate", Area::Sharing),
    ("runtime.p2pGatewayKeyUpdate", Area::Sharing),
    ("runtime.p2pGatewayKeyDelete", Area::Sharing),
    ("runtime.p2pGatewayJoinFile", Area::Sharing),
    ("runtime.p2pAccountBegin", Area::Sharing),
    ("runtime.toolShareStart", Area::Sharing),
    ("runtime.toolShareStop", Area::Sharing),
    ("runtime.toolShareDecide", Area::Sharing),
    ("runtime.sweepPeersAdd", Area::Sharing),
    ("runtime.sweepPeersRemove", Area::Sharing),
    ("runtime.swarmSettingsSet", Area::Sharing),
    ("runtime.swarmFetch", Area::Sharing),
    ("runtime.swarmGenerate", Area::Sharing),
    ("runtime.shareSeed", Area::Sharing),
    ("runtime.shareFetch", Area::Sharing),
    ("runtime.shareList", Area::Sharing),
    ("runtime.sharePack", Area::Sharing),
    ("runtime.shareIpfsFetch", Area::Sharing),
    ("runtime.shareIpfsPin", Area::Sharing),
    ("runtime.shareUse", Area::Sharing),
    ("runtime.shareRemove", Area::Sharing),
    ("runtime.shareHubSettings", Area::Sharing),
    ("runtime.shareHubSync", Area::Sharing),
    ("runtime.shareHubFetch", Area::Sharing),
    ("runtime.shareHubPublish", Area::Sharing),
    // Votes, reports and promises to keep an item are public or serve others (AC-6).
    ("runtime.shareVote", Area::Sharing),
    ("runtime.shareKeep", Area::Sharing),
    ("runtime.shareHelp", Area::Sharing),
    ("runtime.shareReport", Area::Sharing),
    ("runtime.nxuSignStart", Area::Sharing),
    ("runtime.loraOrderNew", Area::Sharing),
    ("runtime.loraOrderRelease", Area::Sharing),
    ("runtime.loraOrderCheck", Area::Sharing),
    ("runtime.loraOrderForget", Area::Sharing),
    ("runtime.handsPresenceAway", Area::Sharing),
    ("runtime.meshSkillApprove", Area::Tools),
    ("runtime.meshSkillExport", Area::Tools),
    ("runtime.meshSkillImport", Area::Tools),
    ("runtime.staffBotAction", Area::Tools),
    ("models.pull", Area::Models),
    ("models.import", Area::Models),
    ("modelPrefs.set", Area::Models),
    ("hub.", Area::Models),
    ("updates.install", Area::Features),
    ("setup.checkProgram", Area::Features),
    ("mcp.", Area::Tools),
    ("localMcp.", Area::Tools),
    ("connections.", Area::Tools),
    ("a2a.", Area::Tools),
    ("browse.", Area::Tools),
    ("web.", Area::Tools),
];

/// The area of a confirmed action; `None` when it only concerns the person's own things.
/// SECURITY: an unknown name is `Features`, which members do not have, so nothing new opens by itself (CWE-862).
pub fn area_of(action: &str) -> Option<Area> {
    if OWN.contains(&action) || action.starts_with(OWN_PREFIX) {
        return None;
    }
    let listed = MANAGED
        .iter()
        .find(|(name, _)| if name.ends_with('.') { action.starts_with(name) } else { action == *name });
    Some(listed.map_or(Area::Features, |(_, a)| *a))
}

/// The area of one changed setting (crate::config_diff); `None` when it only concerns the person.
/// `sensitive`: the change is one that the native dialog asks about.
pub fn area_of_setting(path: &str, sensitive: bool) -> Option<Area> {
    // SECURITY: not a question of the dialog, but one that a parent wants to decide.
    if path == "privacy.allowMatureModels" {
        return Some(Area::Safeguards);
    }
    // Everything else that needs no question (looks, ports, a switch that only closes something) stays free.
    if !sensitive {
        return None;
    }
    Some(match path.split('.').next().unwrap_or_default() {
        "tuning" => Area::Safeguards,
        "mcp" => Area::Tools,
        "modelLibraryDir" | "modelRoots" | "hfMirror" | "hfMirrorTrustHashes" => Area::Models,
        _ => Area::Features,
    })
}

/// Reads the text of a policy file for the account `me` (see [`account`]).
///
/// The form is closed: `{"version": 1, "managers": ["alice"], "membersMay": ["models"]}`.
/// SECURITY: an unknown field, word or version is an error and not skipped, because a rule that was misspelled would
/// otherwise silently not hold (CWE-20, CWE-636).
fn read(text: &str, me: Option<&str>) -> Role {
    let broken = |problem| Role::Member { may: Vec::new(), problem: Some(problem) };
    // Windows PowerShell puts a byte order mark in front.
    let Ok(Value::Object(o)) = serde_json::from_str::<Value>(text.trim_start_matches('\u{feff}')) else {
        return broken("it is not valid JSON");
    };
    if o.keys().any(|k| !matches!(k.as_str(), "version" | "managers" | "membersMay")) || o.get("version") != Some(&json!(1)) {
        return broken("it has an unknown field or version");
    }
    let Some(managers) = names(&o, "managers").filter(|m| !m.is_empty()) else {
        return broken("it names no manager");
    };
    let Some(may) = names(&o, "membersMay") else {
        return broken("membersMay is not a list of words");
    };
    let may: Option<Vec<Area>> = may.iter().map(|w| Area::ALL.into_iter().find(|a| a.as_str() == *w)).collect();
    let Some(may) = may else {
        return broken("membersMay has an unknown word");
    };
    // Names of Windows accounts do not differ by capital letters; those of Linux and macOS do.
    let same = |a: &str, b: &str| if cfg!(windows) { a.eq_ignore_ascii_case(b) } else { a == b };
    match me {
        Some(me) if managers.iter().any(|m| same(m, me)) => Role::Manager,
        _ => Role::Member { may, problem: None },
    }
}

/// A list of short texts; a missing one is empty, anything else than texts is `None`.
fn names<'a>(o: &'a Map<String, Value>, key: &str) -> Option<Vec<&'a str>> {
    match o.get(key) {
        None => Some(Vec::new()),
        Some(Value::Array(a)) if a.len() <= MAX_NAMES => {
            a.iter().map(|v| v.as_str().filter(|s| !s.is_empty() && s.len() <= 256)).collect()
        }
        _ => None,
    }
}

/// The text of a policy file, as the form in Settings (claude-ui shared/roles.ts) writes it.
#[cfg(test)]
fn draft(managers: &[&str], may: &[Area]) -> String {
    let v = json!({ "version": 1, "managers": managers, "membersMay": may.iter().map(|a| a.as_str()).collect::<Vec<_>>() });
    format!("{v:#}\n")
}

/// The role of the person who runs this program. Read anew each time, so a change holds at once.
pub fn role() -> Role {
    match policy_path() {
        Some(p) => role_from(&p, &only_administrators_can_change, account().as_deref()),
        None => Role::Single,
    }
}

/// [`role`] for a file at `path`; `trusted` says whether only administrators can change it.
fn role_from(path: &Path, trusted: &dyn Fn(&Path) -> bool, me: Option<&str>) -> Role {
    use std::io::Read;
    let broken = |problem| Role::Member { may: Vec::new(), problem: Some(problem) };
    // SECURITY: only "there is nothing" means one person; every other error is a file that cannot be used (CWE-636).
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Role::Single,
        Err(_) => return broken("it cannot be read"),
        Ok(m) if !m.is_file() => return broken("it is not a plain file"),
        Ok(m) if m.len() > MAX_BYTES => return broken("it is too large"),
        Ok(_) => {}
    }
    // SECURITY: the file and its folder; who may write in the folder could replace the file (CWE-732).
    if !trusted(path) || !path.parent().is_some_and(trusted) {
        return broken("an account that is no administrator could change it");
    }
    let mut text = String::new();
    match std::fs::File::open(path).map(|f| f.take(MAX_BYTES).read_to_string(&mut text)) {
        Ok(Ok(_)) => read(&text, me),
        _ => broken("it cannot be read"),
    }
}

/// Where the policy file is.
#[cfg(target_os = "linux")]
fn policy_path() -> Option<PathBuf> {
    Some("/etc/nexus/policy.json".into())
}
#[cfg(target_os = "macos")]
fn policy_path() -> Option<PathBuf> {
    Some("/Library/Application Support/NEXUS/policy.json".into())
}
#[cfg(windows)]
fn policy_path() -> Option<PathBuf> {
    // SECURITY: from the system, not from %ProgramData%, which every program can set for itself (CWE-15).
    crate::winacl::system_drive().map(|d| PathBuf::from(format!("{d}\\ProgramData\\NEXUS\\policy.json")))
}
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn policy_path() -> Option<PathBuf> {
    None
}

#[cfg(unix)]
fn only_administrators_can_change(p: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    // Belongs to root, and neither its group nor others may write.
    std::fs::symlink_metadata(p).is_ok_and(|m| m.uid() == 0 && m.mode() & 0o022 == 0)
}
#[cfg(windows)]
fn only_administrators_can_change(p: &Path) -> bool {
    crate::winacl::only_administrators_can_change(p)
}

/// Who can use a models folder, for the note beside it in Settings (UIX-21, step 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FolderUse {
    /// Nobody else can open it, or (Windows) nobody else can change it.
    Private,
    /// Everybody can read it, and only this person can change it: right for a folder that people share.
    Shared,
    /// It belongs to somebody else: this person can use the models, not change them.
    ReadOnly,
    /// Other accounts can change the models in it (CWE-732).
    Open,
    /// Not there, or the system does not say.
    Unknown,
}

impl FolderUse {
    pub fn as_str(self) -> &'static str {
        match self {
            FolderUse::Private => "private",
            FolderUse::Shared => "shared",
            FolderUse::ReadOnly => "readOnly",
            FolderUse::Open => "open",
            FolderUse::Unknown => "unknown",
        }
    }
}

/// Looks at the rights of the folder itself. Reads names and rights only, and changes nothing.
#[cfg(unix)]
pub fn folder_use(dir: &Path) -> FolderUse {
    use std::os::unix::fs::MetadataExt;
    // `dir` as the services open it, so a link is followed to the real folder.
    let Some((real, m)) = std::fs::canonicalize(dir).ok().and_then(|p| std::fs::metadata(&p).ok().map(|m| (p, m))) else {
        return FolderUse::Unknown;
    };
    if !m.is_dir() {
        return FolderUse::Unknown;
    }
    // SAFETY: geteuid takes nothing, cannot fail and touches no memory.
    let me = unsafe { libc::geteuid() };
    // Everybody can read it only when every folder above lets them pass.
    let reachable = real.ancestors().skip(1).all(|p| std::fs::metadata(p).is_ok_and(|m| m.mode() & 0o001 != 0));
    // A group counts as others: who is in it can change at any time.
    if m.mode() & 0o022 != 0 {
        FolderUse::Open
    } else if m.uid() != me {
        FolderUse::ReadOnly
    } else if reachable && m.mode() & 0o005 == 0o005 {
        FolderUse::Shared
    } else {
        FolderUse::Private
    }
}
#[cfg(windows)]
pub fn folder_use(dir: &Path) -> FolderUse {
    match crate::winacl::folder_owner_and_others(dir) {
        Some((_, true)) => FolderUse::Open,
        Some((true, false)) => FolderUse::Private,
        Some((false, false)) => FolderUse::ReadOnly,
        None => FolderUse::Unknown,
    }
}

/// The name of the account that runs this program, as the policy file writes it. Linux and macOS: the name in
/// `/etc/passwd`, or the number when it is not listed there. Windows: `COMPUTER\name` or `DOMAIN\name`.
#[cfg(unix)]
pub fn account() -> Option<String> {
    // SAFETY: geteuid takes nothing, cannot fail and touches no memory.
    let uid = unsafe { libc::geteuid() }.to_string();
    let list = std::fs::read_to_string("/etc/passwd").unwrap_or_default();
    let name = list.lines().find_map(|l| {
        let mut f = l.split(':');
        let name = f.next()?;
        (f.nth(1)? == uid).then(|| name.to_string())
    });
    Some(name.unwrap_or(uid))
}
#[cfg(windows)]
pub fn account() -> Option<String> {
    crate::winacl::account_name()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uix21_every_confirmed_action_is_sorted_on_purpose() {
        let known = |a: &str| {
            area_of(a).is_none() || MANAGED.iter().any(|(n, _)| if n.ends_with('.') { a.starts_with(n) } else { a == *n })
        };
        for a in crate::methods::SENSITIVE_PROXY_ACTIONS {
            assert!(known(&format!("proxy.{a}")), "proxy.{a}: put it into OWN or MANAGED");
        }
        for a in crate::methods::SENSITIVE_RUNTIME_ACTIONS {
            assert!(known(&format!("runtime.{a}")), "runtime.{a}: put it into OWN or MANAGED");
        }
        assert_eq!(area_of("runtime.somethingNew"), Some(Area::Features), "a new action is closed for members");
        assert_eq!(area_of("hub.download"), Some(Area::Models));
        assert_eq!(area_of("workspace.apply"), None);
        // No name is in both lists, and none is in a list twice.
        let mut all: Vec<&str> = OWN.iter().copied().chain(MANAGED.iter().map(|(n, _)| *n)).collect();
        all.sort_unstable();
        assert!(all.windows(2).all(|w| w[0] != w[1]));
    }

    #[test]
    fn uix21_a_file_names_the_managers_and_mistakes_make_everyone_a_member() {
        let file = r#"{"version":1,"managers":["alice"],"membersMay":["models"]}"#;
        assert_eq!(read(file, Some("alice")), Role::Manager);
        for who in [Some("bob"), Some("alice "), Some(""), None] {
            let r = read(file, who);
            assert!(r.may(Area::Models) && !r.may(Area::Safeguards), "{who:?}");
        }
        assert_eq!(read(&draft(&["alice"], &[Area::Models]), Some("alice")), Role::Manager);
        for bad in [
            "",
            "[]",
            "{}",
            r#"{"version":1}"#,
            r#"{"version":1,"managers":[]}"#,
            r#"{"version":2,"managers":["alice"]}"#,
            r#"{"version":"1","managers":["alice"]}"#,
            r#"{"version":1,"managers":"alice"}"#,
            r#"{"version":1,"managers":["alice",5]}"#,
            r#"{"version":1,"managers":["alice"],"membersMay":["everything"]}"#,
            r#"{"version":1,"managers":["alice"],"memberMay":["models"]}"#,
        ] {
            let r = read(bad, Some("alice"));
            assert!(matches!(r, Role::Member { problem: Some(_), .. }), "{bad}");
            assert!(Area::ALL.iter().all(|a| !r.may(*a)), "{bad}");
        }
    }

    #[test]
    fn uix21_a_file_that_others_can_change_is_not_followed() {
        let dir = std::env::temp_dir().join(format!("nexus-policy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("policy.json");
        assert_eq!(role_from(&file, &|_| true, Some("alice")), Role::Single, "no file, one person");
        std::fs::write(&file, draft(&["alice"], &[])).unwrap();
        assert_eq!(role_from(&file, &|_| true, Some("alice")), Role::Manager);
        // The file is safe, but its folder is not, and the other way round.
        for safe in [&file, &dir] {
            assert!(!role_from(&file, &|p| p == safe, Some("alice")).may(Area::Models));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
            assert!(!only_administrators_can_change(&file));
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(!role_from(&link, &|_| true, Some("alice")).may(Area::Models), "a link is not followed");
        }
        assert!(!role_from(&dir, &|_| true, Some("alice")).may(Area::Models), "a folder in its place");
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(account().is_some_and(|a| !a.is_empty()));
    }

    #[cfg(unix)]
    #[test]
    fn uix21_the_note_beside_a_models_folder_follows_its_rights() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("nexus-folder-use-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let is = |mode: u32| {
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(mode)).unwrap();
            folder_use(&dir)
        };
        assert_eq!(is(0o700), FolderUse::Private);
        assert_eq!(is(0o777), FolderUse::Open);
        assert_eq!(is(0o775), FolderUse::Open);
        // The temp folder of this test may itself be closed to others.
        assert!(matches!(is(0o755), FolderUse::Shared | FolderUse::Private));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(folder_use(&dir), FolderUse::Unknown);
    }

    /// The real place on the real system, for `scripts/shared-computer-check.sh`: the role must be the expected one.
    #[test]
    #[ignore = "needs the policy file of the computer; run by claude-rust/scripts/shared-computer-check.sh"]
    fn uix21_role_on_this_computer() {
        let want = std::env::var("NEXUS_TEST_ROLE").expect("NEXUS_TEST_ROLE");
        assert_eq!(role().to_value()["role"], want.as_str());
    }

    #[test]
    fn uix21_settings_are_looked_at_one_by_one() {
        assert_eq!(area_of_setting("chat.temperature", false), None);
        assert_eq!(area_of_setting("privacy.allowMatureModels", false), Some(Area::Safeguards));
        assert_eq!(area_of_setting("extras.otherAccounts", true), Some(Area::Features));
        assert_eq!(area_of_setting("extras.artex", false), None, "closing something is free");
        assert_eq!(area_of_setting("modelLibraryDir", true), Some(Area::Models));
        assert_eq!(area_of_setting("mcp.servers.x", true), Some(Area::Tools));
    }
}
