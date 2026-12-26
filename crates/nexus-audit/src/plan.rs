//! File: crates/nexus-audit/src/plan.rs
//!
//! Purpose: turns a profile into an audit plan: which steps run, for which project types, with which isolation, and
//! for every step that cannot run the reason. The plan's digest covers everything that decides what will happen.
//! Inputs: a [`Profile`] and [`Options`] from the person. Outputs: a [`Plan`] (JSON).
//! Security: a plan needs a statement that the person owns the project or may audit it, and names one fixed folder
//! (NIST CA-8, AC-3); a changed plan has another digest, so an old approval does not fit it (CWE-367); steps that run
//! the project's code are marked and never start without that approval.
//! Dependencies: serde, serde_json, the catalogue.

use crate::catalog::{catalog, Tool};
use crate::profile::{DetectedType, Profile};
use crate::sandbox::{check_image, find_program, Available, Backend, Limits};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

pub const PLAN_SCHEMA: &str = "nexus-audit-plan/v1";

/// Why the person may audit this project.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Basis {
    /// "This is my own project."
    Own,
    /// "The owner allowed me to audit it."
    Authorized,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Depth {
    Quick,
    Standard,
    Deep,
}

impl Depth {
    pub fn parse(s: &str) -> Option<Depth> {
        match s {
            "quick" => Some(Depth::Quick),
            "standard" => Some(Depth::Standard),
            "deep" => Some(Depth::Deep),
            _ => None,
        }
    }
}

/// Settings of the kernel laboratory.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct KernelOptions {
    /// Kernel source tree the patches belong to; `None` when the audited folder is the tree itself.
    pub tree: Option<PathBuf>,
    /// Patch files or folders of `*.patch` / `*.diff`, applied in name order.
    pub patches: Vec<PathBuf>,
    /// `tiny`, `default`, or a configuration file.
    pub config: String,
    /// Extra `CONFIG_X=y` lines.
    pub config_lines: Vec<String>,
    /// Add KASAN, UBSAN, lock checking and friends.
    pub sanitizers: bool,
    /// C programs of the person, built and run inside the virtual machine as the regression tests of the patch.
    pub vm_tests: Vec<PathBuf>,
    pub vm_memory_mb: u32,
    pub boot_timeout_s: u64,
}

impl Default for KernelOptions {
    fn default() -> Self {
        KernelOptions {
            tree: None,
            patches: vec![],
            config: "tiny".into(),
            config_lines: vec![],
            sanitizers: true,
            vm_tests: vec![],
            vm_memory_mb: 1024,
            boot_timeout_s: 600,
        }
    }
}

/// What the person chose.
#[derive(Clone, Debug)]
pub struct Options {
    pub basis: Basis,
    pub statement: String,
    pub depth: Depth,
    /// Only these steps, when not empty.
    pub only: Vec<String>,
    pub rules_dir: Option<PathBuf>,
    pub advisory_db: Option<PathBuf>,
    /// Tool id -> image pinned by digest.
    pub images: BTreeMap<String, String>,
    pub limits: Limits,
    pub kernel: Option<KernelOptions>,
}

impl Options {
    /// A standard audit without images, rules or a kernel laboratory.
    pub fn new(basis: Basis, statement: &str) -> Options {
        Options {
            basis,
            statement: statement.into(),
            depth: Depth::Standard,
            only: vec![],
            rules_dir: None,
            advisory_db: None,
            images: BTreeMap::new(),
            limits: Limits::default(),
            kernel: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Step {
    /// Catalogue tool id.
    pub id: String,
    pub name: String,
    pub finds: String,
    pub licence: String,
    /// Project types that asked for it; empty = every project.
    pub because: Vec<String>,
    /// `built-in`, `process`, `container` or `vm`.
    pub isolation: String,
    pub backend: Option<Backend>,
    pub runs_project_code: bool,
    pub needs_approval: bool,
    /// `ready` or `skipped`.
    pub state: String,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Plan {
    pub schema: String,
    pub catalog_sha256: String,
    pub created_unix: u64,
    pub target: PathBuf,
    /// Digest of the project's file list at planning time.
    pub inventory_sha256: String,
    pub basis: Basis,
    pub statement: String,
    pub depth: Depth,
    pub types: Vec<DetectedType>,
    pub steps: Vec<Step>,
    pub rules_dir: Option<PathBuf>,
    pub advisory_db: Option<PathBuf>,
    pub images: BTreeMap<String, String>,
    pub limits: Limits,
    pub kernel: Option<KernelOptions>,
    pub notes: Vec<String>,
}

impl Plan {
    /// SHA-256 of the plan's JSON. Struct fields serialise in a fixed order and maps are sorted, so it is stable.
    pub fn digest(&self) -> String {
        crate::sha256_hex(&serde_json::to_vec(self).unwrap_or_default())
    }
    pub fn step(&self, id: &str) -> Option<&Step> {
        self.steps.iter().find(|s| s.id == id)
    }
}

fn isolation_rank(s: &str) -> u8 {
    match s {
        "vm" => 2,
        "container" => 1,
        _ => 0,
    }
}

/// Picks the backend for a tool: an image the person pinned, else a program on this computer in bubblewrap.
fn choose(tool: &Tool, opts: &Options, have: &Available) -> Result<Backend, String> {
    if opts.images.contains_key(&tool.id) {
        return if have.podman {
            Ok(Backend::Podman)
        } else if have.docker {
            Ok(Backend::Docker)
        } else {
            Err("an image was given, but neither Podman nor Docker answers".into())
        };
    }
    if find_program(&tool.bin).is_none() {
        return Err(format!(
            "{} is not installed, and no image was given for it",
            tool.bin
        ));
    }
    if have.bubblewrap {
        Ok(Backend::Bubblewrap)
    } else {
        Err(
            "no working isolation: install bubblewrap, or give a pinned image for Podman or Docker"
                .into(),
        )
    }
}

/// Builds the plan. Errors only when the options are not acceptable.
pub fn build(p: &Profile, opts: &Options, have: &Available) -> Result<Plan, String> {
    let statement = crate::clean(&opts.statement, 500);
    // SECURITY: no statement, no audit. It is recorded in the plan, the report and the record of the run.
    if statement.chars().count() < 10 {
        return Err(
            "say in one sentence why you may audit this project (at least 10 characters)".into(),
        );
    }
    for (tool, image) in &opts.images {
        if catalog().tool(tool).is_none() {
            return Err(format!("unknown tool: {}", crate::clean(tool, 60)));
        }
        check_image(image)?;
    }
    for id in &opts.only {
        if catalog().tool(id).is_none() {
            return Err(format!("unknown step: {}", crate::clean(id, 60)));
        }
    }
    let l = opts.limits;
    if !(1..=86_400).contains(&l.timeout_s)
        || !(256..=1_048_576).contains(&l.memory_mb)
        || !(1..=512).contains(&l.cpus)
    {
        return Err("limits: time 1-86400 s, memory 256-1048576 MB, processors 1-512".into());
    }
    if let Some(k) = &opts.kernel {
        crate::kernel::check_options(k)?;
    }

    // Tool id -> the types that ask for it, in catalogue order.
    let mut wanted: Vec<(&Tool, Vec<String>)> = Vec::new();
    for tool in &catalog().tools {
        let because: Vec<String> = p
            .types
            .iter()
            .filter(|d| {
                catalog()
                    .project_type(&d.id)
                    .is_some_and(|t| t.tools.contains(&tool.id))
            })
            .map(|d| d.id.clone())
            .collect();
        let builtin_for_all = tool.parser == "builtin";
        if !because.is_empty()
            || builtin_for_all
            || catalog().always.contains(&tool.id)
            || opts.only.contains(&tool.id)
        {
            wanted.push((tool, because));
        }
    }
    let kernel_tree =
        p.has("linux-kernel") || opts.kernel.as_ref().is_some_and(|k| k.tree.is_some());
    let mut steps = Vec::new();
    for (tool, because) in wanted {
        if !opts.only.is_empty() && !opts.only.contains(&tool.id) {
            continue;
        }
        if opts.only.is_empty() && Depth::parse(&tool.depth).is_some_and(|d| d > opts.depth) {
            continue;
        }
        let strongest = because
            .iter()
            .filter_map(|id| catalog().project_type(id))
            .map(|t| t.isolation.as_str())
            .max_by_key(|i| isolation_rank(i))
            .unwrap_or("process");
        let mut s = Step {
            id: tool.id.clone(),
            name: tool.name.clone(),
            finds: tool.finds.clone(),
            licence: tool.licence.clone(),
            because,
            isolation: "built-in".into(),
            backend: None,
            runs_project_code: tool.runs_project_code,
            needs_approval: tool.runs_project_code,
            state: "ready".into(),
            reason: String::new(),
        };
        let verdict = match tool.parser.as_str() {
            "builtin" => Ok(()),
            "kernel" => {
                s.isolation = if tool.id == "kernel-boot" {
                    "vm"
                } else {
                    "process"
                }
                .into();
                s.backend = Some(Backend::Bubblewrap);
                crate::kernel::readiness(&tool.id, kernel_tree, opts.kernel.as_ref(), have)
            }
            _ => {
                let missing = match tool.needs.as_str() {
                    "rules" if opts.rules_dir.is_none() => Some("needs a folder of rules (--rules): runs have no network"),
                    "advisory-db" if opts.advisory_db.is_none() => {
                        Some("needs a downloaded advisory database (--advisory-db): runs have no network")
                    }
                    _ => None,
                };
                match missing {
                    Some(m) => Err(m.to_string()),
                    None => choose(tool, opts, have).and_then(|b| {
                        s.backend = Some(b);
                        s.isolation = if b == Backend::Bubblewrap { "process" } else { "container" }.into();
                        // SECURITY: a type may ask for more isolation than bubblewrap gives when its code runs.
                        if tool.runs_project_code && isolation_rank(&s.isolation) < isolation_rank(strongest) {
                            return Err(format!("this project type runs its code only in a {strongest}; give a pinned image"));
                        }
                        Ok(())
                    }),
                }
            }
        };
        if let Err(why) = verdict {
            s.state = "skipped".into();
            s.reason = why;
        }
        steps.push(s);
    }
    let mut notes = have.notes.clone();
    if p.truncated {
        notes.push(
            "The file list is incomplete: the project has more files than one audit reads.".into(),
        );
    }
    if p.links_skipped > 0 {
        notes.push(format!("{} links were not followed.", p.links_skipped));
    }
    Ok(Plan {
        schema: PLAN_SCHEMA.into(),
        catalog_sha256: crate::catalog::CATALOG_SHA256.into(),
        created_unix: crate::unix_now(),
        target: p.root.clone(),
        inventory_sha256: p.inventory_sha256.clone(),
        basis: opts.basis,
        statement,
        depth: opts.depth,
        types: p.types.clone(),
        steps,
        rules_dir: opts.rules_dir.clone(),
        advisory_db: opts.advisory_db.clone(),
        images: opts.images.clone(),
        limits: opts.limits,
        kernel: opts.kernel.clone(),
        notes,
    })
}

/// Checks a plan that was read from a file.
pub fn check(plan: &Plan) -> Result<(), String> {
    if plan.schema != PLAN_SCHEMA || plan.catalog_sha256 != crate::catalog::CATALOG_SHA256 {
        return Err("this plan was made by another version; plan again".into());
    }
    if plan.statement.chars().count() < 10 {
        return Err("the plan has no statement of authorization".into());
    }
    for (tool, image) in &plan.images {
        check_image(image).map_err(|e| format!("{}: {e}", crate::clean(tool, 60)))?;
    }
    for s in &plan.steps {
        let tool = catalog()
            .tool(&s.id)
            .ok_or("the plan names an unknown step")?;
        // SECURITY: a plan file edited by hand cannot switch off an approval (CWE-863).
        if tool.runs_project_code && !s.needs_approval {
            return Err(format!("step {} must keep its approval", tool.id));
        }
    }
    if let Some(k) = &plan.kernel {
        crate::kernel::check_options(k)?;
    }
    Ok(())
}
