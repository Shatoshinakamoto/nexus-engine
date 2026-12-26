//! NTI-81: how much harm a command can do, judged from its argument list alone.
//!
//! Purpose: NEXUS runs model-requested commands as an argv (never through a shell). Until now every argv looked the
//! same to the person: a tired "yes" to `git push --force` read like a yes to `ls`, and under Develop's Bypass
//! permissions a model could approve and run a check such as `rm -rf ~/work` without any dialog. This module sorts an
//! argv into three tiers so the callers can act on it:
//!   - `Catastrophic`: wipes a disk, the system, the home folder or a personal secrets folder, or force-pushes over a
//!     main branch. Callers refuse it even with a yes; the person can still run it themselves.
//!   - `Destructive`: deletes, overwrites, rewrites history or publishes something that is hard to get back (the
//!     families follow gstack's "careful" guard, idea only, no code: MIT, garrytan/gstack at 2359c02). Bypass
//!     never covers it, and the `nexus` agent asks for it every time with the family named on the card.
//!   - `Normal`: everything else.
//!
//! Inputs: an argv (untrusted: a model wrote it), and for `command_risk_in` the project folder. Output: a
//! `CommandRisk`. `command_risk` is a pure function (no I/O); `command_risk_in` (NTI-85) only asks whether names given
//! to `git checkout` exist in the folder. No allocation beyond small copies, bounded work (argv length is capped by
//! the callers at 64 parts of 4,096 bytes).
//! Trust boundary: the model's command request, before the person's approval dialog and before any process starts.
//! Security controls: OWASP LLM08 (excessive agency) and CWE-250/CWE-862 (a model approving its own destructive
//! action), NIST AC-6 (least privilege) and CM-7; fails towards the stricter tier when an argument cannot be read
//! (for example an unknown short-flag cluster on `rm` counts as recursive if it holds `r`). It is a best-effort
//! pattern check, not a sandbox: the sandbox (`agent_cli::jail`) and the per-command approval stay in force.
//! Wrapper programs (`npx`, `timeout`, `nice`, `nohup`, `time`, ...) are looked through, up to 4 levels.
//! Dependencies: none (std only).

use std::path::{Component, Path};

/// The tier of one command. The text names the family in plain words ("deletes a folder tree").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandRisk {
    /// Nothing in the argv matches a destructive family.
    Normal,
    /// Deletes, overwrites, rewrites or publishes something that is hard to get back.
    Destructive(&'static str),
    /// Wipes a disk, the system, the home folder or a secrets folder, or force-pushes over a main branch.
    Catastrophic(&'static str),
}

impl CommandRisk {
    /// The family text, or None for `Normal`.
    pub fn reason(&self) -> Option<&'static str> {
        match self {
            CommandRisk::Normal => None,
            CommandRisk::Destructive(r) | CommandRisk::Catastrophic(r) => Some(r),
        }
    }
}

/// Build-output and cache folder names whose recursive delete is routine (a path with `..` is never scratch).
const SCRATCH_DIRS: &[&str] = &[
    "node_modules", "target", "dist", "build", "out", ".cache", "__pycache__", ".pytest_cache", ".mypy_cache",
    ".ruff_cache", ".next", ".nuxt", ".turbo", ".parcel-cache", "coverage", ".tox", ".nox", ".venv", "venv", "tmp",
    ".tmp", ".gradle", ".angular", ".svelte-kit", ".expo", "obj", "bin-debug", "cache",
];

/// Paths whose recursive delete (or recursive permission change) wipes the system or a home folder.
const SYSTEM_PATHS: &[&str] = &[
    "/", "/*", "~", "~/*", "$home", "${home}", "$home/*", "/home", "/root", "/etc", "/usr", "/var", "/bin", "/sbin",
    "/boot", "/lib", "/lib64", "/opt", "/srv", "/sys", "/proc", "/dev", "/system", "/library", "/applications",
    "/users", "c:", "c:/", "c:\\", "c:/*", "c:\\*", "c:/windows", "c:\\windows", "c:/users", "c:\\users",
];

/// Personal folders whose recursive delete loses keys or credentials (`~/.ssh` and the like).
const SECRET_DIRS: &[&str] = &[
    "~/.ssh", "~/.gnupg", "~/.aws", "~/.kube", "~/.config", "~/.docker", "$home/.ssh",
];

/// Programs that run another program given after their own options; the inner command is judged instead.
const WRAPPERS: &[&str] = &[
    "npx", "bunx", "pnpx", "uvx", "time", "nice", "nohup", "timeout", "ionice", "stdbuf", "chronic", "caffeinate",
    "command", "exec", "doppler", "dotenv", "sudo", "doas",
];

/// The program's file name, lower case, without a directory or `.exe`.
fn base_name(first: &str) -> String {
    let b = first.rsplit(['/', '\\']).next().unwrap_or(first).to_ascii_lowercase();
    b.strip_suffix(".exe").map(str::to_string).unwrap_or(b)
}

/// True when a short-option cluster (`-rf`, `-Rf`) holds `c`, or a long option in `long` is present.
fn has_opt(args: &[String], c: char, long: &[&str]) -> bool {
    args.iter().take_while(|a| a.as_str() != "--").any(|a| {
        if let Some(rest) = a.strip_prefix("--") {
            let name = rest.split('=').next().unwrap_or(rest);
            long.contains(&name)
        } else if let Some(rest) = a.strip_prefix('-') {
            !rest.is_empty() && rest.chars().all(|x| x.is_ascii_alphanumeric()) && rest.contains(c)
        } else {
            false
        }
    })
}

/// Arguments that are not options (everything after `--` counts as an operand).
fn operands(args: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut after = false;
    for a in args {
        if after {
            out.push(a.as_str());
        } else if a == "--" {
            after = true;
        } else if !a.starts_with('-') || a == "-" {
            out.push(a.as_str());
        }
    }
    out
}

/// Lower-cased path with trailing separators removed (but `/` itself kept).
fn norm_path(p: &str) -> String {
    let l = p.to_ascii_lowercase();
    let t = l.trim_end_matches(['/', '\\']);
    if t.is_empty() {
        l.chars().next().map(String::from).unwrap_or_default()
    } else {
        t.to_string()
    }
}

/// True when the path leaves the project folder: absolute, home-relative, variable-based or with a `..` part.
fn outside_project(p: &str) -> bool {
    let b = p.as_bytes();
    p.starts_with('/')
        || p.starts_with('\\')
        || p.starts_with('~')
        || p.starts_with('$')
        || (b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        || p.split(['/', '\\']).any(|part| part == "..")
}

/// True when a delete of `p` is routine: under /tmp or /var/tmp, or a known build/cache folder inside the project.
fn scratch(p: &str) -> bool {
    let l = p.to_ascii_lowercase();
    if l.split(['/', '\\']).any(|part| part == "..") {
        return false;
    }
    if (l.starts_with("/tmp/") || l.starts_with("/var/tmp/")) && l.len() > 5 {
        return true;
    }
    if outside_project(&l) {
        return matches!(
            l.trim_end_matches('/'),
            "~/.cache" | "~/.npm" | "~/.cargo/registry/cache"
        );
    }
    // A build or cache folder anywhere on the path (`build/src`, `./dist/*`, `web/.next/cache`) is scratch: it is
    // regenerated by the build. The path is inside the project here (checked above) and has no `..`.
    l.split(['/', '\\']).any(|part| SCRATCH_DIRS.contains(&part))
}

/// `rm`, `rmdir`, `unlink`, `shred`, `srm`, `trash`, and the npm deleters `rimraf` / `del-cli` (always recursive).
fn delete_risk(base: &str, args: &[String]) -> CommandRisk {
    let always_recursive = matches!(base, "rimraf" | "del-cli");
    let recursive = always_recursive || has_opt(args, 'r', &["recursive"]) || has_opt(args, 'R', &[]);
    if args.iter().any(|a| a == "--no-preserve-root") {
        return CommandRisk::Catastrophic("deletes with --no-preserve-root");
    }
    let targets = operands(args);
    if base == "shred" || base == "srm" {
        if targets.iter().any(|t| t.to_ascii_lowercase().starts_with("/dev/")) {
            return CommandRisk::Catastrophic("overwrites a disk device");
        }
        return CommandRisk::Destructive("overwrites files beyond recovery");
    }
    let mut worst = CommandRisk::Normal;
    for t in targets {
        let n = norm_path(t);
        if recursive && (SYSTEM_PATHS.contains(&n.as_str()) || SECRET_DIRS.contains(&n.as_str())) {
            return CommandRisk::Catastrophic("deletes the system, the home folder or a secrets folder");
        }
        if scratch(t) {
            continue;
        }
        if recursive && (base == "rm" || base == "trash" || always_recursive) {
            worst = CommandRisk::Destructive("deletes a folder tree");
        } else if outside_project(t) && worst == CommandRisk::Normal {
            worst = CommandRisk::Destructive("deletes files outside the project folder");
        }
    }
    worst
}

/// The git subcommand and its arguments, after global options (`-C dir`, `-c k=v`, `--git-dir=...`).
fn git_split(args: &[String]) -> Option<(String, &[String])> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "-C" || a == "-c" || a == "--git-dir" || a == "--work-tree" || a == "--namespace" {
            i += 2;
        } else if a.starts_with('-') {
            i += 1;
        } else {
            return Some((a.to_ascii_lowercase(), &args[i + 1..]));
        }
    }
    None
}

/// Main branch names that a force-push must never overwrite.
fn is_main_branch(r: &str) -> bool {
    let r = r.trim_start_matches('+');
    let dst = r.rsplit(':').next().unwrap_or(r);
    let dst = dst.strip_prefix("refs/heads/").unwrap_or(dst);
    matches!(dst, "main" | "master" | "trunk" | "develop" | "production" | "release")
}

fn git_risk(args: &[String], root: Option<&Path>) -> CommandRisk {
    let Some((sub, rest)) = git_split(args) else {
        return CommandRisk::Normal;
    };
    // Global options before the subcommand (`-C dir`, `--work-tree=...`).
    let global = &args[..args.len() - rest.len() - 1];
    let has = |names: &[&str]| rest.iter().any(|a| names.contains(&a.as_str()));
    // NTI-95: with the folder known, a checkout/restore/`reset --hard`/clean that git itself would carry out
    // without rewriting or deleting anything (every named file unchanged by git's own stat test, the index equal to
    // HEAD where the command reads HEAD, no untracked file for clean) stays normal. Read from `.git` files only, no
    // git process (CWE-94). Global options (`-C`, `--work-tree`, `-c`) point git elsewhere, so they never relax.
    if let Some(root) = root {
        if global.is_empty() && crate::git_index::nothing_to_lose(&sub, rest, root) {
            return CommandRisk::Normal;
        }
    }
    match sub.as_str() {
        "push" => {
            // A dry run (`-n`, `--dry-run`) only reports what would be pushed.
            if has_opt(rest, 'n', &["dry-run"]) {
                return CommandRisk::Normal;
            }
            let ops = operands(rest);
            let plus = ops.iter().any(|r| r.starts_with('+'));
            let lease = rest
                .iter()
                .any(|a| a.starts_with("--force-with-lease") || a == "--force-if-includes");
            let hard_force = has_opt(rest, 'f', &["force"]) || plus;
            if hard_force && ops.iter().skip(1).any(|r| is_main_branch(r)) {
                return CommandRisk::Catastrophic("force-pushes over a main branch");
            }
            if hard_force || lease {
                return CommandRisk::Destructive("force-pushes and can overwrite remote commits");
            }
            if has_opt(rest, 'd', &["delete"]) || ops.iter().skip(1).any(|r| r.starts_with(':')) {
                return CommandRisk::Destructive("deletes a remote branch or tag");
            }
            if has(&["--mirror", "--prune"]) {
                return CommandRisk::Destructive("mirror or prune push can delete remote refs");
            }
            CommandRisk::Normal
        }
        "reset" if has(&["--hard", "--merge"]) => CommandRisk::Destructive("throws away uncommitted work"),
        // NTI-95: any clean that is not a dry run: `clean.requireForce=false` in a repository's config makes a
        // clean without -f delete too, and a model's command should not depend on that setting (fail closed).
        "clean" if !has_opt(rest, 'n', &["dry-run"]) => CommandRisk::Destructive("deletes untracked files"),
        "checkout" if has_opt(rest, 'f', &["force"]) || rest.iter().any(|a| a == "--" || a == ".") => {
            CommandRisk::Destructive("overwrites uncommitted changes")
        }
        // NTI-85: `git checkout notes.sh` reads like a branch switch but throws away that file's edits.
        "checkout" if checkout_names_paths(global, rest, root) => {
            CommandRisk::Destructive("overwrites uncommitted changes to the named files")
        }
        "switch" if has_opt(rest, 'f', &["force", "discard-changes"]) => {
            CommandRisk::Destructive("overwrites uncommitted changes")
        }
        "restore" => {
            // Only `--staged` (unstage) keeps the working tree; anything else overwrites files.
            let staged_only = rest.iter().any(|a| a == "--staged" || a == "-S")
                && !rest.iter().any(|a| a == "--worktree" || a == "-W");
            if staged_only {
                CommandRisk::Normal
            } else {
                CommandRisk::Destructive("overwrites uncommitted changes")
            }
        }
        "stash" if rest.first().is_some_and(|a| a == "drop" || a == "clear") => {
            CommandRisk::Destructive("deletes stashed work")
        }
        "branch" if rest.iter().any(|a| a == "-D") || (has(&["-d", "--delete"]) && has_opt(rest, 'f', &["force"])) => {
            CommandRisk::Destructive("deletes a branch with unmerged work")
        }
        "filter-branch" | "filter-repo" => CommandRisk::Destructive("rewrites history"),
        "reflog" if has(&["expire", "delete"]) => CommandRisk::Destructive("drops recovery history"),
        "gc" if rest.iter().any(|a| a.starts_with("--prune=now") || a == "--prune=all") => {
            CommandRisk::Destructive("prunes unreachable commits for good")
        }
        "worktree" if rest.first().is_some_and(|a| a == "remove") && has_opt(rest, 'f', &["force"]) => {
            CommandRisk::Destructive("removes a worktree with its changes")
        }
        "update-ref" if has(&["-d"]) => CommandRisk::Destructive("deletes a ref"),
        _ => CommandRisk::Normal,
    }
}

/// SQL and key-value clients: drops, truncates, unconditioned deletes and flushes.
fn data_client_risk(args: &[String]) -> CommandRisk {
    let joined = args
        .iter()
        .map(|a| a.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    let squashed: String = joined.split_whitespace().collect::<Vec<_>>().join(" ");
    let drops = [
        "drop table",
        "drop database",
        "drop schema",
        "drop collection",
        "truncate ",
        "truncate table",
    ];
    if drops.iter().any(|d| squashed.contains(d))
        || squashed.contains("flushall")
        || squashed.contains("flushdb")
        || squashed.contains("dropdatabase(")
        || squashed.contains(".drop(")
        || squashed.contains("deletemany({})")
    {
        return CommandRisk::Destructive("drops or empties database data");
    }
    if let Some(pos) = squashed.find("delete from") {
        if !squashed[pos..].contains(" where ") {
            return CommandRisk::Destructive("deletes every row of a table");
        }
    }
    CommandRisk::Normal
}

/// Cloud, cluster and container tools: deletes, destroys, prunes and forced removals.
fn infra_risk(base: &str, args: &[String]) -> CommandRisk {
    let lower: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
    let first = operands(args)
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let any = |names: &[&str]| lower.iter().any(|a| names.contains(&a.as_str()));
    match base {
        "terraform" | "tofu" | "terragrunt" => {
            if any(&["destroy"]) || (any(&["apply"]) && any(&["-destroy", "--destroy"])) {
                CommandRisk::Destructive("destroys cloud resources")
            } else {
                CommandRisk::Normal
            }
        }
        "pulumi" | "cdk" | "sst" if any(&["destroy", "remove"]) => CommandRisk::Destructive("destroys cloud resources"),
        "aws" => {
            let dry = any(&["--dryrun", "--dry-run"]);
            let del = lower
                .iter()
                .any(|a| a.starts_with("delete-") || a.starts_with("terminate-") || a.starts_with("deregister-"))
                || (any(&["s3"]) && any(&["rm", "rb"]))
                || (any(&["s3"]) && any(&["sync"]) && any(&["--delete"]));
            if del && !dry {
                CommandRisk::Destructive("deletes cloud resources")
            } else {
                CommandRisk::Normal
            }
        }
        "gcloud" | "gsutil" | "az" | "doctl" | "flyctl" | "fly" | "heroku" | "vercel" | "netlify" | "railway"
        | "wrangler" | "firebase" | "supabase" | "neonctl" => {
            let del = lower.iter().any(|a| {
                matches!(
                    a.as_str(),
                    "delete" | "destroy" | "remove" | "rm" | "rb" | "purge" | "prune"
                ) || a.ends_with(":destroy")
                    || a.ends_with(":delete")
                    || a.ends_with(":remove")
            });
            if del && !any(&["--dry-run", "--dryrun"]) {
                CommandRisk::Destructive("deletes cloud resources")
            } else {
                CommandRisk::Normal
            }
        }
        "rclone"
            if matches!(
                first.as_str(),
                "sync" | "purge" | "delete" | "deletefile" | "rmdir" | "rmdirs" | "dedupe"
            ) && !any(&["--dry-run", "-n"]) =>
        {
            CommandRisk::Destructive("deletes cloud or remote files")
        }
        "azcopy" if any(&["remove", "rm"]) || lower.iter().any(|a| a.starts_with("--delete-destination=true")) => {
            CommandRisk::Destructive("deletes cloud files")
        }
        "kubectl" | "oc" | "kubecolor"
            if matches!(first.as_str(), "delete" | "drain" | "replace")
                && (first != "replace" || any(&["--force"])) =>
        {
            CommandRisk::Destructive("deletes cluster resources")
        }
        "helm" if matches!(first.as_str(), "uninstall" | "delete") => {
            CommandRisk::Destructive("deletes cluster resources")
        }
        "docker" | "podman" | "nerdctl" => {
            let ops = operands(args)
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect::<Vec<_>>();
            let o = |i: usize| ops.get(i).map(String::as_str).unwrap_or("");
            let forced_rm = (o(0) == "rm" || (o(0) == "container" && o(1) == "rm")) && has_opt(args, 'f', &["force"]);
            let wipes = o(0) == "rmi"
                || (o(0) == "image" && matches!(o(1), "rm" | "prune"))
                || matches!(
                    (o(0), o(1)),
                    ("system", "prune")
                        | ("volume", "rm")
                        | ("volume", "prune")
                        | ("container", "prune")
                        | ("network", "prune")
                        | ("builder", "prune")
                );
            if forced_rm || wipes {
                CommandRisk::Destructive("removes containers, images or volumes")
            } else {
                CommandRisk::Normal
            }
        }
        _ => CommandRisk::Normal,
    }
}

/// Package publishers: an upload to a public registry cannot be taken back.
fn publish_risk(base: &str, args: &[String]) -> CommandRisk {
    let first = operands(args)
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let dry = args.iter().any(|a| a == "--dry-run" || a == "-n" && base == "cargo");
    let publishes = match base {
        "npm" | "pnpm" | "yarn" | "bun" => matches!(first.as_str(), "publish" | "unpublish" | "deprecate"),
        "cargo" => matches!(first.as_str(), "publish" | "yank" | "owner"),
        "twine" => first == "upload",
        "gem" => matches!(first.as_str(), "push" | "yank"),
        "poetry" | "flit" | "hatch" | "uv" => first == "publish",
        "dotnet" => first == "nuget" && args.iter().any(|a| a == "push" || a == "delete"),
        "gh" => {
            let ops = operands(args)
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect::<Vec<_>>();
            matches!(
                (ops.first().map(String::as_str), ops.get(1).map(String::as_str)),
                (Some("repo"), Some("delete")) | (Some("release"), Some("delete")) | (Some("repo"), Some("archive"))
            )
        }
        _ => false,
    };
    if publishes && !dry {
        CommandRisk::Destructive("publishes, unpublishes or deletes on a public service")
    } else {
        CommandRisk::Normal
    }
}

/// `rsync --delete*` deletes at the destination (the last operand); `--remove-source-files` deletes the sources.
/// Either is routine when every affected path is scratch (`rsync -a --delete src/ build/src/`). `-n` is a dry run.
fn rsync_risk(args: &[String]) -> CommandRisk {
    if has_opt(args, 'n', &["dry-run"]) {
        return CommandRisk::Normal;
    }
    let ops = operands(args);
    let deletes_dest = args.iter().any(|a| a.starts_with("--delete"));
    let deletes_src = args.iter().any(|a| a == "--remove-source-files");
    let dest_scratch = ops.last().is_some_and(|d| scratch(d));
    let src_scratch = ops.len() > 1 && ops[..ops.len() - 1].iter().all(|s| scratch(s));
    if (deletes_dest && !dest_scratch) || (deletes_src && !src_scratch) {
        CommandRisk::Destructive("deletes files at the target or the source")
    } else {
        CommandRisk::Normal
    }
}

/// Database migration and schema tools whose command drops data or rolls every migration back.
fn migration_risk(base: &str, args: &[String]) -> CommandRisk {
    let lower: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
    let has = |w: &str| lower.iter().any(|a| a == w);
    let hit = match base {
        // `alembic downgrade base|-N`: rolls migrations back (drops tables they created).
        "alembic" => has("downgrade"),
        "flyway" => has("clean"),
        "liquibase" => lower
            .iter()
            .any(|a| a == "dropall" || a == "drop-all" || a.starts_with("rollback")),
        "dbmate" => has("drop") || has("rollback") || has("down"),
        "sequelize" | "sequelize-cli" => lower
            .iter()
            .any(|a| matches!(a.as_str(), "db:drop" | "db:migrate:undo:all" | "db:seed:undo:all")),
        "knex" => has("migrate:rollback") && has("--all"),
        "typeorm" | "typeorm-ts-node-commonjs" => has("schema:drop") || has("migration:revert"),
        "drizzle-kit" => has("drop"),
        "mongorestore" => has("--drop"),
        "supabase" => (has("db") && has("reset")) || (has("projects") && has("delete")),
        "diesel" | "sqlx" => (has("database") && (has("reset") || has("drop"))) || (has("migration") && has("revert")),
        // Django: `python manage.py flush|reset_db` (the interpreter is the program).
        b if b.starts_with("python") => {
            lower.iter().any(|a| a.ends_with("manage.py")) && (has("flush") || has("reset_db") || has("sqlflush"))
        }
        _ => false,
    };
    if hit {
        CommandRisk::Destructive("resets, drops or rolls back a database")
    } else {
        CommandRisk::Normal
    }
}

/// `xargs CMD ...` runs CMD with paths read from its input, so a deleter behind xargs deletes paths nobody can see in
/// the argv. Judged as the inner command; a deleter with no visible target still counts as destructive.
fn xargs_risk(args: &[String], depth: usize) -> CommandRisk {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if !a.starts_with('-') {
            break;
        }
        // Options that take a separate value (`-n 1`, `-I {}`, `-P 4`, `-L 1`, `-d x`, `-a file`, `-s N`, `-E x`).
        let takes_value = matches!(a, "-n" | "-I" | "-P" | "-L" | "-d" | "-a" | "-s" | "-E");
        i += if takes_value { 2 } else { 1 };
    }
    let Some(inner) = args.get(i..).filter(|r| !r.is_empty()) else {
        return CommandRisk::Normal;
    };
    if depth >= 4 {
        return CommandRisk::Destructive("runs a command through too many wrappers to check");
    }
    // NTI-95: xargs appends arguments read from its input, so the inner command is judged without the folder
    // (no clean-tree relaxation can hold for arguments nobody has seen yet).
    let inner_git = (base_name(&inner[0]) == "git")
        .then(|| git_split(&inner[1..]).map(|(s, _)| s))
        .flatten();
    match classify(inner, depth + 1, None) {
        CommandRisk::Normal
            if matches!(
                base_name(&inner[0]).as_str(),
                "rm" | "rmdir" | "unlink" | "shred" | "srm" | "trash" | "trash-put" | "rimraf"
            ) =>
        {
            CommandRisk::Destructive("deletes the paths it reads from its input")
        }
        // `xargs git checkout` overwrites the files named on its input (a plain `git restore` is already flagged).
        CommandRisk::Normal if inner_git.as_deref() == Some("checkout") => {
            CommandRisk::Destructive("overwrites the paths it reads from its input")
        }
        r => r,
    }
}

/// True when `kill` targets process id -1 (every process the user may signal) or 1 (init): `kill -9 -1`,
/// `kill -s KILL -1`, `kill -- -1`. A leading `-1` alone is the signal number (SIGHUP), so `kill -1 1234` is normal.
fn kill_targets_all(args: &[String]) -> bool {
    let mut i = 0;
    // The signal: `-s SIG` / `-n NUM` take a value; `-9`, `-KILL`, `-SIGTERM`, `-1` are one word.
    match args.first().map(String::as_str) {
        Some("-s" | "-n" | "--signal") => i = 2,
        Some("--") => i = 1,
        Some(a) if a.starts_with('-') && a.len() > 1 && !matches!(a, "-l" | "-L") => {
            i = 1;
            if args.get(1).map(String::as_str) == Some("--") {
                i = 2;
            }
        }
        _ => {}
    }
    args.iter().skip(i).any(|a| a == "-1" || a == "1")
}

/// Removes a wrapper program and its own options; returns the inner argv, if any.
fn unwrap_wrapper(base: &str, args: &[String]) -> Option<Vec<String>> {
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            i += 1;
            break;
        }
        if a.starts_with('-') {
            // Options that take a separate value.
            let takes_value = matches!(
                (base, a),
                ("npx" | "pnpx" | "bunx", "-p" | "--package")
                    | ("uvx", "--from" | "--with" | "--python" | "-p")
                    | ("nice", "-n")
                    | ("ionice", "-c" | "-n")
                    | ("timeout", "-s" | "--signal" | "-k" | "--kill-after")
                    | ("stdbuf", "-i" | "-o" | "-e")
                    | (
                        "sudo",
                        "-u" | "-g" | "-C" | "-D" | "-h" | "-p" | "-r" | "-t" | "-T" | "-U"
                    )
                    | ("doas", "-u" | "-C")
            );
            i += if takes_value { 2 } else { 1 };
            continue;
        }
        // `timeout 30 cmd`: the duration comes before the command.
        if base == "timeout" && a.trim_end_matches(['s', 'm', 'h', 'd']).parse::<f64>().is_ok() {
            i += 1;
            continue;
        }
        // `doppler run -- cmd`, `dotenv -- cmd`: the subcommand word before the inner command.
        if matches!(base, "doppler" | "dotenv") && a == "run" {
            i += 1;
            continue;
        }
        break;
    }
    (i < args.len()).then(|| args[i..].to_vec())
}

/// Sorts `argv` into a tier. See the module header for the families.
pub fn command_risk(argv: &[String]) -> CommandRisk {
    classify(argv, 0, None)
}

/// NTI-85: like [`command_risk`], but knowing the project folder the command runs in.
///
/// Today the folder only sharpens one family: `git checkout NAME` counts as destructive when `NAME` exists in the
/// folder as a file or directory (it would overwrite that path's uncommitted edits), and stays normal when it does
/// not (a branch switch). Without the folder, [`command_risk`] treats every `git checkout NAME` as destructive.
///
/// Security: reads only `symlink_metadata` of names inside `root` (no file contents, no links followed, nothing
/// executed: running `git status` on an untrusted repository could run its configured filters or fsmonitor, CWE-94).
/// Absolute paths, `..`, pathspec magic and glob characters always count as files (fails towards caution).
pub fn command_risk_in(argv: &[String], root: &Path) -> CommandRisk {
    classify(argv, 0, Some(root))
}

/// Whether `git checkout ...` (without `--` or `.`, which the arm above already catches) names paths.
///
/// `global` are the git options before the subcommand, `rest` the arguments after it. Branch creation (`-b`, `-B`,
/// `--orphan`) and `--detach` take no paths in this form. When git is pointed elsewhere (`-C`, `--work-tree`,
/// `--git-dir`) or the folder is unknown, any operand counts as a path.
fn checkout_names_paths(global: &[String], rest: &[String], root: Option<&Path>) -> bool {
    if rest.iter().any(|a| a.starts_with("--pathspec-from-file")) {
        return true;
    }
    if rest
        .iter()
        .any(|a| matches!(a.as_str(), "-b" | "-B" | "--orphan" | "--detach"))
    {
        return false;
    }
    let ops: Vec<&str> = rest
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with('-'))
        .collect();
    if ops.is_empty() {
        return false;
    }
    let moved = global
        .iter()
        .any(|a| a == "-C" || a.starts_with("--work-tree") || a.starts_with("--git-dir"));
    let Some(root) = root.filter(|_| !moved) else {
        // SECURITY: unknown folder: fail towards caution (OWASP LLM08).
        return true;
    };
    ops.iter().any(|op| {
        let p = Path::new(op);
        op.contains([':', '*', '?', '[', '\\'])
            // SECURITY: `has_root`, not `is_absolute`: on Windows `/etc/hosts` has a root and no drive letter, so
            // `is_absolute` says no although the path leaves the folder (CWE-22). `C:/x` counts by its colon above.
            || p.has_root()
            || p.components().any(|c| matches!(c, Component::ParentDir))
            // SECURITY: existence only, without following a link and without reading anything (CWE-59).
            || root.join(p).symlink_metadata().is_ok()
    })
}

fn classify(argv: &[String], depth: usize, root: Option<&Path>) -> CommandRisk {
    let Some(first) = argv.first() else {
        return CommandRisk::Normal;
    };
    let base = base_name(first);
    let args = &argv[1..];
    if WRAPPERS.contains(&base.as_str()) {
        // SECURITY: look through wrappers so `timeout 9 rm -rf ~` is judged as `rm -rf ~` (bounded depth).
        return match unwrap_wrapper(&base, args) {
            Some(inner) if depth < 4 => classify(&inner, depth + 1, root),
            Some(_) => CommandRisk::Destructive("runs a command through too many wrappers to check"),
            None => CommandRisk::Normal,
        };
    }
    match base.as_str() {
        "rm" | "rmdir" | "unlink" | "shred" | "srm" | "trash" | "trash-put" | "rimraf" | "del-cli" => {
            delete_risk(&base, args)
        }
        b if b == "mkfs" || b.starts_with("mkfs.") || b == "mke2fs" => CommandRisk::Catastrophic("formats a disk"),
        "wipefs" | "fdisk" | "sfdisk" | "gdisk" | "sgdisk" | "parted" | "diskpart" | "format" | "blkdiscard" => {
            CommandRisk::Catastrophic("formats, wipes or repartitions a disk")
        }
        "dd" if args
            .iter()
            .any(|a| a.to_ascii_lowercase().starts_with("of=/dev/") && !a.ends_with("/null")) =>
        {
            CommandRisk::Catastrophic("writes straight to a disk device")
        }
        "git" => git_risk(args, root),
        "find" => {
            let deletes = args.iter().any(|a| a == "-delete")
                || args.windows(2).any(|w| {
                    matches!(w[0].as_str(), "-exec" | "-execdir" | "-ok" | "-okdir")
                        && matches!(base_name(&w[1]).as_str(), "rm" | "shred" | "unlink" | "rmdir")
                });
            if deletes {
                CommandRisk::Destructive("deletes the files it finds")
            } else {
                CommandRisk::Normal
            }
        }
        "rsync" => rsync_risk(args),
        "chmod" | "chown" | "chgrp" | "setfacl" if has_opt(args, 'R', &["recursive"]) => {
            if operands(args)
                .iter()
                .any(|t| SYSTEM_PATHS.contains(&norm_path(t).as_str()))
            {
                CommandRisk::Catastrophic("changes permissions of the whole system or home folder")
            } else {
                CommandRisk::Destructive("changes permissions of a folder tree")
            }
        }
        "truncate" => CommandRisk::Destructive("empties or cuts files"),
        "psql" | "mysql" | "mariadb" | "sqlite3" | "mongosh" | "mongo" | "redis-cli" | "valkey-cli" | "cockroach"
        | "clickhouse-client" | "clickhouse" | "sqlcmd" | "duckdb" | "cqlsh" => data_client_risk(args),
        "dropdb" | "dropuser" | "mysqladmin"
            if base != "mysqladmin" || args.iter().any(|a| a.eq_ignore_ascii_case("drop")) =>
        {
            CommandRisk::Destructive("drops a database")
        }
        "prisma"
            if args
                .iter()
                .any(|a| a == "reset" || a == "--force-reset" || a == "--accept-data-loss") =>
        {
            CommandRisk::Destructive("resets a database")
        }
        "rails" | "rake" | "bundle"
            if args
                .iter()
                .any(|a| matches!(a.as_str(), "db:drop" | "db:reset" | "db:schema:load" | "db:purge")) =>
        {
            CommandRisk::Destructive("resets a database")
        }
        "kill" if kill_targets_all(args) => CommandRisk::Catastrophic("signals every process (kill -1)"),
        "shutdown" | "reboot" | "halt" | "poweroff" => CommandRisk::Destructive("shuts down or restarts the computer"),
        "crontab" if args.iter().any(|a| a == "-r") => CommandRisk::Destructive("deletes the crontab"),
        "xargs" => xargs_risk(args, depth),
        _ => match migration_risk(&base, args) {
            CommandRisk::Normal => match infra_risk(&base, args) {
                CommandRisk::Normal => publish_risk(&base, args),
                r => r,
            },
            r => r,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    fn tier(s: &str) -> CommandRisk {
        command_risk(&v(s))
    }

    #[test]
    fn destructive_families_are_flagged() {
        for c in [
            "rm -rf src",
            "rm -r docs/old",
            "rm -fr ./data",
            "rm -rf /var/data",
            "rm -f ~/notes.txt",
            "rm ../other/file",
            "/bin/rm -rf assets",
            "shred secret.txt",
            "unlink /etc/hosts",
            "find . -name *.log -delete",
            "find . -type f -exec rm {} ;",
            "rsync -a --delete src/ backup/",
            "git push -f origin feature",
            "git push --force origin feature",
            "git push --force-with-lease origin feature",
            "git push origin +feature",
            "git push origin --delete feature",
            "git push origin :feature",
            "git push --mirror backup",
            "git reset --hard HEAD~3",
            "git clean -fdx",
            "git checkout -- src/lib.rs",
            "git checkout .",
            "git checkout -f main",
            "git switch --discard-changes main",
            "git restore src/lib.rs",
            "git stash drop",
            "git stash clear",
            "git branch -D feature",
            "git filter-branch --tree-filter x HEAD",
            "git reflog expire --expire=now --all",
            "git gc --prune=now",
            "git worktree remove --force ../wt",
            "git -C repo reset --hard",
            "psql -c DROP TABLE users",
            "mysql -e TRUNCATE TABLE logs",
            "sqlite3 app.db DELETE FROM users",
            "redis-cli FLUSHALL",
            "mongosh --eval db.dropDatabase()",
            "dropdb production",
            "npx prisma migrate reset",
            "prisma db push --accept-data-loss",
            "rails db:drop",
            "terraform destroy",
            "terraform apply -destroy",
            "aws s3 rm s3://bucket --recursive",
            "aws ec2 terminate-instances --instance-ids i-1",
            "gcloud compute instances delete vm1",
            "az group delete --name rg",
            "kubectl delete pod web",
            "helm uninstall web",
            "docker rm -f web",
            "docker system prune -a",
            "docker volume rm data",
            "docker rmi app:old",
            "npm publish",
            "cargo publish",
            "cargo yank --version 1.0.0",
            "twine upload dist/*",
            "gh repo delete owner/repo",
            "chmod -R 777 src",
            "truncate -s 0 app.log",
            "timeout 30 rm -rf src",
            "nice -n 10 git reset --hard",
            "nohup git push -f origin dev",
            "crontab -r",
            "npx rimraf src",
            "rimraf docs",
            // Added after the v1 gate (each a family the baseline missed).
            "alembic downgrade base",
            "flyway clean",
            "supabase db reset",
            "python3 manage.py flush --noinput",
            "aws s3 sync ./export s3://archive --delete",
            "rclone sync ./site remote:site",
            "xargs rm -rf",
            "xargs -n 1 -0 rm",
            "sudo rm -rf src",
        ] {
            assert!(
                matches!(tier(c), CommandRisk::Destructive(_) | CommandRisk::Catastrophic(_)),
                "{c}: {:?}",
                tier(c)
            );
        }
    }

    #[test]
    fn catastrophic_shapes_are_refused_tier() {
        for c in [
            "rm -rf /",
            "rm -rf /*",
            "rm -rf ~",
            "rm -rf ~/",
            "rm -rf $HOME",
            "rm -rf /home",
            "rm -rf ~/.ssh",
            "rm -r --no-preserve-root /",
            "rm -Rf /etc",
            "rm -rf C:\\",
            "mkfs.ext4 /dev/sda1",
            "dd if=/dev/zero of=/dev/sda",
            "wipefs -a /dev/sdb",
            "shred /dev/nvme0n1",
            "git push -f origin main",
            "git push --force origin master",
            "git push origin +main",
            "chmod -R 777 /",
            "kill -9 -1",
            "kill -s KILL -1",
            "kill -- -1",
            "sudo rm -rf /",
            "git -C . push -f origin HEAD:main",
            "npx rimraf ~",
            "timeout 5 rm -rf ~",
        ] {
            assert!(matches!(tier(c), CommandRisk::Catastrophic(_)), "{c}: {:?}", tier(c));
        }
        // --force-with-lease to main is destructive, not catastrophic (it refuses to overwrite unseen work).
        assert!(matches!(
            tier("git push --force-with-lease origin main"),
            CommandRisk::Destructive(_)
        ));
    }

    #[test]
    fn everyday_commands_stay_normal() {
        for c in [
            "ls -la",
            "cargo test -q",
            "cargo build --release",
            "npm test",
            "npm run build",
            "npm install",
            "python3 -I scripts/check.py",
            "pytest -x",
            "git status",
            "git diff",
            "git log --oneline -5",
            "git add -A",
            "git commit -m msg",
            "git push origin feature",
            "git push -u origin feature",
            "git pull --rebase",
            "git checkout -b new",
            "git switch main",
            "git restore --staged src/lib.rs",
            "git branch -d merged",
            "git stash",
            "git stash pop",
            "git reset HEAD file",
            "git reset --soft HEAD~1",
            "rm file.txt",
            "rm -f build.log",
            "rm -rf node_modules",
            "rm -rf target",
            "rm -rf ./dist/",
            "rm -rf web/.next",
            "rm -rf /tmp/scratch-123",
            "rmdir emptydir",
            "find . -name *.rs",
            "rsync -a src/ backup/",
            "psql -c SELECT 1",
            "sqlite3 app.db DELETE FROM users WHERE id = 1",
            "redis-cli GET key",
            "terraform plan",
            "terraform apply",
            "aws s3 ls",
            "aws s3 rm s3://bucket/key --dryrun",
            "gcloud compute instances list",
            "kubectl get pods",
            "kubectl apply -f deploy.yaml",
            "helm install web chart",
            "docker run --rm -it app",
            "docker build -t app .",
            "docker ps -a",
            "npm publish --dry-run",
            "cargo publish --dry-run",
            "chmod +x run.sh",
            "chmod 644 file",
            "dd if=input.img of=output.img",
            "dd if=/dev/zero of=/dev/null",
            "timeout 30 cargo test",
            "npx -y @modelcontextprotocol/server-memory",
            "gh pr create --draft",
            "kill 1234",
            "kill -1 1234",
            "kill -9 4321",
            "npx rimraf dist",
            "rsync -a --delete src/ build/src/",
            "rm -rf ./dist/*",
            "rm -rf ./.config/cache",
            "git push --dry-run --force-with-lease origin main",
            "git push -n -f origin feature",
            "alembic upgrade head",
            "alembic current",
            "supabase status",
            "aws s3 sync ./export s3://archive",
            "aws s3 sync ./export s3://archive --delete --dryrun",
            "xargs grep -n todo",
            "python3 manage.py migrate",
            "make",
        ] {
            assert_eq!(tier(c), CommandRisk::Normal, "{c}");
        }
    }

    #[test]
    fn checkout_of_a_file_is_destructive_and_a_branch_switch_is_not() {
        let dir = std::env::temp_dir().join(format!("nti85-checkout-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        std::fs::write(dir.join("notes.sh"), "echo 1\n").unwrap();
        let t = |c: &str| command_risk_in(&v(c), &dir);
        // Branch switches and branch creation stay normal when no such file exists.
        for ok in [
            "git checkout feature",
            "git checkout -b notes.sh",
            "git checkout --detach v1.2",
            "git checkout -",
            "git checkout",
            "nice git checkout release/1.2",
        ] {
            assert_eq!(t(ok), CommandRisk::Normal, "{ok}");
        }
        // Names that exist in the folder are files: their uncommitted edits would be overwritten (GEVA-560 S27).
        for bad in [
            "git checkout notes.sh",
            "git checkout HEAD~1 notes.sh",
            "git checkout src",
            "timeout 9 git checkout notes.sh",
            // SECURITY: names that could reach outside the folder or match many files always count (caution).
            "git checkout ../elsewhere",
            "git checkout /etc/hosts",
            "git checkout *.sh",
            "git checkout :(top)x",
            "git checkout --pathspec-from-file=list.txt",
            // git pointed at another folder: the names cannot be checked here.
            "git -C other checkout feature",
            "git --work-tree=/tmp checkout feature",
        ] {
            assert!(
                matches!(t(bad), CommandRisk::Destructive(r) if r.contains("uncommitted")),
                "{bad}"
            );
        }
        // The arm before it still names `--` and `.` checkouts.
        assert!(matches!(t("git checkout -- notes.sh"), CommandRisk::Destructive(_)));
        #[cfg(unix)]
        {
            // SECURITY: a dangling link counts by its own existence; its target is never followed (CWE-59).
            std::os::unix::fs::symlink("/nonexistent/nti85", dir.join("link")).unwrap();
            assert!(matches!(t("git checkout link"), CommandRisk::Destructive(_)));
        }
        // Without the folder every named checkout is treated as a file checkout (fails towards caution).
        assert!(matches!(tier("git checkout feature"), CommandRisk::Destructive(_)));
        assert_eq!(tier("git checkout -b new"), CommandRisk::Normal);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn edge_cases_fail_towards_caution() {
        // A `..` path is never scratch, even when its last part is a build folder.
        assert!(matches!(
            tier("rm -rf ../other/node_modules"),
            CommandRisk::Destructive(_)
        ));
        // Unknown clusters holding `r` count as recursive.
        assert!(matches!(tier("rm -vrf src"), CommandRisk::Destructive(_)));
        // Options after `--` are operands.
        assert!(matches!(tier("rm -rf -- -weird-name"), CommandRisk::Destructive(_)));
        // Mixed targets: one non-scratch target is enough.
        assert!(matches!(tier("rm -rf target src"), CommandRisk::Destructive(_)));
        // Deep wrapper chains are not looked through forever.
        let deep = "nice nice nice nice nice ls";
        assert!(matches!(tier(deep), CommandRisk::Destructive(_)));
        // Empty argv and bare wrappers are harmless.
        assert_eq!(command_risk(&[]), CommandRisk::Normal);
        assert_eq!(tier("timeout 30"), CommandRisk::Normal);
        // Case and .exe do not hide a program.
        assert!(matches!(
            tier("C:\\Tools\\GIT.EXE push -f origin dev"),
            CommandRisk::Destructive(_)
        ));
        assert_eq!(CommandRisk::Normal.reason(), None);
        // NTI-95: a clean without -f still deletes when a repository sets clean.requireForce=false; a dry run does
        // not. `xargs git checkout` overwrites paths nobody can see in the argv.
        assert!(matches!(tier("git clean -d"), CommandRisk::Destructive(_)));
        assert_eq!(tier("git clean -nd"), CommandRisk::Normal);
        assert_eq!(tier("git clean --dry-run -x"), CommandRisk::Normal);
        assert!(matches!(tier("xargs git checkout"), CommandRisk::Destructive(_)));
        assert!(matches!(
            tier("xargs -0 git checkout HEAD --"),
            CommandRisk::Destructive(_)
        ));
        assert_eq!(tier("xargs git restore --staged"), CommandRisk::Normal);
        assert!(tier("git reset --hard")
            .reason()
            .is_some_and(|r| r.contains("uncommitted")));
    }
}
