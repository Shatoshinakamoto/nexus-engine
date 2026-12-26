//! `nexus teleport` -- move a git checkout to another of your machines, and ask which machine fits a job.
//!
//! Purpose: SHP-18 (docs/roadmap/SHEPRD-CONCEPTS-PLAN.md), the engine half. The work itself is done by the P2P-AI node
//! program that NEXUS already runs for "join a gateway": `p2p-node --teleport-op ...` (pack, send, accept, unpack,
//! confirm, status) and `p2p-node --fleet-op dispatch` (`where`). This file only finds that program, adds the node's
//! own identity when none is named, and hands over the terminal, so the program asks its own questions.
//!
//! Inputs / trust boundaries: the person's command line. `NEXUS_SUPERVISOR_DIR` (else the folder of `nexus`) says where
//! the program is; `NEXUS_P2P_NODE_DIR` where the node's `node.json` is. Outputs: the program's output and exit code.
//!
//! Security controls: CWE-78 / CWE-88 (argument list, no shell; only the node's teleport, fleet, relay and config
//! arguments pass, so no other mode of the program can be asked for), CWE-426 / CWE-427 (the program comes from one
//! absolute folder, never from PATH, and on Unix neither it nor the folder may be writable by others), OWASP LLM06 (an
//! agent's command cannot start it: it sends files to another machine). The program itself scans for secrets, shows
//! what would leave and asks before anything does.
//!
//! Dependencies: Rust standard library.

use std::path::{Path, PathBuf};
use std::process::Command;

const OPS: [&str; 6] = ["pack", "send", "accept", "unpack", "confirm", "status"];
const PROGRAM: &str = if cfg!(windows) {
    "p2p-node.exe"
} else {
    "p2p-node"
};

/// The help text.
pub const USAGE: &str = "\
nexus teleport pack|send|accept|unpack|confirm|status [--teleport-... --fleet-... --relays-... arguments]
nexus teleport where [--fleet-label L] [--fleet-model M] [--fleet-min-vram-gb N] [--fleet-log FILE] [--json]

Moves a git checkout, with unpushed commits and uncommitted changes, to another of your machines, after it has
shown what leaves and you typed yes. `where` asks your gateway which machine fits a job best; it starts nothing.
The arguments are those of `p2p-node --teleport-op` (P2P-AI: docs/commands/p2pnode-teleport.md).
The node program is taken from NEXUS_SUPERVISOR_DIR, else from the folder of `nexus`. Without --config or
--fleet-key, node.json in NEXUS_P2P_NODE_DIR is used.
";

/// Turns the words after `nexus teleport` into the node program's arguments.
///
/// `node_config` is the node's own `node.json`, used when neither `--config` nor `--fleet-key` is named (for `status`,
/// which uses no key, never).
///
/// Errors: an unknown action, an argument of another mode, a single-dash spelling (the program would take it).
pub fn node_args(args: &[String], node_config: Option<&Path>) -> Result<Vec<String>, String> {
    let (op, rest) = args
        .split_first()
        .ok_or("say what to do: pack, send, accept, unpack, confirm, status or where")?;
    let mut out: Vec<String> = match op.as_str() {
        "where" => vec!["--fleet-op".into(), "dispatch".into()],
        o if OPS.contains(&o) => vec!["--teleport-op".into(), o.into()],
        _ => {
            return Err(
                "unknown action: use pack, send, accept, unpack, confirm, status or where".into(),
            )
        }
    };
    for a in rest {
        if let Some(flag) = a.strip_prefix("--") {
            let name = flag.split('=').next().unwrap_or("");
            let allowed = name.starts_with("teleport-") && name != "teleport-op"
                || name.starts_with("fleet-") && name != "fleet-op"
                || name.starts_with("relays-")
                || matches!(name, "allow-private-relay" | "config")
                || name == "json" && op == "where";
            if !allowed {
                return Err(format!("{a:?} is not an argument of `nexus teleport {op}`"));
            }
        } else if a.starts_with('-') {
            return Err("write arguments with two dashes".into());
        }
        out.push(a.clone());
    }
    let has = |n: &str| rest.iter().any(|a| a.split('=').next() == Some(n));
    if op != "status" && !has("--config") && !has("--fleet-key") {
        if let Some(c) = node_config {
            out.push("--config".into());
            out.push(c.display().to_string());
        }
    }
    Ok(out)
}

/// The node program in `dir`, if it is there and nobody else can change it.
///
/// Errors: a relative folder, no program, or (Unix) a folder or file that the group or others can write (CWE-427).
pub fn program_in(dir: &Path) -> Result<PathBuf, String> {
    if !dir.is_absolute() {
        return Err("the program folder must be an absolute path".into());
    }
    let p = dir.join(PROGRAM);
    let meta = std::fs::metadata(&p)
        .ok()
        .filter(|m| m.is_file())
        .ok_or_else(|| format!("{PROGRAM} is not in {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let folder =
            std::fs::metadata(dir).map_err(|_| "the program folder cannot be read".to_string())?;
        if (meta.permissions().mode() | folder.permissions().mode()) & 0o022 != 0 {
            return Err(format!(
                "{} or its folder can be changed by others; it is not started",
                p.display()
            ));
        }
    }
    let _ = meta;
    Ok(p)
}

/// Refuses `nexus teleport ...` as a command of an agent.
pub fn agent_refusal_for(argv: &[String]) -> Option<&'static str> {
    let base = argv
        .first()?
        .rsplit(['/', '\\'])
        .next()?
        .to_ascii_lowercase();
    (base.trim_end_matches(".exe") == "nexus" && argv.iter().skip(1).any(|a| a == "teleport"))
        .then_some("Only the person moves a workspace to another machine.")
}

/// Runs `nexus teleport`; the result is the exit code.
pub fn cli_main(args: &[String]) -> u8 {
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return if args.is_empty() { 2 } else { 0 };
    }
    let fail = |m: &str| {
        eprintln!("nexus teleport: {m}");
        2
    };
    // SECURITY: it sends files to another machine, so an agent's terminal cannot start it (OWASP LLM06).
    if crate::automations::agent_refusal().is_some() {
        return fail(
            "only the person moves a workspace to another machine; run it in your own terminal",
        );
    }
    let env_dir = |k: &str| {
        std::env::var_os(k)
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    };
    let node_config = env_dir("NEXUS_P2P_NODE_DIR")
        .filter(|d| d.is_absolute())
        .map(|d| d.join("node.json"))
        .filter(|p| p.is_file());
    let node = match node_args(args, node_config.as_deref()) {
        Ok(a) => a,
        Err(e) => return fail(&e),
    };
    let dir = env_dir("NEXUS_SUPERVISOR_DIR").or_else(|| {
        std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(Path::to_path_buf))
    });
    let Some(dir) = dir else {
        return fail("cannot tell where the node program is; set NEXUS_SUPERVISOR_DIR");
    };
    let program = match program_in(&dir) {
        Ok(p) => p,
        Err(e) => {
            return fail(&format!(
                "{e} (set NEXUS_SUPERVISOR_DIR to the folder that holds it)"
            ))
        }
    };
    // SECURITY: an argument list, no shell; the terminal is handed over, so the program's own questions reach the person.
    match Command::new(program).args(node).status() {
        Ok(s) => s.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(1),
        Err(_) => fail("the node program could not be started"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn only_teleport_and_fleet_arguments_pass() {
        let cfg = Path::new("/n/node.json");
        assert_eq!(
            node_args(&v("pack --teleport-from /r --fleet-log /f"), Some(cfg)).unwrap(),
            v("--teleport-op pack --teleport-from /r --fleet-log /f --config /n/node.json")
        );
        assert_eq!(
            node_args(&v("status --fleet-log /f"), Some(cfg)).unwrap(),
            v("--teleport-op status --fleet-log /f")
        );
        assert_eq!(
            node_args(&v("send --fleet-key=/k"), Some(cfg)).unwrap(),
            v("--teleport-op send --fleet-key=/k")
        );
        assert_eq!(
            node_args(&v("where --json"), None).unwrap(),
            v("--fleet-op dispatch --json")
        );
        for bad in [
            "",
            "run",
            "pack --teleport-op accept",
            "where --fleet-op add",
            "pack --host-op serve",
            "pack --ci-op offer",
            "pack -config x",
            "pack --json",
            "pack -teleport-yes",
        ] {
            assert!(node_args(&v(bad), Some(cfg)).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_program_comes_from_a_folder_others_cannot_change() {
        let d = std::env::temp_dir().join(format!(
            "nexus-tp-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&d).unwrap();
        assert!(program_in(Path::new("rel")).is_err());
        assert!(program_in(&d).is_err(), "no program");
        std::fs::write(d.join(PROGRAM), "x").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path, m| {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
            };
            mode(&d, 0o700);
            mode(&d.join(PROGRAM), 0o700);
            assert!(program_in(&d).is_ok());
            mode(&d.join(PROGRAM), 0o722);
            assert!(program_in(&d).is_err());
        }
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_agent_cannot_start_it() {
        assert!(agent_refusal_for(&v("nexus teleport send")).is_some());
        assert!(agent_refusal_for(&v("/usr/bin/nexus teleport pack")).is_some());
        assert!(agent_refusal_for(&v("cargo test teleport")).is_none());
    }
}
