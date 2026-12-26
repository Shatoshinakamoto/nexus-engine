//! File: claude-rust/core/tests/fqk_ide_start.rs
//!
//! Purpose: starts a real program the way the Open button does (plan row FQK-3, launch rules in section 4.3), on
//!          Windows and on Linux, and compares what the program sees with the rules. The stand-in for the IDE is a copy
//!          of this test program under the name of the IDE's program: started under that name it writes down its
//!          arguments, its environment and its folder, and ends.
//! Inputs:  none (its own file and a temporary folder that is removed at the end).
//! Outputs: one line per check; exit code 0 when every check passed.
//! Security controls tested: CWE-526 (exact environment), CWE-88 (no arguments), CWE-367 (a held file cannot be
//!          swapped), CWE-59 (links and junctions refused), CWE-732 (a program that others can change is refused).
//! Dependencies: claude_rust_core, serde_json. No test harness, because the copy must not run a harness.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use claude_rust_core::ide_choice::PROGRAM;
use claude_rust_core::ide_program::{blocked_name, check, ended_quickly, start, start_env, Problem};
use serde_json::{json, Value};

const SEEN: &str = "seen.json";

/// The part of the IDE: writes what it was given into its own folder.
fn stand_in(me: &Path) -> ExitCode {
    let env: Vec<(String, String)> = std::env::vars_os()
        .map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned()))
        // Windows keeps the folder of each drive in hidden entries such as `=C:`.
        .filter(|(k, _)| !k.starts_with('='))
        .collect();
    let seen = json!({ "args": std::env::args().count() - 1, "env": env, "folder": std::env::current_dir().unwrap() });
    let to = me.with_file_name(SEEN);
    std::fs::write(to.with_extension("part"), seen.to_string()).unwrap();
    std::fs::rename(to.with_extension("part"), to).unwrap();
    // A file beside the program says how it ends.
    match std::fs::read_to_string(me.with_file_name("end")).ok().and_then(|t| t.trim().parse::<u8>().ok()) {
        Some(code) => ExitCode::from(code),
        None => {
            std::thread::sleep(Duration::from_secs(4));
            ExitCode::SUCCESS
        }
    }
}

/// Removes the test folder also when a check fails.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let until = Instant::now() + Duration::from_secs(10);
        // Windows keeps the file of a running program; the stand-in ends after four seconds.
        while std::fs::remove_dir_all(&self.0).is_err() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

fn problem(path: &Path, profile: &Path) -> Problem {
    check(path, PROGRAM, profile).expect_err("this program must be refused")
}

/// Starts the program once and returns what it saw and how it ended.
fn open(program: &Path, profile: &Path, env: &[(OsString, OsString)]) -> (Value, Option<Option<i32>>) {
    let seen = program.with_file_name(SEEN);
    let _ = std::fs::remove_file(&seen);
    let checked = check(program, PROGRAM, profile).expect("the program passes the checks");
    let child = start(&checked, env, profile).expect("the program starts");
    let ended = ended_quickly(child, Duration::from_millis(1_500));
    let until = Instant::now() + Duration::from_secs(20);
    while !seen.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    (serde_json::from_slice(&std::fs::read(&seen).expect("the program wrote its file")).unwrap(), ended)
}

fn main() -> ExitCode {
    let me = std::env::current_exe().unwrap();
    if me.file_name().is_some_and(|n| n == PROGRAM) {
        return stand_in(&me);
    }
    // The temporary folder of the person lies inside the person's profile on Windows, as an installed IDE does.
    let temp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
    let temp = PathBuf::from(temp.to_string_lossy().trim_start_matches(r"\\?\"));
    let folder = Folder(temp.join(format!("nexus-ide-start-{}", std::process::id())));
    let home = folder.0.clone();
    std::fs::create_dir_all(&home).unwrap();
    // An installed IDE lies in the person's profile, which other accounts cannot change. The temporary folder of a
    // test run can lie on a drive where they can, and the checks rightly refuse a program there (PC run W-1,
    // 2026-12-26). So this folder is closed first, as a profile is.
    #[cfg(windows)]
    claude_rust_core::winacl::restrict_dir_to_owner(&home).unwrap();
    std::fs::create_dir_all(home.join("app")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for part in [home.clone(), home.join("app")] {
            std::fs::set_permissions(part, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    let program = home.join("app").join(PROGRAM);
    std::fs::copy(&me, &program).unwrap();
    // Values that must stay behind. Nothing else runs in this process yet.
    std::env::set_var("NEXUS_TEST_ONLY", "1");
    std::env::set_var("SOME_API_TOKEN", "not a real one");

    // 1. No arguments, the person's folder, and exactly the environment that the rules allow.
    std::fs::write(program.with_file_name("end"), "0").unwrap();
    let env = start_env(&home).unwrap();
    assert!(env.iter().all(|(name, _)| !blocked_name(&name.to_string_lossy())));
    let (seen, ended) = open(&program, &home, &env);
    let text = |pairs: Vec<(String, String)>| {
        // Windows does not tell upper and lower case apart in names and keeps them sorted.
        let mut all: Vec<_> = pairs.into_iter().map(|(k, v)| (if cfg!(windows) { k.to_uppercase() } else { k }, v)).collect();
        all.sort();
        all
    };
    let wanted = env.iter().map(|(k, v)| (k.to_string_lossy().into_owned(), v.to_string_lossy().into_owned())).collect();
    assert_eq!(text(serde_json::from_value(seen["env"].clone()).unwrap()), text(wanted));
    assert_eq!((&seen["args"], ended), (&json!(0), Some(Some(0))));
    assert_eq!(std::fs::canonicalize(seen["folder"].as_str().unwrap()).unwrap(), std::fs::canonicalize(&home).unwrap());
    println!("ok: no arguments, the right folder, {} environment names and no other", env.len());

    // 2. An early end is seen with its code.
    std::fs::write(program.with_file_name("end"), "3").unwrap();
    assert_eq!(open(&program, &home, &env).1, Some(Some(3)));
    println!("ok: an early end is reported");

    // 3. A program that keeps running is left alone.
    std::fs::remove_file(program.with_file_name("end")).unwrap();
    assert_eq!(open(&program, &home, &env).1, None);
    println!("ok: a running program is left alone");
    std::thread::sleep(Duration::from_secs(4));

    // 4. A folder link in the path is refused (a junction on Windows, which needs no special rights).
    let link = home.join("link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(home.join("app"), &link).unwrap();
    #[cfg(windows)]
    run("cmd", &["/D", "/C", "mklink", "/J", link.to_str().unwrap(), home.join("app").to_str().unwrap()]);
    assert_eq!(problem(&link.join(PROGRAM), &home), Problem::Link);
    println!("ok: a path through a link is refused");

    // 5. A program that every account may change is refused.
    #[cfg(unix)]
    run("chmod", &["o+w", program.to_str().unwrap()]);
    // S-1-1-0 is "Everyone" in every language of Windows.
    #[cfg(windows)]
    run("icacls", &[program.to_str().unwrap(), "/grant", "*S-1-1-0:(W)"]);
    assert_eq!(problem(&program, &home), Problem::OthersCanChange);
    println!("ok: a program that others can change is refused");

    // 6. The same for a folder above it.
    let second = home.join("open");
    std::fs::create_dir(&second).unwrap();
    std::fs::copy(&me, second.join(PROGRAM)).unwrap();
    #[cfg(unix)]
    run("chmod", &["700", second.to_str().unwrap()]);
    check(&second.join(PROGRAM), PROGRAM, &home).expect("a plain copy passes");
    #[cfg(unix)]
    run("chmod", &["o+w", second.to_str().unwrap()]);
    #[cfg(windows)]
    run("icacls", &[second.to_str().unwrap(), "/grant", "*S-1-1-0:(W)"]);
    assert_eq!(problem(&second.join(PROGRAM), &home), Problem::OthersCanChange);
    println!("ok: a folder that others can change is refused");
    println!("all checks passed");
    ExitCode::SUCCESS
}

/// Runs one system tool with fixed arguments for the preparation of a check.
fn run(tool: &str, args: &[&str]) {
    let out = Command::new(tool).args(args).output().unwrap();
    assert!(out.status.success(), "{tool}: {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}
