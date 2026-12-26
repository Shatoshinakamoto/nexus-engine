// =============================================================================
// File: crates/nexus-sheet/src/bin/nexus-sheet.rs
// Purpose: `nexus-sheet` command (rows OMS-E1, OMS-E3, OMS-E8; docs/commands/nexus-sheet.md):
//            nexus-sheet lint   FILE [--json]                          check, every error at once
//            nexus-sheet print  FILE [--exact|--concise|--json]        calculate and print every sheet
//            nexus-sheet eval   [FILE] EXPR [--exact|--concise]        one formula, optionally against a file
//            nexus-sheet render TEMPLATE [--now DATE] [--out FILE | --check FILE]   a Markdown report
// Inputs:  file paths and formula text from the command line (UNTRUSTED content; the paths are the caller's own).
// Outputs: stdout tables/values/pages, stderr diagnostics; `render --out` writes one file. Exit 0 clean, 1 errors in
//          the sheet or a stale page, 2 usage or I/O error.
// Security controls: file size checked from metadata before reading (CWE-400); only regular files are read
//          (no devices or FIFOs); a template's sheet files stay under the template's own folder, links resolved
//          (CWE-22, CWE-59); unknown options are refused (CWE-636); no network, no shell.
// Dependencies: nexus-sheet library, serde_json (output only).
// =============================================================================

use nexus_sheet::{expr, inspect, render, sheet, Book, Style};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: nexus-sheet lint FILE [--json]
       nexus-sheet print FILE [--exact | --concise | --json]
       nexus-sheet eval [FILE] EXPR [--exact | --concise]
       nexus-sheet render TEMPLATE [--now YYYY-MM-DD] [--out FILE | --check FILE]";

/// Reads a sheet file after checking it is a regular file under the size cap.
fn read(path: &Path) -> Result<String, String> {
    let name = path.display();
    let meta = std::fs::metadata(path).map_err(|e| format!("{name}: {e}"))?;
    // SECURITY: refuse non-regular files and oversized input before reading (CWE-400).
    if !meta.is_file() {
        return Err(format!("{name}: not a regular file"));
    }
    if meta.len() > sheet::MAX_FILE as u64 {
        return Err(format!("{name}: larger than {} bytes", sheet::MAX_FILE));
    }
    std::fs::read_to_string(path).map_err(|e| format!("{name}: {e}"))
}

fn report(file: &str, diags: &[sheet::Diag]) -> ExitCode {
    for d in diags {
        eprintln!("{}", d.render(file));
    }
    if diags.is_empty() {
        ExitCode::SUCCESS
    } else {
        eprintln!("{} error(s)", diags.len());
        ExitCode::from(1)
    }
}

/// The command line: words, and the options each command takes.
struct Args {
    words: Vec<String>,
    style: Style,
    json: bool,
    now: Option<String>,
    out: Option<String>,
    check: Option<String>,
}

/// Reads the command line. SECURITY: an option a command does not take stops the tool (CWE-636).
fn args() -> Result<Args, String> {
    let mut a = Args {
        words: vec![],
        style: Style::Plain,
        json: false,
        now: None,
        out: None,
        check: None,
    };
    let mut given: Vec<&str> = vec![];
    let mut it = std::env::args().skip(1);
    while let Some(w) = it.next() {
        let mut value = || it.next().ok_or_else(|| USAGE.to_string());
        match w.as_str() {
            "--exact" => (a.style, _) = (Style::Exact, given.push("style")),
            "--concise" => (a.style, _) = (Style::Concise, given.push("style")),
            "--json" => (a.json, _) = (true, given.push("json")),
            "--now" => (a.now, _) = (Some(value()?), given.push("now")),
            "--out" => (a.out, _) = (Some(value()?), given.push("file")),
            "--check" => (a.check, _) = (Some(value()?), given.push("file")),
            // A formula may start with a minus sign, but never with two.
            o if o.starts_with("--") => return Err(USAGE.into()),
            _ => a.words.push(w),
        }
    }
    let allowed: &[&str] = match a.words.first().map(String::as_str) {
        Some("lint") => &["json"],
        Some("print") if a.json => &["json"],
        Some("print") | Some("eval") => &["style"],
        Some("render") => &["now", "file"],
        _ => &[],
    };
    let twice = (1..given.len()).any(|i| given[..i].contains(&given[i]));
    if twice || given.iter().any(|g| !allowed.contains(g)) {
        return Err(USAGE.into());
    }
    Ok(a)
}

fn check_or_print(a: &Args, file: &str) -> Result<ExitCode, String> {
    let src = read(Path::new(file))?;
    let mut book = Book::parse(&src);
    let diags = book.calculate();
    if a.json {
        let v = if a.words[0] == "lint" {
            serde_json::json!({"format": "nxs-lint-v1", "diagnostics": inspect::diags_json(&diags)})
        } else {
            inspect::book_json(&src)
        };
        println!("{v}");
        return Ok(ExitCode::from(u8::from(!diags.is_empty())));
    }
    if a.words[0] == "print" {
        print!("{}", nexus_sheet::print(&mut book, a.style));
    }
    Ok(report(file, &diags))
}

fn evaluate(a: &Args) -> Result<ExitCode, String> {
    let (file, src) = match a.words.len() {
        3 => (Some(a.words[1].as_str()), &a.words[2]),
        _ => (None, &a.words[1]),
    };
    let mut book = Book::parse(&match file {
        Some(f) => read(Path::new(f))?,
        None => String::new(),
    });
    let fail = |col: usize, msg: String, help: Option<String>| {
        let line = 1;
        Ok(report(
            "<expression>",
            &[sheet::Diag {
                line,
                col,
                msg,
                help,
            }],
        ))
    };
    let x = match expr::parse(src) {
        Ok(x) => x,
        Err(e) => return fail(e.at + 1, e.msg, e.help),
    };
    match book.eval(&x, None) {
        Ok(v) => {
            println!("{}", a.style.write(&v));
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => fail(x.at() + 1, e.trim_start_matches('\u{1}').to_string(), None),
    }
}

fn render_page(a: &Args, template: &str) -> Result<ExitCode, String> {
    let path = Path::new(template);
    let text = read(path)?;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let root = dir.canonicalize().map_err(|e| format!("{template}: {e}"))?;
    let mut load = |rel: &str| {
        // SECURITY: names are plain (render::plain_path); links that leave the folder are refused (CWE-22, CWE-59).
        let p = root
            .join(rel)
            .canonicalize()
            .map_err(|_| "not found".to_string())?;
        if !p.starts_with(&root) {
            return Err("is outside the template's folder".into());
        }
        read(&p).map_err(|_| "could not be read".into())
    };
    let page = match render::render(template, &text, a.now.as_deref(), &mut load) {
        Ok(p) => p,
        Err(problems) => {
            for (file, d) in &problems {
                eprintln!("{}", d.render(file));
            }
            eprintln!("{} error(s); nothing was written", problems.len());
            return Ok(ExitCode::from(1));
        }
    };
    if let Some(f) = &a.check {
        let have = read(Path::new(f))?;
        // Git may check text out with Windows line ends; the words are what counts.
        if have.replace("\r\n", "\n") == page {
            return Ok(ExitCode::SUCCESS);
        }
        let n = have
            .lines()
            .zip(page.lines())
            .take_while(|(x, y)| x == y)
            .count()
            + 1;
        eprintln!("{f}:{n}:1: error: stale: the page no longer matches {template}\n  help: run `nexus-sheet render {template} --out {f}`");
        return Ok(ExitCode::from(1));
    }
    match &a.out {
        Some(f) => {
            // Written beside the target and renamed, so a stop half way leaves the old page (CWE-367).
            let tmp = format!("{f}.tmp-{}", std::process::id());
            let r = std::fs::write(&tmp, &page).and_then(|()| std::fs::rename(&tmp, f));
            if let Err(e) = r {
                let _ = std::fs::remove_file(&tmp);
                return Err(format!("{f}: {e}"));
            }
        }
        None => print!("{page}"),
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    let run = || -> Result<ExitCode, String> {
        let a = args()?;
        match (a.words.first().map(String::as_str), a.words.len()) {
            (Some("lint" | "print"), 2) => check_or_print(&a, &a.words[1]),
            (Some("eval"), 2 | 3) => evaluate(&a),
            (Some("render"), 2) => render_page(&a, &a.words[1]),
            _ => Err(USAGE.to_string()),
        }
    };
    match run() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("nexus-sheet: {e}");
            ExitCode::from(2)
        }
    }
}
