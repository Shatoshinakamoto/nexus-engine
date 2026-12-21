// =============================================================================
// File: crates/nexus-sheet/src/bin/nexus-sheet.rs
// Purpose: `nexus-sheet` command (row OMS-E1; docs/commands/nexus-sheet.md):
//            nexus-sheet lint  FILE            check, every error at once
//            nexus-sheet print FILE [--exact]  calculate and print every sheet as Markdown
//            nexus-sheet eval  [FILE] EXPR [--exact]  one formula, optionally against a file
// Inputs:  a file path and formula text from the command line (UNTRUSTED content; the path is the caller's own).
// Outputs: stdout tables/values, stderr diagnostics; exit 0 clean, 1 errors in the sheet, 2 usage or I/O error.
// Security controls: file size checked from metadata before reading (CWE-400); only regular files are read
//          (no devices or FIFOs); no network, no writes, no shell.
// Dependencies: nexus-sheet library only.
// =============================================================================

use nexus_sheet::{expr, sheet, value, Book};
use std::process::ExitCode;

const USAGE: &str =
    "usage: nexus-sheet lint FILE | print FILE [--exact] | eval [FILE] EXPR [--exact]";

/// Reads a sheet file after checking it is a regular file under the size cap.
fn read(path: &str) -> Result<String, String> {
    let meta = std::fs::metadata(path).map_err(|e| format!("{path}: {e}"))?;
    // SECURITY: refuse non-regular files and oversized input before reading (CWE-400).
    if !meta.is_file() {
        return Err(format!("{path}: not a regular file"));
    }
    if meta.len() > sheet::MAX_FILE as u64 {
        return Err(format!("{path}: larger than {} bytes", sheet::MAX_FILE));
    }
    std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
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

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let exact = args.iter().any(|a| a == "--exact");
    args.retain(|a| a != "--exact");
    let run = || -> Result<ExitCode, String> {
        match args.first().map(String::as_str) {
            Some("lint") | Some("print") if args.len() == 2 => {
                let mut book = Book::parse(&read(&args[1])?);
                let diags = book.calculate();
                if args[0] == "print" {
                    print!("{}", nexus_sheet::print(&mut book, exact));
                }
                Ok(report(&args[1], &diags))
            }
            Some("eval") if args.len() == 2 || args.len() == 3 => {
                let (file, src) = if args.len() == 3 {
                    (Some(args[1].as_str()), &args[2])
                } else {
                    (None, &args[1])
                };
                let mut book = Book::parse(&match file {
                    Some(f) => read(f)?,
                    None => String::new(),
                });
                let x = match expr::parse(src) {
                    Ok(x) => x,
                    Err(e) => {
                        let d = sheet::Diag {
                            line: 1,
                            col: e.at + 1,
                            msg: e.msg,
                            help: e.help,
                        };
                        return Ok(report("<expression>", &[d]));
                    }
                };
                match book.eval(&x, None) {
                    Ok(v) => {
                        println!("{}", value::format_value(&v, exact));
                        Ok(ExitCode::SUCCESS)
                    }
                    Err(e) => {
                        let e = e.trim_start_matches('\u{1}').to_string();
                        Ok(report(
                            "<expression>",
                            &[sheet::Diag {
                                line: 1,
                                col: x.at() + 1,
                                msg: e,
                                help: None,
                            }],
                        ))
                    }
                }
            }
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
