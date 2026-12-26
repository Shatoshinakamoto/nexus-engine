// =============================================================================
// File: crates/nexus-runtime/src/bin/nexus_docconv.rs
// Security: CWE-78, CWE-400, CWE-59, CWE-426; NIST SP 800-53 SC-39 (process isolation). Details below.
// Purpose: NTI-45 - the isolated document converter (`nexus-docconv[.exe]`), built only with the nexus-runtime
//          feature `docconv`. Two modes:
//          1. Helper mode (started by NEXUS): `nexus-docconv --docconv-helper-v1 LABEL`. Reads one document on
//             stdin, imprisons itself before parsing (Linux on x86_64: seccomp, no files, network or exec; Windows:
//             it only parses inside the AppContainer that the parent made), answers one JSON object on stdout.
//             See crates/nexus-runtime/src/doc_convert.rs.
//          2. Person mode: `nexus-docconv FILE [-o OUT.md] [--format LABEL] [--timeout SECS]` reads FILE (or `-`
//             for stdin), runs THIS binary in helper mode under the same isolation, and writes the Markdown to
//             stdout or to a new file. The parsing never happens in the person-mode process, except for the
//             NTI-1 text formats (HTML, XHTML, JSON), which the bounded std-only native converter handles in
//             this process on every platform (doc_convert::convert_native; no helper, no third-party parser).
// Inputs:  argv; a document file or stdin (UNTRUSTED content).
// Outputs: Markdown on stdout or OUT (created new, never overwritten); refusals on stderr as short codes.
// Trust boundary: the document bytes; person-mode argv comes from the person running it.
// Security controls: fixed helper argv (CWE-78, CWE-88); input size checked from metadata and by a capped read
//          (CWE-400); output file opened with create_new so an existing file or symlink is never followed or
//          clobbered (CWE-59, CWE-73); refusal codes only, never document text, on stderr (CWE-209); the helper
//          is this same executable (no PATH search, CWE-426).
// Dependencies: nexus-runtime library (`doc_convert`, `isolation`).
// Exit codes: 0 converted, 2 refused, 3 I/O error, 64 usage.
// =============================================================================

use nexus_runtime::doc_convert;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage: nexus-docconv FILE|- [-o OUT.md] [--format LABEL] [--timeout SECS]
                     [--front-matter MODEL [--fm-endpoint URL]]
       nexus-docconv --formats | --version | --help
Converts DOCX/PPTX/XLSX/ODT/ODS/ODP/DOC/PPT/XLS/RTF/EPUB/CSV/PDF (text layer; scanned pages by OCR when Tesseract
is installed; OCR on Linux x86_64 only) to Markdown in an isolated child process. While it parses, that process has
no network, starts no other program and cannot open your files. The isolation exists on Linux x86_64 (seccomp) and on
Windows (AppContainer and Job Object); on other systems these formats are refused.
HTML/XHTML/JSON are converted natively on every platform. FILE '-' reads stdin and needs --format.
--front-matter MODEL asks a local model on a loopback NEXUS runtime (--fm-endpoint, default
http://127.0.0.1:11436) for title/authors/date/type/organization/language and adds only the values the document
itself supports, as YAML front matter.";

/// NTI-105: default runtime address for --front-matter (the runtime's default port, loopback only).
const DEFAULT_FM_ENDPOINT: &str = "http://127.0.0.1:11436";

/// Parsed person-mode options.
struct Opts {
    input: String,
    out: Option<PathBuf>,
    format: Option<String>,
    timeout: Duration,
    /// NTI-105: model id for grounded front matter (off when None).
    front_matter: Option<String>,
    /// NTI-105: loopback base URL of the runtime that serves `front_matter`.
    fm_endpoint: String,
}

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut input: Option<String> = None;
    let mut out = None;
    let mut format = None;
    let mut timeout = doc_convert::DEFAULT_TIMEOUT;
    let mut front_matter = None;
    let mut fm_endpoint = DEFAULT_FM_ENDPOINT.to_string();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let mut value = || -> Result<String, String> {
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{a} needs a value"))
        };
        match a {
            "-o" | "--out" => out = Some(PathBuf::from(value()?)),
            "--format" => format = Some(value()?),
            // NTI-105: both are checked (model id syntax, loopback host) before anything is sent.
            "--front-matter" => {
                let m = value()?;
                if !nexus_runtime::front_matter::valid_model(&m) {
                    return Err(
                        "--front-matter takes a model id ([A-Za-z0-9._:-], at most 128)".into(),
                    );
                }
                front_matter = Some(m);
            }
            "--fm-endpoint" => {
                let e = value()?;
                nexus_runtime::front_matter::check_loopback(&e)
                    .map_err(|_| "--fm-endpoint must be a loopback http(s) URL".to_string())?;
                fm_endpoint = e;
            }
            "--timeout" => {
                let v = value()?;
                // SECURITY: bounded range; the profile's RLIMIT_CPU (600 s) is the ceiling anyway (CWE-400).
                let secs: u64 = v
                    .parse()
                    .map_err(|_| "--timeout takes whole seconds".to_string())?;
                if !(1..=600).contains(&secs) {
                    return Err("--timeout must be 1..=600".into());
                }
                timeout = Duration::from_secs(secs);
            }
            "-" => input = Some("-".into()),
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            s => {
                if input.is_some() {
                    return Err("only one input file".into());
                }
                input = Some(s.to_string());
            }
        }
        i += 1;
    }
    Ok(Opts {
        input: input.ok_or("no input file")?,
        out,
        format,
        timeout,
        front_matter,
        fm_endpoint,
    })
}

/// Reads at most `doc_convert::MAX_INPUT_BYTES + 1` bytes from `r`.
fn read_capped(r: &mut dyn Read) -> std::io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    r.take(doc_convert::MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut buf)?;
    Ok(buf)
}

fn person_mode(args: &[String]) -> u8 {
    let opts = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("nexus-docconv: {e}\n{USAGE}");
            return 64;
        }
    };
    // NTI-1: a native text format (HTML, XHTML, JSON) is converted in this process; every other label needs the
    // isolated helper.
    let label = match (&opts.format, opts.input.as_str()) {
        (Some(f), _) => doc_convert::native_label(f).or_else(|| doc_convert::canonical_label(f)),
        (None, "-") => None,
        (None, name) => {
            doc_convert::native_label_for_name(name).or_else(|| doc_convert::label_for_name(name))
        }
    };
    let Some(label) = label else {
        eprintln!("nexus-docconv: refused: docconv-unsupported-format (see --formats; stdin needs --format)");
        return 2;
    };
    let bytes = if opts.input == "-" {
        read_capped(&mut std::io::stdin().lock())
    } else {
        // SECURITY: refuse non-files and oversize files before reading (CWE-400); the capped read guards the race.
        match std::fs::metadata(&opts.input) {
            Ok(m) if !m.is_file() => {
                eprintln!("nexus-docconv: refused: not a regular file");
                return 2;
            }
            Ok(m) if m.len() > doc_convert::MAX_INPUT_BYTES as u64 => {
                eprintln!(
                    "nexus-docconv: refused: docconv-too-large (limit {} bytes)",
                    doc_convert::MAX_INPUT_BYTES
                );
                return 2;
            }
            Ok(_) => std::fs::File::open(&opts.input).and_then(|mut f| read_capped(&mut f)),
            Err(e) => Err(e),
        }
    };
    let bytes = match bytes {
        Ok(b) => b,
        Err(_) => {
            eprintln!("nexus-docconv: cannot read the input");
            return 3;
        }
    };
    let converted = if doc_convert::native_label(label).is_some() {
        // SECURITY: bounded std-only converter, input already capped (doc_convert::convert_native, CWE-400).
        doc_convert::convert_native(&bytes, label)
    } else {
        // SECURITY: the helper is this same executable, never a PATH lookup (CWE-426).
        match std::env::current_exe() {
            Ok(exe) => doc_convert::convert_isolated(&exe, &bytes, label, opts.timeout),
            Err(_) => {
                eprintln!("nexus-docconv: cannot locate itself");
                return 3;
            }
        }
    };
    let converted = match converted {
        Ok(c) => c,
        Err(code) => {
            eprintln!("nexus-docconv: refused: {code}");
            return 2;
        }
    };
    // NTI-105: optional grounded front matter from a local model (opt-in; a failure refuses rather than writing a
    // document without the block the person asked for).
    let header = match &opts.front_matter {
        None => String::new(),
        Some(model) => {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(_) => {
                    eprintln!("nexus-docconv: refused: front-matter-runtime");
                    return 3;
                }
            };
            let asked = nexus_runtime::front_matter::ask_local_model(
                &opts.fm_endpoint,
                model,
                &converted.markdown,
            );
            match rt.block_on(asked) {
                Ok(fm) => nexus_runtime::front_matter::render_yaml(&fm, model),
                Err(code) => {
                    eprintln!("nexus-docconv: refused: {code}");
                    return 2;
                }
            }
        }
    };
    let write = |w: &mut dyn Write| {
        w.write_all(header.as_bytes())
            .and_then(|_| w.write_all(converted.markdown.as_bytes()))
            .and_then(|_| w.flush())
    };
    let result = match &opts.out {
        None => write(&mut std::io::stdout().lock()),
        // SECURITY: create_new never follows or replaces an existing file or symlink (CWE-59, CWE-73).
        Some(p) => std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(p)
            .and_then(|mut f| write(&mut f)),
    };
    if result.is_err() {
        eprintln!("nexus-docconv: cannot write the output (an existing file is never overwritten)");
        return 3;
    }
    eprintln!(
        "nexus-docconv: converted {} ({} bytes in, {} bytes Markdown, {}, sha256 {})",
        converted.label,
        bytes.len(),
        converted.markdown.len(),
        converted.converter,
        &converted.input_sha256[..16]
    );
    0
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.as_slice() {
        // SECURITY: helper mode takes exactly the flag and one label; nothing else is honoured (CWE-88).
        [flag, label] if flag == doc_convert::HELPER_FLAG => {
            ExitCode::from(doc_convert::run_helper_main(label) as u8)
        }
        // NTI-104: the parent asks for page texts and page images when it can run the OCR fallback.
        [flag, label, opt]
            if flag == doc_convert::HELPER_FLAG && opt == doc_convert::PAGE_IMAGES_FLAG =>
        {
            ExitCode::from(doc_convert::run_helper_main_opts(label, true) as u8)
        }
        [flag, ..] if flag == doc_convert::HELPER_FLAG => {
            eprintln!("refused: helper mode takes exactly one label");
            ExitCode::from(doc_convert::EXIT_USAGE as u8)
        }
        // The packager checks every shipped program with `--version` (claude-rust/scripts/package.mjs).
        [flag] if flag == "--version" => {
            println!(
                "nexus-docconv {} ({})",
                env!("CARGO_PKG_VERSION"),
                doc_convert::CONVERTER_ID
            );
            ExitCode::SUCCESS
        }
        [flag] if flag == "--formats" => {
            // Helper formats first, then the NTI-1 native text formats.
            println!(
                "{} {}",
                doc_convert::LABELS.join(" "),
                doc_convert::NATIVE_LABELS.join(" ")
            );
            ExitCode::SUCCESS
        }
        [] => {
            eprintln!("{USAGE}");
            ExitCode::from(64)
        }
        [flag] if flag == "--help" || flag == "-h" => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        _ => ExitCode::from(person_mode(&args)),
    }
}
