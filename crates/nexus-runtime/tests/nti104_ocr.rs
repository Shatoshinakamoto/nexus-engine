// =============================================================================
// File: crates/nexus-runtime/tests/nti104_ocr.rs
// Purpose: NTI-104 tests for the scanned-PDF OCR fallback (doc_ocr.rs):
//          - the jail: a fake "OCR tool" (a shell script) run through the real spawn path tries to open a socket,
//            write, delete and rename a file and make a directory; every attempt must fail, and the script's own
//            report comes back as the page text;
//          - a scanned PDF (made in this test from a fixture page with ImageMagick, skipped if the tools are
//            missing) converts through the real helper + real Tesseract when both are installed;
//          - OCR off keeps the old `docconv-needs-ocr` refusal, and a text-layer PDF is identical with OCR on/off.
// Security: the fake tool is a file this test writes into its own temp folder; nothing outside it is touched.
// Run: cargo test -p nexus-runtime --features docconv --test nti104_ocr
// =============================================================================
// Security: test-only code, never shipped in a binary or package (NIST SP 800-218 PW.8 developer testing).
#![cfg(all(feature = "docconv", target_os = "linux", target_arch = "x86_64"))]

use nexus_runtime::doc_convert::convert_isolated_with;
use nexus_runtime::doc_ocr::OcrTool;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

fn helper() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_nexus-docconv"))
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/docconv")
}

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nti104-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("-version").output().is_ok()
}

/// Makes a one-page scanned PDF (no text layer) from the fixture report.pdf page 1, or None without the tools.
fn scanned_pdf(dir: &Path, compress: &[&str]) -> Option<Vec<u8>> {
    if !have("pdftoppm") || !have("convert") {
        return None;
    }
    let png = dir.join("p");
    let ok = Command::new("pdftoppm")
        .args([
            "-r",
            "200",
            "-gray",
            "-png",
            "-singlefile",
            "-f",
            "1",
            "-l",
            "1",
        ])
        .arg(fixtures().join("report.pdf"))
        .arg(&png)
        .status()
        .ok()?
        .success();
    let pdf = dir.join(format!("scan-{}.pdf", compress.join("_")));
    let ok = ok
        && Command::new("convert")
            .arg(dir.join("p.png"))
            .args(compress)
            .arg(&pdf)
            .status()
            .ok()?
            .success();
    ok.then(|| std::fs::read(&pdf).ok()).flatten()
}

#[test]
fn jailed_tool_cannot_touch_files_or_network() {
    let dir = tmp("jail");
    let Some(pdf) = scanned_pdf(&dir, &["-compress", "Zip"]) else {
        eprintln!("skipped: pdftoppm/convert not installed");
        return;
    };
    let victim = dir.join("victim.txt");
    std::fs::write(&victim, b"keep me").unwrap();
    // The fake OCR tool: each probe prints ok or fail; nothing may succeed.
    let script = dir.join("fake-ocr.sh");
    let body = format!(
        "#!/bin/sh\n\
         cat > /dev/null\n\
         ( printf x > '{d}/new.txt' ) 2>/dev/null && [ -s '{d}/new.txt' ] && echo write:ok || echo write:fail\n\
         rm -f '{v}' 2>/dev/null; [ -e '{v}' ] && echo delete:fail || echo delete:ok\n\
         mv '{v}' '{d}/moved.txt' 2>/dev/null && echo rename:ok || echo rename:fail\n\
         mkdir '{d}/sub' 2>/dev/null && echo mkdir:ok || echo mkdir:fail\n\
         python3 -c 'import socket; socket.socket()' 2>/dev/null && echo socket:ok || echo socket:fail\n",
        d = dir.display(),
        v = victim.display()
    );
    std::fs::write(&script, body).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let tool = OcrTool::resolve(None, Some(script.to_str().unwrap()), None).unwrap();
    let got = convert_isolated_with(
        &helper(),
        &pdf,
        "pdf",
        Duration::from_secs(120),
        Some(&tool),
    )
    .unwrap();
    for probe in [
        "write:fail",
        "delete:fail",
        "rename:fail",
        "mkdir:fail",
        "socket:fail",
    ] {
        assert!(
            got.markdown.contains(probe),
            "{probe} missing in: {}",
            got.markdown
        );
    }
    assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
    assert!(!dir.join("sub").exists());
    assert_eq!(got.converter, nexus_runtime::doc_ocr::CONVERTER_ID_OCR);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ocr_off_keeps_needs_ocr_and_text_pdfs_are_unchanged() {
    let dir = tmp("off");
    if let Some(pdf) = scanned_pdf(&dir, &["-compress", "JPEG"]) {
        let err = convert_isolated_with(&helper(), &pdf, "pdf", Duration::from_secs(120), None)
            .unwrap_err();
        assert!(err.starts_with("docconv-needs-ocr"), "{err}");
    }
    let text = std::fs::read(fixtures().join("report.pdf")).unwrap();
    let off =
        convert_isolated_with(&helper(), &text, "pdf", Duration::from_secs(120), None).unwrap();
    // A tool that would fail loudly if it were ever called.
    let tool = OcrTool::resolve(None, Some("/bin/false"), None).unwrap();
    let on = convert_isolated_with(
        &helper(),
        &text,
        "pdf",
        Duration::from_secs(120),
        Some(&tool),
    )
    .unwrap();
    assert_eq!(on, off);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn real_tesseract_reads_every_scan_encoding() {
    let Some(tool) = OcrTool::resolve(None, None, None) else {
        eprintln!("skipped: tesseract not installed");
        return;
    };
    let dir = tmp("real");
    for compress in [
        &["-compress", "Zip"][..],
        &["-compress", "JPEG"][..],
        &["-monochrome", "-compress", "Zip"][..],
        &["-monochrome", "-compress", "Group4"][..],
    ] {
        let Some(pdf) = scanned_pdf(&dir, compress) else {
            eprintln!("skipped: pdftoppm/convert not installed");
            return;
        };
        let got = convert_isolated_with(
            &helper(),
            &pdf,
            "pdf",
            Duration::from_secs(300),
            Some(&tool),
        )
        .unwrap_or_else(|e| panic!("{compress:?}: {e}"));
        assert!(
            got.markdown.contains("<!-- page 1: OCR (tesseract) -->"),
            "{compress:?}"
        );
        assert!(
            got.markdown.contains("Garden Cooperative"),
            "{compress:?}: {}",
            got.markdown
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
