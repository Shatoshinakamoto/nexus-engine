#!/usr/bin/env python3
"""Build every NEXUS Engine binary and the NEXUS Desktop application in one run.

Purpose:
    One command that automates what the release and desktop workflows do by
    hand on a developer machine: build the Rust workspace release binaries
    (the five shipped programs), build the NEXUS Desktop installers (shared
    interface, bundled MCP gateway, Tauri bundles with the two service
    programs), and package everything under `dist/` with a SHA-256 manifest.
    It mirrors the pinned steps of `.github/workflows/release.yml` and
    `.github/workflows/claude-desktop.yml` so a local build matches CI's.

Stages (each independent; a failed stage does not stop the others):
    preflight  tool detection (cargo, node >= 22.13, npm, python3, git). A
               missing tool BLOCKs only the stages that need it, with the
               exact remediation, and never degrades into a partial silent
               build.
    workspace  `cargo build --release --locked --workspace`; verify the five
               required binaries exist; package `dist/nexus-engine-<target>`
               (.tar.gz on unix, .zip on Windows) with README, both licences
               and NOTICE - byte-for-byte the release.yml package list.
    desktop    root/claude-ui/claude-rust `npm ci --ignore-scripts` (lockfile
               integrity, no lifecycle scripts), `npm run build` in claude-ui
               (typecheck + vite build), the two service programs with
               `cargo build --release --locked -p nexus-proxy -p nexus-runtime --features nexus-runtime/docconv`,
               then `node claude-rust/scripts/package.mjs --out <dist folder>
               --bundles <per-OS default> --services target/release`, which
               builds the interface, bundles the gateway, verifies each service
               program answers `--version`, and writes SHA256SUMS, the package
               manifest and the CycloneDX SBOM.
    manifest   SHA-256 over every file under `dist/` into
               `dist/BUILD-MANIFEST.json` (canonical JSON, sorted keys), so a
               downloaded build can be checked against the machine that made it.

Evidence level (stated up front, per the repository's honesty rules):
    A successful local build is a build, not a release: signing is not
    requested (package.mjs only signs with `--sign`, which this script never
    passes), the installers are unsigned, and a build does not measure
    anything. CI remains the release authority (`release.yml`, SignPath in
    `claude-desktop.yml`).

Inputs:   the repository tree; lockfiles only for dependencies.
Outputs:  artifacts under `dist/` plus `dist/BUILD-MANIFEST.json`; a report on stdout.
Security: argument lists only, never a shell (CWE-78); npm installs from the
          lock files with lifecycle scripts disabled (CWE-1357 / SLSA);
          cargo with `--locked` (SLSA); no environment overrides passed to
          children (package.mjs itself refuses TAURI_CONFIG and
          ESBUILD_BINARY_PATH, CWE-15); `dist/` is wiped only when it was
          created by this script, never when it holds foreign files (CWE-73);
          bounded report, fixed messages (CWE-209).
Usage:    python3 -I scripts/build-all.py [--out DIR] [--skip STAGE,...]
          [--desktop-bundles LIST] [--dry-run] [--json]
Dependencies: none beyond Python 3.9+; child toolchains per stage.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import pathlib
import shutil
import subprocess
import sys
import tarfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
REQUIRED_BINS = ["nexus-proxy", "nexus-runtime", "nexus-ollama", "nexus-ir", "nexus-ternary"]
LICENSE_FILES = ["README.md", "LICENSE-MIT", "LICENSE-APACHE", "NOTICE"]
# The gateway needs node:sqlite without a flag: Node 22.13 and newer in the 22 line, or 23.4 and newer (the same rule as
# the `engines` field of package.json).
NODE_MIN = (22, 13)
NODE_23_MIN = (23, 4)
BUNDLES_BY_OS = {"Linux": "deb,rpm", "Windows": "nsis", "Darwin": "app"}
STAGES = ("workspace", "desktop", "manifest")


def run(argv: list[str], cwd: pathlib.Path = ROOT) -> tuple[int, str]:
    """Runs one child with an argument list (never a shell, CWE-78).

    The program is resolved on PATH first: on Windows npm is `npm.cmd`, which CreateProcess does not find by the
    bare name. SECURITY: every npm argument in this file is a constant, so the command interpreter that runs a .cmd
    file receives nothing from the caller.
    """
    try:
        proc = subprocess.run(
            [shutil.which(argv[0]) or argv[0], *argv[1:]],
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=3600,
        )
        tail = proc.stdout[-4000:] if proc.stdout else ""
        return proc.returncode, tail
    except FileNotFoundError:
        return 127, f"tool not found: {argv[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"timed out after 3600s: {' '.join(argv[:3])}..."


def node_version() -> tuple[int, int] | None:
    code, out = run(["node", "--version"])
    if code != 0 or not out.startswith("v"):
        return None
    try:
        major, minor, _ = out.strip()[1:].split(".")
        return int(major), int(minor)
    except ValueError:
        return None


class Report:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.stage_status: dict[str, str] = {}

    def line(self, text: str) -> None:
        self.lines.append(text)
        print(text, flush=True)


def preflight(report: Report) -> dict[str, tuple[bool, str]]:
    checks = {
        "cargo": (shutil.which("cargo") is not None, "install Rust via rustup (https://rustup.rs)"),
        "node": (
            (v := node_version()) is not None and (v >= NODE_23_MIN or NODE_MIN <= v < (23, 0)),
            "install Node.js 22.13 or newer in the 22 line, or 23.4 or newer (24 LTS works)",
        ),
        "npm": (shutil.which("npm") is not None, "npm ships with Node.js"),
        "python3": (shutil.which(sys.executable) is not None, "python3 runs this script"),
        "git": (shutil.which("git") is not None, "package.mjs reads the commit; install git"),
    }
    for name, (ok, fix) in checks.items():
        state = "present" if ok else "MISSING"
        report.line(f"  {name:9s} {state}{'' if ok else f'  ({fix})'}")
    return {k: (v[0], v[1]) for k, v in checks.items()}


def ensure_dist() -> None:
    """Creates dist/ if missing. The script never deletes from it (CWE-73):
    the workspace archive is written next to whatever is already there, and
    package.mjs refuses to write into a non-empty folder of its own."""
    DIST.mkdir(parents=True, exist_ok=True)


def stage_workspace(report: Report, tools: dict) -> list[pathlib.Path]:
    binaries: list[pathlib.Path] = []
    if not tools["cargo"][0]:
        report.line("BLOCKED workspace: cargo not found; " + tools["cargo"][1])
        return binaries
    report.line("RUN   workspace: cargo build --release --locked --workspace")
    code, tail = run(["cargo", "build", "--release", "--locked", "--workspace"])
    if code != 0:
        report.line(f"FAIL  workspace: cargo exited {code}")
        if tail:
            report.line("  " + tail.strip().replace("\n", "\n  ")[-1500:])
        return binaries
    release = ROOT / "target" / "release"
    missing = [b for b in REQUIRED_BINS if not (release / b).is_file() and not (release / f"{b}.exe").is_file()]
    if missing:
        report.line(f"FAIL  workspace: missing required binaries {missing}")
        return binaries
    for b in REQUIRED_BINS:
        p = release / b
        binaries.append(p if p.is_file() else release / f"{b}.exe")
    report.line("PASS  workspace: 5/5 required binaries built")
    ensure_dist()
    target = f"nexus-engine-{platform.system().lower()}-{platform.machine()}"
    pkg = DIST / target
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "bin").mkdir(exist_ok=True)
    for b in binaries:
        shutil.copy2(b, pkg / "bin" / b.name)
    for f in LICENSE_FILES:
        if (ROOT / f).is_file():
            shutil.copy2(ROOT / f, pkg / f)
    archive = DIST / f"{target}.tar.gz" if os.name != "nt" else DIST / f"{target}.zip"
    if os.name != "nt":
        with tarfile.open(archive, "w:gz") as tf:
            tf.add(pkg, arcname=target)
    else:
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
            for p in sorted(pkg.rglob("*")):
                zf.write(p, p.relative_to(DIST))
    shutil.rmtree(pkg)
    report.line(f"PASS  workspace: packaged {archive.name}")
    return binaries


def stage_desktop(report: Report, tools: dict, bundles: str | None) -> pathlib.Path | None:
    need_node = not tools["node"][0] or not tools["npm"][0] or not tools["cargo"][0]
    if need_node:
        report.line("BLOCKED desktop: requires Node.js 22.13+ (22 line) or 23.4+, npm and cargo")
        return None
    steps = [
        ("npm ci (root)", ["npm", "ci", "--ignore-scripts"], ROOT),
        ("npm ci (claude-ui)", ["npm", "ci", "--ignore-scripts"], ROOT / "claude-ui"),
        ("npm ci (claude-rust)", ["npm", "ci", "--ignore-scripts"], ROOT / "claude-rust"),
        ("claude-ui build (typecheck + vite)", ["npm", "run", "build"], ROOT / "claude-ui"),
        ("service programs", ["cargo", "build", "--release", "--locked", "-p", "nexus-proxy", "-p", "nexus-runtime", "--features", "nexus-runtime/docconv"], ROOT),
    ]
    for label, argv, cwd in steps:
        report.line(f"RUN   desktop: {label}")
        code, tail = run(argv, cwd)
        if code != 0:
            report.line(f"FAIL  desktop: {label} exited {code}")
            if tail:
                report.line("  " + tail.strip().replace("\n", "\n  ")[-1200:])
            return None
    out = DIST / f"desktop-{platform.system().lower()}"
    if out.exists() and any(out.iterdir()):
        report.line(f"FAIL  desktop: output folder {out.name} is not empty (package.mjs refuses to overwrite)")
        return None
    chosen = bundles or BUNDLES_BY_OS.get(platform.system(), "app")
    report.line(f"RUN   desktop: package.mjs --out {out} --bundles {chosen} --services target/release")
    code, tail = run(
        ["node", "claude-rust/scripts/package.mjs", "--out", str(out), "--bundles", chosen, "--services", "target/release"]
    )
    if code != 0:
        report.line(f"FAIL  desktop: package.mjs exited {code}")
        if tail:
            report.line("  " + tail.strip().replace("\n", "\n  ")[-1200:])
        return None
    report.line("PASS  desktop: installers, SHA256SUMS, manifest and SBOM written")
    return out


def stage_manifest(report: Report) -> pathlib.Path | None:
    files = sorted(p for p in DIST.rglob("*") if p.is_file() and p.name != "BUILD-MANIFEST.json")
    if not files:
        report.line("BLOCKED manifest: nothing under dist/ to hash")
        return None
    entries = {}
    for p in files:
        digest = hashlib.sha256(p.read_bytes()).hexdigest()
        entries[str(p.relative_to(DIST))] = {"sha256": digest, "bytes": p.stat().st_size}
    manifest = {"schema_version": 1, "generated": True, "artifact_count": len(entries), "artifacts": entries}
    out = DIST / "BUILD-MANIFEST.json"
    out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    report.line(f"PASS  manifest: {len(entries)} artifacts hashed -> dist/BUILD-MANIFEST.json")
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", metavar="DIR", help="artifact folder (default: <repo>/dist)")
    parser.add_argument("--skip", metavar="STAGE,...", default="", help=f"comma-separated stages to skip: {','.join(STAGES)}")
    parser.add_argument("--desktop-bundles", metavar="LIST", help="package.mjs bundle list override (e.g. deb,rpm / nsis / app,dmg)")
    parser.add_argument("--dry-run", action="store_true", help="print the plan and tool report without building")
    args = parser.parse_args()

    global DIST
    if args.out:
        DIST = pathlib.Path(args.out).resolve()

    report = Report()
    report.line("NEXUS Engine build-all")
    report.line(f"  repository: {ROOT}")
    report.line(f"  artifacts:  {DIST}")
    skip = {s.strip() for s in args.skip.split(",") if s.strip()}
    unknown = skip - set(STAGES)
    if unknown:
        report.line(f"FAIL: unknown --skip stage(s) {sorted(unknown)}; valid: {', '.join(STAGES)}")
        return 2

    report.line("preflight:")
    tools = preflight(report)

    if args.dry_run:
        report.line("dry-run plan (nothing executed):")
        if "workspace" not in skip:
            report.line("  workspace: cargo build --release --locked --workspace; verify 5 binaries; package archive")
        if "desktop" not in skip:
            bundles = args.desktop_bundles or BUNDLES_BY_OS.get(platform.system(), "app")
            report.line(f"  desktop:   3x npm ci --ignore-scripts; claude-ui build; cargo -p nexus-proxy -p nexus-runtime; package.mjs --bundles {bundles}")
        if "manifest" not in skip:
            report.line("  manifest:  SHA-256 every dist/ file -> BUILD-MANIFEST.json")
        blocked = [k for k, (ok, _) in tools.items() if not ok]
        report.line(f"dry-run verdict: {'PASS (all tools present)' if not blocked else 'BLOCKED stages expected for: ' + ', '.join(blocked)}")
        return 0

    results = {}
    if "workspace" not in skip:
        results["workspace"] = "ok" if stage_workspace(report, tools) else "failed"
    if "desktop" not in skip:
        results["desktop"] = "ok" if stage_desktop(report, tools, args.desktop_bundles) else "failed"
    if "manifest" not in skip and any(results.get(s) == "ok" for s in ("workspace", "desktop")):
        results["manifest"] = "ok" if stage_manifest(report) else "failed"

    failed = [s for s, r in results.items() if r == "failed"]
    if failed:
        report.line(f"build-all result: FAILED stages: {', '.join(failed)}")
        return 1
    report.line("build-all result: PASS" if results else "build-all result: nothing ran (all stages skipped)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
