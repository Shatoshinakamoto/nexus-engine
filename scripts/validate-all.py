#!/usr/bin/env python3
"""Run NEXUS Engine language/test gates and package shareable diagnostic evidence.

Cross-platform (Windows, macOS, Linux); only uses Python's standard library.
Default behavior runs Node/TypeScript, Rust, Python, Tier 5, live bridge, local
Ollama middleware/conversion/native-inference checks, and all four E2E tiers
when prerequisites/builds/services succeed. Missing tools become BLOCKED;
failed gates do not prevent independent gates from continuing.

Usage: python scripts/validate-all.py [--skip-install] [--skip-e2e] [--skip-live-model]
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import subprocess
import sys
import time
import traceback
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def console_text(text: str, stream: Any = None) -> str:
    """Protect legacy consoles while retaining original UTF-8 in log files."""
    encoding = getattr(stream or sys.stdout, "encoding", None) or "utf-8"
    return text.encode(encoding, errors="replace").decode(encoding, errors="replace")


def include_in_archive(path: Path, output: Path) -> bool:
    """Only bundle logs from scratch and exclude model/database artifacts."""
    relative = path.relative_to(output)
    if path.is_symlink() or not path.is_file():
        return False
    if relative.parts[0] == "scratch" and path.suffix.lower() != ".log":
        return False
    name = path.name.lower()
    if name == ".env" or name.startswith(".env.") or name.endswith((".pem", ".key", ".p12", ".pfx")):
        return False
    return not any(name.endswith(ext) for ext in (
        ".nexus", ".db", ".db-wal", ".db-shm", ".sqlite", ".sqlite3",
        ".sqlite-wal", ".sqlite-shm", ".sqlite3-wal", ".sqlite3-shm",
    ))


def command_path(name: str) -> str | None:
    return shutil.which(name)


def first_command(*names: str) -> str | None:
    for name in names:
        path = command_path(name)
        if path:
            return path
    return None


def hardware_snapshot(output: Path) -> dict[str, Any]:
    """Capture available host information without claiming any GPU was used."""
    info: dict[str, Any] = {"logical_cpu_count": os.cpu_count(), "gpu_probe": {"status": "unavailable"}}
    try:
        disk = shutil.disk_usage(output)
        info["output_disk"] = {"total_bytes": disk.total, "free_bytes": disk.free}
    except OSError as exc:
        info["output_disk"] = {"status": "unavailable", "error": str(exc)}
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            class MemoryStatus(ctypes.Structure):
                _fields_ = [
                    ("length", wintypes.DWORD), ("load", wintypes.DWORD),
                    ("total_phys", ctypes.c_ulonglong), ("avail_phys", ctypes.c_ulonglong),
                    ("total_page", ctypes.c_ulonglong), ("avail_page", ctypes.c_ulonglong),
                    ("total_virtual", ctypes.c_ulonglong), ("avail_virtual", ctypes.c_ulonglong),
                    ("avail_extended_virtual", ctypes.c_ulonglong),
                ]

            state = MemoryStatus()
            state.length = ctypes.sizeof(state)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(state)):
                raise OSError("GlobalMemoryStatusEx failed")
            info["physical_memory"] = {"total_bytes": state.total_phys, "available_bytes": state.avail_phys, "source": "GlobalMemoryStatusEx"}
        except (OSError, AttributeError, ImportError) as exc:
            info["physical_memory"] = {"status": "unavailable", "error": str(exc)}
    if sys.platform == "win32":
        powershell = first_command("powershell.exe", "powershell")
        if powershell:
            try:
                result = subprocess.run(
                    [powershell, "-NoProfile", "-NonInteractive", "-Command", "Get-CimInstance Win32_VideoController | Select-Object Name,PNPDeviceID,AdapterRAM,DriverVersion | ConvertTo-Json -Compress"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15, check=False,
                )
                info["windows_display_adapters"] = {
                    "status": "captured" if result.returncode == 0 else "failed",
                    "exit_code": result.returncode, "output": result.stdout, "error": result.stderr,
                    "note": "Windows display inventory, not verified compute adapters or execution. AdapterRAM can be inaccurate, particularly above 4 GiB; do not add device memories.",
                }
            except (OSError, subprocess.TimeoutExpired) as exc:
                info["windows_display_adapters"] = {"status": "failed", "error": str(exc)}
        else:
            info["windows_display_adapters"] = {"status": "unavailable"}
    gpu_tool = first_command("nvidia-smi", "nvidia-smi.exe")
    if gpu_tool:
        try:
            result = subprocess.run(
                [gpu_tool, "--query-gpu=index,name,memory.total,memory.free", "--format=csv,noheader,nounits"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=10, check=False,
            )
            info["gpu_probe"] = {"status": "captured" if result.returncode == 0 else "failed", "exit_code": result.returncode, "output": result.stdout, "error": result.stderr, "note": "NVIDIA inventory only; this does not show which GPU was used for inference."}
        except (OSError, subprocess.TimeoutExpired) as exc:
            info["gpu_probe"] = {"status": "failed", "error": str(exc)}
    return info


def windows_batch_invocation(command: list[str], comspec: str) -> list[str]:
    """Build a cmd.exe invocation that preserves quoted paths with spaces."""
    return [comspec, "/d", "/c", "call", *command]


class ValidationRun:
    def __init__(self, output: Path, *, stream: bool = True) -> None:
        self.output = output
        self.stream = stream
        self.results: list[dict[str, Any]] = []
        self.env = os.environ.copy()
        self.env["RUST_BACKTRACE"] = "full"
        self.env["RUST_LIB_BACKTRACE"] = "full"
        # Keep line-level symbols in release artifacts for useful native traces.
        self.env["CARGO_PROFILE_RELEASE_DEBUG"] = "2"
        self.env["PYTHONFAULTHANDLER"] = "1"
        # Captured Python subprocesses must emit the UTF-8 that step() decodes,
        # even on Windows installations using a legacy console code page.
        self.env["PYTHONIOENCODING"] = "utf-8"
        self.env["PYTHONUNBUFFERED"] = "1"
        self.env["NODE_OPTIONS"] = (self.env.get("NODE_OPTIONS", "") + " --trace-uncaught --trace-warnings").strip()
        self.env["NEXUS_E2E_SCRATCH"] = str(output / "scratch" / "e2e_runs")

    def step(
        self,
        name: str,
        args: list[str],
        *,
        executable: str | None = None,
        needs: tuple[str, ...] = (),
        skip_reason: str | None = None,
        report: Path | None = None,
    ) -> str:
        log_name = f"{len(self.results) + 1:02d}-{name}.log"
        log_path = self.output / log_name
        display = [executable or args[0], *args]
        started = utc_now()
        start = time.monotonic()
        failed_needs = [n for n in needs if self.status(n) not in {"passed", "skipped"}]

        if skip_reason:
            return self.record(name, display, "skipped", 0, started, 0, log_name, skip_reason)
        if failed_needs:
            reason = "Prerequisite(s) not passed: " + ", ".join(failed_needs)
            return self.record(name, display, "blocked", 127, started, 0, log_name, reason)

        if executable is None:
            resolved = command_path(args[0])
            command = [resolved, *args[1:]] if resolved else []
            requested_executable = args[0]
        else:
            resolved = executable if Path(executable).is_file() else command_path(executable)
            command = [resolved, *args] if resolved else []
            requested_executable = executable
        if not resolved:
            reason = f"Required executable not found: {requested_executable}"
            log_path.write_text(reason + "\n", encoding="utf-8")
            return self.record(name, display, "blocked", 127, started, 0, log_name, reason)
        if os.name == "nt" and Path(command[0]).suffix.lower() in {".cmd", ".bat"}:
            # CALL makes cmd.exe handle quoted batch paths containing spaces;
            # /s is deliberately omitted because it strips the protective quotes.
            command = windows_batch_invocation(command, os.environ.get("COMSPEC", "cmd.exe"))
        command_display = subprocess.list2cmdline(command) if os.name == "nt" else " ".join(command)
        print(console_text(f"\n=== {name} ===\n$ {command_display}"), flush=True)
        try:
            with log_path.open("w", encoding="utf-8", errors="replace") as log:
                log.write(f"# Started UTC: {started}\n# Working directory: {ROOT}\n# Command: {command_display}\n\n")
                proc = subprocess.Popen(
                    command,
                    cwd=ROOT,
                    env=self.env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    bufsize=1,
                )
                assert proc.stdout is not None
                with proc.stdout:
                    for line in proc.stdout:
                        log.write(line)
                        if self.stream:
                            print(console_text(line), end="", flush=True)
                code = proc.wait()
        except OSError as exc:
            code = 127
            with log_path.open("a", encoding="utf-8") as log:
                log.write(f"\nCommand invocation failed: {exc}\n{traceback.format_exc()}\n")
        elapsed = round(time.monotonic() - start, 3)
        status = "passed" if code == 0 else "failed"
        details = None
        if report and report.is_file():
            try:
                payload = json.loads(report.read_text(encoding="utf-8-sig"))
                report_rows = payload.get("results", payload.get("checks", []))
                if payload.get("status") == "blocked" and not any(
                    row.get("status") == "failed" for row in report_rows
                ):
                    status = "blocked"
                    details = "Report records unavailable toolchain or live-service prerequisites as blocked."
                elif payload.get("status") == "failed":
                    status = "failed"
            except (OSError, json.JSONDecodeError, AttributeError, TypeError):
                details = "Could not read the expected structured report; see the command log."
                with log_path.open("a", encoding="utf-8") as log:
                    log.write(f"\n{details}\n{traceback.format_exc()}\n")
                status = "failed"
        elif report and code == 0:
            details = f"Command succeeded but did not create its expected report: {report}"
            with log_path.open("a", encoding="utf-8") as log:
                log.write(f"\n{details}\n")
            status = "failed"
        return self.record(name, display, status, code, started, elapsed, log_name, details)

    def record(
        self, name: str, command: list[str], status: str, code: int,
        started: str, elapsed: float, log: str, details: str | None = None,
    ) -> str:
        row = {
            "name": name,
            "command": command,
            "status": status,
            "exit_code": code,
            "started_at_utc": started,
            "duration_seconds": elapsed,
            "log": log,
        }
        if details:
            row["details"] = details
        log_path = self.output / log
        if not log_path.exists():
            log_path.write_text(
                f"# Status: {status}\n# Exit code: {code}\n"
                + (f"# Details: {details}\n" if details else ""),
                encoding="utf-8",
            )
        self.results.append(row)
        print(f"[{status.upper()}] {name} (exit {code}; {elapsed:.3f}s)", flush=True)
        return status

    def status(self, name: str) -> str:
        rows = [row for row in self.results if row["name"] == name]
        return rows[-1]["status"] if rows else "missing"


SUGGESTED_MODELS = ("gemma4:12b", "codestral:22b", "qwen3-coder:30b")


def select_live_models(additional: list[str], include_suggested: bool = True) -> list[str]:
    """Select explicit exact tags, accepting a suggested tag repeated once for compatibility."""
    if any(not tag.strip() or tag != tag.strip() for tag in additional):
        raise ValueError("model tags must be non-empty and have no surrounding whitespace")
    if len({tag.casefold() for tag in additional}) != len(additional):
        raise ValueError("additional model tags must not be repeated")
    if any(tag.casefold() == "llama3.2:1b" for tag in additional):
        raise ValueError("the default llama3.2:1b must not be repeated")
    models = ["llama3.2:1b", *(SUGGESTED_MODELS if include_suggested else ())]
    seen = {tag.casefold() for tag in models}
    models.extend(tag for tag in additional if tag.casefold() not in seen)
    return models


def run_live_model_validations(
    runner: ValidationRun, output: Path, python_cmd: str, models: list[str],
    ollama_url: str, policy: str, models_dir: str | None, timeout: int, compile_timeout: int,
    *, ollama_context: int = 4096, ollama_threads: int | None = None, ollama_think: str = "auto",
    max_tokens: int = 64, native_ram_budget_mb: int | None = None, skip_native: bool = False,
    capture_prompt_token_ids: bool = True,
) -> None:
    """Run each selected cached model independently and serially."""
    model_results = []
    for index, model in enumerate(models, start=1):
        # Numbered directories avoid collisions between tags that sanitize to
        # the same filename, and keep the legacy single-model path unchanged.
        multiple = len(models) > 1
        live_output = output / "live-model" / f"{index:02d}" if multiple else output / "live-model"
        live_report = live_output / "live-model-validation.json"
        live_command = [
            "scripts/live-model-validation.py", "--ollama-url", ollama_url,
            "--model", model, "--policy", policy, "--timeout", str(timeout),
            "--compile-timeout", str(compile_timeout), "--output-dir", str(live_output),
            "--ollama-context", str(ollama_context), "--ollama-think", ollama_think,
            "--max-tokens", str(max_tokens),
            "--capture-prompt-token-ids" if capture_prompt_token_ids else "--no-capture-prompt-token-ids",
        ]
        if ollama_threads is not None:
            live_command.extend(["--ollama-threads", str(ollama_threads)])
        if native_ram_budget_mb is not None:
            live_command.extend(["--native-ram-budget-mb", str(native_ram_budget_mb)])
        if skip_native:
            live_command.append("--skip-native")
        if models_dir:
            live_command.extend(["--models-dir", models_dir])
        # If the build failed, avoid accidentally testing stale binaries, but
        # still collect the independently available direct-Ollama baseline.
        build_ok = any(row.get("name") == "cargo-release-build" and row.get("status") == "passed" for row in runner.results)
        if not build_ok:
            live_command.append("--direct-only")
        name = f"live-ollama-model-validation-{index:02d}" if multiple else "live-ollama-model-validation"
        status = runner.step(name, live_command, executable=python_cmd, report=live_report)
        result: dict[str, Any] = {"model": model, "status": status, "report": str(live_report.relative_to(output))}
        try:
            data = json.loads(live_report.read_text(encoding="utf-8"))
            result["comparison"] = data.get("comparison")
        except (OSError, ValueError, AttributeError):
            result["comparison"] = None
        model_results.append(result)
    aggregate = {
        "note": "Answer comparisons are diagnostic smoke tests, not matched-token inference parity or a standardized benchmark. Missing results are not passes.",
        "models": model_results,
    }
    (output / "live-model").mkdir(parents=True, exist_ok=True)
    (output / "live-model" / "comparison-summary.json").write_text(json.dumps(aggregate, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def run_gpu_kernel_diagnostic(runner: ValidationRun, root: Path, output: Path, python: str) -> None:
    """Test the freshly built binary only; this does not run model inference."""
    binary = root / "target" / "release" / ("nexus-runtime.exe" if os.name == "nt" else "nexus-runtime")
    report = output / "gpu-kernel-diagnostic.json"
    runner.step("gpu-kernel-diagnostic", ["scripts/gpu-kernel-validation.py", "--runtime", str(binary), "--report", str(report)],
                executable=python, needs=("cargo-release-build",), report=report)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-root", default="e2e-reports/validation", help="Evidence folder root (default: e2e-reports/validation)")
    parser.add_argument("--skip-install", action="store_true", help="Do not run npm ci or install Python test dependencies")
    parser.add_argument("--skip-e2e", action="store_true", help="Skip the full four-tier E2E run; keep fast contract/unit/security gates")
    parser.add_argument("--skip-live-model", action="store_true", help="Skip local Ollama middleware/conversion/native-inference validation")
    parser.add_argument("--ollama-url", default=os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"), help="Local Ollama API URL")
    parser.add_argument("--models-dir", help="Override Ollama model store path used by nexus-ollama")
    parser.add_argument("--additional-model", action="append", default=[], metavar="TAG", help="Also test this exact cached Ollama tag; repeat for multiple models (never pulls)")
    parser.add_argument("--default-model-only", action="store_true", help="Do not automatically test the three suggested large models; explicit --additional-model tags still run")
    parser.add_argument("--live-model-timeout", type=int, default=900, help="Per-generation HTTP timeout in seconds for each live model (default: 900; CLI uses four times this)")
    parser.add_argument("--live-model-compile-timeout", type=int, default=7200, help="Conversion timeout in seconds per model (default: 7200)")
    parser.add_argument("--live-ollama-context", type=int, default=4096, help="Requested Ollama context length for direct and middleware checks (default: 4096)")
    parser.add_argument("--live-ollama-threads", type=int, help="Requested Ollama CPU thread count (default: Ollama chooses)")
    parser.add_argument("--live-ollama-think", choices=["auto", "off"], default="auto", help="Leave model thinking default or explicitly request it off for Ollama checks")
    parser.add_argument("--live-model-max-tokens", type=int, default=64, help="Requested generation limit for all paths (1-4096; default: 64)")
    parser.add_argument("--live-native-ram-budget-mb", type=int, help="Native tier-planning budget in MiB; not a hard memory cap")
    parser.add_argument("--skip-live-native", action="store_true", help="Run direct and middleware checks without native model conversion or inference")
    parser.add_argument("--no-live-prompt-token-ids", action="store_true", help="Do not record sensitive native CLI prompt IDs in the live-model evidence")
    parser.add_argument("--gpu-test", action="store_true", help="Opt in to a tiny per-adapter GPU kernel test; not model inference")
    parser.add_argument("--conversion-policy", choices=["q8_0", "q4_0", "f16", "ternary-hybrid", "ternary-all"], default="q8_0", help="Quantization policy for the live local model compile")
    parser.add_argument("--no-stream", action="store_true", help="Write full logs without echoing subprocess output to the console")
    args = parser.parse_args()
    if args.live_model_timeout <= 0 or args.live_model_compile_timeout <= 0:
        parser.error("live-model timeouts must be positive")
    if args.live_ollama_context <= 0 or (args.live_ollama_threads is not None and args.live_ollama_threads <= 0):
        parser.error("Ollama context and thread counts must be positive")
    if not 1 <= args.live_model_max_tokens <= 4096:
        parser.error("--live-model-max-tokens must be between 1 and 4096")
    if args.live_native_ram_budget_mb is not None and args.live_native_ram_budget_mb < 0:
        parser.error("--live-native-ram-budget-mb must be nonnegative")
    try:
        live_models = select_live_models(args.additional_model, not args.default_model_only)
    except ValueError as exc:
        parser.error(str(exc))

    run_id = datetime.now().strftime("%Y%m%d-%H%M%S")
    output_root = Path(args.output_root)
    if not output_root.is_absolute():
        output_root = ROOT / output_root
    output = output_root / run_id
    output.mkdir(parents=True, exist_ok=False)
    runner = ValidationRun(output, stream=not args.no_stream)
    overall_error: str | None = None

    python_cmd = sys.executable
    npm = first_command("npm", "npm.cmd")
    node = first_command("node", "node.exe")
    cargo = first_command("cargo", "cargo.exe")
    rustc = first_command("rustc", "rustc.exe")
    py_launcher = first_command("py", "py.exe")
    git_worktree = False
    git_metadata_reason: str | None = None
    if git := first_command("git", "git.exe"):
        git_probe = subprocess.run(
            [git, "rev-parse", "--show-toplevel"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if git_probe.returncode == 0:
            try:
                git_worktree = Path(git_probe.stdout.strip()).resolve() == ROOT.resolve()
            except OSError:
                git_worktree = False
        if not git_worktree:
            git_metadata_reason = "The validation folder is not the root of a Git worktree."
    else:
        git_metadata_reason = "Git executable was not found."

    env_info = {
        "generated_at_utc": utc_now(),
        "platform": platform.platform(),
        "python": sys.version,
        "hardware": hardware_snapshot(output),
        "branch": "unknown",
        "commit": "unknown",
        "tools": {"python": python_cmd, "node": node, "npm": npm, "rustc": rustc, "cargo": cargo, "py_launcher": py_launcher},
    }

    try:
        if git_worktree:
            runner.step("git-branch", ["status", "--short", "--branch"], executable=git)
            runner.step("git-commit", ["rev-parse", "HEAD"], executable=git)
        else:
            reason = git_metadata_reason or "Git metadata is unavailable."
            runner.record("git-branch", [git or "git", "status", "--short", "--branch"], "blocked", 127, utc_now(), 0, "01-git-branch.log", reason)
            runner.record("git-commit", [git or "git", "rev-parse", "HEAD"], "blocked", 127, utc_now(), 0, "02-git-commit.log", reason)
        if node:
            runner.step("node-version", ["--version"], executable=node)
        if npm:
            runner.step("npm-version", ["--version"], executable=npm or "npm")
        if rustc:
            runner.step("rustc-version", ["--version"], executable=rustc)
        if cargo:
            runner.step("cargo-version", ["--version"], executable=cargo or "cargo")
        runner.step("python-version", ["--version"], executable=python_cmd)

        # Node workspace clean install/build/tests and desktop logic tests.
        if args.skip_install:
            node_install = "passed" if (ROOT / "node_modules").is_dir() else "blocked"
            runner.record("npm-ci", [npm or "npm", "ci", "--no-audit", "--no-fund"], "skipped" if node_install == "passed" else "blocked", 0 if node_install == "passed" else 127, utc_now(), 0, "npm-ci.log", "Skipped by --skip-install" if node_install == "passed" else "node_modules is absent.")
        else:
            runner.step("npm-ci", ["ci", "--no-audit", "--no-fund"], executable=npm or "npm")
        runner.step("npm-build", ["run", "build"], executable=npm or "npm", needs=("npm-ci",))
        runner.step("npm-typecheck", ["run", "typecheck"], executable=npm or "npm", needs=("npm-ci",))
        runner.step("npm-tests", ["test"], executable=npm or "npm", needs=("npm-ci",))
        desktop_tests = sorted((ROOT / "deprecated/desktop-electron/test").glob("*.test.js"))
        if node and desktop_tests:
            runner.step("electron-desktop-tests", ["--test", *[str(path.relative_to(ROOT)) for path in desktop_tests]], executable=node)
        else:
            runner.record("electron-desktop-tests", [node or "node", "--test", "deprecated/desktop-electron/test/*.test.js"], "blocked", 127, utc_now(), 0, "electron-desktop-tests.log", "Node or desktop test files unavailable.")

        # Rust formatting, lint, release build, workspace tests and focused policy test.
        # Workspace members only: `--all` would also check the sibling nexus-database path dependency, whose
        # formatting belongs to that repository (same rule as the CI `cargo fmt` step, 2026-12-19).
        runner.step("rustfmt-check", ["fmt", "--", "--check"], executable=cargo or "cargo")
        runner.step("cargo-clippy", ["clippy", "--workspace", "--all-targets", "--locked", "--", "-D", "warnings"], executable=cargo or "cargo")
        runner.step("cargo-release-build", ["build", "--release", "--workspace", "--locked"], executable=cargo or "cargo")
        runner.step("cargo-workspace-tests", ["test", "--workspace", "--locked", "--", "--nocapture"], executable=cargo or "cargo")
        # --all-targets covers examples/benches as well, but omits doctests;
        # retain the normal workspace test gate above for those.
        runner.step("cargo-all-target-tests", ["test", "--workspace", "--all-targets", "--locked", "--", "--nocapture"], executable=cargo or "cargo")
        runner.step("tier5-rust-policy", ["test", "--locked", "-p", "nexus-proxy", "tier5_adversarial", "--", "--nocapture"], executable=cargo or "cargo")
        if args.gpu_test:
            run_gpu_kernel_diagnostic(runner, ROOT, output, python_cmd)

        # Python syntax, contracts, coverage and Track 2 CLI fixtures.
        runner.step("python-compileall", ["-m", "compileall", "-q", "tests/e2e", "tests/security", "research/weight-compiler", "research/shard-routing", "scripts"], executable=python_cmd)
        runner.step("toy-learned-shard-router-tests", ["-m", "unittest", "tests.test_toy_learned_router", "-v"], executable=python_cmd)
        runner.step("live-model-validation-unit-tests", ["tests/test_live_model_validation.py"], executable=python_cmd)
        runner.step("native-benchmark-unit-tests", ["tests/test_native_benchmark.py"], executable=python_cmd)
        runner.step("gpu-kernel-validation-unit-tests", ["tests/test_gpu_kernel_validation.py"], executable=python_cmd)
        runner.step("e2e-harness-regression-tests", ["-m", "unittest", "tests.test_e2e_regressions"], executable=python_cmd)
        runner.step("coverage-audit", ["scripts/coverage-audit.py", "--check"], executable=python_cmd)
        runner.step("e2e-suite-structure", ["tests/e2e/run_e2e.py", "--validate-suite"], executable=python_cmd)
        # The GGUF reader has no third-party dependencies, so its tests can run
        # even when installing the weight compiler's Python dependencies fails.
        runner.step("gguf-converter-tests", ["research/converter/test_gguf_reader.py"], executable=python_cmd)

        venv_python = ROOT / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        if not venv_python.exists():
            venv_status = runner.step("python-venv-create", ["-m", "venv", ".venv"], executable=python_cmd)
            if venv_status == "passed" and venv_python.exists():
                pass
            else:
                runner.record("python-venv-create-check", [str(venv_python)], "blocked", 127, utc_now(), 0, "python-venv-create-check.log", "Virtual environment interpreter was not created.")
        if venv_python.exists():
            py = str(venv_python)
            if args.skip_install:
                runner.step("python-dependency-imports", ["-c", "import numpy, scipy, safetensors"], executable=py)
                dependency_gate = "python-dependency-imports"
            else:
                pip = ROOT / ".venv" / ("Scripts/pip.exe" if os.name == "nt" else "bin/pip")
                runner.step("python-track2-dependencies", ["install", "-r", "research/weight-compiler/requirements.txt"], executable=str(pip))
                dependency_gate = "python-track2-dependencies"
            runner.step("weight-compiler-tests", ["research/weight-compiler/test_compile_weights.py"], executable=py, needs=(dependency_gate,))
            runner.step("unified-container-prototype-tests", ["-m", "unittest", "tests.test_unified_container_prototype", "-v"], executable=py, needs=(dependency_gate,))
        else:
            runner.record("weight-compiler-tests", [".venv Python", "weight-compiler-tests"], "blocked", 127, utc_now(), 0, "weight-compiler-tests.log", "Could not create/find the Python virtual environment.")
            runner.record("unified-container-prototype-tests", [".venv Python", "-m", "unittest", "tests.test_unified_container_prototype"], "blocked", 127, utc_now(), 0, "unified-container-prototype-tests.log", "Could not create/find the Python virtual environment.")

        # Tier 5 wrapper writes a machine-readable report; interpret its internal blocked status honestly.
        tier5_report = output / "tier5-adversarial.json"
        tier5_runner = venv_python if venv_python.exists() else Path(python_cmd)
        tier5_name = "tier5-adversarial"
        tier5_needs = ("npm-ci",)
        runner.step(tier5_name, ["tests/security/run_tier5.py", "--report", str(tier5_report)], executable=str(tier5_runner), needs=tier5_needs, report=tier5_report)

        # The real bridge only runs after fresh successful Node and release builds.
        runner.step(
            "rust-gateway-live-integration",
            ["tests/security/run_gateway_proxy_integration.mjs", str(output)],
            executable=node or "node",
            needs=("npm-build", "cargo-release-build"),
        )

        if args.skip_e2e:
            runner.record("e2e-four-tiers", [python_cmd, "tests/e2e/run_e2e.py", "--all"], "skipped", 0, utc_now(), 0, "e2e-four-tiers.log", "Skipped by --skip-e2e.")
        else:
            e2e_report = output / "e2e-all-tiers.json"
            runner.step(
                "e2e-four-tiers",
                ["tests/e2e/run_e2e.py", "--all", "--keep-scratch", "--json-report", str(e2e_report)],
                executable=python_cmd,
                needs=("npm-build", "cargo-release-build"),
                report=e2e_report,
            )

        if args.skip_live_model:
            runner.record("live-ollama-model-validation", [python_cmd, "scripts/live-model-validation.py"], "skipped", 0, utc_now(), 0, "live-ollama-model-validation.log", "Skipped by --skip-live-model.")
        else:
            print("\nLive model plan (serial; cached exact tags only): " + ", ".join(live_models), flush=True)
            print("Large model conversion/inference may require substantial time, RAM and disk; use --default-model-only to opt out of suggested models.", flush=True)
            if not args.no_live_prompt_token_ids:
                print("Live native CLI prompt IDs will be recorded and can reveal prompt contents; review the bundle before sharing (disable with --no-live-prompt-token-ids).", flush=True)
            run_live_model_validations(
                runner, output, python_cmd, live_models, args.ollama_url,
                args.conversion_policy, args.models_dir, args.live_model_timeout, args.live_model_compile_timeout,
                ollama_context=args.live_ollama_context, ollama_threads=args.live_ollama_threads,
                ollama_think=args.live_ollama_think, max_tokens=args.live_model_max_tokens,
                native_ram_budget_mb=args.live_native_ram_budget_mb, skip_native=args.skip_live_native,
                capture_prompt_token_ids=not args.no_live_prompt_token_ids,
            )
    except KeyboardInterrupt:
        overall_error = "Validation interrupted by user (Ctrl+C)."
        print("\nValidation interrupted; preserving completed logs.", file=sys.stderr)
    except Exception as exc:  # Ensure even runner defects produce a useful bundle.
        overall_error = f"Runner error: {exc}\n{traceback.format_exc()}"
        print(console_text(overall_error, sys.stderr), file=sys.stderr)
    finally:
        statuses = [row["status"] for row in runner.results]
        overall = "failed" if "failed" in statuses or overall_error else "blocked" if "blocked" in statuses else "passed"
        if git_worktree:
            try:
                branch_proc = subprocess.run([git, "branch", "--show-current"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
                commit_proc = subprocess.run([git, "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
                env_info["branch"] = branch_proc.stdout.strip() or "unknown"
                env_info["commit"] = commit_proc.stdout.strip() or "unknown"
                env_info["worktree_status"] = subprocess.run([git, "status", "--short"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False).stdout
            except OSError:
                pass
        else:
            env_info["git_metadata"] = git_metadata_reason or "unavailable"
        summary = {
            "suite": "NEXUS Engine all-language validation bundle",
            "status": overall,
            "generated_at_utc": utc_now(),
            "repository": env_info,
            "results": runner.results,
            "notes": [
                "This bundle contains test output and generated JSON reports, not source files or environment-variable dumps.",
                "Large converted .nexus model files and generated SQLite databases are kept in the raw run directory and intentionally excluded from the ZIP; live-model reports record the converted model path, size, and SHA-256.",
                "E2E scratch is retained locally; only .log files from scratch are included in the ZIP. Logs can contain sensitive output and must be reviewed.",
                "Live native CLI prompt token IDs are recorded by default and can reveal prompt or system contents; disable with --no-live-prompt-token-ids and review evidence before sharing.",
                "Stack traces require the failing component to produce one. HTTP response safety limits still apply; these gates cannot guarantee complete functional coverage.",
                "BLOCKED means a required tool or prerequisite was unavailable; inspect the matching log and result details.",
                "Review logs before sharing in case local tooling or test output printed private data. Never add .env files, credentials, or unrelated files.",
            ],
            **({"runner_error": overall_error} if overall_error else {}),
        }
        (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        readme = f"""NEXUS Engine validation evidence\nRun: {run_id}\nStatus: {overall}\nBranch: {env_info['branch']}\nCommit: {env_info['commit']}\n\nAttach this ZIP to the Arena conversation for diagnosis. It includes summary.json,\nper-command logs, Tier 5 JSON, and any generated E2E/live integration reports.\nLarge converted .nexus files and local SQLite state remain beside this ZIP but are omitted from it.\nReview logs for private output before sharing. No environment variables are dumped.\n"""
        (output / "ATTACH-THIS-BUNDLE.txt").write_text(readme, encoding="utf-8")
        archive = output_root / f"{run_id}.zip"
        with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for path in sorted(output.rglob("*")):
                if include_in_archive(path, output):
                    zf.write(path, path.relative_to(output))
        print(f"\nOverall validation status: {overall.upper()}")
        print(console_text(f"Evidence directory: {output}"))
        print(console_text(f"Attach this archive: {archive}"))

    if overall_error:
        return 130 if "interrupted" in overall_error.lower() else 2
    return 0 if overall == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())
