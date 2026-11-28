#!/usr/bin/env python3
"""Exercise local Ollama middleware and compile/prompt a locally cached model.

Never pulls a model. The default target is the locally downloaded
`llama3.2:1b`; --model selects another exact cached Ollama tag.
All HTTP responses, build/runtime command output, proxy logs, and assertions are
written to the selected output directory for review and sharing.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
# Preserve the established default; other models require explicit selection.
MODEL_TAG = "llama3.2:1b"
PROMPTS = [
    {
        "name": "exact_marker",
        "prompt": "Return exactly this text and nothing else: NEXUS_LIVE_OK_7319",
        "expected": "NEXUS_LIVE_OK_7319",
    },
    {
        "name": "simple_arithmetic",
        "prompt": "What is 19 + 23? Reply with the result only.",
        "expected": "42",
    },
    {
        "name": "python_code_reasoning",
        "prompt": "What does this Python expression evaluate to? Reply with the integer only: sum(x * x for x in [1, 2, 3])",
        "expected": "14",
    },
    {
        "name": "context_retrieval",
        "prompt": "The red box contains a key. The blue box contains a coin. What is in the blue box? Reply with one lowercase word only.",
        "expected": "coin",
    },
    {
        "name": "logical_reasoning",
        "prompt": "All daxes are fens. All fens are lums. Is every dax a lum? Reply yes or no only, in lowercase.",
        "expected": "yes",
    },
    {
        "name": "code_string_result",
        "prompt": "What does this Python expression evaluate to? Reply with the resulting lowercase string only: 'abc'[::-1]",
        "expected": "cba",
    },
]


def stamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def console_compatible_text(text: str, encoding: str) -> str:
    """Replace characters a legacy console cannot display without touching logs."""
    return text.encode(encoding, errors="replace").decode(encoding, errors="replace")


def model_binaries(name: str) -> list[Path]:
    suffix = ".exe" if os.name == "nt" else ""
    return [ROOT / "target" / profile / f"{name}{suffix}" for profile in ("release", "debug")]


def normalize_base_url(value: str) -> str:
    value = value.strip()
    if "://" not in value:
        value = "http://" + value
    return value.rstrip("/")


def http_json(url: str, *, body: dict[str, Any] | None = None, timeout: float = 90.0) -> tuple[int, Any, float]:
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"accept": "application/json"}
    if data is not None:
        headers["content-type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method="GET" if body is None else "POST")
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read(16 * 1024 * 1024 + 1)
            if len(raw) > 16 * 1024 * 1024:
                raise ValueError("HTTP response exceeded 16 MiB test safety limit")
            text = raw.decode("utf-8", errors="replace")
            try:
                payload = json.loads(text)
            except json.JSONDecodeError:
                payload = {"raw_text": text}
            return response.status, payload, time.monotonic() - started
    except urllib.error.HTTPError as error:
        raw = error.read(1024 * 1024).decode("utf-8", errors="replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {"raw_text": raw}
        return error.code, payload, time.monotonic() - started


def shared_generation_options(max_tokens: int) -> dict[str, Any]:
    """Request the same supported greedy settings on all validation paths."""
    return {
        "temperature": 0, "num_predict": max_tokens, "seed": 42,
        "top_k": 40, "top_p": 0.9, "repeat_penalty": 1.0,
    }


def native_cli_generation_options(options: dict[str, Any], *, capture_prompt_token_ids: bool = True) -> list[str]:
    """Translate shared settings and the optional sensitive diagnostic to CLI flags."""
    flags = [
        "--max-tokens", str(options["num_predict"]), "--temp", str(options["temperature"]),
        "--seed", str(options["seed"]), "--top-k", str(options["top_k"]),
        "--top-p", str(options["top_p"]), "--repetition-penalty", str(options["repeat_penalty"]),
    ]
    if capture_prompt_token_ids:
        flags.append("--include-prompt-token-ids")
    return flags


def chat_request(
    model: str, prompt: str, *, stream: bool = False,
    options: dict[str, Any] | None = None, think: bool | None = None,
) -> dict[str, Any]:
    body = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "stream": stream,
        "options": dict(options) if options is not None else {"temperature": 0, "num_predict": 64, "seed": 42},
    }
    if think is not None:
        body["think"] = think
    return body


class ChatResponseError(RuntimeError):
    """A completed HTTP response that failed validation, retained for diagnosis."""

    def __init__(self, message: str, status: int, payload: Any, elapsed: float) -> None:
        super().__init__(message)
        self.status = status
        self.payload = payload
        self.elapsed = elapsed


def save_chat_error(output: Path, filename: str, test: dict[str, str], exc: Exception) -> None:
    if isinstance(exc, ChatResponseError):
        write_json(output / filename, {
            "request": test, "http_status": exc.status, "response": exc.payload,
            "elapsed_seconds": round(exc.elapsed, 3), "error": str(exc),
        })


def chat_error_evidence(exc: Exception) -> dict[str, Any]:
    """Summarize observed response fields without guessing why generation stopped."""
    if not isinstance(exc, ChatResponseError) or not isinstance(exc.payload, dict):
        return {}
    payload = exc.payload
    message = payload.get("message")
    thinking = message.get("thinking") if isinstance(message, dict) else None
    content = message.get("content") if isinstance(message, dict) else None
    evidence = {
        "http_status": exc.status,
        "done_reason": payload.get("done_reason"),
        "eval_count": payload.get("eval_count"),
        "thinking_present": isinstance(thinking, str) and bool(thinking.strip()),
        "content_present": isinstance(content, str) and bool(content.strip()),
    }
    evidence.update(response_usage_evidence(payload))
    return evidence


def response_usage_evidence(payload: Any, *, native: bool = False) -> dict[str, Any]:
    """Copy reported counts only; these do not establish matched token IDs."""
    if not isinstance(payload, dict):
        return {}
    fields = (
        ("prompt_tokens", "generated_tokens", "finish_reason", "cpu_matvecs", "gpu_q8_matvecs")
        if native else
        ("prompt_eval_count", "prompt_eval_cached_count", "eval_count", "done_reason")
    )
    return {name: payload[name] for name in fields if name in payload}


def request_chat(
    base_url: str, model: str, prompt: str, timeout: float, *,
    options: dict[str, Any] | None = None, think: bool | None = None,
) -> tuple[str, dict[str, Any], float]:
    status, payload, elapsed = http_json(
        f"{base_url.rstrip('/')}/api/chat",
        body=chat_request(model, prompt, options=options, think=think),
        timeout=timeout,
    )
    if status != 200:
        raise ChatResponseError(f"Ollama chat returned HTTP {status}: {json.dumps(payload, ensure_ascii=False)[:2000]}", status, payload, elapsed)
    message = payload.get("message") if isinstance(payload, dict) else None
    text = message.get("content") if isinstance(message, dict) else None
    if not isinstance(text, str) or not text.strip():
        raise ChatResponseError(f"Chat response omitted non-empty message.content: {json.dumps(payload, ensure_ascii=False)[:2000]}", status, payload, elapsed)
    return text.strip(), payload, elapsed


class StreamChatError(RuntimeError):
    """Streaming failure with bounded response evidence retained for debugging."""

    def __init__(self, message: str, *, chunks: list[dict[str, Any]], elapsed: float,
                 status: int | None = None, body: str | None = None,
                 body_truncated: bool = False, invalid_line: str | None = None) -> None:
        super().__init__(message)
        self.chunks = chunks
        self.elapsed = elapsed
        self.status = status
        self.body = body
        self.body_truncated = body_truncated
        self.invalid_line = invalid_line


def save_stream_error(output: Path, filename: str, test: dict[str, str], exc: Exception) -> None:
    if isinstance(exc, StreamChatError):
        write_json(output / filename, {
            "request": test, "http_status": exc.status, "chunks": exc.chunks,
            "error_body": exc.body, "error_body_truncated": exc.body_truncated,
            "invalid_line": exc.invalid_line, "elapsed_seconds": round(exc.elapsed, 3),
            "error": str(exc), "traceback": traceback.format_exc(),
        })


def request_streaming_chat(
    base_url: str, model: str, prompt: str, timeout: float, *,
    options: dict[str, Any] | None = None, think: bool | None = None,
) -> tuple[str, list[dict[str, Any]], float]:
    body = chat_request(model, prompt, stream=True, options=options, think=think)
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/chat",
        data=json.dumps(body).encode("utf-8"),
        headers={"content-type": "application/json", "accept": "application/x-ndjson"},
        method="POST",
    )
    started = time.monotonic()
    chunks: list[dict[str, Any]] = []
    pieces: list[str] = []
    thinking: list[str] = []
    done = False
    status: int | None = None
    line: str | None = None
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            status = response.status
            if response.status != 200:
                raise RuntimeError(f"Streaming chat returned HTTP {response.status}")
            total = 0
            for raw_line in response:
                total += len(raw_line)
                if total > 8 * 1024 * 1024:
                    raise ValueError("Streaming response exceeded 8 MiB test safety limit")
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                payload = json.loads(line)
                if not isinstance(payload, dict):
                    raise RuntimeError("Streaming chat returned a non-object NDJSON chunk")
                chunks.append(payload)
                if payload.get("error"):
                    raise RuntimeError(f"Streaming chat returned an error chunk: {json.dumps(payload, ensure_ascii=False)[:2000]}")
                message = payload.get("message")
                if isinstance(message, dict):
                    if isinstance(message.get("content"), str):
                        pieces.append(message["content"])
                    if isinstance(message.get("thinking"), str):
                        thinking.append(message["thinking"])
                if payload.get("done") is True:
                    done = True
                    break
        text = "".join(pieces).strip()
        if not done:
            raise RuntimeError("Streaming Ollama response ended without a done=true chunk")
        if not text:
            # A reasoning model may use its entire generation budget in thinking.
            raise RuntimeError(
                "Streaming Ollama response had no content; "
                f"terminal chunk: {json.dumps(chunks[-1], ensure_ascii=False)[:2000]}; "
                f"thinking preview: {''.join(thinking)[:2000]}"
            )
        return text, chunks, time.monotonic() - started
    except urllib.error.HTTPError as error:
        raw = error.read(1024 * 1024 + 1)
        detail = raw[:1024 * 1024].decode("utf-8", errors="replace")
        raise StreamChatError(
            f"Streaming chat returned HTTP {error.code}: {detail[:2000]}",
            chunks=chunks, elapsed=time.monotonic() - started, status=error.code,
            body=detail, body_truncated=len(raw) > 1024 * 1024,
        ) from error
    except Exception as error:
        raise StreamChatError(
            str(error), chunks=chunks, elapsed=time.monotonic() - started,
            status=status, invalid_line=line if isinstance(error, json.JSONDecodeError) else None,
        ) from error


def assess_native_cli(test: dict[str, str], code: int, output: str, log_name: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Keep CLI failure reasons visible without copying prompt IDs from stderr."""
    try:
        payload = json.loads(output)
    except json.JSONDecodeError:
        payload = None
    text = payload.get("text", "") if isinstance(payload, dict) else ""
    count = payload.get("generated_tokens") if isinstance(payload, dict) else None
    telemetry_ok = isinstance(count, int) and not isinstance(count, bool) and count > 0
    marker_ok = isinstance(text, str) and marker_present(text, test["expected"])
    exact_ok = isinstance(text, str) and exact_response(text, test["expected"])
    error = None
    if code != 0:
        # Rust's top-level CLI errors normally start with `error:`. Do not copy
        # the whole output: stderr can contain sensitive prompt-token IDs.
        error_lines = [line.strip() for line in output.splitlines() if line.lstrip().startswith("error:")]
        error = f"Native CLI exited with code {code}" + (f": {error_lines[-1][:2000]}" if error_lines else "")
    elif not isinstance(payload, dict):
        error = "Native CLI did not return a JSON object"
    elif not isinstance(text, str):
        error = "Native CLI returned non-string text"
    elif not telemetry_ok:
        # W4 real run: an untemplated raw prompt often ends at once on a chat-tuned model (EOS as the first token),
        # which is model behaviour, not a runtime fault; the `--chat` check on the same prompt is the fair one.
        error = "Native CLI did not report a positive integer generated_tokens" + (
            " (0 tokens: raw prompt, no chat template; chat-tuned models often stop at once)" if count == 0 else "")
    ok = code == 0 and error is None and exact_ok and telemetry_ok
    result = {
        "request": test, "result": payload, "expected_marker_found": marker_ok,
        "exact_response_match": exact_ok, "telemetry_present": telemetry_ok,
        "command_log": log_name, "error": error,
    }
    details = {
        "exit_code": code, "response": text if isinstance(text, str) else "",
        "expected_marker": test["expected"], "generated_tokens": count,
        "response_evidence": response_usage_evidence(payload, native=True),
        "command_log": log_name, "error": error,
    }
    return result, {"status": "passed" if ok else "failed", **details}


def marker_present(text: str, expected: str) -> bool:
    # Numeric smoke outputs must match a complete number: accepting "42" inside
    # "142" made a previously failing arithmetic run look successful.
    if expected.isdigit():
        return re.search(rf"(?<![\w.+-]){re.escape(expected)}(?![\w+-]|\.\d)", text) is not None
    return expected.casefold() in text.casefold()


def exact_response(text: str, expected: str) -> bool:
    """Require the requested answer, allowing surrounding whitespace only."""
    return text.strip() == expected


def append_check(checks: list[dict[str, Any]], name: str, status: str, **details: Any) -> None:
    if status in {"failed", "blocked"} and sys.exc_info()[0] is not None:
        details.setdefault("traceback", traceback.format_exc())
    checks.append({"name": name, "status": status, **details})
    print(f"[{status.upper()}] {name}", flush=True)


def diagnostic_env(env: dict[str, str] | None = None) -> dict[str, str]:
    """Enable native panic backtraces for standalone as well as bundled runs."""
    result = (env if env is not None else os.environ).copy()
    result["RUST_BACKTRACE"] = "full"
    result["RUST_LIB_BACKTRACE"] = "full"
    result["PYTHONFAULTHANDLER"] = "1"
    return result


def run_logged(name: str, command: list[str], out: Path, *, timeout: int = 3600, env: dict[str, str] | None = None) -> tuple[int, str]:
    log = out / f"{name}.log"
    printable = subprocess.list2cmdline(command) if os.name == "nt" else " ".join(command)
    print(f"\n$ {printable}", flush=True)
    def text(value: str | bytes | None) -> str:
        return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value or ""

    stdout = stderr = diagnostic = ""
    try:
        proc = subprocess.run(
            command,
            cwd=ROOT,
            env=diagnostic_env(env),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        stdout, stderr, code = text(proc.stdout), text(proc.stderr), proc.returncode
    except subprocess.TimeoutExpired as exc:
        stdout, stderr = text(exc.stdout), text(exc.stderr)
        diagnostic = f"Timed out after {timeout} seconds.\n{traceback.format_exc()}"
        code = 124
    except OSError as exc:
        diagnostic = f"Could not start command: {exc}\n{traceback.format_exc()}"
        code = 127
    # Separate streams preserve machine-readable stdout even when the program
    # emits warnings or traces on stderr. Both complete streams remain in the
    # log; their original interleaving is not recorded.
    log_text = f"# Command: {printable}\n# Exit code: {code}\n\n# stdout\n{stdout}\n# stderr\n{stderr}\n# runner diagnostics\n{diagnostic}\n"
    log.write_text(log_text, encoding="utf-8")
    display = "\n".join(part for part in (stdout, stderr, diagnostic) if part)
    console_encoding = sys.stdout.encoding or "utf-8"
    console_output = console_compatible_text(display[-6000:], console_encoding)
    print(console_output, end="" if display.endswith("\n") else "\n", flush=True)
    # Successful callers parse stdout as JSON. On failure retain all diagnostics
    # in the returned text too, so summary tails are useful without opening logs.
    output = stdout if code == 0 else display
    return code, output


def choose_binary(name: str) -> Path | None:
    return next((path for path in model_binaries(name) if path.is_file()), None)


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ollama-url", default=os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"), help="Ollama API base URL")
    parser.add_argument("--model", default=MODEL_TAG, help="Exact cached Ollama model tag (default: llama3.2:1b); no model is pulled")
    parser.add_argument("--models-dir", help="Override Ollama model store path for nexus-ollama compile")
    parser.add_argument("--policy", choices=["q8_0", "q4_0", "f16", "ternary-hybrid", "ternary-all"], default="q8_0", help=".nexus conversion policy; q8_0 is the quality-oriented default")
    parser.add_argument("--output-dir", required=True, help="Directory for converted model, JSON results and logs")
    parser.add_argument("--timeout", type=int, default=180, help="Per-generation request/command timeout in seconds")
    parser.add_argument("--compile-timeout", type=int, default=1800, help="Conversion timeout in seconds (default: 1800)")
    parser.add_argument("--ollama-context", type=int, default=4096, help="Requested Ollama context tokens for direct and middleware runs (default: 4096); not applied to native runtime")
    parser.add_argument("--ollama-threads", type=int, help="Requested Ollama CPU threads; omit to let Ollama decide")
    parser.add_argument("--ollama-think", choices=["auto", "off"], default="auto", help="Request thinking off or leave the model default; not applied to native runtime")
    parser.add_argument("--max-tokens", type=int, default=64, help="Requested output-token limit on all paths (1-4096; default: 64)")
    parser.add_argument("--native-ram-budget-mb", type=int, help="Native runtime tier-planning budget in MiB, not a hard process memory limit")
    prompt_ids = parser.add_mutually_exclusive_group()
    prompt_ids.add_argument("--capture-prompt-token-ids", dest="capture_prompt_token_ids", action="store_true", default=True, help="Include sensitive native CLI prompt IDs in result files and logs (default)")
    prompt_ids.add_argument("--no-capture-prompt-token-ids", dest="capture_prompt_token_ids", action="store_false", help="Do not capture native CLI prompt IDs")
    parser.add_argument("--direct-only", action="store_true", help="Collect direct Ollama baseline only; mark Nexus-dependent paths blocked")
    parser.add_argument("--skip-native", action="store_true", help="Collect direct, middleware and model inspection without native conversion or inference")
    args = parser.parse_args()
    if not args.model.strip() or args.model != args.model.strip():
        parser.error("--model must be a non-empty exact tag without surrounding whitespace")
    if args.timeout <= 0 or args.compile_timeout <= 0:
        parser.error("timeouts must be positive numbers of seconds")
    if args.ollama_context <= 0 or (args.ollama_threads is not None and args.ollama_threads <= 0):
        parser.error("Ollama context and thread counts must be positive")
    if not 1 <= args.max_tokens <= 4096:
        parser.error("--max-tokens must be between 1 and 4096")
    if args.native_ram_budget_mb is not None and args.native_ram_budget_mb < 0:
        parser.error("--native-ram-budget-mb must be nonnegative")
    args.ollama_url = normalize_base_url(args.ollama_url)
    common_options = shared_generation_options(args.max_tokens)
    ollama_options = {**common_options, "num_ctx": args.ollama_context}
    if args.ollama_threads is not None:
        ollama_options["num_thread"] = args.ollama_threads
    think = False if args.ollama_think == "off" else None

    output = Path(args.output_dir).resolve()
    output.mkdir(parents=True, exist_ok=True)
    checks: list[dict[str, Any]] = []
    report: dict[str, Any] = {
        "suite": "Live Ollama middleware and converted-model validation",
        "status": "failed",
        "generated_at_utc": stamp(),
        "model": args.model,
        "ollama_url": args.ollama_url,
        "conversion_policy": args.policy,
        "requested_generation": {"ollama_options": ollama_options, "ollama_think": args.ollama_think, "native_options": common_options, "native_ram_budget_mb": args.native_ram_budget_mb, "capture_native_prompt_token_ids": args.capture_prompt_token_ids},
        "generation_note": "Requested options only; Ollama context/threads/thinking do not configure the native runtime. The middleware adds packed system and reference-context messages before forwarding, so identical client requests are not identical model prompts. Effective defaults, GPU placement and prompt templates can differ; tiering budget is not a hard memory limit.",
        "checks": checks,
        "artifacts": {},
        "note": "No model is downloaded by this test. The specified local Ollama model is used as-is.",
    }
    proxy: subprocess.Popen[str] | None = None
    runtime_server: subprocess.Popen[str] | None = None
    proxy_log = output / "middleware-proxy.log"
    runtime_log = output / "converted-runtime-server.log"
    try:
        try:
            tags_status, tags_payload, tags_elapsed = http_json(f"{args.ollama_url.rstrip('/')}/api/tags", timeout=10)
        except Exception as exc:
            append_check(checks, "ollama_daemon_available", "blocked", error=str(exc))
            report["status"] = "blocked"
            return finish(report, output, 2)
        if tags_status != 200 or not isinstance(tags_payload, dict):
            append_check(checks, "ollama_daemon_available", "blocked", http_status=tags_status, response=tags_payload)
            report["status"] = "blocked"
            return finish(report, output, 2)
        models = tags_payload.get("models", [])
        found = [entry for entry in models if isinstance(entry, dict) and args.model.casefold() in {
            str(entry.get("name", "")).casefold(), str(entry.get("model", "")).casefold()
        }]
        report["matched_ollama_tags"] = found
        append_check(
            checks,
            "ollama_daemon_and_cached_model",
            "passed" if found else "blocked",
            model_count=len(models) if isinstance(models, list) else None,
            exact_tag_found=bool(found),
            response_time_seconds=round(tags_elapsed, 3),
            reason=None if found else f"Model tag '{args.model}' is not in /api/tags; this runner will not pull it.",
        )
        if not found:
            report["status"] = "blocked"
            return finish(report, output, 2)

        # Capture the original Ollama template/parameters when the server exposes
        # them. This is diagnostic evidence, not proof of the actual token stream.
        try:
            show_status, show_payload, show_elapsed = http_json(
                f"{args.ollama_url.rstrip('/')}/api/show", body={"model": args.model}, timeout=30,
            )
            write_json(output / "ollama-api-show.json", {"http_status": show_status, "response": show_payload, "elapsed_seconds": round(show_elapsed, 3)})
            report["ollama_api_show"] = {"status": "captured" if show_status == 200 else "unavailable", "http_status": show_status, "artifact": "ollama-api-show.json"}
        except Exception as exc:
            report["ollama_api_show"] = {"status": "unavailable", "error": str(exc), "traceback": traceback.format_exc()}

        # Save the exact requested chat bodies, including options, alongside the
        # returned payloads; effective server settings and templates can differ.
        write_json(output / "chat-request-plan.json", {
            test["name"]: chat_request(args.model, test["prompt"], options=ollama_options, think=think) for test in PROMPTS
        })
        # Ask the cached model directly before testing NEXUS middleware. This is
        # the local baseline for the same prompts used in the other paths.
        for test in PROMPTS:
            try:
                text, payload, elapsed = request_chat(args.ollama_url, args.model, test["prompt"], args.timeout, options=ollama_options, think=think)
                ok = exact_response(text, test["expected"])
                write_json(output / f"ollama-direct-{test['name']}.json", {"request": test, "response": payload, "elapsed_seconds": round(elapsed, 3), "expected_marker_found": marker_present(text, test["expected"]), "exact_response_match": ok})
                append_check(checks, f"ollama_direct_{test['name']}", "passed" if ok else "failed", response=text, elapsed_seconds=round(elapsed, 3), expected_marker=test["expected"], response_evidence=response_usage_evidence(payload))
            except Exception as exc:
                save_chat_error(output, f"ollama-direct-{test['name']}.json", test, exc)
                append_check(checks, f"ollama_direct_{test['name']}", "failed", error=str(exc), response_evidence=chat_error_evidence(exc))
        # A wrong direct answer is a real failure, but must not suppress
        # independent middleware and converted-model diagnostics.
        proxy_bin = choose_binary("nexus-proxy")
        compiler_bin = choose_binary("nexus-ollama")
        runtime_bin = choose_binary("nexus-runtime")
        if args.direct_only or proxy_bin is None:
            append_check(checks, "required_rust_binaries", "blocked", missing=[] if proxy_bin else ["nexus-proxy"], reason="Middleware unavailable or build was not successful; potentially stale binaries were not used.")
            failed = any(check["status"] == "failed" for check in checks)
            report["status"] = "failed" if failed else "blocked"
            return finish(report, output, 1 if failed else 2)

        # Start the real Rust middleware in non-mock mode on an ephemeral port.
        port = free_port()
        proxy_env = diagnostic_env()
        proxy_env["NEXUS_PROXY_HOST"] = "127.0.0.1"
        proxy_env["NEXUS_PROXY_PORT"] = str(port)
        proxy_env["NEXUS_OLLAMA_URL"] = args.ollama_url.rstrip("/")
        proxy_env["NEXUS_MOCK_OLLAMA"] = "false"
        proxy_env["NEXUS_DB_PATH"] = str(output / "middleware-state.db")
        with proxy_log.open("w", encoding="utf-8") as stream:
            proxy = subprocess.Popen(
                [str(proxy_bin), "--host", "127.0.0.1", "--port", str(port), "--ollama-url", args.ollama_url.rstrip("/"), "--mock-ollama=false", "--db-path", str(output / "middleware-state.db")],
                cwd=ROOT,
                env=proxy_env,
                stdout=stream,
                stderr=subprocess.STDOUT,
                text=True,
            )
        proxy_base = f"http://127.0.0.1:{port}"
        healthy = False
        startup_error = None
        startup_traceback = None
        for _ in range(90):
            if proxy.poll() is not None:
                startup_error = f"Proxy exited during startup with exit code {proxy.returncode}; see middleware-proxy.log"
                break
            try:
                status, body, _ = http_json(f"{proxy_base}/health", timeout=2)
                if status == 200 and isinstance(body, dict) and body.get("status") == "ok":
                    healthy = True
                    break
            except Exception as exc:
                startup_error = str(exc)
                startup_traceback = traceback.format_exc()
            time.sleep(0.25)
        if not healthy:
            append_check(checks, "nexus_proxy_live_ollama_startup", "failed", error=startup_error or "Proxy health timed out", last_health_probe_traceback=startup_traceback)
            report["status"] = "failed"
            return finish(report, output, 1)
        append_check(checks, "nexus_proxy_live_ollama_startup", "passed", proxy_url=proxy_base, mock_mode=False)

        try:
            status, tags_via_proxy, elapsed = http_json(f"{proxy_base}/api/tags", timeout=20)
            proxy_has_model = status == 200 and any(
                isinstance(entry, dict) and args.model.casefold() in {str(entry.get("name", "")).casefold(), str(entry.get("model", "")).casefold()}
                for entry in tags_via_proxy.get("models", [])
            )
            append_check(checks, "middleware_api_tags_upstream_connection", "passed" if proxy_has_model else "failed", http_status=status, model_found=proxy_has_model, elapsed_seconds=round(elapsed, 3))
        except Exception as exc:
            append_check(checks, "middleware_api_tags_upstream_connection", "failed", error=str(exc))

        for test in PROMPTS:
            try:
                text, payload, elapsed = request_chat(proxy_base, args.model, test["prompt"], args.timeout, options=ollama_options, think=think)
                ok = exact_response(text, test["expected"])
                write_json(output / f"middleware-{test['name']}.json", {"request": test, "response": payload, "elapsed_seconds": round(elapsed, 3), "expected_marker_found": marker_present(text, test["expected"]), "exact_response_match": ok})
                append_check(checks, f"middleware_chat_{test['name']}", "passed" if ok else "failed", response=text, elapsed_seconds=round(elapsed, 3), expected_marker=test["expected"], response_evidence=response_usage_evidence(payload))
            except Exception as exc:
                save_chat_error(output, f"middleware-{test['name']}.json", test, exc)
                append_check(checks, f"middleware_chat_{test['name']}", "failed", error=str(exc), response_evidence=chat_error_evidence(exc))

        stream_prompt = PROMPTS[0]
        try:
            text, chunks, elapsed = request_streaming_chat(proxy_base, args.model, stream_prompt["prompt"], args.timeout, options=ollama_options, think=think)
            stream_ok = exact_response(text, stream_prompt["expected"])
            write_json(output / "middleware-streaming-exact-marker.json", {"request": stream_prompt, "chunks": chunks, "assembled_text": text, "elapsed_seconds": round(elapsed, 3), "expected_marker_found": marker_present(text, stream_prompt["expected"]), "exact_response_match": stream_ok})
            append_check(checks, "middleware_streaming_ndjson", "passed" if stream_ok else "failed", chunk_count=len(chunks), response=text, elapsed_seconds=round(elapsed, 3), expected_marker=stream_prompt["expected"])
        except Exception as exc:
            save_stream_error(output, "middleware-streaming-exact-marker.json", stream_prompt, exc)
            append_check(checks, "middleware_streaming_ndjson", "failed", error=str(exc))

        required_native = [("nexus-ollama", compiler_bin)]
        if not args.skip_native:
            required_native.append(("nexus-runtime", runtime_bin))
        missing_native = [name for name, path in required_native if path is None]
        if missing_native:
            append_check(checks, "required_native_binaries", "blocked", missing=missing_native)
            failed = any(check["status"] == "failed" for check in checks)
            report["status"] = "failed" if failed else "blocked"
            return finish(report, output, 1 if failed else 2)

        # Independently inspect local store metadata/tensors before conversion;
        # this catches an API-visible tag whose local store path is inaccessible.
        inspect_command = [str(compiler_bin), "inspect", args.model]
        if args.models_dir:
            inspect_command.extend(["--models-dir", args.models_dir])
        inspect_code, inspect_output = run_logged("nexus-model-inspect", inspect_command, output, timeout=args.timeout)
        try:
            inspection = json.loads(inspect_output)
        except json.JSONDecodeError:
            inspection = None
        inspect_ok = (
            inspect_code == 0
            and isinstance(inspection, dict)
            and inspection.get("kind") == "ollama_model"
            and int(inspection.get("layer_count", 0)) > 0
            and int(inspection.get("tensor_count", 0)) > 0
        )
        write_json(output / "ollama-model-inspection.json", inspection if inspection is not None else {"raw_output": inspect_output[-5000:]})
        append_check(
            checks,
            "ollama_local_store_model_inspection",
            "passed" if inspect_ok else "failed",
            exit_code=inspect_code,
            model_kind=inspection.get("kind") if isinstance(inspection, dict) else None,
            architecture=inspection.get("architecture") if isinstance(inspection, dict) else None,
            layer_count=inspection.get("layer_count") if isinstance(inspection, dict) else None,
            tensor_count=inspection.get("tensor_count") if isinstance(inspection, dict) else None,
        )
        if not inspect_ok:
            report["status"] = "failed"
            return finish(report, output, 1)
        if args.skip_native:
            append_check(checks, "native_validation", "skipped", reason="Native conversion and inference omitted by --skip-native.")
            failed = any(check["status"] == "failed" for check in checks)
            report["status"] = "failed" if failed else "blocked"
            return finish(report, output, 1 if failed else 2)

        # Compile the already-downloaded Ollama store model to `.nexus` with
        # digest verification; do not alter Ollama's own store.
        converted_dir = output / "converted-model"
        converted_dir.mkdir(parents=True, exist_ok=True)
        safe_model_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", args.model).strip("._") or "local-model"
        nexus_path = converted_dir / f"{safe_model_name}-{args.policy}.nexus"
        compile_command = [str(compiler_bin), "compile", args.model, "--output", str(nexus_path), "--policy", args.policy, "--verify-digest"]
        if args.models_dir:
            compile_command.extend(["--models-dir", args.models_dir])
        compile_code, compile_output = run_logged("nexus-model-compile", compile_command, output, timeout=args.compile_timeout)
        if compile_code != 0 or not nexus_path.is_file():
            append_check(checks, "ollama_model_to_nexus_compile", "failed", exit_code=compile_code, output_tail=compile_output[-3000:], output_file=str(nexus_path))
            report["status"] = "failed"
            return finish(report, output, 1)
        digest = hashlib.sha256()
        with nexus_path.open("rb") as model_file:
            for block in iter(lambda: model_file.read(1024 * 1024), b""):
                digest.update(block)
        report["artifacts"]["converted_model"] = {
            "path": str(nexus_path),
            "size_bytes": nexus_path.stat().st_size,
            "sha256": digest.hexdigest(),
            "policy": args.policy,
        }
        compile_json = None
        try:
            compile_json = json.loads(compile_output)
        except json.JSONDecodeError:
            pass
        similarity = None
        if isinstance(compile_json, dict):
            similarity = compile_json.get("conversion_report", {}).get("mean_cosine_similarity")
        quality_ok = isinstance(similarity, (int, float)) and similarity >= 0.90 if args.policy == "q8_0" else True
        append_check(checks, "ollama_model_to_nexus_compile", "passed" if quality_ok else "failed", exit_code=compile_code, file_size_bytes=nexus_path.stat().st_size, conversion_report=compile_json.get("conversion_report") if isinstance(compile_json, dict) else None, minimum_mean_cosine_similarity=0.90 if args.policy == "q8_0" else None)
        if not quality_ok:
            report["status"] = "failed"
            return finish(report, output, 1)

        # Prompt the just-converted model in the native NEXUS runtime. Require
        # finite generated output, non-empty generation and the same easy answer
        # exact answers as the live Ollama baseline/middleware checks.
        for test in PROMPTS:
            command = [str(runtime_bin), "run", str(nexus_path), "--prompt", test["prompt"], *native_cli_generation_options(common_options, capture_prompt_token_ids=args.capture_prompt_token_ids), "--json"]
            if args.native_ram_budget_mb is not None:
                command.extend(["--ram-budget-mb", str(args.native_ram_budget_mb)])
            log_name = f"nexus-runtime-{test['name']}.log"
            code, generated = run_logged(f"nexus-runtime-{test['name']}", command, output, timeout=args.timeout * 4)
            result, assessment = assess_native_cli(test, code, generated, log_name)
            write_json(output / f"converted-runtime-{test['name']}.json", result)
            append_check(checks, f"converted_model_prompt_{test['name']}", **assessment)

        # Keep the raw-prompt checks above.  Separately exercise the CLI chat
        # path. This is an independent smoke check, not a parity comparison:
        # the embedded templates and effective sampling options can differ.
        for test in PROMPTS:
            command = [str(runtime_bin), "run", str(nexus_path), "--prompt", test["prompt"], "--chat", *native_cli_generation_options(common_options, capture_prompt_token_ids=args.capture_prompt_token_ids), "--json"]
            if args.native_ram_budget_mb is not None:
                command.extend(["--ram-budget-mb", str(args.native_ram_budget_mb)])
            log_name = f"nexus-runtime-chat-{test['name']}.log"
            code, generated = run_logged(f"nexus-runtime-chat-{test['name']}", command, output, timeout=args.timeout * 4)
            result, assessment = assess_native_cli(test, code, generated, log_name)
            write_json(output / f"converted-runtime-chat-{test['name']}.json", result)
            append_check(checks, f"converted_model_chat_{test['name']}", **assessment)

        # Exercise the converted artifact through the native runtime's actual
        # Ollama-compatible HTTP server as well as its CLI.
        runtime_model_ref = nexus_path.stem
        runtime_port = free_port()
        runtime_command = [str(runtime_bin), "serve", "--models-dir", str(converted_dir), "--host", "127.0.0.1", "--port", str(runtime_port)]
        if args.native_ram_budget_mb is not None:
            runtime_command.extend(["--ram-budget-mb", str(args.native_ram_budget_mb)])
        with runtime_log.open("w", encoding="utf-8") as stream:
            runtime_server = subprocess.Popen(
                runtime_command,
                cwd=ROOT,
                env=diagnostic_env(),
                stdout=stream,
                stderr=subprocess.STDOUT,
                text=True,
            )
        runtime_base = f"http://127.0.0.1:{runtime_port}"
        runtime_healthy = False
        runtime_start_error = None
        runtime_start_traceback = None
        for _ in range(120):
            if runtime_server.poll() is not None:
                runtime_start_error = f"nexus-runtime serve exited with {runtime_server.returncode}; see converted-runtime-server.log"
                break
            try:
                status, health, _ = http_json(f"{runtime_base}/health", timeout=2)
                if status == 200 and isinstance(health, dict) and health.get("service") == "nexus-runtime":
                    runtime_healthy = True
                    break
            except Exception as exc:
                runtime_start_error = str(exc)
                runtime_start_traceback = traceback.format_exc()
            time.sleep(0.25)
        if not runtime_healthy:
            append_check(checks, "converted_runtime_http_server_startup", "failed", error=runtime_start_error or "Runtime health timed out", last_health_probe_traceback=runtime_start_traceback)
        else:
            append_check(checks, "converted_runtime_http_server_startup", "passed", runtime_url=runtime_base, model=runtime_model_ref)
            try:
                status, runtime_tags, elapsed = http_json(f"{runtime_base}/api/tags", timeout=30)
                names = [str(entry.get("name", "")) for entry in runtime_tags.get("models", []) if isinstance(entry, dict)]
                tag_ok = status == 200 and runtime_model_ref in names
                write_json(output / "converted-runtime-tags.json", {"http_status": status, "response": runtime_tags, "elapsed_seconds": round(elapsed, 3), "expected_model": runtime_model_ref, "model_found": tag_ok})
                append_check(checks, "converted_runtime_api_tags", "passed" if tag_ok else "failed", http_status=status, model_found=tag_ok, models=names)
            except Exception as exc:
                append_check(checks, "converted_runtime_api_tags", "failed", error=str(exc))
            for test in PROMPTS:
                try:
                    text, payload, elapsed = request_chat(runtime_base, runtime_model_ref, test["prompt"], args.timeout, options=common_options)
                    ok = exact_response(text, test["expected"])
                    write_json(output / f"converted-runtime-http-{test['name']}.json", {"request": test, "response": payload, "elapsed_seconds": round(elapsed, 3), "expected_marker_found": marker_present(text, test["expected"]), "exact_response_match": ok})
                    append_check(checks, f"converted_runtime_http_{test['name']}", "passed" if ok else "failed", response=text, elapsed_seconds=round(elapsed, 3), expected_marker=test["expected"], response_evidence=response_usage_evidence(payload))
                except Exception as exc:
                    save_chat_error(output, f"converted-runtime-http-{test['name']}.json", test, exc)
                    append_check(checks, f"converted_runtime_http_{test['name']}", "failed", error=str(exc), response_evidence=chat_error_evidence(exc))
            try:
                stream_test = PROMPTS[0]
                text, chunks, elapsed = request_streaming_chat(runtime_base, runtime_model_ref, stream_test["prompt"], args.timeout, options=common_options)
                ok = exact_response(text, stream_test["expected"])
                write_json(output / "converted-runtime-http-stream.json", {"request": stream_test, "chunks": chunks, "assembled_text": text, "elapsed_seconds": round(elapsed, 3), "expected_marker_found": marker_present(text, stream_test["expected"]), "exact_response_match": ok})
                append_check(checks, "converted_runtime_http_streaming", "passed" if ok else "failed", response=text, chunk_count=len(chunks), expected_marker=stream_test["expected"], elapsed_seconds=round(elapsed, 3))
            except Exception as exc:
                save_stream_error(output, "converted-runtime-http-stream.json", stream_test, exc)
                append_check(checks, "converted_runtime_http_streaming", "failed", error=str(exc))

        failures = any(check["status"] == "failed" for check in checks)
        report["status"] = "failed" if failures else "passed"
    except Exception as exc:
        append_check(checks, "live_model_runner", "failed", error=f"{type(exc).__name__}: {exc}")
        report["status"] = "failed"
    finally:
        for managed in (runtime_server, proxy):
            if managed and managed.poll() is None:
                managed.terminate()
                try:
                    managed.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    managed.kill()
                    try:
                        managed.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        pass
        report["finished_at_utc"] = stamp()
        write_json(output / "live-model-validation.json", report)
    return finish(report, output, 0 if report["status"] == "passed" else 2 if report["status"] == "blocked" else 1)


def compare_answers(checks: list[dict[str, Any]]) -> dict[str, Any]:
    """Pair observed answers without claiming that different paths are equivalent."""
    indexed = {check["name"]: check for check in checks}
    prefixes = {
        "ollama_direct": "ollama_direct_",
        "middleware": "middleware_chat_",
        "converted_raw_cli": "converted_model_prompt_",
        "converted_chat_cli": "converted_model_chat_",
        "converted_http": "converted_runtime_http_",
    }
    rows = []
    for test in PROMPTS:
        paths = {}
        for path, prefix in prefixes.items():
            check = indexed.get(prefix + test["name"])
            response = check.get("response") if check else None
            # An embedded marker is only a triage hint: it can occur in an
            # incorrect or contradictory explanation. Never change the gate.
            has_text = isinstance(response, str) and bool(response.strip())
            paths[path] = {
                "status": check.get("status") if check else "not_run",
                "response": response,
                "elapsed_seconds": check.get("elapsed_seconds") if check else None,
                "error": check.get("error") if check else None,
                "command_log": check.get("command_log") if check else None,
                "exact_response_match": exact_response(response, test["expected"]) if has_text else None,
                "expected_marker_found": marker_present(response, test["expected"]) if has_text else None,
                "response_evidence": check.get("response_evidence") if check else None,
            }
        baseline = paths["ollama_direct"]["response"]
        matches = {
            path: None if not isinstance(baseline, str) or not isinstance(value["response"], str)
            else baseline.strip() == value["response"].strip()
            for path, value in paths.items() if path != "ollama_direct"
        }
        rows.append({"name": test["name"], "prompt": test["prompt"], "expected": test["expected"], "paths": paths, "matches_direct_response": matches})
    return {
        "note": "Strict-answer smoke tests, not a standardized benchmark or proof of parity: middleware adds packed system and reference-context messages, and templates, token IDs, context and effective settings may differ. Reported token counts are not token-ID parity. A marker in non-exact output is not proof of a correct answer; matching a wrong baseline is not correctness. Latencies are unpaired wall times with varying load/warmup.",
        "tests": rows,
    }


def finish(report: dict[str, Any], output: Path, exit_code: int) -> int:
    report.setdefault("finished_at_utc", stamp())
    report["comparison"] = compare_answers(report.get("checks", []))
    write_json(output / "answer-comparison.json", report["comparison"])
    write_json(output / "live-model-validation.json", report)
    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    print(console_compatible_text(rendered, sys.stdout.encoding or "utf-8"), flush=True)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
