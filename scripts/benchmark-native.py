#!/usr/bin/env python3
"""Opt-in, repeated native generation measurements; not an auto-tuner.

Each sample is a new `nexus-runtime bench` process. No models are downloaded,
converted, or modified. Results are local and potentially sensitive.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import stat as stat_module
import statistics
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_snapshot(path: Path) -> tuple[str, int, int, int, int, int]:
    """Observe a resolved regular file's identity; not an immutable handle."""
    resolved = path.resolve(strict=True)
    stat = resolved.stat()
    if not stat_module.S_ISREG(stat.st_mode):
        raise ValueError("benchmark input is not a regular file")
    return (str(resolved), stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)


def file_unchanged(path: Path, initial: tuple[str, int, int, int, int, int]) -> bool:
    try:
        return file_snapshot(path) == initial
    except (OSError, ValueError, RuntimeError):
        return False


def hash_unchanged(path: Path, initial: tuple[str, int, int, int, int, int], expected: str) -> bool:
    """Hash only after metadata agrees, and reject changes during the read."""
    if not file_unchanged(path, initial):
        return False
    try:
        actual = sha256_file(path)
    except OSError:
        return False
    return actual == expected and file_unchanged(path, initial)


def positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive finite number") from exc
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError("must be a positive finite number")
    return number


def run_trial(binary: Path, model: Path, prompt: str, tokens: int, seed: int, timeout: int) -> dict[str, Any]:
    command = [str(binary), "bench", str(model), "--prompt", prompt, "--tokens", str(tokens), "--seed", str(seed), "--json"]
    started = time.monotonic()
    try:
        proc = subprocess.run(command, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return {"status": "timeout", "wall_seconds": time.monotonic() - started}
    except OSError as exc:
        return {"status": "error", "error": str(exc), "wall_seconds": time.monotonic() - started}
    elapsed = time.monotonic() - started
    if proc.returncode != 0:
        return {"status": "error", "exit_code": proc.returncode, "stderr": proc.stderr[-4000:], "wall_seconds": elapsed}
    try:
        result = json.loads(proc.stdout)
        if not isinstance(result, dict):
            raise ValueError("benchmark response is not an object")
        rate = result.get("tokens_per_sec")
        count = result.get("generated_tokens")
        ttft = result.get("ttft_ms")
        total = result.get("total_ms")
        if (isinstance(rate, bool) or not isinstance(rate, (int, float)) or not math.isfinite(rate) or rate < 0
                or isinstance(count, bool) or not isinstance(count, int) or not 0 <= count <= tokens
                or isinstance(ttft, bool) or not isinstance(ttft, (int, float)) or not math.isfinite(ttft) or ttft < 0
                or isinstance(total, bool) or not isinstance(total, (int, float)) or not math.isfinite(total) or total <= 0):
            raise ValueError("invalid benchmark metrics")
        expected_rate = count * 1000 / total
        if not math.isclose(rate, expected_rate, rel_tol=0.001, abs_tol=0.001):
            raise ValueError("throughput inconsistent with token count and total time")
        if result.get("execution_backend") != "cpu" or result.get("tier_plan_is_advisory") is not True:
            raise ValueError("runtime lacks explicit backend/advisory metadata; rebuild the current runtime")
    except (ValueError, json.JSONDecodeError) as exc:
        return {"status": "error", "error": str(exc), "stdout_tail": proc.stdout[-4000:], "wall_seconds": elapsed}
    return {"status": "ok", "wall_seconds": elapsed, "measurement": result}


def summarize(trials: list[dict[str, Any]], target: float | None, tokens: int, required_repetitions: int) -> dict[str, Any]:
    # Do not compare truncated generations with the requested fixed-length workload.
    eligible = [trial["measurement"] for trial in trials if trial.get("status") == "ok"
                and trial["measurement"]["generated_tokens"] == tokens
                and trial["measurement"].get("finish_reason") == "length"]
    output: dict[str, Any] = {"successful_full_length_trials": len(eligible), "required_trials": required_repetitions}
    if eligible:
        rates = [m["tokens_per_sec"] for m in eligible]
        output.update({"median_tokens_per_second": statistics.median(rates), "min_tokens_per_second": min(rates),
                       "max_tokens_per_second": max(rates), "median_ttft_ms": statistics.median(m["ttft_ms"] for m in eligible)})
    if len(eligible) < required_repetitions:
        output["target_status"] = "insufficient_evidence"
    elif target is None:
        output["target_status"] = "not_requested"
    else:
        output["target_status"] = "met_for_tested_workload" if output["median_tokens_per_second"] >= target else "not_met_in_tested_workload"
    return output


def recommend_variant(models: list[dict[str, Any]], repetitions: int, target: float | None) -> dict[str, Any]:
    """Choose only among user-supplied variants matching the first model's tested tokens.

    A declared source digest and one matching prompt are weak provenance/quality
    evidence, not a general quality or model-equivalence guarantee.
    """
    def signature(item: dict[str, Any]) -> tuple[Any, ...] | None:
        if (item.get("integrity_status") not in ("metadata_unchanged", "metadata_and_sha256_unchanged")
                or item.get("summary", {}).get("successful_full_length_trials") != repetitions):
            return None
        signatures = []
        for trial in item.get("trials", []):
            result = trial.get("measurement", {})
            source = result.get("source_digest")
            prompt_ids, output_ids = result.get("prompt_token_ids"), result.get("generated_token_ids")
            family, kind = result.get("family"), result.get("architecture_kind")
            valid_ids = lambda ids: isinstance(ids, list) and all(type(i) is int and 0 <= i <= 0xffffffff for i in ids)
            if (not isinstance(source, str) or re.fullmatch(r"sha256:[0-9a-f]{64}", source) is None
                    or not isinstance(family, str) or not family or not isinstance(kind, str) or not kind
                    or not valid_ids(prompt_ids) or not valid_ids(output_ids)
                    or len(prompt_ids) != result.get("prompt_tokens") or len(output_ids) != result.get("generated_tokens")):
                return None
            signatures.append((source, family, kind, tuple(prompt_ids), tuple(output_ids)))
        return signatures[0] if len(signatures) == repetitions and all(s == signatures[0] for s in signatures) else None

    base = signature(models[0]) if models else None
    if base is None:
        return {"status": "insufficient_evidence", "reason": "Reference lacks complete, consistent trials, token IDs, architecture or a declared SHA-256 source digest."}
    eligible, excluded = [], []
    for index, item in enumerate(models):
        if signature(item) == base:
            eligible.append((index, item))
        else:
            excluded.append({"model_index": index, "reason": "Incomplete trials or mismatched declared source, architecture, prompt IDs or generated IDs."})
    if len(eligible) < 2:
        return {"status": "insufficient_evidence", "reason": "Fewer than two variants passed the single-prompt equivalence guard.", "excluded": excluded}
    index, selected = max(eligible, key=lambda pair: pair[1]["summary"]["median_tokens_per_second"])
    rate = selected["summary"]["median_tokens_per_second"]
    return {"status": "fastest_observed", "model_index": index, "path": selected["path"],
            "median_tokens_per_second": rate,
            "target_status": "not_requested" if target is None else ("met_for_tested_workload" if rate >= target else "not_met_in_tested_workload"),
            "eligible_model_indices": [i for i, _ in eligible], "excluded": excluded,
            "note": "Selection is among tested files only, based on one prompt's identical token IDs and declared source digest; it is not a general quality or optimality guarantee and is not applied."}


def write_report(output: Path, report: dict[str, Any], no_clobber: bool = False) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    # Unique same-directory temporary files avoid collisions and fixed-name symlinks.
    name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=output.parent,
                                         prefix=".nexus-native-bench-", delete=False) as stream:
            name = stream.name
            json.dump(report, stream, indent=2, ensure_ascii=False, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        if no_clobber:
            # Atomic claim, including refusal of existing symlinks. Do not fall
            # back to an unsafe overwrite if hard links are unsupported.
            os.link(name, output)
        else:
            os.replace(name, output)
    finally:
        if name and os.path.exists(name):
            os.unlink(name)


def write_standard_metrics(path: Path, report: dict[str, Any], tokens: int) -> None:
    """BENCH-4: the standard metrics file (scripts/bench_metrics.py). Context names the model file name only, never
    its folder (CWE-200: no user paths in archived results). Refuses an existing file (CWE-73)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("bench_metrics", Path(__file__).resolve().parent / "bench_metrics.py")
    bm = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bm)
    m = bm.BenchMetrics("benchmark-native")
    for item in report.get("models", []):
        s = item.get("summary", {})
        ctx = "%s, %d tokens, %d full-length trials" % (Path(str(item.get("path", ""))).name, tokens,
                                                       s.get("successful_full_length_trials", 0))
        m.push("tokens_out", tokens, "tokens", ctx)
        for key, name, unit in (("median_tokens_per_second", "total_tokens_per_s", "tok/s"),
                                ("min_tokens_per_second", "total_tokens_per_s_min", "tok/s"),
                                ("max_tokens_per_second", "total_tokens_per_s_max", "tok/s"),
                                ("median_ttft_ms", "ttft_ms", "ms")):
            if key in s:
                m.push(name, s[key], unit, ctx)
    m.write_new(str(path))


def main() -> int:
    parser = argparse.ArgumentParser(description="Measure repeated CPU native inference and optionally compare supplied variants; no GPU execution or runtime tuning.")
    parser.add_argument("--runtime", type=Path, required=True, help="Built nexus-runtime executable")
    parser.add_argument("--model", type=Path, action="append", required=True, help="Existing .nexus file; repeat to measure other files independently")
    parser.add_argument("--output", type=Path, required=True, help="Local JSON report path")
    parser.add_argument("--no-clobber", action="store_true", help="Atomically refuse an existing report path before running trials")
    parser.add_argument("--prompt", required=True, help="Fixed raw prompt; included in report")
    parser.add_argument("--tokens", type=int, default=64, help="Fixed generated-token workload (1-4096)")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--warmups", type=int, default=1, help="Warmup subprocesses per model (0-5)")
    parser.add_argument("--repetitions", type=int, default=3, help="Measured subprocesses per model (2-10)")
    parser.add_argument("--timeout", type=int, default=3600, help="Timeout per subprocess in seconds")
    parser.add_argument("--target-tps", type=positive_float, help="Desired end-to-end generated tokens per second")
    parser.add_argument("--hash-models", action="store_true", help="Hash model files before and after trials (reads each full file twice)")
    parser.add_argument("--metrics-out", type=Path, help="BENCH-4: also write the standard benchmark metrics file here (must not exist)")
    parser.add_argument("--recommend-variant", action="store_true", help="Compare existing variants against the first model's declared source and tokens for this prompt only")
    args = parser.parse_args()
    if not 1 <= args.tokens <= 4096 or not 0 <= args.warmups <= 5 or not 2 <= args.repetitions <= 10 or args.timeout <= 0 or not 0 <= args.seed <= 2**64 - 1:
        parser.error("tokens must be 1-4096, warmups 0-5, repetitions 2-10, timeout positive and seed an unsigned 64-bit integer")
    if not args.runtime.is_file() or any(not p.is_file() for p in args.model):
        parser.error("runtime and every model must be existing files")
    if args.recommend_variant and len(args.model) < 2:
        parser.error("--recommend-variant requires at least two existing model files")
    protected = [args.runtime.resolve(), *(path.resolve() for path in args.model)]
    if args.output.resolve() in protected:
        parser.error("output must differ from runtime and model files")
    runtime_snapshot = file_snapshot(args.runtime)
    runtime_hash = sha256_file(args.runtime)
    if not file_unchanged(args.runtime, runtime_snapshot):
        raise ValueError("runtime changed or became unavailable during initial hashing")
    report: dict[str, Any] = {
        "schema_version": 1, "generated_at_utc": datetime.now(timezone.utc).isoformat(), "status": "running",
        "objective": {"target_tokens_per_second": args.target_tps, "prompt": args.prompt, "tokens": args.tokens,
                      "seed": args.seed, "warmups": args.warmups, "repetitions": args.repetitions, "timeout_seconds": args.timeout,
                      "recommend_variant": args.recommend_variant},
        "host": {"platform": platform.platform(), "logical_cpus": os.cpu_count()},
        "runtime": {"path": runtime_snapshot[0], "sha256": runtime_hash, "integrity_status": "pending"},
        "limitations": ["CPU execution only; planned GPU layers are not GPU inference.",
                        "Only explicitly supplied model files are compared; runtime settings are not tuned or applied.",
                        "Rate includes prefill but excludes model loading; subprocess wall time includes loading.",
                        "No quality, memory-peak, power, thermal or context-length validation; models may not be equivalent.",
                        "Each run starts a process; warmups may warm OS caches but not a persistent engine.",
                        "Metadata and optional before/after hashes are observations, not immutable file handles or proof of the bytes used by a subprocess.",
                        "Variant order rotates within each warmup/trial round; this reduces ordering bias but does not eliminate cache, thermal or other carryover effects."],
        "models": [],
    }
    # Claim the report before starting any trial; subsequent writes update it.
    write_report(args.output, report, no_clobber=args.no_clobber)
    try:
        model_snapshots = []
        for model in args.model:
            snapshot = file_snapshot(model)
            digest = sha256_file(model) if args.hash_models else None
            if not file_unchanged(model, snapshot):
                raise ValueError("model changed or became unavailable during initial inspection")
            model_snapshots.append(snapshot)
            item: dict[str, Any] = {"path": snapshot[0], "size_bytes": snapshot[3], "mtime_ns": snapshot[4],
                                    "sha256": digest, "integrity_status": "pending", "warmups": [], "trials": [],
                                    "summary": summarize([], args.target_tps, args.tokens, args.repetitions)}
            report["models"].append(item)
            write_report(args.output, report)
        # Balance start/end positions over rounds. A failed model receives no more
        # samples, but other models continue so their evidence remains available.
        stopped: set[int] = set()
        changed_models: set[int] = set()
        runtime_changed = False
        sequence = 0
        for phase, count in (("warmups", args.warmups), ("trials", args.repetitions)):
            for round_index in range(count):
                for position in range(len(args.model)):
                    model_index = (round_index + position) % len(args.model)
                    if model_index in stopped:
                        continue
                    model = args.model[model_index]
                    item = report["models"][model_index]
                    if not file_unchanged(args.runtime, runtime_snapshot):
                        runtime_changed = True
                        stopped.update(range(len(args.model)))
                        break
                    if not file_unchanged(model, model_snapshots[model_index]):
                        changed_models.add(model_index)
                        stopped.add(model_index)
                        continue
                    print(f"{model.name}: {phase} {round_index + 1}/{count}", flush=True)
                    trial = run_trial(args.runtime.resolve(), model.resolve(), args.prompt, args.tokens, args.seed, args.timeout)
                    if not file_unchanged(args.runtime, runtime_snapshot):
                        runtime_changed = True
                        stopped.update(range(len(args.model)))
                    if not file_unchanged(model, model_snapshots[model_index]):
                        changed_models.add(model_index)
                        stopped.add(model_index)
                    sequence += 1
                    trial.update({"round": round_index + 1, "sequence": sequence})
                    item[phase].append(trial)
                    item["summary"] = summarize(item["trials"], args.target_tps, args.tokens, args.repetitions)
                    if item["summary"]["successful_full_length_trials"] == args.repetitions:
                        item["summary"]["target_status"] = "pending_integrity_check"
                    write_report(args.output, report)
                    if trial["status"] != "ok":
                        stopped.add(model_index)
        # Reinspect inputs after all trials. With --hash-models this rereads each
        # model once, after timings, and catches same-metadata content changes too.
        if not runtime_changed and not hash_unchanged(args.runtime, runtime_snapshot, runtime_hash):
            runtime_changed = True
        for index, model in enumerate(args.model):
            if index in changed_models or not file_unchanged(model, model_snapshots[index]):
                changed_models.add(index)
            elif args.hash_models and not hash_unchanged(model, model_snapshots[index], report["models"][index]["sha256"]):
                changed_models.add(index)
        # Hashing large later models can take time; recheck all metadata once more.
        runtime_changed |= not file_unchanged(args.runtime, runtime_snapshot)
        for index, model in enumerate(args.model):
            if not file_unchanged(model, model_snapshots[index]):
                changed_models.add(index)
        report["runtime"]["integrity_status"] = "changed_or_unavailable" if runtime_changed else "metadata_and_sha256_unchanged"
        for index, item in enumerate(report["models"]):
            item["summary"] = summarize(item["trials"], args.target_tps, args.tokens, args.repetitions)
            item["integrity_status"] = ("changed_or_unavailable" if index in changed_models else
                                        "metadata_and_sha256_unchanged" if args.hash_models else "metadata_unchanged")
            if runtime_changed or index in changed_models:
                item["summary"]["target_status"] = "insufficient_evidence"
                item["summary"]["evidence_invalid_reason"] = "runtime_changed_or_unavailable" if runtime_changed else "model_changed_or_unavailable"
        report["status"] = "completed" if not runtime_changed and not changed_models and all(
            m.get("summary", {}).get("successful_full_length_trials") == args.repetitions for m in report["models"]
        ) else "incomplete"
        if args.recommend_variant:
            report["variant_recommendation"] = ({"status": "insufficient_evidence", "reason": "Runtime changed or became unavailable."}
                                                if runtime_changed else recommend_variant(report["models"], args.repetitions, args.target_tps))
    except KeyboardInterrupt:
        report["status"] = "interrupted"
        write_report(args.output, report)
        print(f"Interrupted; partial report saved to {args.output}", file=sys.stderr)
        return 130
    except (OSError, ValueError) as exc:
        report["status"] = "incomplete"
        report["error"] = f"Input inspection or report update failed: {type(exc).__name__}"
        write_report(args.output, report)
        print(f"Benchmark incomplete: {type(exc).__name__}", file=sys.stderr)
        return 1
    write_report(args.output, report)
    if args.metrics_out:
        write_standard_metrics(args.metrics_out, report, args.tokens)
    print(f"{report['status']}: {args.output}")
    return 0 if report["status"] == "completed" else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as exc:
        print(f"Benchmark error: {exc}", file=sys.stderr)
        raise SystemExit(1) from exc
