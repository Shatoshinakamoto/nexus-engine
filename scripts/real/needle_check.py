#!/usr/bin/env python3
"""scripts/real/needle_check.py -- long-context "needle" check for a locally served model.

Security in one line: this tool talks only to a model server on this machine (loopback), sends a fixed text that holds
no user data, and treats everything the server sends back as untrusted.

Purpose
    Plants one fact (the needle) at a chosen depth of a long filler document, asks the model for it, and records
    whether the reply holds the answer. It is the accuracy half of PC check BML-PC-3 (compressed key/value store on an
    MLA model, ``NEXUS_KV_DTYPE=f16|int8c`` against the default ``f32``): the same prompts are sent to the same model
    under each setting, and ``compare`` says whether a setting lost a fact that the baseline still found.
    Any other change that may hurt long contexts (compaction, window reclaim, a new kernel) can use it the same way.
    Command page: docs/commands/needle-check.md. Steps of BML-PC-3: docs/research/tpu-big-model-lessons.md.

Subcommands
    run      calibrate the prompt size on the endpoint, send every case (context length x depth), write a result file
    compare  compare result files of the same model: a candidate must find every needle the baseline found
    prompt   print or write the exact prompt of one case (no network), to read it or to give it to another tool

Inputs (trust boundaries)
    * Command line: operator input, checked against allow-lists (type, range, format) before any use (CWE-20).
    * Endpoint: must be http://127.0.0.1, http://localhost or http://[::1] with a port. Its replies are untrusted:
      size-capped, parsed as JSON, type-checked field by field, and made printable before they are shown or stored.
    * Result files given to ``compare``: operator-supplied files, treated as untrusted (size cap, schema check).

Outputs
    * ``run``: a JSON result file (schema ``nexus-needle-check-v1``) and a table on stdout.
    * ``compare``: a table on stdout. Exit code 0 pass, 1 a needle was lost, 2 usage or files not comparable, 3 the
      endpoint failed or answered in a form this tool cannot read.
    * ``prompt``: the text on stdout or in the file named by ``--out``, and its size and SHA-256 on stderr.
    Files are UTF-8 with LF line ends on every system, so one text has one SHA-256 (NIST SP 800-53 SI-7).
    Archive result files with ``scripts/history_test.py`` (kind ``eval``).

Security controls
    CWE-918 / NIST SP 800-53 SC-7: loopback-only endpoint allow-list; no redirects are followed; no proxy is used.
    CWE-20: every option has a type, a range and a format; the model name is matched against a fixed pattern.
    CWE-400 / CWE-770: caps on context length, number of cases, reply size, result-file size and request time.
    CWE-150 / CWE-117: text from the server or from a result file is made printable and cut before it is printed
    or stored, so it cannot forge lines or move the cursor in a terminal or a log.
    CWE-116: the request body is built with ``json.dumps``; nothing is spliced into JSON, a URL path or a shell.
    CWE-532: the tool has no secrets and sends no credentials; the prompt is fixed synthetic text.
    The filler text comes from a fixed integer mix of the line number, not from a random source: it must be the same
    on every machine so that runs can be compared. It protects nothing, so no CSPRNG is needed (not a use of CWE-338).

Dependencies
    Python 3.9+ standard library only (argparse, hashlib, json, urllib). No third-party package, so there is no
    dependency to audit.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import http.client
import ipaddress
import json
import math
import os
import re
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

SCHEMA = "nexus-needle-check-v1"

# The planted fact, the question and the expected answer. They are fixed so that every run, on every machine and
# under every setting, asks exactly the same thing.
NEEDLE = "The access code for vault 7 is 48213."
QUESTION = "What is the access code for vault 7? Answer with the number only."
ANSWER = "48213"

DEFAULT_CONTEXT_TOKENS = (2000, 8000, 16000)
DEFAULT_DEPTHS = (10, 50, 90)
DEFAULT_MAX_TOKENS = 32
DEFAULT_REQUEST_TIMEOUT_S = 7200

# SECURITY: hard caps (CWE-400, CWE-770). A typo cannot ask for a prompt or a run of unbounded size.
MIN_CONTEXT_TOKENS = 200
MAX_CONTEXT_TOKENS = 200_000
MAX_LINES = 20_000
MAX_CONTEXT_VALUES = 8
MAX_DEPTH_VALUES = 9
MAX_REPLY_BYTES = 1024 * 1024
MAX_RESULT_FILE_BYTES = 4 * 1024 * 1024
MAX_STORED_REPLY_CHARS = 200
MAX_CANDIDATE_FILES = 8

# Numbers that `nexus-runtime serve` adds to a reply under `nexus_telemetry` and that this tool copies into the
# result file when they are there: KV store size, decode speed and the two request timings. Other servers send no
# such block; the fields are then left out.
TELEMETRY_FIELDS = ("kv_cache_bytes", "tokens_per_sec", "ttft_ms", "total_ms")

# Two prompt sizes (in filler lines) used to measure how many tokens one line costs on the served model.
CALIBRATION_LINES = (20, 60)

# SECURITY: allow-list patterns (CWE-20). The model name goes into a JSON string only, never into a path or a shell.
MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}")
LABEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}")
LOOPBACK_NAMES = frozenset({"localhost"})

_STATIONS = ("Alder", "Birch", "Cedar", "Dune", "Elm", "Fjord", "Glen", "Heath", "Isle", "Juniper", "Kelp", "Larch")
_SKIES = ("clear", "cloudy", "foggy", "rainy", "windy", "hazy")


class UsageError(Exception):
    """Wrong options or files that cannot be compared (exit code 2)."""


class EndpointError(Exception):
    """The endpoint failed or answered in a form this tool cannot read (exit code 3)."""


def printable(text: object, limit: int = 300) -> str:
    """Return ``text`` as one short line that is safe to print or store.

    Args:
        text: any value; it is turned into a string first.
        limit: most characters kept (1..10000).

    Returns:
        The text with every character outside printable ASCII replaced by ``?``, cut to ``limit`` characters.

    Security:
        Server replies and result files are untrusted. Replacing control and non-ASCII characters stops forged
        lines and terminal escape sequences (CWE-150, CWE-117); the cut bounds the output (CWE-400).
    """
    limit = max(1, min(int(limit), 10_000))
    cleaned = "".join(ch if 32 <= ord(ch) < 127 else "?" for ch in str(text))
    return cleaned if len(cleaned) <= limit else cleaned[: limit - 3] + "..."


def filler_line(index: int) -> str:
    """Return filler line number ``index`` (1-based) of the document.

    The line is made from ``index`` alone with a fixed integer mix, so the document is the same on every machine
    and in every Python version. It holds small numbers (wind, reading) as distractors for the model.

    Args:
        index: 1..MAX_LINES.

    Returns:
        One sentence without a line break.

    Security:
        Not a random source and not used for any secret: the fixed mix only makes runs comparable.
    """
    if not 1 <= index <= MAX_LINES:
        raise ValueError("line index out of range")
    # A fixed 32-bit integer mix of the line number (multiply, shift, xor). Plain arithmetic on purpose: the result
    # must not depend on the platform or on the `random` module of a Python version.
    state = (index * 2654435761) & 0xFFFFFFFF
    state ^= state >> 16
    state = (state * 0x45D9F3B) & 0xFFFFFFFF
    state ^= state >> 16
    station = _STATIONS[state % len(_STATIONS)]
    sky = _SKIES[(state >> 8) % len(_SKIES)]
    wind = (state >> 12) % 60
    # Three digits only, so a reading can never spell the five-digit answer.
    reading = 100 + (state >> 18) % 900
    return f"Log entry {index:05d}: station {station} reported {sky} skies, wind {wind} km/h, reading {reading} units."


def needle_position(lines: int, depth_percent: int) -> int:
    """Return how many filler lines stand before the needle.

    Args:
        lines: filler lines in the document (1..MAX_LINES).
        depth_percent: 0 puts the needle first, 100 puts it last (0..100).

    Returns:
        A count in 0..lines.
    """
    if not 1 <= lines <= MAX_LINES:
        raise ValueError("lines out of range")
    if not 0 <= depth_percent <= 100:
        raise ValueError("depth out of range")
    # Integer arithmetic with rounding to the nearest line: the same result on every machine.
    return (lines * depth_percent + 50) // 100


def build_prompt(lines: int, depth_percent: int) -> tuple[str, int]:
    """Build the prompt of one case.

    Args:
        lines: filler lines (1..MAX_LINES).
        depth_percent: where the needle goes (0..100).

    Returns:
        ``(prompt, before)``: the full user message, and the number of filler lines before the needle.

    Raises:
        ValueError: on values out of range, or if the filler text would hold the answer by accident.

    Security:
        The text is synthetic and fixed; it holds no user data, so nothing private can reach a log (CWE-532).
    """
    before = needle_position(lines, depth_percent)
    filler = [filler_line(i) for i in range(1, lines + 1)]
    # SECURITY: fail closed if the filler could answer the question by itself; the check would then prove nothing.
    if any(ANSWER in line for line in filler):
        raise ValueError("filler text holds the answer")
    body = filler[:before] + [NEEDLE] + filler[before:]
    prompt = (
        "Read the following log. One line in it states an access code. Then answer the question after the log.\n\n"
        "<log>\n" + "\n".join(body) + "\n</log>\n\n"
        "Question: " + QUESTION
    )
    return prompt, before


def plan_lines(target_tokens: int, overhead_tokens: float, tokens_per_line: float) -> int:
    """Return the number of filler lines whose prompt is as close below ``target_tokens`` as the line size allows.

    Args:
        target_tokens: wanted prompt size in tokens.
        overhead_tokens: tokens of a prompt with no filler line (template, instructions, needle, question).
        tokens_per_line: measured tokens of one filler line (must be above 0).

    Returns:
        A line count in 1..MAX_LINES.

    Raises:
        EndpointError: if the measured values make no sense (the endpoint reported nonsense).
        UsageError: if the target needs more than MAX_LINES lines.
    """
    # SECURITY: the two measured values come from the server; refuse nonsense before dividing (CWE-369, CWE-20).
    if not (0.5 <= tokens_per_line <= 1000.0) or not (0.0 <= overhead_tokens <= 100_000.0):
        raise EndpointError("the endpoint reported token counts that make no sense for the calibration prompts")
    lines = int((target_tokens - overhead_tokens) // tokens_per_line)
    if lines > MAX_LINES:
        raise UsageError(f"a context of {target_tokens} tokens needs more than {MAX_LINES} filler lines")
    return max(1, lines)


def check_endpoint(url: str) -> str:
    """Check the endpoint URL against the loopback allow-list and return its normal form.

    Args:
        url: ``http://HOST:PORT`` where HOST is 127.0.0.1 (any 127/8 address), ``localhost`` or ``[::1]``.

    Returns:
        ``http://HOST:PORT`` without a path.

    Raises:
        UsageError: for any other scheme, host, port, path, query, fragment or user name.

    Security:
        Loopback-only allow-list: the tool cannot be pointed at another machine, a cloud metadata address or a file
        (CWE-918, NIST SP 800-53 SC-7). Plain http is acceptable only because the traffic never leaves the machine.
    """
    if not isinstance(url, str) or len(url) > 200:
        raise UsageError("--endpoint must be a short http://127.0.0.1:PORT style URL")
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError as exc:
        raise UsageError("--endpoint is not a valid URL") from exc
    if parts.scheme != "http":
        raise UsageError("--endpoint must start with http:// (loopback only)")
    if parts.username is not None or parts.password is not None:
        raise UsageError("--endpoint must not hold a user name or password")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise UsageError("--endpoint must be only http://HOST:PORT")
    host = parts.hostname or ""
    if host not in LOOPBACK_NAMES:
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise UsageError("--endpoint host must be 127.0.0.1, localhost or [::1]") from exc
        # SECURITY: only loopback addresses pass; an IPv4-mapped IPv6 address is judged by its IPv4 part.
        mapped = getattr(address, "ipv4_mapped", None)
        if not (mapped or address).is_loopback:
            raise UsageError("--endpoint host must be 127.0.0.1, localhost or [::1]")
    if port is None or not 1 <= port <= 65535:
        raise UsageError("--endpoint needs a port, for example http://127.0.0.1:11500")
    shown = f"[{host}]" if ":" in host else host
    return f"http://{shown}:{port}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuses every HTTP redirect.

    Security:
        A redirect could send the request to a host outside the loopback allow-list (CWE-601, CWE-918).
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102 - see the class docstring
        return None


def make_opener() -> urllib.request.OpenerDirector:
    """Return an opener that uses no proxy and follows no redirect.

    Security:
        An empty proxy map keeps loopback traffic on this machine even when HTTP_PROXY is set in the environment
        (CWE-918); the redirect handler keeps it on the checked host (CWE-601).
    """
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def read_telemetry(block: object) -> dict:
    """Copy the allow-listed numbers of a reply's ``nexus_telemetry`` block.

    Args:
        block: the value of ``nexus_telemetry`` in the reply, or ``None``.

    Returns:
        A dict with those of ``TELEMETRY_FIELDS`` that are present as finite numbers from 0 to 1e15. Anything else
        (other keys, text, booleans, NaN, negative or huge values) is left out; a missing block gives ``{}``.

    Security:
        The block is untrusted server output. Only known keys with plain bounded numbers are kept, so nothing the
        server writes there can reach the terminal or the result file as text (CWE-20, CWE-150).
    """
    if not isinstance(block, dict):
        return {}
    kept = {}
    for name in TELEMETRY_FIELDS:
        value = block.get(name)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            continue
        if not math.isfinite(value) or not 0 <= value <= 1e15:
            continue
        kept[name] = value if isinstance(value, int) else round(value, 3)
    return kept


def chat(opener, base_url: str, model: str, prompt: str, max_tokens: int, timeout_s: int) -> dict:
    """Send one greedy chat request and return the parts of the reply this tool uses.

    Args:
        opener: from :func:`make_opener`.
        base_url: from :func:`check_endpoint`.
        model: model id the endpoint knows (already matched against ``MODEL_RE``).
        prompt: the user message.
        max_tokens: output budget (1..4096).
        timeout_s: socket timeout in seconds.

    Returns:
        ``{"reply": str, "prompt_tokens": int, "completion_tokens": int, "seconds": float, "telemetry": dict}``.
        ``telemetry`` is empty when the server sends no ``nexus_telemetry`` block (see :func:`read_telemetry`).

    Raises:
        EndpointError: on a network or HTTP error, an oversized or non-JSON reply, or missing or wrongly typed fields.

    Security:
        The body is serialised with ``json.dumps`` (CWE-116). The reply is read up to a fixed cap (CWE-400) and each
        field is type-checked before use (CWE-20). Error text from the server is never echoed raw.
    """
    body = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": max_tokens,
            "temperature": 0,
            "stream": False,
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        base_url + "/v1/chat/completions",
        data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    started = time.monotonic()
    try:
        with opener.open(request, timeout=timeout_s) as response:
            # SECURITY: read one byte past the cap to tell "too large" from "exactly at the cap" (CWE-400).
            raw = response.read(MAX_REPLY_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise EndpointError(f"the endpoint answered HTTP {int(exc.code)}") from exc
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
        raise EndpointError(f"the endpoint could not be reached: {printable(exc, 160)}") from exc
    seconds = time.monotonic() - started
    if len(raw) > MAX_REPLY_BYTES:
        raise EndpointError("the endpoint sent a reply larger than 1 MiB")
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise EndpointError("the endpoint did not answer with JSON") from exc
    try:
        reply = data["choices"][0]["message"]["content"]
        usage = data["usage"]
        prompt_tokens = usage["prompt_tokens"]
        completion_tokens = usage.get("completion_tokens", 0)
    except (KeyError, IndexError, TypeError, AttributeError) as exc:
        raise EndpointError("the reply lacks choices[0].message.content or usage.prompt_tokens") from exc
    # SECURITY: type and range checks on every field taken from the reply (CWE-20). `bool` is an `int` in Python, so
    # it is refused by name.
    if reply is None:
        reply = ""
    if not isinstance(reply, str):
        raise EndpointError("choices[0].message.content is not text")
    for name, value in (("prompt_tokens", prompt_tokens), ("completion_tokens", completion_tokens)):
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 10_000_000:
            raise EndpointError(f"usage.{name} is not a sensible whole number")
    if prompt_tokens < 1:
        raise EndpointError("usage.prompt_tokens is 0")
    return {
        "reply": reply,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "seconds": round(seconds, 3),
        "telemetry": read_telemetry(data.get("nexus_telemetry")),
    }


def calibrate(opener, base_url: str, model: str, timeout_s: int) -> dict:
    """Measure how many tokens a filler line and the fixed parts of the prompt cost on the served model.

    Two short prompts (``CALIBRATION_LINES``) are sent with a one-token output budget; the endpoint's own
    ``usage.prompt_tokens`` gives the sizes, so no tokenizer is needed here and the count is the model's own.

    Returns:
        ``{"lines": [a, b], "prompt_tokens": [ta, tb], "tokens_per_line": float, "overhead_tokens": float}``.

    Raises:
        EndpointError: when the two counts do not grow with the prompt.
    """
    small, large = CALIBRATION_LINES
    counts = []
    for lines in (small, large):
        prompt, _ = build_prompt(lines, 50)
        counts.append(chat(opener, base_url, model, prompt, 1, timeout_s)["prompt_tokens"])
    if counts[1] <= counts[0]:
        raise EndpointError("usage.prompt_tokens did not grow with the prompt; the sizes cannot be calibrated")
    per_line = (counts[1] - counts[0]) / (large - small)
    overhead = counts[0] - per_line * small
    return {
        "lines": [small, large],
        "prompt_tokens": counts,
        "tokens_per_line": round(per_line, 4),
        "overhead_tokens": round(max(0.0, overhead), 2),
    }


def check_out_path(path: str) -> str:
    """Check that ``path`` can take the result file and return the folder it is in.

    Raises:
        UsageError: when ``path`` is a folder or its folder does not exist.

    It is called before the first request, so a wrong path is reported at once and not after a long run.
    """
    folder = os.path.dirname(os.path.abspath(path))
    if os.path.isdir(path):
        raise UsageError("--out names a folder, not a file")
    if not os.path.isdir(folder):
        raise UsageError("the folder of --out does not exist")
    return folder


def write_text_atomic(path: str, text: str) -> None:
    """Write ``text`` as UTF-8 with LF line ends to ``path`` through a temporary file in the same folder.

    The line end is named because Python would write CRLF on Windows: the same text would then have another SHA-256
    there, and another tool would read other tokens.

    Raises:
        UsageError: when ``path`` cannot take the file (see ``check_out_path``).

    Security:
        The temporary file is made by ``tempfile`` with an unpredictable name and owner-only access, then moved into
        place in one step, so a half-written result is never read and a prepared link cannot be followed on the way
        (CWE-377, CWE-59 for the temporary file). The final path is the operator's own choice.
    """
    folder = check_out_path(path)
    handle, temp_path = tempfile.mkstemp(prefix=".needle-", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(text)
        os.replace(temp_path, path)
    except BaseException:
        # Leave no temporary file behind on any failure.
        try:
            os.unlink(temp_path)
        except OSError:
            pass
        raise


def write_json_atomic(path: str, data: dict) -> None:
    """Write ``data`` as JSON to ``path`` (see ``write_text_atomic``)."""
    write_text_atomic(path, json.dumps(data, indent=2, sort_keys=True) + "\n")


def cmd_run(args) -> int:
    """``run``: calibrate, send every case, print the table and write the result file. Returns the exit code."""
    base_url = check_endpoint(args.endpoint)
    check_out_path(args.out)
    opener = make_opener()
    calibration = calibrate(opener, base_url, args.model, args.request_timeout)
    cases = []
    print(f"model {printable(args.model, 80)}  label {args.label}  endpoint {base_url}")
    print(
        f"calibration: {calibration['tokens_per_line']} tokens per line, "
        f"{calibration['overhead_tokens']} tokens for the fixed parts"
    )
    print(f"{'context':>8} {'depth':>6} {'lines':>6} {'prompt_tok':>10} {'seconds':>8} {'kv_MiB':>8}  found  reply")
    for target in args.context_tokens:
        lines = plan_lines(target, calibration["overhead_tokens"], calibration["tokens_per_line"])
        for depth in args.depths:
            prompt, before = build_prompt(lines, depth)
            answer = chat(opener, base_url, args.model, prompt, args.max_tokens, args.request_timeout)
            found = ANSWER in answer["reply"]
            # SECURITY: the reply is model output; it is stored and printed only in printable, shortened form.
            shown = printable(answer["reply"], MAX_STORED_REPLY_CHARS)
            cases.append(
                {
                    "context_tokens": target,
                    "depth_percent": depth,
                    "lines": lines,
                    "needle_after_line": before,
                    "prompt_sha256": hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
                    "prompt_tokens": answer["prompt_tokens"],
                    "completion_tokens": answer["completion_tokens"],
                    "seconds": answer["seconds"],
                    "found": found,
                    "reply": shown,
                    "telemetry": answer["telemetry"],
                }
            )
            kv_bytes = answer["telemetry"].get("kv_cache_bytes")
            kv_shown = f"{kv_bytes / 1048576:.1f}" if kv_bytes is not None else "-"
            print(
                f"{target:>8} {depth:>5}% {lines:>6} {answer['prompt_tokens']:>10} {answer['seconds']:>8.1f} "
                f"{kv_shown:>8}  {'yes' if found else 'NO ':<5}  {printable(shown, 60)}"
            )
            sys.stdout.flush()
    total = len(cases)
    hits = sum(1 for case in cases if case["found"])
    result = {
        "schema": SCHEMA,
        "label": args.label,
        "model": args.model,
        "endpoint": base_url,
        "needle": NEEDLE,
        "question": QUESTION,
        "answer": ANSWER,
        "max_tokens": args.max_tokens,
        "calibration": calibration,
        "cases": cases,
        "found": hits,
        "total": total,
        "created_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    write_json_atomic(args.out, result)
    print(f"found {hits} of {total}; result written to {printable(args.out, 200)}")
    # `run` only measures. Whether a setting is good enough is the verdict of `compare` against the baseline.
    return 0


def load_result(path: str) -> dict:
    """Read and check one result file for ``compare``.

    Returns:
        ``{"label": str, "model": str, "cases": {(context, depth): {"sha": str, "found": bool, "tokens": int,
        "kv_bytes": number or None}}}``.

    Raises:
        UsageError: unreadable, too large, wrong schema or wrong types.

    Security:
        The file is untrusted: size cap before parsing (CWE-400), schema and type checks on every field used
        (CWE-20), and no value from it is printed without :func:`printable` (CWE-150, CWE-117).
    """
    try:
        if os.path.getsize(path) > MAX_RESULT_FILE_BYTES:
            raise UsageError(f"{printable(path, 120)} is larger than 4 MiB")
        with open(path, "r", encoding="utf-8") as stream:
            data = json.load(stream)
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise UsageError(f"{printable(path, 120)} cannot be read as a result file") from exc
    if not isinstance(data, dict) or data.get("schema") != SCHEMA:
        raise UsageError(f"{printable(path, 120)} is not a {SCHEMA} file")
    if data.get("needle") != NEEDLE or data.get("answer") != ANSWER or data.get("question") != QUESTION:
        raise UsageError(f"{printable(path, 120)} was made with another needle or question")
    label, model, raw_cases = data.get("label"), data.get("model"), data.get("cases")
    if not isinstance(label, str) or not isinstance(model, str) or not isinstance(raw_cases, list):
        raise UsageError(f"{printable(path, 120)} has fields of the wrong type")
    if not 1 <= len(raw_cases) <= MAX_CONTEXT_VALUES * MAX_DEPTH_VALUES:
        raise UsageError(f"{printable(path, 120)} has an unexpected number of cases")
    cases = {}
    for case in raw_cases:
        if not isinstance(case, dict):
            raise UsageError(f"{printable(path, 120)} has a case of the wrong type")
        context, depth = case.get("context_tokens"), case.get("depth_percent")
        sha, found, tokens = case.get("prompt_sha256"), case.get("found"), case.get("prompt_tokens")
        if (
            isinstance(context, bool)
            or not isinstance(context, int)
            or isinstance(depth, bool)
            or not isinstance(depth, int)
            or not isinstance(sha, str)
            or not re.fullmatch(r"[0-9a-f]{64}", sha)
            or not isinstance(found, bool)
            or isinstance(tokens, bool)
            or not isinstance(tokens, int)
        ):
            raise UsageError(f"{printable(path, 120)} has a case with fields of the wrong type")
        if (context, depth) in cases:
            raise UsageError(f"{printable(path, 120)} lists a case twice")
        # The KV size is optional (only `nexus-runtime serve` reports it) and read with the same checks as live.
        kv_bytes = read_telemetry(case.get("telemetry")).get("kv_cache_bytes")
        cases[(context, depth)] = {"sha": sha, "found": found, "tokens": tokens, "kv_bytes": kv_bytes}
    return {"label": label, "model": model, "cases": cases}


def cmd_compare(args) -> int:
    """``compare``: every candidate must find each needle the baseline found. Returns the exit code."""
    base = load_result(args.base)
    lost_any = False
    for path in args.cand:
        cand = load_result(path)
        # SECURITY: fail closed on files that do not describe the same experiment; a silent partial comparison could
        # hide a lost needle (CWE-345).
        if cand["model"] != base["model"]:
            raise UsageError("the files are from different models")
        if set(cand["cases"]) != set(base["cases"]):
            raise UsageError("the files do not hold the same cases")
        for key, base_case in base["cases"].items():
            if cand["cases"][key]["sha"] != base_case["sha"]:
                raise UsageError("the files were made with different prompts")
        print(f"baseline {printable(base['label'], 40)} against {printable(cand['label'], 40)}:")
        print(f"{'context':>8} {'depth':>6} {'baseline':>9} {'candidate':>10} {'kv_bytes':>9}")
        lost = 0
        for key in sorted(base["cases"]):
            base_found = base["cases"][key]["found"]
            cand_found = cand["cases"][key]["found"]
            mark = ""
            if base_found and not cand_found:
                lost += 1
                mark = "  LOST"
            # KV store size of the candidate in percent of the baseline: shown for information, not judged here
            # (the pass bar for memory is in the steps of the PC check).
            base_kv, cand_kv = base["cases"][key]["kv_bytes"], cand["cases"][key]["kv_bytes"]
            ratio = f"{100.0 * cand_kv / base_kv:.1f}%" if base_kv and cand_kv is not None else "-"
            print(
                f"{key[0]:>8} {key[1]:>5}% {'yes' if base_found else 'no':>9} "
                f"{'yes' if cand_found else 'no':>10} {ratio:>9}{mark}"
            )
        base_hits = sum(1 for case in base["cases"].values() if case["found"])
        cand_hits = sum(1 for case in cand["cases"].values() if case["found"])
        print(f"baseline found {base_hits}, candidate found {cand_hits}, lost {lost}")
        if base_hits == 0:
            print("NOTE  the baseline found no needle, so this comparison proves nothing about the candidate")
        lost_any = lost_any or lost > 0
    print("FAILED  a candidate lost a needle that the baseline found" if lost_any else "PASS")
    return 1 if lost_any else 0


def cmd_prompt(args) -> int:
    """``prompt``: print the exact prompt of one case, or write it to ``--out``. Returns the exit code.

    The size and SHA-256 on stderr are those of the text with LF line ends. A file written with ``--out`` has exactly
    these bytes on every system; what a shell makes of the printed text (CRLF, a byte order mark) is not under the
    control of this script.
    """
    prompt, before = build_prompt(args.lines, args.depth)
    data = (prompt + "\n").encode("utf-8")
    if args.out is None:
        print(prompt)
    else:
        write_text_atomic(args.out, prompt + "\n")
    print(
        f"[{args.lines} filler lines, needle after line {before}, {len(data)} bytes, "
        f"SHA-256 {hashlib.sha256(data).hexdigest()}]",
        file=sys.stderr,
    )
    return 0


def _int_in(low: int, high: int, name: str):
    """Return an argparse type for a whole number in ``low..high`` (CWE-20 allow-list by range)."""

    def parse(text: str) -> int:
        if not re.fullmatch(r"[0-9]{1,7}", text):
            raise argparse.ArgumentTypeError(f"{name} must be a whole number {low}..{high}")
        value = int(text)
        if not low <= value <= high:
            raise argparse.ArgumentTypeError(f"{name} must be a whole number {low}..{high}")
        return value

    return parse


def _matching(pattern: re.Pattern, name: str):
    """Return an argparse type for text that must match ``pattern`` completely (CWE-20 allow-list by format)."""

    def parse(text: str) -> str:
        if not pattern.fullmatch(text):
            raise argparse.ArgumentTypeError(f"{name} has characters or a length that is not allowed")
        return text

    return parse


def build_parser() -> argparse.ArgumentParser:
    """Build the command-line parser. Every option has a type and a range (CWE-20)."""
    parser = argparse.ArgumentParser(
        prog="needle_check.py",
        description="Long-context needle check for a locally served model (see docs/commands/needle-check.md).",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    run = commands.add_parser("run", help="send every case to the endpoint and write a result file")
    run.add_argument("--endpoint", required=True, help="http://127.0.0.1:PORT of nexus-runtime serve (loopback only)")
    run.add_argument("--model", required=True, type=_matching(MODEL_RE, "--model"), help="model id the endpoint knows")
    run.add_argument(
        "--label",
        required=True,
        type=_matching(LABEL_RE, "--label"),
        help="name of the setting under test, for example f32, f16 or int8c",
    )
    run.add_argument("--out", required=True, help="result file to write (JSON)")
    run.add_argument(
        "--context-tokens",
        nargs="+",
        default=list(DEFAULT_CONTEXT_TOKENS),
        type=_int_in(MIN_CONTEXT_TOKENS, MAX_CONTEXT_TOKENS, "--context-tokens"),
        help="prompt sizes in tokens (default 2000 8000 16000)",
    )
    run.add_argument(
        "--depths",
        nargs="+",
        default=list(DEFAULT_DEPTHS),
        type=_int_in(0, 100, "--depths"),
        help="needle positions in percent of the document (default 10 50 90)",
    )
    run.add_argument(
        "--max-tokens",
        default=DEFAULT_MAX_TOKENS,
        type=_int_in(1, 4096, "--max-tokens"),
        help="output budget per case (default 32)",
    )
    run.add_argument(
        "--request-timeout",
        default=DEFAULT_REQUEST_TIMEOUT_S,
        type=_int_in(1, 86400, "--request-timeout"),
        help="seconds to wait for one reply (default 7200)",
    )

    compare = commands.add_parser("compare", help="compare result files of the same model")
    compare.add_argument("--base", required=True, help="result file of the baseline setting")
    compare.add_argument("--cand", required=True, nargs="+", help="result files of the settings under test")

    prompt = commands.add_parser("prompt", help="print or write the prompt of one case (no network)")
    prompt.add_argument("--lines", required=True, type=_int_in(1, MAX_LINES, "--lines"), help="filler lines")
    prompt.add_argument("--depth", required=True, type=_int_in(0, 100, "--depth"), help="needle position in percent")
    prompt.add_argument("--out", help="write the text to this file (UTF-8, LF line ends) instead of printing it")
    return parser


def main(argv=None) -> int:
    """Entry point. Returns 0 ok or pass, 1 a needle was lost, 2 usage, 3 endpoint failure.

    Security:
        Errors are printed as one short printable line; no traceback and no raw server text reaches the terminal
        (CWE-209, CWE-150).
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "run":
            # SECURITY: bounded lists and no repeated values, so the number of requests is capped (CWE-400).
            if len(args.context_tokens) > MAX_CONTEXT_VALUES or len(set(args.context_tokens)) != len(
                args.context_tokens
            ):
                raise UsageError(f"--context-tokens takes 1..{MAX_CONTEXT_VALUES} different values")
            if len(args.depths) > MAX_DEPTH_VALUES or len(set(args.depths)) != len(args.depths):
                raise UsageError(f"--depths takes 1..{MAX_DEPTH_VALUES} different values")
            return cmd_run(args)
        if args.command == "compare":
            if len(args.cand) > MAX_CANDIDATE_FILES:
                raise UsageError(f"--cand takes 1..{MAX_CANDIDATE_FILES} files")
            return cmd_compare(args)
        return cmd_prompt(args)
    except UsageError as exc:
        sys.stdout.flush()
        print(f"ERROR  {printable(exc)}", file=sys.stderr)
        return 2
    except EndpointError as exc:
        sys.stdout.flush()
        print(f"UNKNOWN  {printable(exc)}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
