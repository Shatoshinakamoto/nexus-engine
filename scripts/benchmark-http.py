#!/usr/bin/env python3
"""Opt-in, local, streaming HTTP chat measurements; does not start services or pull models."""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

MAX_RESPONSE_BYTES = 16 * 1024 * 1024
MAX_LINE_BYTES = 1024 * 1024


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def digest(value: str) -> str:
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def validate_endpoint(name: str, base: str, model: str) -> dict[str, str]:
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,48}', name):
        raise ValueError('endpoint name must be 1-48 letters, digits, dots, underscores or hyphens')
    if any(c.isspace() or ord(c) < 32 for c in base):
        raise ValueError('endpoint URL cannot contain whitespace or control characters')
    if not model.strip() or len(model) > 256 or any(ord(c) < 32 for c in model):
        raise ValueError('model must be nonempty, at most 256 characters and contain no control characters')
    try:
        url = urllib.parse.urlsplit(base)
        port = url.port
        hostname = url.hostname
    except ValueError as exc:
        raise ValueError('invalid endpoint URL') from exc
    if url.scheme not in ('http', 'https') or not hostname or url.username is not None or url.password is not None or url.path not in ('', '/') or url.query or url.fragment:
        raise ValueError('endpoint must be an HTTP(S) origin without credentials, path, query or fragment')
    try:
        loopback = hostname == 'localhost' or ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        loopback = False
    if not loopback or port is not None and not 1 <= port <= 65535:
        raise ValueError('endpoint must use localhost or a loopback IP address and a valid port')
    return {'name': name, 'url': base.rstrip('/'), 'model': model}


def reported_count(value: Any, field: str) -> int | None:
    if value is None:
        return None
    if type(value) is not int or value < 0:
        raise ValueError(f'invalid {field} in final response')
    return value


def measure(endpoint: dict[str, str], prompt: str, tokens: int, seed: int,
            timeout: float, expected: str | None, include_text: bool) -> dict[str, Any]:
    body = json.dumps({'model': endpoint['model'], 'messages': [{'role': 'user', 'content': prompt}],
                       'stream': True, 'options': {'temperature': 0, 'num_predict': tokens, 'seed': seed,
                                                   'top_k': 40, 'top_p': 0.9, 'repeat_penalty': 1.0}},
                      ensure_ascii=False).encode('utf-8')
    request = urllib.request.Request(endpoint['url'] + '/api/chat', data=body, method='POST',
                                     headers={'content-type': 'application/json', 'accept': 'application/x-ndjson'})
    start = time.monotonic()
    first_content: float | None = None
    response_model: str | None = None
    text_parts: list[str] = []
    final: dict[str, Any] | None = None
    result: dict[str, Any] = {'status': 'error', 'http_status': None}
    try:
        with OPENER.open(request, timeout=timeout) as response:
            result['http_status'] = response.status
            if response.headers.get('x-nexus-execution-mode', '').lower() == 'mock':
                raise ValueError('endpoint explicitly reports mock execution')
            total_bytes = 0
            while True:
                line = response.readline(MAX_LINE_BYTES + 1)
                now = time.monotonic()
                if not line:
                    break
                total_bytes += len(line)
                if len(line) > MAX_LINE_BYTES or total_bytes > MAX_RESPONSE_BYTES:
                    raise ValueError('stream exceeds response size limit')
                if not line.strip():
                    continue
                chunk = json.loads(line)
                if not isinstance(chunk, dict):
                    raise ValueError('invalid stream event')
                if chunk.get('nexus_execution_mode') == 'mock':
                    raise ValueError('endpoint explicitly reports mock execution')
                if chunk.get('error'):
                    raise ValueError('endpoint reported an error in its stream')
                if not isinstance(chunk.get('done'), bool):
                    raise ValueError('stream event lacks a boolean done field')
                if isinstance(chunk.get('model'), str):
                    response_model = chunk['model']
                message = chunk.get('message')
                if message is not None and not isinstance(message, dict):
                    raise ValueError('invalid stream message')
                content = message.get('content', '') if isinstance(message, dict) else ''
                if not isinstance(content, str):
                    raise ValueError('invalid stream content')
                if content:
                    if first_content is None:
                        first_content = now - start
                    text_parts.append(content)
                if chunk['done']:
                    final = chunk
                    break
        if final is None:
            raise ValueError('stream ended without a final done event')
        elapsed = time.monotonic() - start
        count = reported_count(final.get('eval_count'), 'eval_count')
        prompt_count = reported_count(final.get('prompt_eval_count'), 'prompt_eval_count')
        text = ''.join(text_parts)
        result.update({
            'status': 'completed', 'wall_seconds': elapsed,
            'first_visible_content_seconds': first_content,
            'response_model_reported': response_model,
            'prompt_tokens_reported': prompt_count, 'generated_tokens_reported': count,
            'output_tokens_per_wall_second': count / elapsed if count is not None and elapsed > 0 else None,
            'done_reason': final.get('done_reason') if isinstance(final.get('done_reason'), str) else None,
            'output_sha256': digest(text), 'output_characters': len(text),
            'expected_exact_match': None if expected is None else text.strip() == expected.strip(),
        })
        if include_text:
            result['output_text'] = text
    except urllib.error.HTTPError as exc:
        result.update({'http_status': exc.code, 'error': f'HTTP {exc.code}'})
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        # Don't persist raw endpoint errors, URLs containing credentials, or response bodies.
        result['error'] = str(exc) if isinstance(exc, ValueError) and not isinstance(exc, json.JSONDecodeError) else type(exc).__name__
    if result['status'] != 'completed':
        result['wall_seconds'] = time.monotonic() - start
    return result


def summary(trials: list[dict[str, Any]], expected: str | None) -> dict[str, Any]:
    complete = [t for t in trials if t['status'] == 'completed']
    def stats(key: str) -> dict[str, float] | None:
        values = [t[key] for t in complete if t.get(key) is not None]
        return {'median': statistics.median(values), 'min': min(values), 'max': max(values)} if values else None
    return {'trials_requested': len(trials), 'trials_completed': len(complete),
            'trials_failed': len(trials) - len(complete), 'wall_seconds': stats('wall_seconds'),
            'first_visible_content_seconds': stats('first_visible_content_seconds'),
            'output_tokens_per_wall_second': stats('output_tokens_per_wall_second'),
            'exact_matches': None if expected is None else sum(t.get('expected_exact_match') is True for t in complete)}


def git_metadata() -> dict[str, Any]:
    root = Path(__file__).resolve().parents[1]
    try:
        sha = subprocess.run(['git', 'rev-parse', 'HEAD'], cwd=root, capture_output=True, text=True, timeout=5, check=True).stdout.strip()
        dirty = subprocess.run(['git', 'status', '--porcelain', '--untracked-files=no'], cwd=root, capture_output=True, text=True, timeout=10, check=True).stdout != ''
        return {'head': sha, 'tracked_files_dirty': dirty, 'note': 'Untracked files are not included in dirty status; HEAD alone does not identify a dirty tree.'}
    except (OSError, subprocess.SubprocessError):
        return {'head': None, 'tracked_files_dirty': None, 'note': 'Repository metadata unavailable.'}


def write_report(output: Path, report: dict[str, Any], no_clobber: bool = False) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=output.parent, prefix='.nexus-http-bench-', delete=False) as f:
            name = f.name
            json.dump(report, f, indent=2, ensure_ascii=False, allow_nan=False)
            f.write('\n')
            f.flush()
            os.fsync(f.fileno())
        if no_clobber:
            # Hard-link creation is atomic and refuses existing files/symlinks.
            # If the filesystem does not support hard links, fail instead of overwriting.
            os.link(name, output)
        else:
            os.replace(name, output)
    finally:
        if name and os.path.exists(name):
            os.unlink(name)


def main() -> int:
    parser = argparse.ArgumentParser(description='Measure actual local streaming /api/chat requests. Endpoint/model identity and output quality are not independently verified.')
    parser.add_argument('--endpoint', nargs=3, metavar=('NAME', 'ORIGIN', 'MODEL'), action='append', required=True,
                        help='Repeat for each local HTTP(S) service; origin only, no credentials or path')
    prompt_group = parser.add_mutually_exclusive_group(required=True)
    prompt_group.add_argument('--prompt', help='Fixed user prompt; sent to each endpoint')
    prompt_group.add_argument('--prompt-stdin', action='store_true', help='Read UTF-8 prompt from stdin to avoid command-line exposure')
    parser.add_argument('--expected', help='Optional trimmed exact-output check (not a general quality benchmark)')
    parser.add_argument('--tokens', type=int, default=64, help='Requested output-token limit (1-4096)')
    parser.add_argument('--seed', type=int, default=42)
    parser.add_argument('--warmups', type=int, default=1, help='Warmup calls per endpoint (0-5)')
    parser.add_argument('--repetitions', type=int, default=3, help='Measured calls per endpoint (1-10)')
    parser.add_argument('--timeout', type=float, default=300, help='Socket operation timeout in seconds, not a total wall-time deadline')
    parser.add_argument('--include-text', action='store_true', help='Include prompt and generated text in report; may contain sensitive data')
    parser.add_argument('--output', type=Path, required=True, help='Local JSON output, atomically replaced')
    parser.add_argument('--no-clobber', action='store_true', help='Fail atomically if the output path already exists')
    args = parser.parse_args()
    if args.prompt_stdin:
        raw_prompt = sys.stdin.buffer.read(65537)
        try:
            args.prompt = raw_prompt.decode('utf-8')
        except UnicodeDecodeError:
            parser.error('stdin prompt must be UTF-8')
    if not 1 <= args.tokens <= 4096 or not 0 <= args.warmups <= 5 or not 1 <= args.repetitions <= 10 or not 0 <= args.seed <= 2**63 - 1 or not math.isfinite(args.timeout) or not 0 < args.timeout <= 3600:
        parser.error('invalid tokens, seed, warmups, repetitions or timeout')
    if not args.prompt or len(args.prompt.encode('utf-8')) > 65536:
        parser.error('prompt must be nonempty and at most 65536 UTF-8 bytes')
    try:
        endpoints = [validate_endpoint(*values) for values in args.endpoint]
        if len(endpoints) > 8 or len({e['name'] for e in endpoints}) != len(endpoints):
            raise ValueError('supply at most eight endpoints with unique names')
    except ValueError as exc:
        parser.error(str(exc))
    report: dict[str, Any] = {
        'schema_version': 1, 'measurement_kind': 'http_endpoint_measurement', 'status': 'running',
        'generated_at_utc': datetime.now(timezone.utc).isoformat(),
        'limitations': ['HTTP requests and timings are observed; server identity, inference execution, token counts and settings are server-reported and not independently verified.',
                        'Proxy prompt packing, templates, model weights, hardware, cache and server settings may differ. No equivalence, speedup, quality or GPU claim follows from these timings.',
                        'First visible content is not necessarily the first generated token. Output tokens per wall second uses server-reported count divided by client wall time, including loading and network.',
                        'Warmups and samples run sequentially; socket timeout is per operation, not a total deadline. Older or unmarked mock servers cannot be detected reliably.'],
        'environment': {'platform': platform.platform(), 'python': platform.python_version(), 'repository': git_metadata()},
        'workload': {'prompt_sha256': digest(args.prompt), 'prompt_characters': len(args.prompt),
                     'expected_sha256': None if args.expected is None else digest(args.expected.strip()),
                     'num_predict_requested': args.tokens, 'seed_requested': args.seed, 'temperature_requested': 0,
                     'top_k_requested': 40, 'top_p_requested': 0.9, 'repeat_penalty_requested': 1.0,
                     'warmups': args.warmups, 'repetitions': args.repetitions, 'socket_timeout_seconds': args.timeout},
        'endpoints': [dict(endpoint, warmups=[], trials=[]) for endpoint in endpoints],
    }
    if args.include_text:
        report['workload']['prompt'] = args.prompt
    # Claim the report path before any request; later updates replace our partial report.
    write_report(args.output, report, no_clobber=args.no_clobber)
    for phase, count in (('warmups', args.warmups), ('trials', args.repetitions)):
        for i in range(count):
            # Rotate order to reduce systematic first/last positioning effects.
            for j in range(len(endpoints)):
                index = (i + j) % len(endpoints)
                endpoint = endpoints[index]
                print(f'{phase} {i + 1}/{count}: {endpoint["name"]}', file=sys.stderr, flush=True)
                trial = measure(endpoint, args.prompt, args.tokens, args.seed, args.timeout, args.expected, args.include_text)
                trial['round'] = i + 1
                report['endpoints'][index][phase].append(trial)
                write_report(args.output, report)
    failed = False
    for item in report['endpoints']:
        item['summary'] = summary(item['trials'], args.expected)
        failed |= any(t['status'] != 'completed' or t.get('expected_exact_match') is False for t in item['warmups'] + item['trials'])
    report['status'] = 'incomplete_or_failed' if failed else 'completed'
    write_report(args.output, report)
    print(f'Report: {args.output} ({report["status"]}); no model identity, quality or speedup guarantee.')
    return 1 if failed else 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        print(f'Benchmark error: {exc}', file=sys.stderr)
        sys.exit(1)
