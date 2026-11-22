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
import signal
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
MAX_CATALOG_BYTES = 2 * 1024 * 1024
MAX_CATALOG_MODELS = 2048
MAX_WORKER_INPUT_BYTES = 1024 * 1024


class MeasurementError(ValueError):
    """A fixed, locally generated error safe to record without response contents."""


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
    if type(value) is not int or not 0 <= value <= 2**63 - 1:
        raise ValueError(f'invalid {field} in final response')
    return value


def capture_catalog(endpoint: dict[str, str], timeout: float) -> dict[str, Any]:
    """Read one bounded, server-reported identity; never treat it as attestation."""
    request = urllib.request.Request(endpoint['url'] + '/api/tags', method='GET', headers={'accept': 'application/json'})
    try:
        with OPENER.open(request, timeout=timeout) as response:
            if response.headers.get('x-nexus-execution-mode', '').lower() == 'mock':
                return {'status': 'error', 'reason': 'mock_catalog'}
            data = response.read(MAX_CATALOG_BYTES + 1)
        if len(data) > MAX_CATALOG_BYTES:
            return {'status': 'error', 'reason': 'catalog_too_large'}
        catalog = json.loads(data)
        if not isinstance(catalog, dict):
            return {'status': 'error', 'reason': 'invalid_catalog'}
        mode = catalog.get('nexus_execution_mode')
        if isinstance(mode, str) and mode.strip().lower() == 'mock':
            return {'status': 'error', 'reason': 'mock_catalog'}
        models = catalog.get('models')
        if not isinstance(models, list) or len(models) > MAX_CATALOG_MODELS:
            return {'status': 'error', 'reason': 'invalid_catalog'}
        matches = [item for item in models if isinstance(item, dict) and
                   (item.get('name') == endpoint['model'] or item.get('model') == endpoint['model'])]
        if len(matches) != 1:
            return {'status': 'error', 'reason': 'model_not_unique'}
        match = matches[0]
        name, model = match.get('name'), match.get('model')
        # Do not infer aliases or accept inconsistent names in a strict check.
        if any(value is not None and value != endpoint['model'] for value in (name, model)):
            return {'status': 'error', 'reason': 'model_name_mismatch'}
        raw_digest = match.get('digest')
        if not isinstance(raw_digest, str) or re.fullmatch(r'(?:sha256:)?[0-9a-fA-F]{64}', raw_digest) is None:
            return {'status': 'error', 'reason': 'invalid_digest'}
        normalized = raw_digest.removeprefix('sha256:').lower()
        size = match.get('size')
        if size is not None and (type(size) is not int or size < 0 or size > 2**63 - 1):
            return {'status': 'error', 'reason': 'invalid_catalog'}
        details = match.get('details', {})
        if not isinstance(details, dict):
            return {'status': 'error', 'reason': 'invalid_catalog'}
        fields: dict[str, str | None] = {}
        for key in ('format', 'family', 'quantization_level'):
            value = details.get(key)
            if value is not None and (not isinstance(value, str) or len(value) > 128 or any(ord(c) < 32 for c in value)):
                return {'status': 'error', 'reason': 'invalid_catalog'}
            fields[key] = value
        return {'status': 'reported', 'name_reported': name, 'model_reported': model,
                'digest_sha256_reported': normalized, 'size_bytes_reported': size, 'details_reported': fields}
    except urllib.error.HTTPError as exc:
        return {'status': 'error', 'reason': 'http_error', 'http_status': exc.code}
    except (OSError, ValueError, RecursionError):
        return {'status': 'error', 'reason': 'catalog_unavailable_or_invalid'}


def measure(endpoint: dict[str, str], prompt: str, tokens: int, seed: int,
            timeout: float, expected: str | None, include_text: bool,
            require_response_model: bool = False) -> dict[str, Any]:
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
    if require_response_model:
        result['response_model_check'] = 'not_completed'
    try:
        with OPENER.open(request, timeout=timeout) as response:
            result['http_status'] = response.status
            if response.headers.get('x-nexus-execution-mode', '').lower() == 'mock':
                raise MeasurementError('endpoint explicitly reports mock execution')
            total_bytes = 0
            while True:
                line = response.readline(MAX_LINE_BYTES + 1)
                now = time.monotonic()
                if not line:
                    break
                total_bytes += len(line)
                if len(line) > MAX_LINE_BYTES or total_bytes > MAX_RESPONSE_BYTES:
                    raise MeasurementError('stream exceeds response size limit')
                if not line.strip():
                    continue
                chunk = json.loads(line)
                if not isinstance(chunk, dict):
                    raise MeasurementError('invalid stream event')
                mode = chunk.get('nexus_execution_mode')
                if isinstance(mode, str) and mode.strip().lower() == 'mock':
                    raise MeasurementError('endpoint explicitly reports mock execution')
                if chunk.get('error'):
                    raise MeasurementError('endpoint reported an error in its stream')
                if not isinstance(chunk.get('done'), bool):
                    raise MeasurementError('stream event lacks a boolean done field')
                # Optional exact-name check over every event that supplies a model,
                # plus the final event. No alias inference or identity attestation.
                if require_response_model and (('model' in chunk and chunk['model'] != endpoint['model'])
                                               or (chunk['done'] and chunk.get('model') != endpoint['model'])):
                    result['response_model_check'] = 'mismatch_or_missing'
                    raise MeasurementError('reported response model does not match requested model')
                if isinstance(chunk.get('model'), str):
                    response_model = chunk['model']
                message = chunk.get('message')
                if message is not None and not isinstance(message, dict):
                    raise MeasurementError('invalid stream message')
                content = message.get('content', '') if isinstance(message, dict) else ''
                if not isinstance(content, str):
                    raise MeasurementError('invalid stream content')
                if content:
                    if first_content is None:
                        first_content = now - start
                    text_parts.append(content)
                if chunk['done']:
                    final = chunk
                    break
        if final is None:
            raise MeasurementError('stream ended without a final done event')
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
        if require_response_model:
            result['response_model_check'] = 'matched_reported'
        if include_text:
            result['output_text'] = text
    except urllib.error.HTTPError as exc:
        result.update({'http_status': exc.code, 'error': f'HTTP {exc.code}'})
    except (OSError, ValueError, RecursionError) as exc:
        # Don't persist raw endpoint errors, URLs containing credentials, or response bodies.
        result['error'] = str(exc) if isinstance(exc, MeasurementError) else type(exc).__name__
    if result['status'] != 'completed':
        result['wall_seconds'] = time.monotonic() - start
    return result


def request_worker() -> int:
    """Private single-request subprocess; input travels through stdin, not argv."""
    try:
        raw = sys.stdin.buffer.read(MAX_WORKER_INPUT_BYTES + 1)
        if len(raw) > MAX_WORKER_INPUT_BYTES:
            return 1
        task = json.loads(raw)
        if not isinstance(task, dict) or not isinstance(task.get('endpoint'), dict):
            return 1
        source = task['endpoint']
        if any(not isinstance(source.get(k), str) for k in ('name', 'url', 'model')):
            return 1
        endpoint = validate_endpoint(source['name'], source['url'], source['model'])
        timeout = task.get('timeout')
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 3600:
            return 1
        if task.get('operation') == 'catalog':
            result = capture_catalog(endpoint, timeout)
        elif task.get('operation') == 'chat':
            prompt, expected = task.get('prompt'), task.get('expected')
            tokens, seed, include_text = task.get('tokens'), task.get('seed'), task.get('include_text')
            require_response_model = task.get('require_response_model', False)
            if (not isinstance(prompt, str) or not prompt or len(prompt.encode('utf-8')) > 65536
                    or expected is not None and (not isinstance(expected, str) or len(expected.encode('utf-8')) > 65536)
                    or type(tokens) is not int or not 1 <= tokens <= 4096
                    or type(seed) is not int or not 0 <= seed <= 2**63 - 1
                    or type(include_text) is not bool or type(require_response_model) is not bool):
                return 1
            result = measure(endpoint, prompt, tokens, seed, timeout, expected, include_text, require_response_model)
        else:
            return 1
        sys.stdout.write(json.dumps(result, ensure_ascii=True, allow_nan=False, separators=(',', ':')))
        return 0
    except (OSError, ValueError, TypeError, RecursionError):
        # Never echo task, response or exception text into a parent report.
        return 1


def supervised_request(task: dict[str, Any], deadline: float) -> dict[str, Any]:
    """Enforce a per-request deadline by killing a single-use HTTP worker."""
    started = time.monotonic()
    operation = task['operation']
    def failed(reason: str) -> dict[str, Any]:
        elapsed = time.monotonic() - started
        if operation == 'catalog':
            return {'status': 'error', 'reason': reason, 'supervisor_wall_seconds': elapsed}
        return {'status': 'error', 'http_status': None, 'error': reason,
                'wall_seconds': elapsed, 'timing_scope': 'worker_supervisor', 'supervisor_wall_seconds': elapsed}
    try:
        proc = subprocess.run([sys.executable, '-I', str(Path(__file__).resolve()), '--_worker'],
                              input=json.dumps(task, ensure_ascii=True, allow_nan=False),
                              capture_output=True, text=True, encoding='utf-8', timeout=deadline, check=False)
        if proc.returncode != 0:
            return failed('request_worker_failed')
        result = json.loads(proc.stdout)
        allowed_status = ('reported', 'error') if operation == 'catalog' else ('completed', 'error')
        if not isinstance(result, dict) or result.get('status') not in allowed_status:
            return failed('request_worker_failed')
        result['supervisor_wall_seconds'] = time.monotonic() - started
        return result
    except subprocess.TimeoutExpired:
        # subprocess.run kills and waits for the worker before returning.
        return failed('request_deadline_exceeded')
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return failed('request_worker_failed')


def summary(trials: list[dict[str, Any]], expected: str | None, requested: int) -> dict[str, Any]:
    complete = [t for t in trials if t['status'] == 'completed']
    def stats(key: str) -> dict[str, float] | None:
        values = [t[key] for t in complete if t.get(key) is not None]
        return {'median': statistics.median(values), 'min': min(values), 'max': max(values)} if values else None
    return {'trials_requested': requested, 'trials_completed': len(complete),
            'trials_failed': len(trials) - len(complete), 'trials_skipped': requested - len(trials),
            'wall_seconds': stats('wall_seconds'),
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
    parser.add_argument('--request-deadline', type=float, help='Optional wall-clock deadline per catalog/chat request (0.1-3600 seconds)')
    parser.add_argument('--include-text', action='store_true', help='Include prompt and generated text in report; may contain sensitive data')
    parser.add_argument('--require-stable-catalog', action='store_true',
                        help='Require matching server-reported /api/tags entry before and after; not proof of model identity')
    parser.add_argument('--require-response-model', action='store_true',
                        help='Require the final event and every supplied event model to match the requested name; not identity proof')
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
    if args.request_deadline is not None and (not math.isfinite(args.request_deadline) or not 0.1 <= args.request_deadline <= 3600):
        parser.error('request deadline must be finite and between 0.1 and 3600 seconds')
    if not args.prompt or len(args.prompt.encode('utf-8')) > 65536:
        parser.error('prompt must be nonempty and at most 65536 UTF-8 bytes')
    if args.expected is not None and len(args.expected.encode('utf-8')) > 65536:
        parser.error('expected text must be at most 65536 UTF-8 bytes')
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
                        'Warmups and samples run sequentially; socket timeout is per operation. An optional worker deadline applies per request, not to the whole run. Older or unmarked mock servers cannot be detected reliably.',
                        'Optional catalog checks observe server-reported fields before/after only; digest meanings can differ by endpoint and cannot establish file identity or model equivalence.',
                        'An optional response-model check only compares server-reported strings; it does not verify the model actually used.'],
        'environment': {'platform': platform.platform(), 'python': platform.python_version(), 'repository': git_metadata()},
        'workload': {'prompt_sha256': digest(args.prompt), 'prompt_characters': len(args.prompt),
                     'expected_sha256': None if args.expected is None else digest(args.expected.strip()),
                     'num_predict_requested': args.tokens, 'seed_requested': args.seed, 'temperature_requested': 0,
                     'top_k_requested': 40, 'top_p_requested': 0.9, 'repeat_penalty_requested': 1.0,
                     'warmups': args.warmups, 'repetitions': args.repetitions, 'socket_timeout_seconds': args.timeout,
                     'request_deadline_seconds': args.request_deadline,
                     'require_stable_catalog': args.require_stable_catalog,
                     'require_response_model': args.require_response_model},
        'endpoints': [dict(endpoint, warmups=[], trials=[]) for endpoint in endpoints],
    }
    if args.include_text:
        report['workload']['prompt'] = args.prompt
    def catalog_request(endpoint: dict[str, str]) -> dict[str, Any]:
        if args.request_deadline is None:
            return capture_catalog(endpoint, args.timeout)
        return supervised_request({'operation': 'catalog', 'endpoint': endpoint, 'timeout': args.timeout}, args.request_deadline)
    def chat_request(endpoint: dict[str, str]) -> dict[str, Any]:
        if args.request_deadline is None:
            return measure(endpoint, args.prompt, args.tokens, args.seed, args.timeout, args.expected,
                           args.include_text, args.require_response_model)
        return supervised_request({'operation': 'chat', 'endpoint': endpoint, 'timeout': args.timeout,
                                   'prompt': args.prompt, 'tokens': args.tokens, 'seed': args.seed,
                                   'expected': args.expected, 'include_text': args.include_text,
                                   'require_response_model': args.require_response_model}, args.request_deadline)
    # Claim the report path before any request; later updates replace our partial report.
    write_report(args.output, report, no_clobber=args.no_clobber)
    if args.require_stable_catalog:
        for index, endpoint in enumerate(endpoints):
            before = catalog_request(endpoint)
            report['endpoints'][index]['catalog_check'] = {
                'state': 'pending_after' if before['status'] == 'reported' else 'check_failed',
                'before': before, 'after': None,
            }
            write_report(args.output, report)
    for phase, count in (('warmups', args.warmups), ('trials', args.repetitions)):
        for i in range(count):
            # Rotate order to reduce systematic first/last positioning effects.
            for j in range(len(endpoints)):
                index = (i + j) % len(endpoints)
                endpoint = endpoints[index]
                if args.require_stable_catalog and report['endpoints'][index]['catalog_check']['state'] == 'check_failed':
                    continue
                print(f'{phase} {i + 1}/{count}: {endpoint["name"]}', file=sys.stderr, flush=True)
                trial = chat_request(endpoint)
                trial['round'] = i + 1
                report['endpoints'][index][phase].append(trial)
                write_report(args.output, report)
    if args.require_stable_catalog:
        for index, endpoint in enumerate(endpoints):
            check = report['endpoints'][index]['catalog_check']
            if check['state'] == 'check_failed':
                continue
            after = catalog_request(endpoint)
            check['after'] = after
            # Supervisor timings are observations, not part of model metadata.
            metadata = lambda value: {key: val for key, val in value.items() if key != 'supervisor_wall_seconds'}
            check['state'] = ('check_failed' if after['status'] != 'reported' else
                              'stable_reported' if metadata(after) == metadata(check['before']) else 'changed_reported')
            write_report(args.output, report)
    failed = False
    for item in report['endpoints']:
        item['summary'] = summary(item['trials'], args.expected, args.repetitions)
        if args.require_stable_catalog:
            item['summary']['catalog_check_passed'] = item['catalog_check']['state'] == 'stable_reported'
            failed |= not item['summary']['catalog_check_passed']
        if args.require_response_model:
            calls = item['warmups'] + item['trials']
            item['summary']['response_model_check_passed'] = (
                len(item['warmups']) == args.warmups and len(item['trials']) == args.repetitions and
                all(t.get('response_model_check') == 'matched_reported' for t in calls))
            failed |= not item['summary']['response_model_check_passed']
        failed |= any(t['status'] != 'completed' or t.get('expected_exact_match') is False for t in item['warmups'] + item['trials'])
    report['status'] = 'incomplete_or_failed' if failed else 'completed'
    write_report(args.output, report)
    print(f'Report: {args.output} ({report["status"]}); no model identity, quality or speedup guarantee.')
    return 1 if failed else 0


if __name__ == '__main__':
    if sys.argv[1:] == ['--_worker']:
        sys.exit(request_worker())
    # On platforms delivering SIGTERM to Python, let subprocess.run clean up its
    # worker rather than leaving it running after a normal parent termination.
    def terminate(_signal: int, _frame: Any) -> None:
        raise SystemExit(143)
    signal.signal(signal.SIGTERM, terminate)
    try:
        sys.exit(main())
    except (OSError, ValueError) as exc:
        print(f'Benchmark error: {exc}', file=sys.stderr)
        sys.exit(1)
