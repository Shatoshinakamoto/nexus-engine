"""HTTP benchmark tests use local fixtures, not real model or hardware measurements."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts' / 'benchmark-http.py'
spec = importlib.util.spec_from_file_location('benchmark_http', SCRIPT)
assert spec and spec.loader
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


class Handler(BaseHTTPRequestHandler):
    requests = []
    scenario = 'success'
    catalog_scenario = 'stable'
    catalog_reads = 0
    trickle_started = threading.Event()
    trickle_closed = threading.Event()

    def trickle(self):
        Handler.trickle_started.set()
        try:
            for _ in range(500):
                self.wfile.write(b'x')
                self.wfile.flush()
                time.sleep(0.02)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            Handler.trickle_closed.set()

    def do_GET(self):
        Handler.catalog_reads += 1
        count = Handler.catalog_reads
        scenario = Handler.catalog_scenario
        if self.path != '/api/tags' or scenario == 'http-error' or scenario == 'second-error' and count > 1:
            self.send_response(503)
            self.end_headers()
            return
        self.send_response(200)
        if scenario == 'header-mock':
            self.send_header('x-nexus-execution-mode', 'mock')
        self.send_header('Content-Type', 'application/json')
        self.end_headers()
        if scenario == 'trickle' or scenario == 'second-trickle' and count > 1:
            self.trickle()
            return
        item = {'name': 'test', 'model': 'test', 'digest': 'sha256:' + ('b' if scenario == 'changed' and count > 1 else 'a') * 64,
                'size': 123, 'details': {'format': 'fixture', 'family': 'llama', 'quantization_level': 'q8'}}
        models = [] if scenario == 'missing' or scenario == 'first-missing' and count == 1 else [item]
        if scenario == 'duplicate':
            models = [item, dict(item)]
        if scenario == 'alias':
            item['model'] = 'different'
        if scenario == 'invalid-digest':
            item['digest'] = 'not-a-digest'
        body = {'models': models}
        if scenario == 'body-mock':
            body['nexus_execution_mode'] = ' MOCK '
        if scenario == 'oversized':
            body['padding'] = 'x' * (bench.MAX_CATALOG_BYTES + 1)
        if scenario == 'malformed':
            self.wfile.write(b'not-json')
            return
        try:
            self.wfile.write(json.dumps(body).encode())
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        self.requests.append((self.path, body))
        if self.scenario == 'http-error':
            self.send_response(503)
            self.end_headers()
            return
        if self.scenario == 'redirect':
            self.send_response(302)
            self.send_header('Location', 'http://example.invalid/')
            self.end_headers()
            return
        self.send_response(200)
        self.send_header('Content-Type', 'application/x-ndjson')
        if self.scenario == 'header-mock':
            self.send_header('x-nexus-execution-mode', 'mock')
        self.end_headers()
        if self.scenario == 'trickle':
            self.trickle()
            return
        first = {'model': body['model'], 'message': {'role': 'assistant', 'content': 'hello'}, 'done': False}
        final = {'model': body['model'], 'message': {'role': 'assistant', 'content': ''}, 'done': True,
                 'eval_count': 3, 'prompt_eval_count': 5, 'done_reason': 'stop'}
        if self.scenario == 'model-first-mismatch':
            first['model'] = 'private-wrong-model'
        if self.scenario == 'model-final-mismatch':
            final['model'] = 'private-wrong-model'
        if self.scenario == 'model-final-missing':
            final.pop('model')
        if self.scenario == 'model-final-invalid':
            final['model'] = None
        if self.scenario == 'model-first-missing':
            first.pop('model')
        if self.scenario == 'chunk-mock':
            first['nexus_execution_mode'] = 'mock'
        if self.scenario == 'stream-error':
            final = {'done': True, 'error': 'secret upstream message'}
        if self.scenario == 'bad-count':
            final['eval_count'] = True
        if self.scenario == 'giant-count':
            final['eval_count'] = 10**400
        if self.scenario == 'missing-count':
            final.pop('eval_count')
            final.pop('prompt_eval_count')
            first['message']['content'] = ''
        if self.scenario == 'malformed':
            self.wfile.write(b'not-json\n')
            return
        if self.scenario == 'invalid-utf8':
            self.wfile.write(b'\xffprivate-response-marker\n')
            return
        if self.scenario == 'deep-json':
            self.wfile.write(b'[' * 2000 + b'0' + b']' * 2000 + b'\n')
            return
        try:
            self.wfile.write((json.dumps(first) + '\n').encode())
            self.wfile.flush()
            if self.scenario != 'incomplete':
                self.wfile.write((json.dumps(final) + '\n').encode())
        except (BrokenPipeError, ConnectionResetError):
            pass  # The client correctly rejected a mock or invalid event early.


class HttpBenchmarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.url = f'http://127.0.0.1:{cls.server.server_port}'

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def setUp(self):
        Handler.scenario = 'success'
        Handler.catalog_scenario = 'stable'
        Handler.catalog_reads = 0
        Handler.requests = []
        Handler.trickle_started = threading.Event()
        Handler.trickle_closed = threading.Event()

    def test_live_requests_measured_without_claiming_real_inference(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            result = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'direct', self.url, 'test-model',
                                     '--endpoint', 'proxy', self.url, 'test-model', '--prompt', 'private prompt',
                                     '--expected', 'hello', '--warmups', '1', '--repetitions', '2',
                                     '--tokens', '12', '--output', str(output)], capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(output.read_text())
            self.assertEqual(report['measurement_kind'], 'http_endpoint_measurement')
            self.assertEqual(report['status'], 'completed')
            self.assertNotIn('private prompt', output.read_text())
            self.assertNotIn('hello', output.read_text())
            self.assertEqual(len(Handler.requests), 6)
            self.assertTrue(all(path == '/api/chat' and body['stream'] and body['options']['num_predict'] == 12
                                for path, body in Handler.requests))
            for endpoint in report['endpoints']:
                self.assertEqual(len(endpoint['warmups']), 1)
                self.assertEqual(endpoint['summary']['trials_completed'], 2)
                self.assertEqual(endpoint['summary']['exact_matches'], 2)
                for trial in endpoint['trials']:
                    self.assertEqual(trial['generated_tokens_reported'], 3)
                    self.assertGreater(trial['wall_seconds'], 0)
                    self.assertGreaterEqual(trial['first_visible_content_seconds'], 0)
                    self.assertAlmostEqual(trial['output_tokens_per_wall_second'], 3 / trial['wall_seconds'])
                    self.assertNotIn('output_text', trial)

    def test_optional_response_model_check_in_direct_and_supervised_modes(self):
        scenarios = ('success', 'model-first-missing', 'model-first-mismatch', 'model-final-mismatch',
                     'model-final-missing', 'model-final-invalid')
        for deadline in (None, '3'):
            for scenario in scenarios:
                with self.subTest(deadline=deadline, scenario=scenario), tempfile.TemporaryDirectory() as temp:
                    Handler.scenario = scenario
                    output = Path(temp) / 'report.json'
                    args = [sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test', '--prompt', 'q',
                            '--warmups', '1', '--repetitions', '1', '--require-response-model', '--output', str(output)]
                    if deadline:
                        args.extend(['--request-deadline', deadline])
                    result = subprocess.run(args, capture_output=True, text=True, timeout=15)
                    report = json.loads(output.read_text())
                    good = scenario in ('success', 'model-first-missing')
                    self.assertEqual(result.returncode, 0 if good else 1, result.stderr)
                    self.assertEqual(report['workload']['require_response_model'], True)
                    item = report['endpoints'][0]
                    self.assertEqual(item['summary']['response_model_check_passed'], good)
                    self.assertEqual(report['status'], 'completed' if good else 'incomplete_or_failed')
                    for trial in item['warmups'] + item['trials']:
                        self.assertEqual(trial['response_model_check'], 'matched_reported' if good else 'mismatch_or_missing')
                        self.assertEqual(trial['status'], 'completed' if good else 'error')
                        if not good:
                            self.assertNotIn('output_tokens_per_wall_second', trial)
                    self.assertNotIn('private-wrong-model', output.read_text())

    def test_response_model_check_is_opt_in_and_fails_if_stream_is_incomplete(self):
        Handler.scenario = 'model-final-missing'
        legacy = bench.measure({'name': 'fixture', 'url': self.url, 'model': 'test'}, 'q', 2, 42, 3, None, False)
        self.assertEqual(legacy['status'], 'completed')
        self.assertNotIn('response_model_check', legacy)
        Handler.scenario = 'incomplete'
        checked = bench.measure({'name': 'fixture', 'url': self.url, 'model': 'test'}, 'q', 2, 42, 3, None, False, True)
        self.assertEqual(checked['status'], 'error')
        self.assertEqual(checked['response_model_check'], 'not_completed')

    def test_response_model_check_is_not_passed_when_catalog_skips_calls(self):
        Handler.catalog_scenario = 'missing'
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            result = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test', '--prompt', 'q',
                                     '--warmups', '0', '--repetitions', '1', '--require-stable-catalog',
                                     '--require-response-model', '--output', str(output)], capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 1, result.stderr)
            item = json.loads(output.read_text())['endpoints'][0]
            self.assertEqual(item['trials'], [])
            self.assertFalse(item['summary']['response_model_check_passed'])
            self.assertEqual(Handler.requests, [])

    def test_optional_catalog_check_records_matching_server_reports(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            result = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test', '--prompt', 'q',
                                     '--warmups', '0', '--repetitions', '1', '--require-stable-catalog', '--output', str(output)],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(output.read_text())
            check = report['endpoints'][0]['catalog_check']
            self.assertEqual(check['state'], 'stable_reported')
            self.assertEqual(check['before'], check['after'])
            self.assertEqual(check['before']['digest_sha256_reported'], 'a' * 64)
            self.assertTrue(report['endpoints'][0]['summary']['catalog_check_passed'])
            self.assertEqual(Handler.catalog_reads, 2)
            self.assertEqual(len(Handler.requests), 1)
            self.assertIn('cannot establish file identity or model equivalence', ' '.join(report['limitations']))

    def test_catalog_change_after_trial_marks_report_failed_not_verified(self):
        Handler.catalog_scenario = 'changed'
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            result = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test', '--prompt', 'q',
                                     '--warmups', '0', '--repetitions', '1', '--require-stable-catalog', '--output', str(output)],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(output.read_text())
            self.assertEqual(report['status'], 'incomplete_or_failed')
            self.assertEqual(report['endpoints'][0]['catalog_check']['state'], 'changed_reported')
            self.assertFalse(report['endpoints'][0]['summary']['catalog_check_passed'])
            self.assertEqual(report['endpoints'][0]['trials'][0]['status'], 'completed')  # retained, not a trusted comparison

    def test_postflight_catalog_failure_preserves_trial_but_fails_run(self):
        Handler.catalog_scenario = 'second-error'
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            result = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test', '--prompt', 'q',
                                     '--warmups', '0', '--repetitions', '1', '--require-stable-catalog', '--output', str(output)],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(output.read_text())
            check = report['endpoints'][0]['catalog_check']
            self.assertEqual(check['state'], 'check_failed')
            self.assertEqual(check['after']['http_status'], 503)
            self.assertEqual(report['endpoints'][0]['summary']['trials_completed'], 1)
            self.assertFalse(report['endpoints'][0]['summary']['catalog_check_passed'])

    def test_catalog_failure_blocks_chat_and_does_not_persist_untrusted_response(self):
        for scenario in ['http-error', 'missing', 'duplicate', 'alias', 'invalid-digest', 'header-mock', 'body-mock', 'oversized', 'malformed']:
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temp:
                Handler.catalog_scenario = scenario
                Handler.catalog_reads = 0
                Handler.requests = []
                output = Path(temp) / 'report.json'
                result = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test', '--prompt', 'q',
                                         '--warmups', '0', '--repetitions', '1', '--require-stable-catalog', '--output', str(output)],
                                        capture_output=True, text=True, timeout=20)
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(output.read_text())
                self.assertEqual(report['status'], 'incomplete_or_failed')
                self.assertEqual(report['endpoints'][0]['catalog_check']['state'], 'check_failed')
                self.assertEqual(report['endpoints'][0]['trials'], [])
                self.assertEqual(report['endpoints'][0]['summary']['trials_requested'], 1)
                self.assertEqual(report['endpoints'][0]['summary']['trials_skipped'], 1)
                self.assertEqual(Handler.requests, [])
                self.assertEqual(Handler.catalog_reads, 1)
                self.assertNotIn('not-a-digest', output.read_text())

    def test_catalog_failure_for_one_endpoint_does_not_skip_others(self):
        Handler.catalog_scenario = 'first-missing'
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            result = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'bad', self.url, 'test',
                                     '--endpoint', 'good', self.url, 'test', '--prompt', 'q', '--warmups', '0',
                                     '--repetitions', '1', '--require-stable-catalog', '--output', str(output)],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 1, result.stderr)
            report = json.loads(output.read_text())
            self.assertEqual(report['endpoints'][0]['catalog_check']['state'], 'check_failed')
            self.assertEqual(report['endpoints'][0]['trials'], [])
            self.assertEqual(report['endpoints'][1]['catalog_check']['state'], 'stable_reported')
            self.assertEqual(len(report['endpoints'][1]['trials']), 1)
            self.assertEqual(Handler.catalog_reads, 3)
            self.assertEqual(len(Handler.requests), 1)

    def test_deadline_mode_completes_and_ignores_supervisor_timing_in_catalog_comparison(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            result = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test', '--prompt-stdin',
                                     '--expected', 'hello', '--include-text', '--warmups', '0', '--repetitions', '1',
                                     '--require-stable-catalog', '--request-deadline', '4', '--output', str(output)],
                                    input='private ☺ prompt', capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            report = json.loads(output.read_text())
            self.assertEqual(report['status'], 'completed')
            self.assertEqual(report['workload']['request_deadline_seconds'], 4)
            item = report['endpoints'][0]
            self.assertEqual(item['catalog_check']['state'], 'stable_reported')
            self.assertGreater(item['catalog_check']['before']['supervisor_wall_seconds'], 0)
            self.assertGreater(item['trials'][0]['supervisor_wall_seconds'], 0)
            self.assertEqual(item['trials'][0]['output_text'], 'hello')
            self.assertEqual(Handler.requests[0][1]['messages'][0]['content'], 'private ☺ prompt')
            self.assertTrue(item['trials'][0]['expected_exact_match'])

    def test_deadline_stops_a_trickling_chat_worker_and_records_failure(self):
        Handler.scenario = 'trickle'
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            started = time.monotonic()
            result = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test', '--prompt', 'q',
                                     '--warmups', '0', '--repetitions', '1', '--timeout', '2', '--request-deadline', '0.7',
                                     '--require-response-model', '--output', str(output)], capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertLess(time.monotonic() - started, 5)
            self.assertTrue(Handler.trickle_started.is_set())
            self.assertTrue(Handler.trickle_closed.wait(3), 'worker connection should close')
            report = json.loads(output.read_text())
            self.assertEqual(report['status'], 'incomplete_or_failed')
            trial = report['endpoints'][0]['trials'][0]
            self.assertEqual(trial['error'], 'request_deadline_exceeded')
            self.assertEqual(trial['timing_scope'], 'worker_supervisor')
            self.assertNotIn('output_tokens_per_wall_second', trial)
            self.assertEqual(report['endpoints'][0]['summary']['trials_failed'], 1)
            self.assertFalse(report['endpoints'][0]['summary']['response_model_check_passed'])

    def test_deadline_stops_trickling_catalog_before_and_after_trials(self):
        for scenario in ('trickle', 'second-trickle'):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory() as temp:
                Handler.catalog_scenario = scenario
                Handler.catalog_reads = 0
                Handler.requests = []
                Handler.trickle_started = threading.Event()
                Handler.trickle_closed = threading.Event()
                output = Path(temp) / 'report.json'
                result = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test', '--prompt', 'q',
                                         '--warmups', '0', '--repetitions', '1', '--timeout', '2', '--request-deadline', '0.7',
                                         '--require-stable-catalog', '--output', str(output)], capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertTrue(Handler.trickle_started.is_set())
                self.assertTrue(Handler.trickle_closed.wait(3), 'worker connection should close')
                report = json.loads(output.read_text())
                check = report['endpoints'][0]['catalog_check']
                self.assertEqual(check['state'], 'check_failed')
                failed = check['before'] if scenario == 'trickle' else check['after']
                self.assertEqual(failed['reason'], 'request_deadline_exceeded')
                self.assertEqual(len(Handler.requests), 0 if scenario == 'trickle' else 1)
                self.assertEqual(report['status'], 'incomplete_or_failed')

    @unittest.skipIf(sys.platform == 'win32', 'SIGTERM cleanup relies on Unix signal delivery')
    def test_parent_sigterm_stops_an_inflight_deadline_worker(self):
        Handler.scenario = 'trickle'
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            child = subprocess.Popen([sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test', '--prompt', 'q',
                                      '--warmups', '0', '--repetitions', '1', '--timeout', '30', '--request-deadline', '20',
                                      '--output', str(output)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            try:
                self.assertTrue(Handler.trickle_started.wait(5))
                child.terminate()
                child.communicate(timeout=5)
                self.assertNotEqual(child.returncode, 0)
                self.assertTrue(Handler.trickle_closed.wait(3), 'worker connection should close after parent SIGTERM')
                self.assertEqual(json.loads(output.read_text())['status'], 'running')
            finally:
                if child.poll() is None:
                    child.kill()
                    child.communicate(timeout=5)

    def test_supervisor_sends_prompt_on_stdin_and_sanitizes_worker_failures(self):
        task = {'operation': 'chat', 'endpoint': {'name': 'fixture', 'url': self.url, 'model': 'test'},
                'timeout': 1, 'prompt': 'secret prompt', 'tokens': 2, 'seed': 1, 'expected': None, 'include_text': False}
        fake = SimpleNamespace(returncode=0, stdout='{"status":"completed","wall_seconds":1}', stderr='')
        with mock.patch.object(bench.subprocess, 'run', return_value=fake) as call:
            result = bench.supervised_request(task, 2)
            self.assertEqual(result['status'], 'completed')
            self.assertNotIn('secret prompt', ' '.join(call.call_args.args[0]))
            self.assertEqual(json.loads(call.call_args.kwargs['input'])['prompt'], 'secret prompt')
            self.assertEqual(call.call_args.kwargs['timeout'], 2)
        fake = SimpleNamespace(returncode=1, stdout='private stdout', stderr='private stderr')
        with mock.patch.object(bench.subprocess, 'run', return_value=fake):
            result = bench.supervised_request(task, 2)
            self.assertEqual(result['error'], 'request_worker_failed')
            self.assertNotIn('private', json.dumps(result))

    def test_worker_rejects_remote_endpoints_and_invalid_deadlines_before_network(self):
        task = {'operation': 'catalog', 'endpoint': {'name': 'x', 'url': 'http://example.com', 'model': 'test'}, 'timeout': 1}
        worker = subprocess.run([sys.executable, '-I', str(SCRIPT), '--_worker'], input=json.dumps(task),
                                capture_output=True, text=True, timeout=5)
        self.assertNotEqual(worker.returncode, 0)
        self.assertEqual(worker.stdout, '')
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            output.write_text('prior')
            for deadline in ('0', '0.09', 'nan', 'inf', '3601'):
                result = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test', '--prompt', 'q',
                                         '--request-deadline', deadline, '--output', str(output)], capture_output=True, text=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(output.read_text(), 'prior')
            self.assertEqual(Handler.requests, [])

    def test_failure_modes_are_recorded_without_synthetic_results(self):
        for scenario in ['http-error', 'redirect', 'header-mock', 'chunk-mock', 'stream-error', 'bad-count', 'giant-count', 'malformed', 'invalid-utf8', 'deep-json', 'incomplete']:
            with self.subTest(scenario=scenario):
                Handler.scenario = scenario
                result = bench.measure({'name': 'test', 'url': self.url, 'model': 'test'}, 'prompt', 10, 42, 3, None, False)
                self.assertEqual(result['status'], 'error', result)
                self.assertNotIn('output_tokens_per_wall_second', result)
                self.assertNotIn('secret upstream message', json.dumps(result))
                self.assertNotIn('private-response-marker', json.dumps(result))

    def test_cli_preserves_failed_trial_in_incomplete_report(self):
        Handler.scenario = 'http-error'
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            p = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'failed', self.url, 'test',
                                '--prompt', 'prompt', '--warmups', '0', '--repetitions', '1',
                                '--output', str(output)], capture_output=True, text=True, timeout=20)
            self.assertEqual(p.returncode, 1, p.stderr)
            report = json.loads(output.read_text())
            self.assertEqual(report['status'], 'incomplete_or_failed')
            self.assertEqual(report['endpoints'][0]['summary']['trials_failed'], 1)
            self.assertEqual(report['endpoints'][0]['trials'][0]['http_status'], 503)
            self.assertIsNone(report['endpoints'][0]['summary']['output_tokens_per_wall_second'])

    def test_no_clobber_preserves_existing_output_and_claims_path_atomically(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            args = [sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test', '--prompt', 'q',
                    '--warmups', '0', '--repetitions', '1', '--no-clobber', '--output', str(output)]
            output.write_text('previous')
            denied = subprocess.run(args, capture_output=True, text=True, timeout=20)
            self.assertNotEqual(denied.returncode, 0)
            self.assertEqual(output.read_text(), 'previous')
            self.assertEqual(Handler.requests, [])
            output.unlink()
            # Two concurrent first writers cannot both claim the same path.
            children = [subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                        for _ in range(2)]
            results = [child.communicate(timeout=20) for child in children]
            self.assertEqual(sorted(child.returncode for child in children), [0, 1], results)
            self.assertEqual(json.loads(output.read_text())['status'], 'completed')
            self.assertEqual(len(Handler.requests), 1)

    def test_missing_counts_and_visible_output_are_not_estimated(self):
        Handler.scenario = 'missing-count'
        result = bench.measure({'name': 'test', 'url': self.url, 'model': 'test'}, 'prompt', 10, 42, 3, None, False)
        self.assertEqual(result['status'], 'completed')
        self.assertIsNone(result['generated_tokens_reported'])
        self.assertIsNone(result['prompt_tokens_reported'])
        self.assertIsNone(result['output_tokens_per_wall_second'])
        self.assertIsNone(result['first_visible_content_seconds'])
        self.assertEqual(result['output_characters'], 0)

    def test_exact_mismatch_fails_and_saves_report(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'result.json'
            p = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test',
                                '--prompt', 'question', '--expected', 'different', '--warmups', '0',
                                '--repetitions', '1', '--include-text', '--output', str(output)], capture_output=True, text=True, timeout=20)
            self.assertEqual(p.returncode, 1, p.stderr)
            report = json.loads(output.read_text())
            self.assertEqual(report['status'], 'incomplete_or_failed')
            self.assertEqual(report['endpoints'][0]['trials'][0]['output_text'], 'hello')
            self.assertEqual(report['endpoints'][0]['trials'][0]['expected_exact_match'], False)

    def test_prompt_stdin_sends_text_without_saving_it(self):
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            # Send exact UTF-8 bytes so Windows text-mode pipe translation does not turn LF into CRLF.
            p = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test',
                                '--prompt-stdin', '--warmups', '0', '--repetitions', '1', '--output', str(output)],
                               input='private multiline\nprompt ☺'.encode('utf-8'), capture_output=True, timeout=20)
            self.assertEqual(p.returncode, 0, p.stderr.decode('utf-8', 'replace'))
            self.assertEqual(Handler.requests[0][1]['messages'][0]['content'], 'private multiline\nprompt ☺')
            self.assertNotIn('private multiline', output.read_text())

    def test_endpoint_restrictions_and_invalid_invocation_preserves_report(self):
        for url in ['http://example.com', 'http://user:pass@localhost:123', 'http://127.0.0.1/path',
                    'http://localhost?query=x', 'file:///tmp/x']:
            with self.subTest(url=url), self.assertRaises(ValueError):
                bench.validate_endpoint('test', url, 'test')
        self.assertEqual(bench.validate_endpoint('test', 'http://[::1]:123', 'test')['url'], 'http://[::1]:123')
        with tempfile.TemporaryDirectory() as temp:
            output = Path(temp) / 'report.json'
            output.write_text('previous')
            p = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'test', self.url, 'test', '--prompt', 'test',
                                '--timeout', 'nan', '--output', str(output)], capture_output=True, text=True, timeout=10)
            self.assertNotEqual(p.returncode, 0)
            self.assertEqual(output.read_text(), 'previous')


if __name__ == '__main__':
    unittest.main()
