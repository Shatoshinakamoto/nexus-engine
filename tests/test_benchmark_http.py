"""HTTP benchmark tests use local fixtures, not real model or hardware measurements."""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts' / 'benchmark-http.py'
spec = importlib.util.spec_from_file_location('benchmark_http', SCRIPT)
assert spec and spec.loader
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


class Handler(BaseHTTPRequestHandler):
    requests = []
    scenario = 'success'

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
        first = {'model': body['model'], 'message': {'role': 'assistant', 'content': 'hello'}, 'done': False}
        final = {'model': body['model'], 'message': {'role': 'assistant', 'content': ''}, 'done': True,
                 'eval_count': 3, 'prompt_eval_count': 5, 'done_reason': 'stop'}
        if self.scenario == 'chunk-mock':
            first['nexus_execution_mode'] = 'mock'
        if self.scenario == 'stream-error':
            final = {'done': True, 'error': 'secret upstream message'}
        if self.scenario == 'bad-count':
            final['eval_count'] = True
        if self.scenario == 'missing-count':
            final.pop('eval_count')
            final.pop('prompt_eval_count')
            first['message']['content'] = ''
        if self.scenario == 'malformed':
            self.wfile.write(b'not-json\n')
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
        Handler.requests = []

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

    def test_failure_modes_are_recorded_without_synthetic_results(self):
        for scenario in ['http-error', 'redirect', 'header-mock', 'chunk-mock', 'stream-error', 'bad-count', 'malformed', 'incomplete']:
            with self.subTest(scenario=scenario):
                Handler.scenario = scenario
                result = bench.measure({'name': 'test', 'url': self.url, 'model': 'test'}, 'prompt', 10, 42, 3, None, False)
                self.assertEqual(result['status'], 'error', result)
                self.assertNotIn('output_tokens_per_wall_second', result)
                self.assertNotIn('secret upstream message', json.dumps(result))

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
            p = subprocess.run([sys.executable, str(SCRIPT), '--endpoint', 'fixture', self.url, 'test',
                                '--prompt-stdin', '--warmups', '0', '--repetitions', '1', '--output', str(output)],
                               input='private multiline\nprompt ☺', capture_output=True, text=True, timeout=20)
            self.assertEqual(p.returncode, 0, p.stderr)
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
