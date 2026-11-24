// Studio browser-controller tests use a minimal DOM and fixture responses, not real models.
// @security NIST SP 800-53 SI-10, OWASP ASVS L2 V5.1, CWE-20.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

class Element {
  value = '';
  checked = false;
  disabled = false;
  hidden = false;
  textContent = '';
  className = '';
  children: Element[] = [];
  get firstChild(): Element | null { return this.children[0] ?? null; }
  appendChild(child: Element): Element { this.children.push(child); return child; }
  removeChild(child: Element): void { this.children.splice(this.children.indexOf(child), 1); }
  set innerHTML(_value: string) { throw new Error('untrusted data must not use innerHTML'); }
}

function setup(response: unknown) {
  const elements = new Map<string, Element>();
  const ids = ['bench-mode', 'bench-model', 'bench-status', 'bench-verifications', 'bench-charts',
    'btn-run-benchmark', 'btn-download-benchmark', 'btn-stop-benchmark', 'bench-ollama', 'bench-proxy',
    'bench-runtime', 'bench-native-model', 'bench-prompt', 'bench-tokens', 'bench-warmups',
    'bench-repetitions', 'bench-deadline', 'bench-catalog-check', 'bench-response-model-check'];
  for (const id of ids) elements.set(id, new Element());
  const get = (id: string) => { const item = elements.get(id); assert.ok(item, `missing ${id}`); return item; };
  get('bench-mode').value = 'live';
  get('bench-model').value = 'fixture-model';
  get('bench-ollama').checked = true;
  get('bench-prompt').value = 'private prompt';
  get('bench-tokens').value = '64';
  get('bench-warmups').value = '0';
  get('bench-repetitions').value = '1';
  const calls: Array<{ url: string; options: any }> = [];
  const document = {
    getElementById: get,
    createElement: () => new Element(),
    addEventListener: () => {},
  };
  const context = vm.createContext({ document, AbortController,
    fetch: async (url: string, options: any) => { calls.push({ url, options }); return { json: async () => response }; } });
  const script = fs.readFileSync(fileURLToPath(new URL('../public/app.js', import.meta.url)), 'utf8');
  vm.runInContext(script, context);
  return { get, calls, run: () => vm.runInContext('runComparativeBenchmark()', context) as Promise<void> };
}

function text(node: Element): string {
  return [node.textContent, ...node.children.map(text)].join(' ');
}

const endpoint = {
  name: '<img src=x onerror=alert(1)>', model: 'fixture-model',
  catalog_check: { state: 'stable_reported' },
  summary: { trials_completed: 1, trials_requested: 1, trials_failed: 0, trials_skipped: 0,
    wall_seconds: { median: 1 }, first_visible_content_seconds: { median: 0.5 },
    output_tokens_per_wall_second: { median: 2 } },
  warmups: [], trials: [{ status: 'completed' }],
};

describe('Studio benchmark controls', () => {
  it('sends the opt-in settings and renders reported catalog status as text', async () => {
    const report = { status: 'completed', workload: { require_stable_catalog: true, require_response_model: true },
      endpoints: [{ ...endpoint, summary: { ...endpoint.summary, response_model_check_passed: true } }] };
    const app = setup({ ok: true, durationMs: 100, report });
    app.get('bench-deadline').value = '2.5';
    app.get('bench-catalog-check').checked = true;
    app.get('bench-response-model-check').checked = true;
    await app.run();
    assert.equal(app.calls.length, 1);
    assert.equal(app.calls[0].url, '/api/desktop/benchmark');
    const payload = JSON.parse(app.calls[0].options.body);
    assert.equal(payload.requestDeadlineSeconds, 2.5);
    assert.equal(payload.requireStableCatalog, true);
    assert.equal(payload.requireResponseModel, true);
    assert.equal(payload.prompt, 'private prompt');
    assert.match(text(app.get('bench-charts')), /Catalog fields matched as reported/);
    assert.match(text(app.get('bench-charts')), /Response model names matched as reported/);
    assert.match(text(app.get('bench-charts')), /model identity is not verified/);
    assert.match(text(app.get('bench-charts')), /<img src=x onerror=alert\(1\)>/);
    assert.equal(app.get('btn-download-benchmark').disabled, false);
    assert.equal(app.get('btn-run-benchmark').disabled, false);
  });

  it('labels a changed catalog and retained metrics as incomplete', async () => {
    const report = { status: 'incomplete_or_failed', workload: { require_stable_catalog: true },
      endpoints: [{ ...endpoint, catalog_check: { state: 'changed_reported' } }] };
    const app = setup({ ok: false, error: 'partial report', report });
    app.get('bench-catalog-check').checked = true;
    await app.run();
    assert.match(app.get('bench-status').textContent, /incomplete/);
    assert.match(text(app.get('bench-charts')), /Reported catalog fields changed/);
    assert.match(text(app.get('bench-charts')), /for diagnosis, not a verified comparison/);
    assert.equal(app.get('btn-download-benchmark').disabled, false);
  });

  it('renders failed catalog checks and skipped trials without a success claim', async () => {
    const report = { status: 'incomplete_or_failed', workload: { require_stable_catalog: true },
      endpoints: [{ ...endpoint, catalog_check: { state: 'check_failed' },
        summary: { ...endpoint.summary, trials_completed: 0, trials_skipped: 1 }, trials: [] }] };
    const app = setup({ ok: false, error: 'catalog failed', report });
    await app.run();
    assert.match(text(app.get('bench-charts')), /Catalog check failed/);
    assert.match(text(app.get('bench-charts')), /skipped 1/);
    assert.match(app.get('bench-status').textContent, /incomplete/);
  });

  it('labels a failed response-model check as incomplete', async () => {
    const report = { status: 'incomplete_or_failed', workload: { require_response_model: true },
      endpoints: [{ ...endpoint, summary: { ...endpoint.summary, response_model_check_passed: false } }] };
    const app = setup({ ok: false, report });
    await app.run();
    assert.match(text(app.get('bench-charts')), /Response model check failed or is incomplete/);
    assert.match(app.get('bench-status').textContent, /incomplete/);
  });

  it('rejects invalid deadlines before fetching and leaves optional settings out of mock mode', async () => {
    const app = setup({ ok: false });
    app.get('bench-deadline').value = '0.01';
    await app.run();
    assert.equal(app.calls.length, 0);
    assert.match(app.get('bench-status').textContent, /0\.1 and 3600/);
    app.get('bench-deadline').value = '';
    await app.run();
    const live = JSON.parse(app.calls[0].options.body);
    assert.equal(live.requireStableCatalog, false);
    assert.equal(live.requireResponseModel, false);
    assert.equal(Object.hasOwn(live, 'requestDeadlineSeconds'), false);
    app.get('bench-mode').value = 'mock';
    app.get('bench-deadline').value = '30';
    app.get('bench-catalog-check').checked = true;
    app.get('bench-response-model-check').checked = true;
    await app.run();
    const mockPayload = JSON.parse(app.calls[1].options.body);
    assert.equal(mockPayload.mode, 'mock');
    assert.equal(Object.hasOwn(mockPayload, 'requestDeadlineSeconds'), false);
    assert.equal(Object.hasOwn(mockPayload, 'requireStableCatalog'), false);
    assert.equal(Object.hasOwn(mockPayload, 'requireResponseModel'), false);
  });
});
