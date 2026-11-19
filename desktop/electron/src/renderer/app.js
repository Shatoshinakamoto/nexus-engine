/**
 * File: desktop/electron/src/renderer/app.js
 * Purpose: Renderer controller for the NEXUS Command Center. Five sections —
 *          Overview, Models, Swarm graph, Chat, Settings — all driven through
 *          the allow-listed `window.nexus` bridge. No network, no Node.
 * Scope: F-21 (Desktop Command Center) - docs/features/desktop-app.md
 */

'use strict';

(() => {
  const $ = (id) => document.getElementById(id);

  /** Tiny element factory (no innerHTML: CSP forbids inline script). */
  const el = (tag, props = {}, children = []) => {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
      if (value === undefined || value === null) continue;
      if (key === 'class') node.className = value;
      else if (key === 'text') node.textContent = value;
      else if (key === 'dataset') Object.assign(node.dataset, value);
      else if (key === 'style') Object.assign(node.style, value);
      else if (key.startsWith('on') && typeof value === 'function') {
        node.addEventListener(key.slice(2).toLowerCase(), value);
      } else node[key] = value;
    }
    for (const child of [].concat(children)) {
      if (child && child.nodeType !== undefined) node.appendChild(child);
    }
    return node;
  };

  const clear = (node) => {
    node.textContent = '';
  };

  const state = {
    tab: 'viewOverview',
    models: [],
    filter: 'all',
    sources: [],
    source: '',
    plan: null,
    graph: { nodes: [], edges: [] },
    validation: { ok: true, issues: [] },
    nodeTypes: {},
    selected: null,
    settings: { autoStart: false, followLogs: true, refresh: 5, logLines: 400 },
  };

  // ---------------------------------------------------------------- tabs
  const TABS = [
    ['tabOverview', 'viewOverview'],
    ['tabModels', 'viewModels'],
    ['tabGraph', 'viewGraph'],
    ['tabChat', 'viewChat'],
    ['tabSettings', 'viewSettings'],
  ];

  function activate(viewId) {
    state.tab = viewId;
    for (const [tabId, target] of TABS) {
      const tab = $(tabId);
      const view = $(target);
      const active = target === viewId;
      if (tab) {
        tab.className = active ? 'tab active' : 'tab';
        tab.setAttribute('aria-selected', String(active));
      }
      if (view) {
        view.className = active ? 'view active' : 'view';
        view.hidden = !active;
      }
    }
  }

  for (const [tabId, target] of TABS) {
    const tab = $(tabId);
    if (tab) tab.addEventListener('click', () => activate(target));
  }

  // -------------------------------------------------------------- output
  function render(out, value, isError = false) {
    if (!out) return;
    out.textContent = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
    if (out.classList) {
      if (isError) out.classList.add('error');
      else out.classList.remove('error');
    }
  }

  function setState(value) {
    const dot = $('stateDot');
    const label = $('stateLabel');
    if (dot) dot.dataset.state = value;
    if (label) label.textContent = value;
    if ($('startBtn')) $('startBtn').disabled = value === 'running' || value === 'starting';
    if ($('stopBtn')) $('stopBtn').disabled = value === 'stopped' || value === 'failed';
  }

  async function call(action, body, output, metaEl) {
    const result = await window.nexus.call(action, body);
    if (!result || result.ok !== true) {
      render(output, (result && result.error) || 'Unknown error', true);
      if (metaEl) metaEl.textContent = result && result.status ? `HTTP ${result.status}` : '';
      return null;
    }
    render(output, result.data);
    if (metaEl) metaEl.textContent = '';
    return result.data;
  }

  function parseJsonOrNull(value, output) {
    const raw = String(value || '').trim();
    if (!raw) return {};
    try {
      return JSON.parse(raw);
    } catch (error) {
      render(output, `Invalid JSON: ${error.message}`, true);
      throw error;
    }
  }

  // ---------------------------------------------------------- supervisor
  if ($('startBtn')) {
    $('startBtn').addEventListener('click', async () => {
      setState('starting');
      try {
        await window.nexus.start();
      } catch (error) {
        setState('failed');
        render($('healthOut'), error.message, true);
      }
    });
  }
  if ($('stopBtn')) {
    $('stopBtn').addEventListener('click', async () => {
      await window.nexus.stop();
      setState('stopped');
    });
  }

  // ------------------------------------------------------------ overview
  if ($('healthBtn')) $('healthBtn').addEventListener('click', () => call('health', undefined, $('healthOut')));
  if ($('stateBtn')) $('stateBtn').addEventListener('click', () => call('stateSummary', undefined, $('stateOut')));

  if ($('logsBtn')) {
    $('logsBtn').addEventListener('click', async () => {
      const logs = (await window.nexus.logs()) || [];
      render($('logsOut'), logs.map((entry) => `[${entry.stream}] ${entry.line}`).join('\n') || 'no output yet');
      if ($('logCount')) $('logCount').textContent = `${logs.length} lines`;
    });
  }

  // ---------------------------------------------------------------- chat
  if ($('chatBtn')) {
    $('chatBtn').addEventListener('click', async () => {
      const prompt = String($('chatInput').value || '').trim();
      if (!prompt) {
        render($('chatOut'), 'Enter a message first', true);
        return;
      }
      const meta = $('chatMeta');
      meta.textContent = 'sending...';
      await call(
        'chat',
        {
          model: String($('chatModel').value || '').trim() || 'llama3.2',
          messages: [{ role: 'user', content: prompt }],
          stream: false,
        },
        $('chatOut'),
        meta,
      );
    });
  }

  if ($('toolBtn')) {
    $('toolBtn').addEventListener('click', async () => {
      let args;
      try {
        args = parseJsonOrNull($('toolArgs').value, $('toolOut'));
      } catch {
        return;
      }
      await call('executeTool', { tool_name: String($('toolName').value || '').trim(), args }, $('toolOut'));
    });
  }

  if ($('ingestBtn')) {
    $('ingestBtn').addEventListener('click', () =>
      call(
        'airlockIngest',
        { tool_name: String($('ingestTool').value || '').trim(), payload: String($('ingestPayload').value || '') },
        $('ingestOut'),
      ),
    );
  }

  // -------------------------------------------------------------- models
  function badge(textValue, kind) {
    return el('span', { class: `badge ${kind || ''}`.trim(), text: textValue });
  }

  function renderModelSummary() {
    const host = $('modelSummary');
    if (!host) return;
    clear(host);
    const summary = state.models.reduce(
      (acc, model) => {
        acc.count += 1;
        acc.bytes += model.bytes || 0;
        acc.convertible += model.convertible ? 1 : 0;
        acc.byFormat[model.format] = (acc.byFormat[model.format] || 0) + 1;
        return acc;
      },
      { count: 0, bytes: 0, convertible: 0, byFormat: {} },
    );
    host.appendChild(badge(`${summary.count} models`, 'teal'));
    host.appendChild(badge(`${(summary.bytes / 1024 ** 3).toFixed(2)} GB`, 'violet'));
    host.appendChild(badge(`${summary.convertible} convertible`, 'teal'));
    for (const [format, count] of Object.entries(summary.byFormat)) {
      host.appendChild(badge(`${format} · ${count}`, 'muted'));
    }
  }

  function addModelToGraph(model) {
    const ops = [
      { kind: 'add', type: 'source', params: { model: model.name, format: model.format } },
    ];
    return Promise.all(ops.map((op) => window.nexus.graphApply(op))).then(([result]) => {
      if (result && result.ok) {
        applySnapshot(result);
        activate('viewGraph');
      }
    });
  }

  function renderModels() {
    const list = $('modelList');
    if (!list) return;
    clear(list);
    const filtered = state.models.filter((model) => {
      if (state.filter === 'convertible') return model.convertible;
      if (state.filter === 'nexus-ternary') return model.format === 'nexus-ternary';
      return true;
    });

    if (!filtered.length) {
      list.appendChild(
        el('li', { class: 'empty', text: state.models.length ? 'No models match this filter.' : 'No models found — scan a folder that holds .gguf, .safetensors or .nexus files.' }),
      );
      return;
    }

    for (const model of filtered) {
      list.appendChild(
        el('li', { class: 'row-item' }, [
          el('div', { class: 'row-main' }, [
            el('span', { class: 'name', text: model.name }),
            el('div', { class: 'badges' }, [
              badge(model.format, 'violet'),
              badge(`${(model.bytes / 1024 ** 3).toFixed(2)} GB`, 'muted'),
              badge(model.arch, 'muted'),
              model.convertible ? badge('convertible', 'teal') : badge('native', 'muted'),
            ]),
            el('span', { class: 'path mono', text: model.path }),
          ]),
          el('div', { class: 'row-actions' }, [
            el('button', {
              class: 'btn small',
              type: 'button',
              text: 'Add to graph',
              onclick: () => addModelToGraph(model),
            }),
          ]),
        ]),
      );
    }
  }

  if ($('scanModelsBtn')) {
    $('scanModelsBtn').addEventListener('click', async () => {
      const button = $('scanModelsBtn');
      button.disabled = true;
      try {
        const result = await window.nexus.models();
        state.models = (result && result.models) || [];
        renderModelSummary();
        renderModels();
        const missing = ((result && result.scanned) || []).filter((entry) => !entry.exists).length;
        if ($('modelHint')) {
          $('modelHint').textContent = missing
            ? `${missing} of ${result.scanned.length} roots do not exist yet`
            : `${state.models.length} files indexed`;
        }
      } finally {
        button.disabled = false;
      }
    });
  }

  if ($('modelFilter')) {
    $('modelFilter').addEventListener('change', () => {
      state.filter = $('modelFilter').value;
      renderModels();
    });
  }

  // ------------------------------------------------------------- catalog
  function currentSource() {
    return state.sources.find((source) => source.id === state.source) || null;
  }

  function renderSourceNote() {
    const note = $('sourceNote');
    const source = currentSource();
    if (!note || !source) return;
    note.textContent = `${source.label} · ${source.status} · ${source.kind} — ${source.note}`;
    if ($('sourceBrowseBtn')) $('sourceBrowseBtn').disabled = !source.browseUrl;
  }

  async function loadSources() {
    const sources = (await window.nexus.sources()) || [];
    state.sources = sources;
    state.source = sources.length ? sources[0].id : '';
    const select = $('sourceSelect');
    if (select) {
      clear(select);
      for (const source of sources) {
        select.appendChild(el('option', { value: source.id, text: `${source.label} (${source.status})` }));
      }
      select.value = state.source;
    }
    renderSourceNote();
  }

  if ($('sourceSelect')) {
    $('sourceSelect').addEventListener('change', () => {
      state.source = $('sourceSelect').value;
      renderSourceNote();
    });
  }

  function renderSearchResults(items) {
    const list = $('sourceResults');
    if (!list) return;
    clear(list);
    if (!items.length) {
      list.appendChild(el('li', { class: 'empty', text: 'No results.' }));
      return;
    }
    for (const item of items.slice(0, 20)) {
      list.appendChild(
        el('li', { class: 'row-item' }, [
          el('div', { class: 'row-main' }, [
            el('span', { class: 'name', text: item.id }),
            el('div', { class: 'badges' }, [
              ...item.formats.map((format) => badge(format, 'violet')),
              item.downloads ? badge(`${item.downloads.toLocaleString()} pulls`, 'muted') : null,
            ].filter(Boolean)),
          ]),
          el('div', { class: 'row-actions' }, [
            el('button', {
              class: 'btn small',
              type: 'button',
              text: 'Use',
              onclick: () => {
                if ($('pullRef')) $('pullRef').value = item.id;
              },
            }),
            el('button', {
              class: 'btn small',
              type: 'button',
              text: 'Open',
              onclick: () => window.nexus.openExternal(item.url),
            }),
          ]),
        ]),
      );
    }
  }

  if ($('sourceSearchBtn')) {
    $('sourceSearchBtn').addEventListener('click', async () => {
      const button = $('sourceSearchBtn');
      button.disabled = true;
      try {
        const result = await window.nexus.search(state.source, String($('sourceQuery').value || ''));
        if (!result || result.ok !== true) {
          clear($('sourceResults'));
          $('sourceResults').appendChild(
            el('li', { class: 'empty', text: (result && result.reason) || 'Search failed.' }),
          );
          return;
        }
        renderSearchResults(result.items || []);
      } finally {
        button.disabled = false;
      }
    });
  }

  if ($('sourceBrowseBtn')) {
    $('sourceBrowseBtn').addEventListener('click', () => {
      const source = currentSource();
      if (source && source.browseUrl) window.nexus.openExternal(source.browseUrl);
    });
  }

  if ($('pullPlanBtn')) {
    $('pullPlanBtn').addEventListener('click', async () => {
      const result = await window.nexus.plan({
        source: state.source,
        ref: String($('pullRef').value || '').trim(),
        target: $('pullTarget') ? $('pullTarget').value : 'nexus-ternary',
      });
      if (!result || result.ok !== true) {
        render($('pullPlanOut'), (result && result.error) || 'Plan failed', true);
        return;
      }
      state.plan = result.plan;
      const lines = [
        `${result.plan.ref}  ·  ${result.plan.source} → ${result.plan.targetFormat}`,
        result.plan.executable ? '' : '(not executable yet: source has no pull transport)',
        ...result.plan.steps.map((step, index) => `${index + 1}. [${step.step}] ${step.title} · ${step.transport}`),
      ].filter((line) => line !== '');
      render($('pullPlanOut'), lines.join('\n'));
    });
  }

  // --------------------------------------------------------------- graph
  function applySnapshot(snapshot) {
    if (!snapshot) return;
    if (snapshot.graph) state.graph = snapshot.graph;
    if (snapshot.validation) state.validation = snapshot.validation;
    if (snapshot.nodeTypes) state.nodeTypes = snapshot.nodeTypes;
    if (state.selected && !state.graph.nodes.some((node) => node.id === state.selected)) {
      state.selected = null;
    }
    renderGraph();
    renderInspector();
  }

  function nodeSummary(node) {
    const p = node.params || {};
    switch (node.type) {
      case 'source':
        return `${p.model || 'no model'} · ${p.format}`;
      case 'router':
        return `${p.experts} experts · top-${p.topK} · T ${p.temperature}`;
      case 'cluster':
        return `${p.nodes} node(s) · ${p.strategy} · ${p.vramBudget} GB`;
      case 'convert':
        return `${p.target} · ${p.calibration}`;
      case 'runtime':
        return `${p.backend} · ${p.contextTokens} ctx · kv ${p.kvCache}`;
      case 'sink':
        return `port ${p.port}${p.stream ? ' · SSE' : ''}`;
      default:
        return node.type;
    }
  }

  const CARD_W = 200;
  const CARD_H = 84;

  function renderGraph() {
    const board = $('graphBoard');
    if (!board) return;
    clear(board);

    const nodes = state.graph.nodes || [];
    const byId = new Map(nodes.map((node) => [node.id, node]));

    for (const edge of state.graph.edges || []) {
      const from = byId.get(edge.from);
      const to = byId.get(edge.to);
      if (!from || !to) continue;
      const x1 = from.position.x + CARD_W / 2;
      const y1 = from.position.y + CARD_H;
      const x2 = to.position.x + CARD_W / 2;
      const y2 = to.position.y;
      const length = Math.hypot(x2 - x1, y2 - y1);
      const angle = Math.atan2(y2 - y1, x2 - x1);
      board.appendChild(
        el('div', {
          class: 'edge',
          style: {
            left: `${x1}px`,
            top: `${y1}px`,
            width: `${length}px`,
            transform: `rotate(${angle}rad)`,
          },
        }),
      );
    }

    if (!nodes.length) {
      board.appendChild(
        el('p', { class: 'empty', text: 'Empty topology — add a Model source, a MoE router or a cluster shard to begin.' }),
      );
    }

    for (const node of nodes) {
      board.appendChild(
        el(
          'div',
          {
            class: `node-card accent-${(state.nodeTypes[node.type] && state.nodeTypes[node.type].accent) || 'teal'}${
              state.selected === node.id ? ' selected' : ''
            }`,
            style: { left: `${node.position.x}px`, top: `${node.position.y}px` },
            tabindex: '0',
            onclick: () => {
              state.selected = node.id;
              renderGraph();
              renderInspector();
            },
          },
          [
            el('span', { class: 'node-type', text: (state.nodeTypes[node.type] || {}).label || node.type }),
            el('span', { class: 'node-summary', text: nodeSummary(node) }),
            el('span', { class: 'node-id mono', text: node.id }),
          ],
        ),
      );
    }

    const maxY = nodes.reduce((acc, node) => Math.max(acc, node.position.y), 0);
    board.style.minHeight = `${Math.max(280, maxY + CARD_H + 80)}px`;

    const from = $('edgeFrom');
    const to = $('edgeTo');
    for (const select of [from, to]) {
      if (!select) continue;
      clear(select);
      for (const node of nodes) {
        select.appendChild(
          el('option', { value: node.id, text: `${node.id} · ${(state.nodeTypes[node.type] || {}).label || node.type}` }),
        );
      }
    }
    if (to && nodes.length > 1) to.value = nodes[1].id;

    if ($('graphStats')) {
      const stats = state.validation.stats || {};
      $('graphStats').textContent = `${stats.nodes || 0} nodes · ${stats.edges || 0} edges`;
    }
  }

  function controlFor(node, key, field) {
    const value = node.params[key];
    const commit = (next) => {
      window.nexus.graphApply({ kind: 'update', id: node.id, patch: { [key]: next } }).then(applySnapshot);
    };

    if (field.type === 'range') {
      const valueEl = el('b', { class: 'mono', text: String(value) });
      const input = el('input', {
        type: 'range',
        class: 'range',
        min: String(field.min),
        max: String(field.max),
        step: String(field.step || 1),
        value: String(value),
        oninput: (event) => {
          valueEl.textContent = event.target.value;
        },
        onchange: (event) => commit(Number(event.target.value)),
      });
      return el('label', { class: 'field' }, [
        el('span', { class: 'field-label' }, [el('span', { text: field.label }), valueEl]),
        input,
      ]);
    }
    if (field.type === 'checkbox') {
      const input = el('input', {
        type: 'checkbox',
        checked: Boolean(value),
        onchange: (event) => commit(Boolean(event.target.checked)),
      });
      return el('label', { class: 'field row' }, [input, el('span', { text: field.label })]);
    }
    if (field.type === 'select') {
      const select = el('select', {
        onchange: (event) => commit(event.target.value),
      });
      for (const option of field.options) {
        select.appendChild(el('option', { value: option, text: option }));
      }
      select.value = String(value);
      return el('label', { class: 'field' }, [el('span', { class: 'field-label', text: field.label }), select]);
    }
    const input = el('input', {
      type: field.type === 'number' ? 'number' : 'text',
      value: String(value ?? ''),
      min: field.min !== undefined ? String(field.min) : undefined,
      max: field.max !== undefined ? String(field.max) : undefined,
      onchange: (event) => commit(field.type === 'number' ? Number(event.target.value) : event.target.value),
    });
    return el('label', { class: 'field' }, [el('span', { class: 'field-label', text: field.label }), input]);
  }

  function renderInspector() {
    const host = $('nodeInspector');
    if (!host) return;
    clear(host);
    const node = (state.graph.nodes || []).find((entry) => entry.id === state.selected);
    if ($('inspectorEmpty')) $('inspectorEmpty').hidden = Boolean(node);
    if (!node) return;

    const spec = state.nodeTypes[node.type] || { fields: {} };
    host.appendChild(el('h3', { text: `${node.id} · ${spec.label || node.type}` }));
    for (const [key, field] of Object.entries(spec.fields)) {
      host.appendChild(controlFor(node, key, field));
    }
    host.appendChild(
      el('button', {
        class: 'btn small danger',
        type: 'button',
        text: 'Delete node',
        onclick: () =>
          window.nexus.graphApply({ kind: 'remove', id: node.id }).then((snapshot) => {
            state.selected = null;
            applySnapshot(snapshot);
          }),
      }),
    );
  }

  function renderIssues() {
    const out = $('graphIssues');
    if (!out) return;
    if (state.validation.ok && !state.validation.issues.length) {
      render(out, 'Graph is valid — every stage is wired and can execute.');
      return;
    }
    render(
      out,
      (state.validation.issues || [])
        .map((issue) => `${issue.level === 'error' ? '✕' : '!'} [${issue.code}] ${issue.message}${issue.nodeId ? ` (${issue.nodeId})` : ''}`)
        .join('\n') || 'No issues.',
      !state.validation.ok,
    );
  }

  if ($('addNodeBtn')) {
    $('addNodeBtn').addEventListener('click', async () => {
      const type = $('nodeTypeSelect').value;
      applySnapshot(await window.nexus.graphApply({ kind: 'add', type }));
    });
  }

  if ($('connectBtn')) {
    $('connectBtn').addEventListener('click', async () => {
      const snapshot = await window.nexus.graphApply({
        kind: 'connect',
        from: $('edgeFrom').value,
        to: $('edgeTo').value,
      });
      applySnapshot(snapshot);
      if (snapshot && snapshot.ok === false) render($('graphIssues'), snapshot.error, true);
    });
  }

  if ($('removeNodeBtn')) {
    $('removeNodeBtn').addEventListener('click', async () => {
      if (!state.selected) {
        render($('graphIssues'), 'Select a node first.', true);
        return;
      }
      applySnapshot(await window.nexus.graphApply({ kind: 'remove', id: state.selected }));
      state.selected = null;
      renderInspector();
    });
  }

  if ($('validateGraphBtn')) {
    $('validateGraphBtn').addEventListener('click', renderIssues);
  }

  if ($('saveGraphBtn')) {
    $('saveGraphBtn').addEventListener('click', async () => {
      const name = String($('graphName').value || '').trim();
      applySnapshot(await window.nexus.graphApply({ kind: 'rename', name }));
      render($('graphIssues'), `Saved "${name}" to the app data folder.`);
    });
  }

  if ($('loadGraphBtn')) {
    $('loadGraphBtn').addEventListener('click', async () => applySnapshot(await window.nexus.graphGet()));
  }

  // ------------------------------------------------------------ settings
  const store = (() => {
    try {
      return window.localStorage || null;
    } catch {
      return null;
    }
  })();

  function loadSettings() {
    if (!store) return;
    try {
      const saved = JSON.parse(store.getItem('nexus.settings') || 'null');
      if (saved && typeof saved === 'object') Object.assign(state.settings, saved);
    } catch {
      // corrupt preferences fall back to defaults
    }
    if ($('autoStartToggle')) $('autoStartToggle').checked = Boolean(state.settings.autoStart);
    if ($('followLogsToggle')) $('followLogsToggle').checked = Boolean(state.settings.followLogs);
    if ($('refreshRange')) $('refreshRange').value = String(state.settings.refresh);
    if ($('logLinesRange')) $('logLinesRange').value = String(state.settings.logLines);
    paintSettingValues();
  }

  function paintSettingValues() {
    if ($('refreshValue')) $('refreshValue').textContent = `${state.settings.refresh}s`;
    if ($('logLinesValue')) $('logLinesValue').textContent = String(state.settings.logLines);
  }

  if ($('refreshRange')) {
    $('refreshRange').addEventListener('input', () => {
      state.settings.refresh = Number($('refreshRange').value);
      paintSettingValues();
    });
  }
  if ($('logLinesRange')) {
    $('logLinesRange').addEventListener('input', () => {
      state.settings.logLines = Number($('logLinesRange').value);
      paintSettingValues();
    });
  }

  if ($('saveSettingsBtn')) {
    $('saveSettingsBtn').addEventListener('click', () => {
      state.settings.autoStart = Boolean($('autoStartToggle').checked);
      state.settings.followLogs = Boolean($('followLogsToggle').checked);
      if (store) store.setItem('nexus.settings', JSON.stringify(state.settings));
      render($('envOut'), 'Preferences saved.');
    });
  }

  if ($('resetSettingsBtn')) {
    $('resetSettingsBtn').addEventListener('click', () => {
      state.settings = { autoStart: false, followLogs: true, refresh: 5, logLines: 400 };
      if (store) store.removeItem('nexus.settings');
      loadSettings();
    });
  }

  // --------------------------------------------------------------- boot
  window.nexus.on('supervisor:state', setState);
  window.nexus.on('supervisor:log', (entry) => {
    if (!entry) return;
    const out = $('logsOut');
    if (!out) return;
    const current = out.textContent === '—' ? '' : `${out.textContent}\n`;
    out.textContent = `${current}[${entry.stream}] ${entry.line}`;
    out.scrollTop = out.scrollHeight;
  });

  async function boot() {
    loadSettings();
    try {
      const snapshot = await window.nexus.status();
      if (snapshot) {
        setState(snapshot.state || 'stopped');
        if (snapshot.healthUrl && $('baseUrl')) {
          $('baseUrl').textContent = snapshot.healthUrl.replace('http://', '').replace('/health', '');
        }
        if ($('envOut')) {
          render($('envOut'), {
            binary: snapshot.binaryPath || 'nexus-proxy',
            healthUrl: snapshot.healthUrl || null,
            logLimit: snapshot.logLimit || null,
            restarts: snapshot.restarts || 0,
          });
        }
      }
    } catch {
      setState('stopped');
    }

    try {
      await loadSources();
    } catch {
      // catalog is optional at boot
    }

    try {
      applySnapshot(await window.nexus.graphGet());
      const typeSelect = $('nodeTypeSelect');
      if (typeSelect) {
        clear(typeSelect);
        for (const [type, spec] of Object.entries(state.nodeTypes)) {
          typeSelect.appendChild(el('option', { value: type, text: spec.label }));
        }
      }
    } catch {
      // graph session unavailable
    }

    renderIssues();
    renderModels();
    activate('viewOverview');
  }

  boot();
})();
