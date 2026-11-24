/**
 * File: deprecated/desktop-electron/src/renderer/app.js
 * Purpose: Renderer controller for the NEXUS Command Center. Five sections —
 *          Overview, Models, Swarm graph, Chat, Settings — all driven through
 *          the allow-listed `window.nexus` bridge. No network, no Node.
 * Scope: F-29 (Desktop Command Center) - docs/features/desktop-app.md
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
    chatHistory: [],
    settings: { autoStart: false, followLogs: true, refresh: 5, logLines: 400, theme: 'dark' },
  };

  // ---------------------------------------------------------------- tabs
  const TABS = [
    ['tabOverview', 'viewOverview'],
    ['tabModels', 'viewModels'],
    ['tabGraph', 'viewGraph'],
    ['tabChat', 'viewChat'],
    ['tabSettings', 'viewSettings'],
    ['tabDocs', 'viewDocs'],
    ['tabToolkits', 'viewToolkits'],
  ];

  function activate(viewId) {
    state.tab = viewId;
    for (const [tabId, target] of TABS) {
      const tab = $(tabId);
      const view = $(target);
      const active = target === viewId;
      if (tab) {
        tab.classList.add('tab');
        tab.classList.toggle('active', active);
        tab.setAttribute('aria-selected', String(active));
      }
      if (view) {
        view.classList.add('view');
        view.classList.toggle('active', active);
        view.hidden = !active;
      }
    }
  }

  TABS.forEach(([tabId, target], idx) => {
    const tab = $(tabId);
    if (!tab) return;
    tab.addEventListener('click', () => activate(target));
    tab.addEventListener('keydown', (event) => {
      let nextIdx = -1;
      if (event.key === 'ArrowRight' || event.key === 'ArrowDown') {
        nextIdx = (idx + 1) % TABS.length;
      } else if (event.key === 'ArrowLeft' || event.key === 'ArrowUp') {
        nextIdx = (idx - 1 + TABS.length) % TABS.length;
      } else if (event.key === 'Home') {
        nextIdx = 0;
      } else if (event.key === 'End') {
        nextIdx = TABS.length - 1;
      }
      if (nextIdx >= 0) {
        event.preventDefault?.();
        const [nextTabId, nextTarget] = TABS[nextIdx];
        activate(nextTarget);
        $(nextTabId)?.focus?.();
      }
    });
  });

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
    if (metaEl) {
      const hdrs = result.headers || {};
      const parts = [];
      if (hdrs['x-nexus-prefix-hash']) parts.push(`prefix ${String(hdrs['x-nexus-prefix-hash']).slice(0, 10)}`);
      if (hdrs['x-nexus-tokens-saved']) parts.push(`saved ${hdrs['x-nexus-tokens-saved']} tok`);
      metaEl.textContent = parts.join(' · ');
    }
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
  if ($('stateDetailsBtn')) $('stateDetailsBtn').addEventListener('click', () => call('stateDetails', undefined, $('stateOut')));
  if ($('toolsBtn')) $('toolsBtn').addEventListener('click', () => call('toolsList', undefined, $('stateOut')));
  if ($('memoriesBtn')) $('memoriesBtn').addEventListener('click', () => call('memoriesList', { limit: 50 }, $('stateOut')));
  if ($('failuresBtn')) $('failuresBtn').addEventListener('click', () => call('failuresList', {}, $('stateOut')));
  if ($('failuresClearBtn')) $('failuresClearBtn').addEventListener('click', () => call('failuresClear', {}, $('stateOut')));
  if ($('psBtn')) $('psBtn').addEventListener('click', () => call('ps', undefined, $('stateOut')));
  if ($('v1ModelsBtn')) $('v1ModelsBtn').addEventListener('click', () => call('openaiModels', undefined, $('stateOut')));
  if ($('pruneBtn')) $('pruneBtn').addEventListener('click', () => call('statePrune', {}, $('stateOut')));

  if ($('logsBtn')) {
    $('logsBtn').addEventListener('click', async () => {
      const logs = (await window.nexus.logs()) || [];
      const cap = Math.max(50, Math.min(2000, Number(state.settings.logLines) || 400));
      const trimmed = logs.length > cap ? logs.slice(-cap) : logs;
      render($('logsOut'), trimmed.map((entry) => `[${entry.stream}] ${entry.line}`).join('\n') || 'no output yet');
      if ($('logCount')) $('logCount').textContent = `${trimmed.length} lines`;
      if (state.settings.followLogs && $('logsOut')) {
        $('logsOut').scrollTop = $('logsOut').scrollHeight;
      }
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
      const userTurn = { role: 'user', content: prompt };
      const turnMessages = [...state.chatHistory, userTurn];
      const reply = await call(
        'chat',
        {
          model: String($('chatModel').value || '').trim() || 'llama3.2',
          messages: turnMessages,
          stream: false,
        },
        $('chatOut'),
        meta,
      );
      if (reply) {
        state.chatHistory.push(userTurn);
        const assistantContent =
          (reply.message && reply.message.content) ||
          (reply.choices && reply.choices[0] && reply.choices[0].message && reply.choices[0].message.content) ||
          reply.response;
        if (typeof assistantContent === 'string' && assistantContent) {
          state.chatHistory.push({ role: 'assistant', content: assistantContent });
        }
        if (state.chatHistory.length > 40) {
          state.chatHistory = state.chatHistory.slice(-40);
        }
      }
    });
  }

  if ($('generateBtn')) {
    $('generateBtn').addEventListener('click', async () => {
      const prompt = String($('chatInput').value || '').trim();
      if (!prompt) {
        render($('chatOut'), 'Enter a message first', true);
        return;
      }
      const meta = $('chatMeta');
      meta.textContent = 'generating...';
      await call(
        'generate',
        {
          model: String($('chatModel').value || '').trim() || 'llama3.2',
          prompt,
          stream: false,
        },
        $('chatOut'),
        meta,
      );
    });
  }

  if ($('chatClearBtn')) {
    $('chatClearBtn').addEventListener('click', () => {
      state.chatHistory = [];
      render($('chatOut'), '—');
      if ($('chatMeta')) $('chatMeta').textContent = 'thread cleared';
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
      if (state.filter === 'nxm-v2') return model.format === 'nxm-v2';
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
              badge(model.format === 'nxm-v2' ? 'SafeTensors-NX + Sliced' : 'Ternary + Sliced Ready', 'muted'),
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
        const rawRoots = String($('modelRoots')?.value || '').trim();
        const roots = rawRoots
          ? rawRoots.split(/[,;]+/).map((r) => r.trim()).filter(Boolean)
          : [];
        const result = roots.length ? await window.nexus.models({ roots }) : await window.nexus.models();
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
            item.url
              ? el('button', {
                  class: 'btn small',
                  type: 'button',
                  text: 'Open',
                  onclick: () => window.nexus.openExternal(item.url),
                })
              : null,
          ].filter(Boolean)),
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

  if ($('disconnectBtn')) {
    $('disconnectBtn').addEventListener('click', async () => {
      if (!state.selected) {
        render($('graphIssues'), 'Select a node first to unlink its edges.', true);
        return;
      }
      applySnapshot(await window.nexus.graphApply({ kind: 'unlinkNode', id: state.selected }));
      render($('graphIssues'), `Removed edges connected to ${state.selected}.`);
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
    $('loadGraphBtn').addEventListener('click', async () => applySnapshot(await window.nexus.graphGet({ reload: true })));
  }

  if ($('resetGraphBtn')) {
    $('resetGraphBtn').addEventListener('click', async () => {
      const name = String($('graphName').value || '').trim() || 'untitled-swarm';
      applySnapshot(await window.nexus.graphApply({ kind: 'reset', name }));
      state.selected = null;
      renderInspector();
      render($('graphIssues'), `Reset swarm graph '${name}'.`);
    });
  }

  // ------------------------------------------------------------ settings
  const store = (() => {
    try {
      return window.localStorage || null;
    } catch {
      return null;
    }
  })();

  const VALID_THEMES = ['dark', 'midnight', 'emerald', 'contrast', 'light'];

  function applyThemePreference(theme) {
    const chosen = VALID_THEMES.includes(theme) ? theme : 'dark';
    state.settings.theme = chosen;
    if (typeof document !== 'undefined' && document.documentElement && typeof document.documentElement.setAttribute === 'function') {
      document.documentElement.setAttribute('data-theme', chosen);
    }
    if ($('themeSelect')) $('themeSelect').value = chosen;
  }

  function loadSettings() {
    if (!store) {
      applyThemePreference(state.settings.theme);
      return;
    }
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
    applyThemePreference(state.settings.theme);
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
      state.settings.refresh = Number($('refreshRange')?.value || state.settings.refresh);
      state.settings.logLines = Number($('logLinesRange')?.value || state.settings.logLines);
      applyThemePreference(String($('themeSelect')?.value || state.settings.theme || 'dark'));
      if (store) store.setItem('nexus.settings', JSON.stringify(state.settings));
      paintSettingValues();
      applyRuntimePreferences();
      if ($('settingsSavedNote')) $('settingsSavedNote').textContent = 'Preferences saved.';
    });
  }

  if ($('resetSettingsBtn')) {
    $('resetSettingsBtn').addEventListener('click', () => {
      state.settings = { autoStart: false, followLogs: true, refresh: 5, logLines: 400, theme: 'dark' };
      if (store) store.removeItem('nexus.settings');
      loadSettings();
      applyRuntimePreferences();
      if ($('settingsSavedNote')) $('settingsSavedNote').textContent = 'Preferences reset.';
    });
  }

  // --------------------------------------------------- offline wiki & api docs
  const OFFLINE_WIKI_TOPICS = [
    {
      id: 'fourth-mode-slicer',
      title: 'Fourth Model Mode (.nxm v2) & Elastic M x #B Slicer',
      simplifiedSummary: 'Instead of cramming an entire giant model into memory at once, NEXUS keeps a tiny Shared Core Trunk pinned in fast memory and rotates specialized slice teams (M concurrent slices of #B size) through memory like relay runners.',
      simplifiedAnalogy: 'Think of a surgical specialist team sharing one hospital library instead of forcing one person to memorize every medical textbook simultaneously.',
      simplifiedBullets: [
        'Works on consumer GPUs/CPUs without buying massive VRAM clusters.',
        'Shared Trunk avoids reloading core attention/SSM embeddings on every turn.',
        'You choose the hardware dial: e.g., 4 x 1.0B (quorum), 1 x 0.25B (ultralight), or 5 x 2.0B (sweep).',
      ],
      depthSummary: 'Fourth Mode replaces monolithic dense weights with SharedCoreTrunk + CellAllocationTable (CAT) Micro-Cell arenas inside SafeTensors-NX (.nxm v2) using mmap zero-copy slice streaming.',
      depthInvariants: [
        'Shared-Trunk Zero-Duplication Law: RAM = Trunk(Core_b) + M * Slice(#B) + Overhead (never M * Trunk).',
        'Quorum Modes: Red-Blue-Verifier-Judge (M>=4), Pair-Programming (M>=2), Solo, and Parallel Sweep.',
        'Rust symbols: SliceExecutionConfig, ActiveRamBudget, slice_ram_mb (crates/nexus-format & nexus-runtime).',
      ],
      commandExample: 'POST /v1/nexus/slices/configure  { "total_model_b": 600.0, "core_trunk_b": 0.5, "slice_size_b": 1.0, "concurrency_m": 4 }',
    },
    {
      id: 'progressive-cycler',
      title: 'Scale-Agnostic Progressive Dataset/Weight Cycler & Proof-of-Coverage',
      simplifiedSummary: 'When you want an entire massive model (3B, 70B, 600B, or 5.00T+) to audit your project thoroughly, NEXUS cycles through every slice group step-by-step and hands you a cryptographic receipt proving 100% of the model checked your work.',
      simplifiedAnalogy: 'A building safety inspector scanning room-by-room with a tamper-evident checklist badge at every doorway until 100% coverage is signed.',
      simplifiedBullets: [
        'Works identically across 3B, 7B, 70B, 600B, 1.25T, and 5.00T+ models — never hardcoded to 600B.',
        'Supports incremental_turns (fast cursor advances per prompt) and exhaustive_sweep (full 100% coverage).',
        'Issues Proof-of-Coverage Certificates (nxcert_*) with visited vs total slice counts.',
      ],
      depthSummary: 'ProgressiveModelCycler computes total_slices = ceil(determined_b / slice_b) and ceil(total_slices / M) discrete sweep waves backed by a Merkle coverage bitmap.',
      depthInvariants: [
        'Scale-Agnostic Guarantee: Cycler derives step count from live DeterminedModelCapacity, never fixed constants.',
        'When capacity grows mid-sweep, unvisited trailing slices are appended dynamically without resetting prior progress.',
        'API endpoints: POST /v1/nexus/sweeps/start, POST /v1/nexus/sweeps/step, GET /v1/nexus/sweeps/certificates.',
      ],
      commandExample: 'POST /v1/nexus/sweeps/start  { "sweep_id": "audit_1", "config": { "total_model_b": 70.0, "slice_size_b": 2.0, "concurrency_m": 5 }, "policy": "exhaustive_sweep" }',
    },
    {
      id: 'self-growth',
      title: 'Self-Growing Models Beyond 600B (Live Determined Size 5.00T+)',
      simplifiedSummary: 'NEXUS models do not stay frozen at their download size. Verified bug fixes and learned skills are appended as tiny tested Micro-Cells, so a 600B model can grow live into 750B, 1.25T, or 5.00T+ and calculate its exact new size immediately.',
      simplifiedAnalogy: 'Adding newly certified encyclopedia volumes onto a modular bookshelf where an automatic inventory counter updates the total page count immediately.',
      simplifiedBullets: [
        'Only Verifier-passed (compiler/test-proven) solutions can enter the .nxdataset ledger (fail-closed).',
        'Airlock scrubs PII/secrets before any trace or skill is assimilated into a Micro-Cell.',
        'One-click surgical unlearning removes any lineage hash or peer contribution in < 5 ms.',
      ],
      depthSummary: 'CellAllocationTable::calculate_determined_model_size sums initial_base_model_b + grown_mitosis_cells_b + assimilated_skills_b + dynamic_concept_vocab_b continuously past 600B up to 5.00T+.',
      depthInvariants: [
        'Fail-closed .nxdataset invariant: verifier_passed=false is rejected with HTTP 400 (CWE-20).',
        'Cryptographic unlearning: remove rows & cells matching merkle_lineage_hash without model rebuild.',
        'API endpoints: POST /v1/nexus/grow/determined-size, POST /v1/nexus/datasets/append, POST /v1/nexus/growth/unlearn.',
      ],
      commandExample: 'POST /v1/nexus/grow/determined-size  { "initial_base_model_b": 600.0, "grown_mitosis_cells_b": 2500.0, "assimilated_skills_b": 1900.0 }',
    },
    {
      id: 'distributed-5t-swarm',
      title: 'Distributed 5.00T+ Parallel Swarm & Extra-Run Balancing',
      simplifiedSummary: 'Multiple community devices or LAN workstations pool their memory together to run one huge 5.00T+ model across the network. Fast machines automatically pick up exact calculated extra runs when slower or smaller devices cannot fit a whole wave alone.',
      simplifiedAnalogy: 'A fleet of 1,250 delivery vans moving 5,000 crates in a single coordinated trip—or having faster vans take exact extra shuttles when fewer vans show up.',
      simplifiedBullets: [
        '1,250 devices each running 4 x 1.0B slices execute a full 5.00T model cycle in 1 parallel wave.',
        'Heterogeneous clients can customize their own (slice_size_b, concurrency_m, throughput_weight).',
        'Calculates exact per-client extra_runs_needed so a prompt always completes a full deterministic cycle.',
      ],
      depthSummary: 'DistributedSwarmCoordinator partitions determined_model_b / unit_slice_quantum_b slices across registered PeerSliceCapability nodes using weighted fair-share deficit allocation and < 4 KB NXLP latent vectors.',
      depthInvariants: [
        'Wave capacity: sum(client.concurrency_m * client.slice_size_b). If capacity < determined_b, deficit triggers proportional extra_runs_needed.',
        'Live growth resilience: /v1/nexus/distributed/grow expands total model capacity on a live cluster without dropping connected peers.',
        'Zero raw text leaks across untrusted workers: workers exchange NXLP latent tensors + Distributed Proof-of-Coverage certificates.',
      ],
      commandExample: 'POST /v1/nexus/distributed/cluster/configure  { "cluster_id": "swarm_5t", "initial_base_model_b": 5000.0, "homogeneous_fleet_count": 1250, "fleet_slice_size_b": 1.0, "fleet_concurrency_m": 4 }',
    },
    {
      id: 'cognitive-git-ports',
      title: 'Cognitive Git (O(1) State Fork/Checkout) & 6 Typed Output Ports',
      simplifiedSummary: 'Before trying a risky refactor, the model bookmarks its exact brain state so it can rewind in an instant if tests fail, and routes math/JSON/text through 6 specialized output ports instead of guessing everything as raw prose.',
      simplifiedAnalogy: 'Combining Git branching for AI working memory with a calculator co-processor so numbers are computed exactly instead of guessed from word patterns.',
      simplifiedBullets: [
        'Cognitive Git saves O(1) SSM state snapshots (nxstate_*) for instant speculative backtracking.',
        '6 Typed Output Ports: H_text, H_epistemic (abstention), H_compute_trap (exact ALU), H_state_delta, H_halt, and H_pointer (<COPY_SPAN>).',
        'Every security-critical action gets an auditable Proof Certificate (nxproof_*).',
      ],
      depthSummary: 'TypedOutputRouter dispatches decoding across 6 parallel ports with Epistemic Confidence gating and Verifier-backed ALU traps, paired with immutable StateSnapshotCommit nodes.',
      depthInvariants: [
        'H_epistemic < threshold triggers structured uncertainty instead of hallucinated completion.',
        'H_compute_trap delegates deterministic arithmetic/AST checks off-head with exact verification.',
        'H_pointer <COPY_SPAN> performs zero-hallucination byte-exact citation extraction.',
      ],
      commandExample: 'POST /v1/nexus/ports/evaluate  &  POST /v1/nexus/state/fork',
    },
    {
      id: 'configurable-safeguards',
      title: 'Configurable Domain Safeguards & Authorized Pentest Lab Mode',
      simplifiedSummary:
        'Splits Fourth Mode safety into 12 clear toggleable domain switches (such as Authorized Pentesting, Destructive OS Commands, Secrets Egress, SSRF, Air-Gap Lockdown, and Self-Growth Quarantine) plus 1 locked runtime core. Every safeguard includes a plain-English summary, deep description, and When-ON / When-OFF examples.',
      simplifiedAnalogy:
        'Like circuit breakers in a workshop: unlock the pentest testbench for 127.0.0.1 or ./lab while fire sprinklers and grounded outlets stay armed.',
      simplifiedBullets: [
        '12 configurable domain switches + 1 immutable core sandbox invariant (configurable: false).',
        '4 built-in open-source profiles: standard_safe, authorized_pentest_lab, strict_airgap, and autonomous_research_sandbox.',
        'Scoped allow-lists (127.0.0.1/8, ::1/128, ./lab) keep off-target hosts blocked while recording deterministic nxguard_* audit receipts.',
      ],
      depthSummary:
        'SafeguardPolicyRegistry stores structured metadata and policy overrides atomically inside RuntimeAppState snapshots, failing closed on core_runtime_memory_and_sandbox_integrity toggle-off attempts and emitting truncated SHA-256 nxguard_<24hex> audit records.',
      depthInvariants: [
        'core_runtime_memory_and_sandbox_integrity cannot be toggled OFF (RuntimeError::Security).',
        'Scoped overrides require target_scope CIDR/prefix match for AllowedWithAudit.',
        'Bounded 256-entry audit ring records profile swaps, toggles, rejections, and policy evaluations.',
      ],
      commandExample: 'POST /v1/nexus/safeguards/profile {"profile_id":"authorized_pentest_lab"}',
    },
    {
      id: 'universal-low-ultra-auto-tuner',
      title: 'Universal Low–Ultra Auto-Run Profiles Across All 4 Model Modes',
      simplifiedSummary:
        'Pick one of 4 simple presets (Low, Medium, High, Ultra) inside any of the 4 model modes and NEXUS measures your host RAM, storage tier (NVMe, SATA SSD, HDD, or Ramdisk), GPU, and CPU cores to tune model size, slice concurrency, context length, prefetch depth, and proxy budgets automatically.',
      simplifiedAnalogy:
        'Like graphics quality presets in a modern PC game that automatically match texture streaming and worker budgets to your GPU, RAM, and SSD speed while leaving every advanced developer dial unlocked.',
      simplifiedBullets: [
        'Supports all 4 Model Modes: Standard Proxy, Native .nexus, Mamba/SSM Hybrid, and Fourth Mode (.nxm).',
        'Adapts slice prefetch look-ahead and I/O threads directly to NVMe vs SATA vs HDD vs Ramdisk media.',
        'Applies computed budgets locally and pushes live tuning to /nexus/config and /v1/nexus/runtime/config.',
      ],
      depthSummary:
        'HardwareProfile::auto_configure computes deterministic mode x tier schedules from live RAM headroom, StorageKind throughput class, WGPU adapter presence, and CPU SIMD/core count, keeping every developer override editable at runtime.',
      depthInvariants: [
        'Low caps memory fraction at 40% to keep desktop responsiveness smooth alongside large IDE builds.',
        'Storage-aware prefetch reduces I/O thrashing on rotational HDDs while maximizing pipelined NVMe waves.',
        'Live endpoints: POST /v1/nexus/auto-configure, GET/POST /v1/nexus/runtime/config, and GET/POST /nexus/config.',
      ],
      commandExample: 'POST /v1/nexus/auto-configure {"mode":"fourth_mode","tier":"high"}',
    },
  ];

  const OFFLINE_TUTORIALS = [
    {
      id: 'tut-4x1b',
      title: '1. Configure 4 x 1.0B Quorum Slice Budget (5 min)',
      detail: 'Steps:\n1) Call POST /v1/nexus/slices/configure with total_model_b=600, core_trunk_b=0.5, slice_size_b=1.0, concurrency_m=4.\n2) Verify shared Core Trunk is counted once (~134 MB) + 4 specialist slice arenas.\n3) Open Desktop Studio Tab 05 for live RAM dials.',
    },
    {
      id: 'tut-sweep-any-scale',
      title: '2. Run Scale-Agnostic Exhaustive Sweep (3 min)',
      detail: 'Steps:\n1) Launch POST /v1/nexus/sweeps/start with any model size (e.g., 7B, 70B, 600B, or 5.00T).\n2) Step through waves or set policy="exhaustive_sweep".\n3) Collect nxcert_* Proof-of-Coverage Certificate confirming visited_slices_count === total_slices_count.',
    },
    {
      id: 'tut-5t-swarm',
      title: '3. Orchestrate 5.00T Swarm + Extra-Run Scheduler (4 min)',
      detail: 'Steps:\n1) POST /v1/nexus/distributed/cluster/configure with 1,250 peers x (4 x 1.0B).\n2) Register a workstation or grow model 5.00T -> 5.50T via POST /v1/nexus/distributed/grow.\n3) Inspect each client extra_runs_needed and execute POST /v1/nexus/distributed/prompt/execute.',
    },
    {
      id: 'tut-airlock-proxy',
      title: '4. Inspect Middleware Airlock & Tool Firewall (3 min)',
      detail: 'Steps:\n1) Open the Chat tab above in NEXUS Command Center.\n2) Submit Airlock ingest payload via POST /nexus/airlock/ingest or Tool execution via POST /nexus/tools/execute.\n3) Verify PII scrubbing, loop breaking, and Cognitive Git receipts.',
    },
    {
      id: 'tut-safeguards-pentest',
      title: '5. Configure Domain Safeguards & Authorized Pentest Lab Mode (3 min)',
      detail: 'Steps:\n1) Call GET /v1/nexus/safeguards to inspect all 13 self-describing safeguards with summaries and When-ON/When-OFF examples.\n2) Apply Authorized Pentest / CTF Lab Mode via POST /v1/nexus/safeguards/profile {"profile_id":"authorized_pentest_lab"} or toggle individual rules in Studio Tab 05.\n3) Verify POST /v1/nexus/safeguards/evaluate permits 127.0.0.1 with an nxguard_* receipt while blocking unapproved internet IPs and preserving locked core protections.',
    },
    {
      id: 'tut-auto-run-low-ultra',
      title: '6. Auto-Run Models with Low–Ultra Profiles & Live Tuning (2 min)',
      detail: 'Steps:\n1) Open the Settings tab above or Studio Tabs 01/04/08.\n2) Select your Model Mode (1-4), Quality Tier (Low/Medium/High/Ultra), Storage Type, CPU Cores, and GPU flag.\n3) Click Auto-Configure & Apply to compute your active slice budget and push live /nexus/config settings without restarting.',
    },
  ];

  const OFFLINE_API_ENTRIES = [
    {
      family: 'slicer',
      method: 'POST',
      path: '/v1/nexus/slices/configure',
      summary: 'Configure M concurrent #B slices with Shared-Trunk Zero-Duplication RAM calculation.',
      payload: { total_model_b: 600.0, core_trunk_b: 0.5, slice_size_b: 1.0, concurrency_m: 4, quorum_mode: 'red_blue_verifier_judge' },
      response: { total_active_ram_mb: 734.56, total_slices_count: 600, steps_for_full_cycle: 150 },
    },
    {
      family: 'slicer',
      method: 'POST',
      path: '/v1/nexus/sweeps/start',
      summary: 'Start an incremental_turns or exhaustive_sweep cursor across any model scale (3B to 5.00T+).',
      payload: { sweep_id: 'sweep_70b', workspace_id: 'nexus-engine', config: { total_model_b: 70.0, core_trunk_b: 0.5, slice_size_b: 2.0, concurrency_m: 5 }, policy: 'exhaustive_sweep' },
      response: { coverage_ratio: 1.0, proof_of_coverage_certificate: 'nxcert_...', visited_slices_count: 35, total_slices_count: 35 },
    },
    {
      family: 'growth',
      method: 'POST',
      path: '/v1/nexus/grow/determined-size',
      summary: 'Calculate live determined model scale (#B and #T) as base weights + grown cells + skills expand past 600B.',
      payload: { initial_base_model_b: 600.0, grown_mitosis_cells_b: 2500.0, assimilated_skills_b: 1850.0, dynamic_concept_vocab_b: 50.0 },
      response: { determined_model_b: 5000.0, determined_model_t: 5.0, formatted_scale: '5.00T (5000.0B)' },
    },
    {
      family: 'growth',
      method: 'POST',
      path: '/v1/nexus/datasets/append',
      summary: 'Fail-closed append of Verifier-proven DPO trace to .nxdataset ledger (rejects unverified traces).',
      payload: {
        verifier_passed: true,
        row: {
          row_id: '',
          domain_tags: ['rust'],
          problem_ast_hash: 'ast_1',
          verified_solution_dpo_positive: 'fn ok() {}',
          verifier_proof_hash: 'nxproof_1',
          origin_trust: 'EXTERNAL_SOURCE',
          surprise_score: 1.5,
          spdx_license: 'MIT',
          merkle_lineage_hash: 'lineage_1',
          origin_peer_pubkey: 'peer_local',
        },
      },
      response: { row_id: 'nxds_...', total_rows: 1 },
    },
    {
      family: 'growth',
      method: 'POST',
      path: '/v1/nexus/growth/unlearn',
      summary: 'Cryptographically remove .nxdataset rows and Micro-Cells matching a lineage hash or peer pubkey.',
      payload: { lineage_or_peer: 'lineage_1' },
      response: { removed_rows: 1, merkle_root: '0e4d...' },
    },
    {
      family: 'swarm',
      method: 'POST',
      path: '/v1/nexus/distributed/cluster/configure',
      summary: 'Create a distributed parallel slice cluster (e.g., 5.00T across 1,250 x 4x1.0B nodes).',
      payload: { cluster_id: 'swarm_5t', initial_base_model_b: 5000.0, unit_slice_quantum_b: 1.0, homogeneous_fleet_count: 1250, fleet_slice_size_b: 1.0, fleet_concurrency_m: 4 },
      response: { connected_devices: 1250, global_parallel_waves_required: 1, total_extra_device_runs_across_network: 0 },
    },
    {
      family: 'swarm',
      method: 'POST',
      path: '/v1/nexus/distributed/nodes/register',
      summary: 'Register custom heterogeneous peers and compute per-device extra_runs_needed.',
      payload: { cluster_id: 'swarm_5t', clients: [{ node_id: 'workstation_1', slice_size_b: 2.0, concurrency_m: 8, throughput_weight: 2.0 }] },
      response: { connected_devices_count: 1251, full_cycle_coverage_guaranteed: true },
    },
    {
      family: 'swarm',
      method: 'POST',
      path: '/v1/nexus/distributed/grow',
      summary: 'Grow live model capacity on an active cluster (e.g., 5.00T -> 5.50T) and rebalance extra runs without restarting.',
      payload: { cluster_id: 'swarm_5t', added_mitosis_cells_b: 350.0, added_assimilated_skills_b: 150.0 },
      response: { determined_model_capacity: { formatted_scale: '5.50T (5500.0B)' }, global_parallel_waves_required: 2 },
    },
    {
      family: 'swarm',
      method: 'POST',
      path: '/v1/nexus/distributed/prompt/execute',
      summary: 'Execute a full-cycle prompt across all swarm nodes using < 4 KB NXLP vectors and issue Distributed PoC.',
      payload: { cluster_id: 'swarm_5t', prompt: 'Audit workspace across full 5.00T model', codebase_merkle_root: 'repo_sha256' },
      response: { participating_devices: 1250, coverage_ratio: 1.0, distributed_proof_of_coverage_certificate: 'nxcert_dist_...' },
    },
    {
      family: 'cognitive',
      method: 'POST',
      path: '/v1/nexus/state/fork',
      summary: 'Fork immutable O(1) SSM state branch (Cognitive Git) prior to speculative multi-step execution.',
      payload: { branch_name: 'hypothesis_fix', ssm_delta: [0.25, -0.15, 0.4] },
      response: { commit_id: 'nxstate_...', branch_name: 'hypothesis_fix' },
    },
    {
      family: 'cognitive',
      method: 'POST',
      path: '/v1/nexus/ports/evaluate',
      summary: 'Run the 6-Port Typed Output Head (H_text, H_epistemic, H_compute_trap ALU, H_state_delta, H_halt, H_pointer).',
      payload: { hidden_state: [0.5, 0.52, 0.48, 0.51], candidate_text: 'Active RAM:' },
      response: { epistemic_abstention_triggered: false, alu_exact_result: 734.56, certificate: 'nxproof_...' },
    },
    {
      family: 'cognitive',
      method: 'POST',
      path: '/nexus/airlock/ingest',
      summary: 'Track 1 Middleware Context Airlock & AST summarizer with PII redaction.',
      payload: { tool_name: 'fs.read', payload: '{"lines":["alpha","beta"]}' },
      response: { scrubbed: true, provenance_tag: 'sandbox_verified' },
    },
    {
      family: 'cognitive',
      method: 'POST',
      path: '/nexus/config',
      summary: 'Hot-update proxy runtime tuning (ContextPacker token_budget, airlock_threshold, top_k_tools, vision_dedup_enabled).',
      payload: { token_budget: 4096, airlock_threshold: 384, top_k_tools: 7, vision_dedup_enabled: true },
      response: { status: 'updated', token_budget: 4096, airlock_threshold: 384, top_k_tools: 7, vision_dedup_enabled: true },
    },
    {
      family: 'cognitive',
      method: 'POST',
      path: '/v1/nexus/auto-configure',
      summary: 'Auto-determine Low/Medium/High/Ultra run profile from live host RAM, storage tier, GPU, and CPU SIMD across any of the 4 model modes.',
      payload: { mode: 'fourth_mode', tier: 'high' },
      response: { mode: 'fourth_mode', tier: 'high', applied_config: { slice_size_b: 1.5, concurrency_m: 4, context_length: 8192 } },
    },
    {
      family: 'cognitive',
      method: 'POST',
      path: '/v1/nexus/runtime/config',
      summary: 'Inspect or hot-update Fourth Mode / runtime tuning parameters (context length, KV quant, prefill chunk, prefetch lookahead).',
      payload: { slice_size_b: 1.0, concurrency_m: 4, context_length: 8192, kv_cache_quant: 'fp8' },
      response: { status: 'updated', active_ram_mb: 734.56 },
    },
    {
      family: 'safeguards',
      method: 'GET',
      path: '/v1/nexus/safeguards',
      summary: 'List all 13 safeguards with summaries, detailed descriptions, ON/OFF examples, preset profiles, and audit receipts.',
      payload: null,
      response: { active_profile: 'standard_safe', total_safeguards: 13, enabled_count: 12 },
    },
    {
      family: 'safeguards',
      method: 'POST',
      path: '/v1/nexus/safeguards/profile',
      summary: 'Switch active policy profile (standard_safe, authorized_pentest_lab, strict_airgap, autonomous_research_sandbox).',
      payload: { profile_id: 'authorized_pentest_lab' },
      response: { status: 'profile_applied', active_profile: 'authorized_pentest_lab', enabled_count: 11 },
    },
    {
      family: 'safeguards',
      method: 'POST',
      path: '/v1/nexus/safeguards/toggle',
      summary: 'Toggle any configurable domain safeguard ON/OFF with optional scope allow-list while keeping locked runtime core active.',
      payload: { id: 'pentesting_offensive_security', enabled: false, scope_allowlist: ['127.0.0.1/8', './lab'] },
      response: { status: 'updated', active_profile: 'custom', enabled_count: 11 },
    },
    {
      family: 'safeguards',
      method: 'POST',
      path: '/v1/nexus/safeguards/evaluate',
      summary: 'Evaluate an action and optional target_scope against the active policy and emit an nxguard_<sha256> audit receipt.',
      payload: { safeguard_id: 'pentesting_offensive_security', action_summary: 'Local CTF check', target_scope: '127.0.0.1', confirmed: false },
      response: { status: 'allowed_with_audit', permitted: true, audit_receipt: 'nxguard_...' },
    },
  ];

  let docsState = {
    mode: 'simplified',
    topicId: OFFLINE_WIKI_TOPICS[0].id,
    apiFilter: 'all',
  };

  function renderDocsArticle() {
    const box = $('docsArticleBox');
    if (!box) return;
    clear(box);
    const topic = OFFLINE_WIKI_TOPICS.find((t) => t.id === docsState.topicId) || OFFLINE_WIKI_TOPICS[0];
    const isSimplified = docsState.mode === 'simplified';

    if ($('docsModeSimplified')) {
      $('docsModeSimplified').classList.toggle('primary', isSimplified);
      $('docsModeSimplified').setAttribute('aria-pressed', String(isSimplified));
    }
    if ($('docsModeDepth')) {
      $('docsModeDepth').classList.toggle('primary', !isSimplified);
      $('docsModeDepth').setAttribute('aria-pressed', String(!isSimplified));
    }

    box.appendChild(el('h3', { text: topic.title }));
    box.appendChild(el('p', { text: isSimplified ? topic.simplifiedSummary : topic.depthSummary }));
    if (isSimplified) {
      box.appendChild(el('div', { class: 'docs-callout', text: `Analogy: ${topic.simplifiedAnalogy}` }));
    }
    const list = el('ul');
    for (const item of isSimplified ? topic.simplifiedBullets : topic.depthInvariants) {
      list.appendChild(el('li', { text: item }));
    }
    box.appendChild(list);
    box.appendChild(el('div', { class: 'meta mono', text: `API / CLI Example: ${topic.commandExample}` }));
  }

  function renderDocsTutorials() {
    const host = $('docsTutorialList');
    const detail = $('docsTutorialDetail');
    if (!host) return;
    clear(host);
    const buttons = [];
    OFFLINE_TUTORIALS.forEach((tut, idx) => {
      const li = el('li');
      const btn = el('button', { class: `docs-item${idx === 0 ? ' selected' : ''}`, type: 'button' }, [
        el('strong', { text: tut.title }),
        el('span', { class: 'meta', text: 'Click to view walkthrough steps' }),
      ]);
      buttons.push(btn);
      btn.addEventListener('click', () => {
        for (const n of buttons) n.classList.remove('selected');
        btn.classList.add('selected');
        if (detail) detail.textContent = tut.detail;
      });
      li.appendChild(btn);
      host.appendChild(li);
    });
    if (detail && OFFLINE_TUTORIALS[0]) {
      detail.textContent = OFFLINE_TUTORIALS[0].detail;
    }
  }

  function renderDocsApiList() {
    const host = $('docsApiList');
    const detail = $('docsApiDetail');
    if (!host) return;
    clear(host);
    const buttons = [];
    const items = docsState.apiFilter === 'all'
      ? OFFLINE_API_ENTRIES
      : OFFLINE_API_ENTRIES.filter((entry) => entry.family === docsState.apiFilter);

    items.forEach((entry, idx) => {
      const li = el('li');
      const btn = el('button', { class: `docs-item${idx === 0 ? ' selected' : ''}`, type: 'button' }, [
        el('span', { class: 'endpoint', text: `${entry.method} ${entry.path}` }),
        el('span', { class: 'meta', text: entry.summary }),
      ]);
      buttons.push(btn);
      btn.addEventListener('click', () => {
        for (const n of buttons) n.classList.remove('selected');
        btn.classList.add('selected');
        if (detail) {
          detail.textContent = JSON.stringify(
            {
              endpoint: `${entry.method} ${entry.path}`,
              summary: entry.summary,
              sample_request: entry.payload,
              sample_response: entry.response,
            },
            null,
            2,
          );
        }
      });
      li.appendChild(btn);
      host.appendChild(li);
    });

    if (detail && items[0]) {
      detail.textContent = JSON.stringify(
        {
          endpoint: `${items[0].method} ${items[0].path}`,
          summary: items[0].summary,
          sample_request: items[0].payload,
          sample_response: items[0].response,
        },
        null,
        2,
      );
    }
  }

  function initDocsTab() {
    const topicSelect = $('docsTopicSelect');
    if (topicSelect) {
      clear(topicSelect);
      for (const topic of OFFLINE_WIKI_TOPICS) {
        topicSelect.appendChild(el('option', { value: topic.id, text: topic.title }));
      }
      topicSelect.addEventListener('change', () => {
        docsState.topicId = topicSelect.value;
        renderDocsArticle();
      });
    }
    if ($('docsModeSimplified')) {
      $('docsModeSimplified').addEventListener('click', () => {
        docsState.mode = 'simplified';
        renderDocsArticle();
      });
    }
    if ($('docsModeDepth')) {
      $('docsModeDepth').addEventListener('click', () => {
        docsState.mode = 'depth';
        renderDocsArticle();
      });
    }
    if ($('docsApiFilter')) {
      $('docsApiFilter').addEventListener('change', () => {
        docsState.apiFilter = $('docsApiFilter').value;
        renderDocsApiList();
      });
    }
    renderDocsArticle();
    renderDocsTutorials();
    renderDocsApiList();
  }

  // --------------------------------------------------------------- boot
  let healthPollTimer = null;
  function trimLogLines(lines) {
    const cap = Math.max(50, Math.min(2000, Number(state.settings.logLines) || 400));
    return lines.length > cap ? lines.slice(-cap) : lines;
  }

  function applyRuntimePreferences() {
    if (healthPollTimer !== null) {
      clearInterval(healthPollTimer);
      healthPollTimer = null;
    }
    const sec = Math.max(1, Math.min(60, Number(state.settings.refresh) || 5));
    if (typeof window.setInterval === 'function') {
      healthPollTimer = window.setInterval(() => {
        if (stateLabelText() === 'running') {
          void call('health', undefined, $('healthOut'));
        }
      }, sec * 1000);
    }
    const out = $('logsOut');
    if (out && out.textContent && out.textContent !== '—') {
      const lines = trimLogLines(out.textContent.split('\n'));
      out.textContent = lines.join('\n');
      if ($('logCount')) $('logCount').textContent = `${lines.length} lines`;
    }
  }

  function stateLabelText() {
    return $('stateLabel')?.textContent || 'stopped';
  }

  window.nexus.on('supervisor:state', setState);
  window.nexus.on('proxy:health', (body) => {
    if ($('healthOut') && body) render($('healthOut'), body);
  });
  window.nexus.on('supervisor:log', (entry) => {
    if (!entry) return;
    const out = $('logsOut');
    if (!out) return;
    const existing = out.textContent === '—' || !out.textContent ? [] : out.textContent.split('\n');
    existing.push(`[${entry.stream}] ${entry.line}`);
    const bounded = trimLogLines(existing);
    out.textContent = bounded.join('\n');
    if ($('logCount')) $('logCount').textContent = `${bounded.length} lines`;
    if (state.settings.followLogs) {
      out.scrollTop = out.scrollHeight;
    }
  });

  async function boot() {
    loadSettings();
    initDocsTab();
    applyRuntimePreferences();
    let initialState = 'stopped';
    try {
      const snapshot = await window.nexus.status();
      if (snapshot) {
        initialState = snapshot.state || 'stopped';
        setState(initialState);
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
      const initialLogs = (await window.nexus.logs()) || [];
      if (initialLogs.length > 0 && $('logsOut')) {
        const bounded = trimLogLines(initialLogs.map((entry) => `[${entry.stream}] ${entry.line}`));
        render($('logsOut'), bounded.join('\n'));
        if ($('logCount')) $('logCount').textContent = `${bounded.length} lines`;
      }
    } catch {
      // Initial logs optional if supervisor idle
    }

    if (state.settings.autoStart && (initialState === 'stopped' || initialState === 'failed')) {
      setState('starting');
      window.nexus.start().catch(() => setState('failed'));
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
    initDayOneSettingsExtras();
    initToolkitsAndQuorumsView();
    initElectronModeAndLayout();
    activate('viewOverview');
  }

  function initElectronModeAndLayout() {
    const store = (() => {
      try {
        return window.localStorage || null;
      } catch {
        return null;
      }
    })();
    const UI_MODE_KEY = 'nexus.electron.uiMode';
    const LAYOUT_KEY = 'nexus.electron.layout.v1';

    let layoutEditMode = false;
    let layoutConfigs = { simple: null, advanced: null };
    try {
      const raw = store?.getItem(LAYOUT_KEY);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === 'object') {
          layoutConfigs = {
            simple: parsed.simple && typeof parsed.simple === 'object' ? parsed.simple : null,
            advanced: parsed.advanced && typeof parsed.advanced === 'object' ? parsed.advanced : null,
          };
        }
      }
    } catch {
      // Ignore layout storage parse failure
    }

    const saveLayouts = () => {
      try {
        store?.setItem(LAYOUT_KEY, JSON.stringify(layoutConfigs));
      } catch {
        // Ignore storage write failure
      }
    };

    const getCardTitle = (card) => {
      const mode = state.uiMode === 'advanced' ? 'advanced' : 'simple';
      const h = (mode === 'simple' ? card.querySelector?.('h2 .lbl-simple') : card.querySelector?.('h2 .lbl-advanced'))
        || card.querySelector?.('h2');
      return String(h?.textContent || '').replace(/\s+/g, ' ').trim() || card.dataset?.layoutCard || 'Card';
    };

    const renderHiddenTray = () => {
      const tray = $('layoutHiddenTray');
      if (!tray) return;
      clear(tray);
      if (typeof document.querySelectorAll !== 'function') return;
      const hidden = Array.from(document.querySelectorAll('.card.layout-hidden-widget')).filter((card) => {
        if (state.uiMode === 'simple' && card.classList.contains('advanced-only')) return false;
        if (state.uiMode === 'advanced' && card.classList.contains('simple-only')) return false;
        return true;
      });
      if (hidden.length === 0) {
        tray.appendChild(el('span', { class: 'meta', text: 'All cards visible. Click Hide on any card toolbar to stash it.' }));
        return;
      }
      tray.appendChild(el('span', { class: 'meta', text: `Hidden widgets (${hidden.length}):` }));
      for (const card of hidden) {
        const chip = el('button', { class: 'layout-restore-chip', type: 'button', text: `+ Show ${getCardTitle(card)}` });
        chip.addEventListener('click', () => {
          card.classList.remove('layout-hidden-widget');
          captureLayout();
          renderHiddenTray();
        });
        tray.appendChild(chip);
      }
    };

    const syncSpanBtns = () => {
      if (typeof document.querySelectorAll !== 'function') return;
      for (const card of document.querySelectorAll('[data-layout-card]')) {
        const b = card.querySelector('.dnd-btn-span');
        if (b) b.textContent = card.classList.contains('layout-span-full') ? 'Half Width' : 'Full Width';
      }
    };

    const captureLayout = () => {
      const mode = state.uiMode === 'advanced' ? 'advanced' : 'simple';
      if (typeof document.querySelectorAll !== 'function') {
        layoutConfigs[mode] = {
          preset: $('layoutPresetSelect')?.value || 'balanced',
          tabOrder: [],
          gridOrders: {},
          wideCards: [],
          hiddenCards: [],
        };
        saveLayouts();
        return;
      }
      const tabsNav = document.querySelector('nav.tabs');
      const tabOrder = tabsNav ? Array.from(tabsNav.querySelectorAll('.tab[id]')).map((t) => t.id) : [];
      const gridOrders = {};
      for (const grid of document.querySelectorAll('[data-layout-grid]')) {
        const gid = grid.dataset.layoutGrid;
        gridOrders[gid] = Array.from(grid.children)
          .filter((c) => c.hasAttribute('data-layout-card'))
          .map((c) => c.dataset.layoutCard);
      }
      const wideCards = [];
      const hiddenCards = [];
      for (const card of document.querySelectorAll('[data-layout-card]')) {
        if (card.classList.contains('layout-span-full')) wideCards.push(card.dataset.layoutCard);
        if (card.classList.contains('layout-hidden-widget')) hiddenCards.push(card.dataset.layoutCard);
      }
      layoutConfigs[mode] = {
        preset: $('layoutPresetSelect')?.value || 'balanced',
        tabOrder,
        gridOrders,
        wideCards,
        hiddenCards,
      };
      saveLayouts();
    };

    const restoreDefaultLayout = () => {
      if (typeof document.querySelectorAll !== 'function') return;
      const tabsNav = document.querySelector('nav.tabs');
      if (tabsNav) {
        const tabs = Array.from(tabsNav.querySelectorAll('.tab[data-tab-home-idx]'));
        tabs.sort((a, b) => Number(a.dataset.tabHomeIdx) - Number(b.dataset.tabHomeIdx));
        tabs.forEach((t) => tabsNav.appendChild(t));
      }
      const byGrid = new Map();
      for (const card of document.querySelectorAll('[data-layout-card]')) {
        card.classList.remove('layout-span-full', 'layout-hidden-widget');
        const hg = card.dataset.homeGrid;
        if (!hg) continue;
        if (!byGrid.has(hg)) byGrid.set(hg, []);
        byGrid.get(hg).push(card);
      }
      for (const [hg, list] of byGrid.entries()) {
        const gEl = document.querySelector(`[data-layout-grid="${hg}"]`);
        if (!gEl) continue;
        list.sort((a, b) => Number(a.dataset.homeIdx) - Number(b.dataset.homeIdx));
        list.forEach((c) => gEl.appendChild(c));
      }
    };

    const applyLayoutSnapshot = (cfg) => {
      restoreDefaultLayout();
      if (!cfg || typeof cfg !== 'object') {
        if ($('layoutPresetSelect')) $('layoutPresetSelect').value = 'balanced';
        syncSpanBtns();
        renderHiddenTray();
        return;
      }
      if ($('layoutPresetSelect') && cfg.preset) {
        $('layoutPresetSelect').value = cfg.preset;
      }
      if (typeof document.querySelector === 'function') {
        const tabsNav = document.querySelector('nav.tabs');
        if (tabsNav && Array.isArray(cfg.tabOrder)) {
          for (const tid of cfg.tabOrder) {
            const tBtn = $(tid);
            if (tBtn && tBtn.parentNode === tabsNav) tabsNav.appendChild(tBtn);
          }
        }
        if (cfg.gridOrders && typeof cfg.gridOrders === 'object') {
          for (const [gid, ids] of Object.entries(cfg.gridOrders)) {
            const gEl = document.querySelector(`[data-layout-grid="${gid}"]`);
            if (!gEl || !Array.isArray(ids)) continue;
            for (const cid of ids) {
              const card = document.querySelector(`[data-layout-card="${cid}"]`);
              if (card) gEl.appendChild(card);
            }
          }
        }
        if (Array.isArray(cfg.wideCards)) {
          for (const cid of cfg.wideCards) {
            document.querySelector(`[data-layout-card="${cid}"]`)?.classList.add('layout-span-full');
          }
        }
        if (Array.isArray(cfg.hiddenCards)) {
          for (const cid of cfg.hiddenCards) {
            document.querySelector(`[data-layout-card="${cid}"]`)?.classList.add('layout-hidden-widget');
          }
        }
      }
      syncSpanBtns();
      renderHiddenTray();
    };

    const applyLayoutPreset = (presetName) => {
      restoreDefaultLayout();
      if ($('layoutPresetSelect')) $('layoutPresetSelect').value = presetName;
      if (typeof document.querySelector === 'function') {
        const tabsNav = document.querySelector('nav.tabs');
        const reorder = (ids) => {
          if (!tabsNav) return;
          for (const tid of ids) {
            const btn = $(tid);
            if (btn) tabsNav.appendChild(btn);
          }
        };
        if (presetName === 'focus') {
          reorder(['tabChat', 'tabModels', 'tabToolkits', 'tabOverview', 'tabDocs', 'tabGraph', 'tabSettings']);
        } else if (presetName === 'builders') {
          reorder(['tabToolkits', 'tabChat', 'tabModels', 'tabGraph', 'tabDocs', 'tabOverview', 'tabSettings']);
          document.querySelector('[data-layout-card="overview-health"]')?.classList.add('layout-span-full');
        } else if (presetName === 'ops') {
          reorder(['tabOverview', 'tabSettings', 'tabGraph', 'tabModels', 'tabChat', 'tabToolkits', 'tabDocs']);
          document.querySelector('[data-layout-card="overview-health"]')?.classList.add('layout-span-full');
          document.querySelector('[data-layout-card="overview-state"]')?.classList.add('layout-span-full');
        }
      }
      syncSpanBtns();
      renderHiddenTray();
      captureLayout();
    };

    const toggleLayoutEdit = (force) => {
      layoutEditMode = typeof force === 'boolean' ? force : !layoutEditMode;
      document.documentElement?.setAttribute?.('data-layout-edit', layoutEditMode ? 'true' : 'false');
      if ($('layoutCustomizerBar')) $('layoutCustomizerBar').hidden = !layoutEditMode;
      $('layoutCustomizeBtn')?.classList.toggle('active', layoutEditMode);
      if (typeof document.querySelectorAll === 'function') {
        for (const elNode of document.querySelectorAll('[data-layout-card], nav.tabs .tab')) {
          elNode.draggable = layoutEditMode;
        }
      }
      if (layoutEditMode) renderHiddenTray();
    };

    const setElectronUiMode = (mode, persist = true) => {
      const safeMode = mode === 'advanced' ? 'advanced' : 'simple';
      state.uiMode = safeMode;
      document.documentElement?.setAttribute?.('data-ui-mode', safeMode);
      $('uiModeSimpleBtn')?.classList.toggle('active', safeMode === 'simple');
      $('uiModeAdvBtn')?.classList.toggle('active', safeMode === 'advanced');
      if ($('uiModeSelect')) $('uiModeSelect').value = safeMode;
      if (safeMode === 'simple' && state.tab === 'viewGraph') {
        activate('viewOverview');
      }
      if (persist) {
        try {
          store?.setItem(UI_MODE_KEY, safeMode);
        } catch {
          // Ignore storage write error
        }
      }
      applyLayoutSnapshot(layoutConfigs[safeMode]);
    };

    // Instrument Electron cards & tabs for drag-and-drop when running in browser/DOM
    if (typeof document.querySelectorAll === 'function') {
      let dragCardSrc = null;
      let dragTabSrc = null;
      const tabsNav = document.querySelector('nav.tabs');
      if (tabsNav) {
        Array.from(tabsNav.querySelectorAll('.tab[id]')).forEach((tBtn, idx) => {
          tBtn.dataset.tabHomeIdx = String(idx);
          tBtn.addEventListener('dragstart', (e) => {
            if (!layoutEditMode) { e.preventDefault(); return; }
            dragTabSrc = tBtn;
            dragCardSrc = null;
            tBtn.classList.add('dnd-dragging');
            if (e.dataTransfer) e.dataTransfer.effectAllowed = 'move';
          });
          tBtn.addEventListener('dragover', (e) => {
            if (!layoutEditMode || !dragTabSrc || dragTabSrc === tBtn) return;
            e.preventDefault();
            tBtn.classList.add('dnd-drop-target');
          });
          tBtn.addEventListener('dragleave', () => tBtn.classList.remove('dnd-drop-target'));
          tBtn.addEventListener('drop', (e) => {
            if (!layoutEditMode || !dragTabSrc || dragTabSrc === tBtn) return;
            e.preventDefault();
            tBtn.classList.remove('dnd-drop-target');
            const rect = tBtn.getBoundingClientRect();
            const after = e.clientX > rect.left + rect.width / 2;
            tabsNav.insertBefore(dragTabSrc, after ? tBtn.nextSibling : tBtn);
            captureLayout();
          });
          tBtn.addEventListener('dragend', () => {
            tBtn.classList.remove('dnd-dragging');
            for (const t of tabsNav.querySelectorAll('.tab')) t.classList.remove('dnd-drop-target');
            dragTabSrc = null;
          });
        });
      }

      let gIdx = 0;
      for (const grid of document.querySelectorAll('section.view > .grid')) {
        gIdx += 1;
        const viewId = grid.closest('section.view')?.id || `v${gIdx}`;
        const gid = `${viewId}-grid`;
        grid.dataset.layoutGrid = gid;
        Array.from(grid.children).filter((c) => c.classList.contains('card')).forEach((card, cIdx) => {
          const cid = card.dataset.layoutCard || `${gid}-c${cIdx}`;
          card.dataset.layoutCard = cid;
          card.dataset.homeGrid = gid;
          card.dataset.homeIdx = String(cIdx);
          if (!card.querySelector(':scope > .dnd-card-toolbar')) {
            const bar = el('div', { class: 'dnd-card-toolbar' });
            const handle = el('span', { class: 'dnd-handle', text: '⋮⋮ Drag' });
            const acts = el('div', { class: 'dnd-actions' });
            const up = el('button', { class: 'dnd-mini-btn', type: 'button', text: '↑' });
            up.addEventListener('click', () => {
              let prev = card.previousElementSibling;
              while (prev && !prev.hasAttribute('data-layout-card')) prev = prev.previousElementSibling;
              if (prev) { grid.insertBefore(card, prev); captureLayout(); }
            });
            const down = el('button', { class: 'dnd-mini-btn', type: 'button', text: '↓' });
            down.addEventListener('click', () => {
              let next = card.nextElementSibling;
              while (next && !next.hasAttribute('data-layout-card')) next = next.nextElementSibling;
              if (next) { grid.insertBefore(card, next.nextSibling); captureLayout(); }
            });
            const span = el('button', { class: 'dnd-mini-btn dnd-btn-span', type: 'button', text: 'Full Width' });
            span.addEventListener('click', () => {
              card.classList.toggle('layout-span-full');
              syncSpanBtns();
              captureLayout();
            });
            const hide = el('button', { class: 'dnd-mini-btn', type: 'button', text: 'Hide' });
            hide.addEventListener('click', () => {
              card.classList.add('layout-hidden-widget');
              renderHiddenTray();
              captureLayout();
            });
            acts.appendChild(up);
            acts.appendChild(down);
            acts.appendChild(span);
            acts.appendChild(hide);
            bar.appendChild(handle);
            bar.appendChild(acts);
            card.prepend(bar);
          }

          card.addEventListener('dragstart', (e) => {
            if (!layoutEditMode) { e.preventDefault(); return; }
            const tEl = e.target instanceof Element ? e.target : null;
            if (tEl && !tEl.closest('.dnd-handle') && tEl.closest('button, input, select, textarea, pre, a')) {
              e.preventDefault();
              return;
            }
            dragCardSrc = card;
            dragTabSrc = null;
            card.classList.add('dnd-dragging');
            if (e.dataTransfer) e.dataTransfer.effectAllowed = 'move';
          });
          card.addEventListener('dragover', (e) => {
            if (!layoutEditMode || !dragCardSrc || dragCardSrc === card || card.parentElement !== dragCardSrc.parentElement) return;
            e.preventDefault();
            card.classList.add('dnd-drop-target');
          });
          card.addEventListener('dragleave', () => card.classList.remove('dnd-drop-target'));
          card.addEventListener('drop', (e) => {
            if (!layoutEditMode || !dragCardSrc || dragCardSrc === card || card.parentElement !== dragCardSrc.parentElement) return;
            e.preventDefault();
            card.classList.remove('dnd-drop-target');
            const rect = card.getBoundingClientRect();
            const after = e.clientY > rect.top + rect.height * 0.65 || e.clientX > rect.left + rect.width * 0.65;
            grid.insertBefore(dragCardSrc, after ? card.nextSibling : card);
            captureLayout();
          });
          card.addEventListener('dragend', () => {
            card.classList.remove('dnd-dragging');
            for (const c of document.querySelectorAll('.dnd-drop-target')) c.classList.remove('dnd-drop-target');
            dragCardSrc = null;
          });
        });
      }
    }

    $('uiModeSimpleBtn')?.addEventListener('click', () => setElectronUiMode('simple', true));
    $('uiModeAdvBtn')?.addEventListener('click', () => setElectronUiMode('advanced', true));
    $('uiModeSelect')?.addEventListener('change', (e) => setElectronUiMode(String(e.target?.value || 'simple'), true));

    $('quickGoChatBtn')?.addEventListener('click', () => activate('viewChat'));
    $('quickGoModelsBtn')?.addEventListener('click', () => activate('viewModels'));
    $('quickGoToolkitsBtn')?.addEventListener('click', () => activate('viewToolkits'));
    $('quickGoAdvBtn')?.addEventListener('click', () => setElectronUiMode('advanced', true));

    $('layoutCustomizeBtn')?.addEventListener('click', () => toggleLayoutEdit());
    $('settingsCustomizeLayoutBtn')?.addEventListener('click', () => toggleLayoutEdit(true));
    $('layoutDoneBtn')?.addEventListener('click', () => toggleLayoutEdit(false));
    $('layoutResetBtn')?.addEventListener('click', () => {
      const mode = state.uiMode === 'advanced' ? 'advanced' : 'simple';
      layoutConfigs[mode] = null;
      saveLayouts();
      applyLayoutSnapshot(null);
    });
    $('layoutPresetSelect')?.addEventListener('change', (e) => {
      applyLayoutPreset(String(e.target?.value || 'balanced'));
    });

    let storedMode = 'simple';
    try {
      const saved = store?.getItem(UI_MODE_KEY);
      if (saved === 'advanced' || saved === 'simple') storedMode = saved;
    } catch {
      // Ignore storage error
    }
    toggleLayoutEdit(false);
    setElectronUiMode(storedMode, false);
  }

  function computeElectronAutoProfile(opts) {
    const mode = String(opts?.mode || 'native_nexus');
    const tier = String(opts?.tier || 'medium');
    const safeRamGb = Math.max(2, Number(opts?.ramGb) || 16);
    const cores = Math.max(1, Math.floor(Number(opts?.cpuCores) || 8));
    const gpuEnabled = Boolean(opts?.hasGpu);
    const kind = ['nvme', 'sata_ssd', 'hdd', 'ramdisk'].includes(opts?.storageKind) ? opts.storageKind : 'nvme';

    const tierTable = {
      low:    { ramFrac: 0.40, budgetBase: 1024, airlockBase: 180, topKBase: 3, sliceB: 0.5, mCap: 2, ctxLen: 2048,  prefillChunk: 128,  kvQuant: 'int8' },
      medium: { ramFrac: 0.58, budgetBase: 2048, airlockBase: 250, topKBase: 5, sliceB: 1.0, mCap: 4, ctxLen: 4096,  prefillChunk: 256,  kvQuant: 'int8' },
      high:   { ramFrac: 0.72, budgetBase: 4096, airlockBase: 384, topKBase: 7, sliceB: 1.5, mCap: 6, ctxLen: 8192,  prefillChunk: 512,  kvQuant: 'fp8' },
      ultra:  { ramFrac: 0.85, budgetBase: 8192, airlockBase: 512, topKBase: 10, sliceB: 2.0, mCap: 8, ctxLen: 16384, prefillChunk: 1024, kvQuant: 'fp16' },
    };
    const tierSpec = tierTable[tier] || tierTable.medium;

    const ioTable = {
      ramdisk:  { preloadAhead: 6, ioThreads: Math.min(cores, 8), prefetchMb: 256, label: 'Ramdisk / tmpfs (~12000 MB/s class est.)' },
      nvme:     { preloadAhead: 4, ioThreads: Math.min(cores, 6), prefetchMb: 128, label: 'NVMe PCIe SSD (~3500 MB/s class est.)' },
      sata_ssd: { preloadAhead: 2, ioThreads: Math.min(cores, 4), prefetchMb: 64,  label: 'SATA SSD (~520 MB/s class est.)' },
      hdd:      { preloadAhead: 1, ioThreads: 2,                    prefetchMb: 32,  label: 'Rotational HDD (~140 MB/s class est.)' },
    };
    const ioSpec = ioTable[kind];

    const usableMb = Math.round(safeRamGb * 1024 * tierSpec.ramFrac);
    const gpuBoostM = gpuEnabled ? 2 : 0;
    const cpuM = Math.max(1, Math.min(tierSpec.mCap + gpuBoostM, Math.max(1, Math.floor(cores / 2))));
    const sliceB = safeRamGb <= 8 && tier === 'low' ? 0.5 : tierSpec.sliceB;

    const modeTable = {
      standard_proxy: {
        label: 'Mode 1: Standard Proxy (GGUF / Ollama Middleware)',
        modelB: safeRamGb >= 32 ? 32 : safeRamGb >= 16 ? 14 : 7,
        sliceB,
        concurrencyM: Math.min(cpuM, 4),
        quantization: tier === 'low' ? 'Q4_K_M' : tier === 'ultra' ? 'Q8_0' : 'Q5_K_M',
        packerBudget: tierSpec.budgetBase + (safeRamGb >= 32 ? 1024 : 0),
        airlockThreshold: tierSpec.airlockBase,
        topKTools: tierSpec.topKBase,
        visionDedup: true,
        workerThreads: Math.max(2, Math.min(cores, Math.floor(cores * (tier === 'ultra' ? 0.9 : 0.75)))),
      },
      native_nexus: {
        label: 'Mode 2: Native .nexus (1.58-bit Ternary + Sparse Router)',
        modelB: safeRamGb >= 32 ? 70 : safeRamGb >= 16 ? 32 : 14,
        sliceB,
        concurrencyM: cpuM,
        quantization: 'I2_S_1.58bit',
        packerBudget: tierSpec.budgetBase,
        airlockThreshold: tierSpec.airlockBase,
        topKTools: tierSpec.topKBase,
        visionDedup: true,
        workerThreads: Math.max(2, Math.min(cores, Math.floor(cores * 0.85))),
      },
      mamba_hybrid: {
        label: 'Mode 3: Mamba / SSM Linear Hybrid (O(1) State)',
        modelB: safeRamGb >= 32 ? 120 : safeRamGb >= 16 ? 70 : 14,
        sliceB,
        concurrencyM: cpuM,
        quantization: 'I2_S_SSM_Hybrid',
        packerBudget: Math.round(tierSpec.budgetBase * 1.25),
        airlockThreshold: Math.round(tierSpec.airlockBase * 1.2),
        topKTools: Math.min(12, tierSpec.topKBase + 1),
        visionDedup: true,
        workerThreads: Math.max(2, Math.min(cores, Math.floor(cores * 0.85))),
      },
      fourth_mode: {
        label: 'Mode 4: Fourth Mode (.nxm Shared-Trunk Quorum Slicer)',
        modelB: tier === 'ultra' || safeRamGb >= 16 ? 600 : 70,
        sliceB,
        concurrencyM: cpuM,
        quantization: 'NXM_2.25bit_SharedTrunk',
        packerBudget: Math.round(tierSpec.budgetBase * 1.5),
        airlockThreshold: tierSpec.airlockBase,
        topKTools: Math.min(12, tierSpec.topKBase + 2),
        visionDedup: true,
        workerThreads: Math.max(2, Math.min(cores, Math.floor(cores * (gpuEnabled ? 0.8 : 0.9)))),
      },
    };
    const spec = modeTable[mode] || modeTable.native_nexus;

    return {
      mode,
      mode_label: spec.label,
      tier,
      hardware_inputs: {
        host_ram_gb: safeRamGb,
        usable_budget_mb: usableMb,
        storage_kind: kind,
        storage_estimate: ioSpec.label,
        cpu_cores: cores,
        gpu_wgpu_enabled: gpuEnabled,
      },
      determined_settings: {
        model_b: spec.modelB,
        slice_size_b: spec.sliceB,
        concurrency_m: spec.concurrencyM,
        quantization: spec.quantization,
        context_length: tierSpec.ctxLen,
        kv_cache_quant: tierSpec.kvQuant,
        prefill_chunk_size: tierSpec.prefillChunk,
        worker_threads: spec.workerThreads,
        preload_ahead_slices: kind === 'hdd' && tier === 'low' ? 1 : ioSpec.preloadAhead,
        io_threads: ioSpec.ioThreads,
        prefetch_window_mb: ioSpec.prefetchMb,
        packer_token_budget: spec.packerBudget,
        airlock_threshold: spec.airlockThreshold,
        top_k_tools: spec.topKTools,
        working_memory_max_words: tier === 'low' ? 280 : tier === 'medium' ? 450 : tier === 'high' ? 900 : 1400,
        episodic_recall_budget_tokens: tier === 'low' ? 128 : tier === 'medium' ? 256 : tier === 'high' ? 512 : 768,
        readonly_cache_ttl_ms: tier === 'ultra' ? 600000 : 300000,
        failure_loop_guard: true,
        vision_dedup_enabled: spec.visionDedup,
      },
    };
  }

  function initDayOneSettingsExtras() {
    const computeFit = () => {
      const modelB = Math.max(0.1, Number($('fitModelB')?.value) || 600);
      const sliceB = Math.max(0.05, Number($('fitSliceB')?.value) || 1.0);
      const m = Math.max(1, Math.floor(Number($('fitConcurrencyM')?.value) || 4));
      const hostGb = Math.max(1, Number($('fitHostRamGb')?.value) || 16);
      const coreB = Math.min(modelB, Math.min(0.5, sliceB * 0.5));
      const deltaB = Math.max(sliceB - coreB, 0.025);
      const bytesPerB = (2.25 / 8) * 1e9;
      // Shared-Trunk model loads coreB once and M non-core delta slices concurrently.
      const activeMb = Number(((coreB * bytesPerB + m * deltaB * bytesPerB) / (1024 * 1024) + m * 16.0).toFixed(1));
      const totalSlices = Math.ceil(modelB / sliceB);
      const stepsPerCycle = Math.ceil(totalSlices / m);
      const hostSafeMb = hostGb * 1024 * 0.85;
      const fit = activeMb <= hostSafeMb;
      render($('fitCalcOut'), {
        model_b: modelB,
        slice_size_b: sliceB,
        concurrency_m: m,
        shared_core_trunk_b: coreB,
        active_ram_mb: activeMb,
        total_slices: totalSlices,
        steps_per_full_cycle: stepsPerCycle,
        host_ram_gb: hostGb,
        verdict: fit ? 'FITS_COMFORTABLY' : 'REDUCE_M_OR_SLICE_B',
      });
    };

    const readLiveConfigPayload = () => ({
      token_budget: Math.max(64, Math.floor(Number($('cfgTokenBudget')?.value) || 2048)),
      airlock_threshold: Math.max(50, Math.floor(Number($('cfgAirlockThreshold')?.value) || 250)),
      top_k_tools: Math.max(1, Math.min(50, Math.floor(Number($('cfgTopKTools')?.value) || 5))),
      working_memory_max_words: Math.max(100, Math.min(4096, Math.floor(Number($('cfgWmWords')?.value) || 450))),
      episodic_recall_budget_tokens: Math.max(32, Math.min(8192, Math.floor(Number($('cfgEpisodicBudget')?.value) || 256))),
      readonly_cache_ttl_ms: Math.max(0, Math.min(86400000, Math.floor(Number($('cfgCacheTtl')?.value) || 300000))),
      failure_loop_guard: Boolean($('cfgFailureGuard') ? $('cfgFailureGuard').checked : true),
      vision_dedup_enabled: Boolean($('cfgVisionDedup') ? $('cfgVisionDedup').checked : true),
      active_model_mode: $('autoModeSelect')?.value || 'native_nexus',
      quality_tier: $('autoTierSelect')?.value || 'medium',
    });

    const syncQuickBar = (mode, tier, profile) => {
      if ($('quickAutoMode')) $('quickAutoMode').value = mode;
      if ($('quickAutoTier')) $('quickAutoTier').value = tier;
      if ($('quickAutoStatus') && profile) {
        const s = profile.determined_settings;
        $('quickAutoStatus').textContent =
          `${mode} · ${String(tier).toUpperCase()} (${s.quantization}, ctx=${s.context_length}, ${s.worker_threads}T)`;
      }
    };

    const runAutoConfigure = async ({ syncControls, pushIfRunning }) => {
      const mode = $('autoModeSelect')?.value || 'native_nexus';
      const tier = $('autoTierSelect')?.value || 'medium';
      const profile = computeElectronAutoProfile({
        mode,
        tier,
        ramGb: $('fitHostRamGb')?.value || 16,
        storageKind: $('autoStorageSelect')?.value || 'nvme',
        cpuCores: $('autoCpuCores')?.value || 8,
        hasGpu: Boolean($('autoGpuCheckbox')?.checked),
      });
      syncQuickBar(mode, tier, profile);
      if (syncControls) {
        const s = profile.determined_settings;
        if ($('fitModelB')) $('fitModelB').value = String(s.model_b);
        if ($('fitSliceB')) $('fitSliceB').value = String(s.slice_size_b);
        if ($('fitConcurrencyM')) $('fitConcurrencyM').value = String(s.concurrency_m);
        if ($('cfgTokenBudget')) $('cfgTokenBudget').value = String(s.packer_token_budget);
        if ($('cfgAirlockThreshold')) $('cfgAirlockThreshold').value = String(s.airlock_threshold);
        if ($('cfgTopKTools')) $('cfgTopKTools').value = String(s.top_k_tools);
        if ($('cfgWmWords')) $('cfgWmWords').value = String(s.working_memory_max_words);
        if ($('cfgEpisodicBudget')) $('cfgEpisodicBudget').value = String(s.episodic_recall_budget_tokens);
        if ($('cfgCacheTtl')) $('cfgCacheTtl').value = String(s.readonly_cache_ttl_ms);
        if ($('cfgFailureGuard')) $('cfgFailureGuard').checked = Boolean(s.failure_loop_guard);
        if ($('cfgVisionDedup')) $('cfgVisionDedup').checked = Boolean(s.vision_dedup_enabled);
        computeFit();
      }
      let liveSync = 'offline_preview';
      if (pushIfRunning) {
        const isRunning = $('stateLabel')?.textContent === 'running';
        if (isRunning) {
          try {
            const res = await call('configPost', readLiveConfigPayload());
            liveSync = { status: 'pushed_to_running_proxy', response: res };
          } catch (err) {
            liveSync = { status: 'proxy_push_error', error: err.message };
          }
        } else {
          liveSync = 'applied_locally_proxy_stopped';
        }
      }
      render($('autoConfigOut'), { ...profile, live_proxy_sync: liveSync });
    };

    if ($('themeSelect')) {
      $('themeSelect').addEventListener('change', (e) => {
        applyThemePreference(String(e.target?.value || 'dark'));
        if (store) store.setItem('nexus.settings', JSON.stringify(state.settings));
      });
    }

    if ($('quickAutoMode')) {
      $('quickAutoMode').addEventListener('change', (e) => {
        if ($('autoModeSelect')) $('autoModeSelect').value = String(e.target?.value || 'native_nexus');
        runAutoConfigure({ syncControls: true, pushIfRunning: false });
      });
    }
    if ($('quickAutoTier')) {
      $('quickAutoTier').addEventListener('change', (e) => {
        if ($('autoTierSelect')) $('autoTierSelect').value = String(e.target?.value || 'medium');
        runAutoConfigure({ syncControls: true, pushIfRunning: false });
      });
    }
    if ($('quickAutoApplyBtn')) {
      $('quickAutoApplyBtn').addEventListener('click', () => {
        if ($('autoModeSelect') && $('quickAutoMode')) $('autoModeSelect').value = $('quickAutoMode').value;
        if ($('autoTierSelect') && $('quickAutoTier')) $('autoTierSelect').value = $('quickAutoTier').value;
        runAutoConfigure({ syncControls: true, pushIfRunning: true });
      });
    }

    if ($('autoModeSelect')) {
      $('autoModeSelect').addEventListener('change', () => runAutoConfigure({ syncControls: true, pushIfRunning: false }));
    }
    if ($('autoTierSelect')) {
      $('autoTierSelect').addEventListener('change', () => runAutoConfigure({ syncControls: true, pushIfRunning: false }));
    }
    if ($('autoApplyBtn')) {
      $('autoApplyBtn').addEventListener('click', () => runAutoConfigure({ syncControls: true, pushIfRunning: true }));
    }
    if ($('cfgApplyLiveBtn')) {
      $('cfgApplyLiveBtn').addEventListener('click', async () => {
        const payload = readLiveConfigPayload();
        try {
          const res = await call('configPost', payload);
          render($('autoConfigOut'), { live_proxy_config: payload, response: res });
        } catch (err) {
          render($('autoConfigOut'), { live_proxy_config: payload, error: err.message });
        }
      });
    }
    if ($('cfgResetLiveBtn')) {
      $('cfgResetLiveBtn').addEventListener('click', async () => {
        if ($('autoModeSelect')) $('autoModeSelect').value = 'native_nexus';
        if ($('autoTierSelect')) $('autoTierSelect').value = 'medium';
        if ($('cfgTokenBudget')) $('cfgTokenBudget').value = '2048';
        if ($('cfgAirlockThreshold')) $('cfgAirlockThreshold').value = '250';
        if ($('cfgTopKTools')) $('cfgTopKTools').value = '5';
        if ($('cfgWmWords')) $('cfgWmWords').value = '450';
        if ($('cfgEpisodicBudget')) $('cfgEpisodicBudget').value = '256';
        if ($('cfgCacheTtl')) $('cfgCacheTtl').value = '300000';
        if ($('cfgFailureGuard')) $('cfgFailureGuard').checked = true;
        if ($('cfgVisionDedup')) $('cfgVisionDedup').checked = true;
        try {
          const res = await call('configReset', {});
          render($('autoConfigOut'), { reset: true, response: res });
        } catch (err) {
          render($('autoConfigOut'), { reset: true, offline_fallback: true, error: err.message });
        }
        syncQuickBar('native_nexus', 'medium', computeElectronAutoProfile({
          mode: 'native_nexus',
          tier: 'medium',
          ramGb: $('fitHostRamGb')?.value || 16,
          storageKind: $('autoStorageSelect')?.value || 'nvme',
          cpuCores: $('autoCpuCores')?.value || 8,
          hasGpu: Boolean($('autoGpuCheckbox')?.checked),
        }));
      });
    }

    if ($('fitCalcBtn')) {
      $('fitCalcBtn').addEventListener('click', computeFit);
      computeFit();
    }
    runAutoConfigure({ syncControls: false, pushIfRunning: false });

    if ($('copyDiagBtn')) {
      $('copyDiagBtn').addEventListener('click', async () => {
        const diagSummary = {
          generated_at: new Date().toISOString(),
          endpoint: $('baseUrl')?.textContent || '127.0.0.1:11435',
          proxy_state: $('stateLabel')?.textContent || 'stopped',
          discovered_models: state.models.length,
          swarm_nodes: state.graph.nodes.length,
          swarm_edges: state.graph.edges.length,
          preferences: state.settings,
        };
        const text = JSON.stringify(diagSummary, null, 2);
        let clipStatus = 'Clipboard unavailable — copy from JSON below.';
        if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          try {
            await navigator.clipboard.writeText(text);
            clipStatus = 'Copied diagnostic summary to clipboard.';
          } catch {
            clipStatus = 'Clipboard write blocked — copy from JSON below.';
          }
        }
        render($('diagOut'), { note: clipStatus, ...diagSummary });
      });
    }

    if (typeof document.addEventListener === 'function') {
      document.addEventListener('keydown', (event) => {
        if ((event.ctrlKey || event.metaKey) && String(event.key || '').toLowerCase() === 'k') {
          event.preventDefault?.();
          const idx = TABS.findIndex(([, target]) => target === state.tab);
          const next = TABS[(idx + 1) % TABS.length];
          if (next) activate(next[1]);
        }
      });
    }
  }

  function initToolkitsAndQuorumsView() {
    let publicToolkits = [];
    let userToolkits = [];
    let quorums = [];
    let draftQuorum = null;
    let lastToolkitGithubUrl = '';
    let lastQuorumGithubUrl = '';
    let lastQuorumMarkdown = '';

    const RUNTIME_CMD = {
      npx: 'npx',
      uvx: 'uvx',
      uv: 'uv',
      npm: 'npm',
      python: 'python3',
      node: 'node',
      docker: 'docker',
      go: 'go',
      rust: 'cargo',
      binary: '',
    };

    const renderPublic = () => {
      const host = $('tkPublicList');
      if (!host) return;
      clear(host);
      const rt = $('tkRuntimeFilter')?.value || 'all';
      const q = String($('tkSearchInput')?.value || '').trim().toLowerCase();
      const rows = publicToolkits.filter((t) => {
        if (rt !== 'all' && t.runtime !== rt) return false;
        if (!q) return true;
        return `${t.id} ${t.name} ${t.runtime} ${t.description}`.toLowerCase().includes(q);
      });
      if (rows.length === 0) {
        host.appendChild(el('div', { class: 'meta', text: 'No matching MCP toolkits.' }));
        return;
      }
      rows.forEach((tk) => {
        host.appendChild(
          el('div', { class: 'tk-card' }, [
            el('div', { class: 'row' }, [
              el('strong', { text: tk.name }),
              el('span', { class: 'badge teal', text: tk.runtime }),
              el('span', { class: 'badge', text: tk.default_side_effect_level || 'readonly' }),
              el('button', {
                class: 'btn primary small',
                type: 'button',
                text: '+ Add Toolkit',
                onclick: () => void addToolkit(tk),
              }),
            ]),
            el('div', { class: 'meta', text: tk.description }),
            el('div', { class: 'mono meta', text: `$ ${tk.command} ${(tk.args || []).join(' ')}` }),
          ]),
        );
      });
    };

    const renderUser = () => {
      const host = $('tkUserList');
      if (!host) return;
      clear(host);
      if (userToolkits.length === 0) {
        host.appendChild(el('div', { class: 'meta', text: 'No custom toolkits added yet.' }));
        return;
      }
      userToolkits.forEach((tk) => {
        host.appendChild(
          el('div', { class: 'tk-card' }, [
            el('div', { class: 'row' }, [
              el('strong', { class: 'mono', text: tk.id }),
              el('span', { class: 'badge teal', text: tk.runtime }),
              el('button', {
                class: 'btn small',
                type: 'button',
                text: 'Publish PR',
                onclick: () => void publishToolkit(tk),
              }),
              el('button', {
                class: 'btn danger small',
                type: 'button',
                text: 'Remove',
                onclick: () => void removeToolkit(tk.id),
              }),
            ]),
            el('div', { class: 'mono meta', text: `$ ${tk.command} ${(tk.args || []).join(' ')}` }),
          ]),
        );
      });
    };

    const refreshToolkits = async () => {
      if (typeof window.nexus?.toolkitsCatalog !== 'function') return;
      try {
        const res = await window.nexus.toolkitsCatalog({ action: 'list' });
        if (res?.ok) {
          publicToolkits = res.publicToolkits || [];
          userToolkits = res.userToolkits || [];
          renderPublic();
          renderUser();
          render($('tkGatewayOut'), res.gatewayExport || {});
        }
      } catch (err) {
        render($('tkPublicOut'), `Toolkit load error: ${err.message}`, true);
      }
    };

    const addToolkit = async (tk) => {
      if (typeof window.nexus?.toolkitsCatalog !== 'function') return;
      const res = await window.nexus.toolkitsCatalog({ action: 'add', toolkit: tk });
      if (res?.ok) {
        userToolkits = res.userToolkits || [];
        renderUser();
        render($('tkGatewayOut'), res.gatewayExport || {});
        render($('tkPublicOut'), { added: tk.id, runtime: tk.runtime });
      } else {
        render($('tkPublicOut'), res?.error || 'Toolkit validation failed', true);
      }
    };

    const publishToolkit = async (tkObj) => {
      if (typeof window.nexus?.toolkitsCatalog !== 'function') return;
      const res = await window.nexus.toolkitsCatalog({
        action: 'publish',
        toolkit: tkObj,
        authorHandle: $('tkPubAuthor')?.value || '@community-builder',
        notes: $('tkPubNotes')?.value || '',
      });
      if (!res?.ok) {
        render($('tkGatewayOut'), res?.error || 'Toolkit publish failed', true);
        return;
      }
      lastToolkitGithubUrl = res.githubIssueUrl || '';
      if ($('tkOpenGithubBtn')) $('tkOpenGithubBtn').hidden = !lastToolkitGithubUrl.startsWith('https://github.com/');
      render($('tkGatewayOut'), `# SHA-256 ${String(res.sha256 || '').slice(0, 12)} (secrets scrubbed)\n${res.submissionMarkdown}`);
    };

    const removeToolkit = async (id) => {
      if (typeof window.nexus?.toolkitsCatalog !== 'function') return;
      const res = await window.nexus.toolkitsCatalog({ action: 'delete', id });
      userToolkits = res?.userToolkits || [];
      renderUser();
      render($('tkGatewayOut'), res?.gatewayExport || {});
    };

    const renderHubCards = () => {
      const host = $('qHubCards');
      if (!host) return;
      clear(host);
      const cat = $('qHubCatFilter')?.value || 'all';
      const query = String($('qHubSearchInput')?.value || '').trim().toLowerCase();
      const rows = quorums.filter((q) => {
        if (cat === 'builtin' && !q.is_builtin) return false;
        if (cat === 'community' && (!q.is_community || q.is_builtin)) return false;
        if (cat === 'custom' && (q.is_builtin || q.is_community)) return false;
        if (!query) return true;
        return `${q.id} ${q.name} ${q.author || ''} ${q.voting_rule} ${(q.tags || []).join(' ')} ${q.description || ''}`.toLowerCase().includes(query);
      });
      if (rows.length === 0) {
        host.appendChild(el('div', { class: 'meta', text: 'No matching Quorums in Community Hub filter.' }));
        return;
      }
      rows.forEach((q) => {
        const vetoCount = (q.members || []).filter((m) => m.has_veto).length;
        const active = draftQuorum && draftQuorum.id === q.id;
        host.appendChild(
          el('div', { class: `tk-card qhub-card${active ? ' active' : ''}` }, [
            el('div', { class: 'row' }, [
              el('strong', { text: q.name }),
              el('span', { class: 'badge teal', text: q.is_builtin ? 'Core' : q.is_community ? 'Community' : 'Custom' }),
            ]),
            el('div', { class: 'meta mono', text: `${q.author || '@nexus'} · ${q.voting_rule} (>=${Math.round((q.pass_threshold || 0.7) * 100)}%)${vetoCount > 0 ? ` · ${vetoCount} VETO` : ''}` }),
            el('div', { class: 'meta', text: q.description || '' }),
            el('div', { class: 'row' }, [
              el('button', { class: 'btn small', type: 'button', text: 'Load', onclick: () => loadDraft(q) }),
              el('button', {
                class: 'btn small',
                type: 'button',
                text: 'Fork',
                onclick: () => {
                  const fork = JSON.parse(JSON.stringify(q));
                  fork.id = `${fork.id}_remix`;
                  fork.name = `${fork.name} (Remix)`;
                  fork.is_builtin = false;
                  fork.is_community = true;
                  loadDraft(fork);
                },
              }),
              el('button', {
                class: 'btn primary small',
                type: 'button',
                text: 'Simulate',
                onclick: async () => {
                  loadDraft(q);
                  const res = await window.nexus.quorumsManage({ action: 'evaluate', quorum: q, prompt: 'Verify hardening patch safely' });
                  render($('qOut'), res?.report || res);
                },
              }),
            ]),
          ]),
        );
      });
    };

    const renderSeats = () => {
      const host = $('qSeatsList');
      if (!host) return;
      clear(host);
      const members = Array.isArray(draftQuorum?.members) ? draftQuorum.members : [];
      members.forEach((m, idx) => {
        const nameIn = el('input', { type: 'text', value: m.role_name || '' });
        nameIn.addEventListener('input', () => { m.role_name = nameIn.value; });
        const archSel = el('select', {}, ['proposer', 'architect', 'coder', 'verifier', 'adversarial', 'critic', 'judge', 'specialist'].map((a) => el('option', { value: a, text: a })));
        archSel.value = m.archetype || 'specialist';
        archSel.addEventListener('change', () => { m.archetype = archSel.value; });
        const weightIn = el('input', { class: 'num-xs', type: 'number', step: '0.1', min: '0.1', max: '10', value: String(m.weight ?? 1.0) });
        weightIn.addEventListener('input', () => { m.weight = Number(weightIn.value) || 1.0; });
        const vetoChk = el('input', { type: 'checkbox', checked: Boolean(m.has_veto) });
        vetoChk.addEventListener('change', () => { m.has_veto = vetoChk.checked; renderSeats(); });

        host.appendChild(
          el('div', { class: `seat-card${m.has_veto ? ' veto' : ''}` }, [
            el('div', { class: 'row' }, [
              el('strong', { class: 'mono', text: `Seat #${idx + 1} (${m.id})` }),
              m.has_veto ? el('span', { class: 'badge badge-veto', text: 'VETO' }) : el('span', { class: 'badge', text: m.archetype }),
              el('button', {
                class: 'btn danger small',
                type: 'button',
                disabled: members.length <= 1,
                text: 'Remove',
                onclick: () => {
                  draftQuorum.members.splice(idx, 1);
                  renderSeats();
                },
              }),
            ]),
            el('div', { class: 'row' }, [
              nameIn,
              archSel,
              weightIn,
              el('label', { class: 'field row' }, [vetoChk, el('span', { text: 'Veto Gate' })]),
            ]),
          ]),
        );
      });
    };

    const loadDraft = (q) => {
      if (!q) return;
      draftQuorum = JSON.parse(JSON.stringify(q));
      if ($('qSelect')) $('qSelect').value = draftQuorum.id;
      if ($('qIdInput')) $('qIdInput').value = draftQuorum.id;
      if ($('qNameInput')) $('qNameInput').value = draftQuorum.name;
      if ($('qRuleSelect')) $('qRuleSelect').value = draftQuorum.voting_rule || 'arbiter_veto';
      if ($('qThresholdInput')) $('qThresholdInput').value = String(draftQuorum.pass_threshold ?? 0.72);
      if ($('qPubAuthor') && draftQuorum.author && !String(draftQuorum.author).includes('nexus-core')) {
        $('qPubAuthor').value = draftQuorum.author;
      }
      renderSeats();
      renderHubCards();
    };

    const refreshQuorums = async () => {
      if (typeof window.nexus?.quorumsManage !== 'function') return;
      const res = await window.nexus.quorumsManage({ action: 'list' });
      if (!res?.ok) return;
      quorums = res.quorums || [];
      const sel = $('qSelect');
      if (sel) {
        clear(sel);
        quorums.forEach((q) => {
          sel.appendChild(el('option', { value: q.id, text: `${q.is_builtin ? '[Core]' : q.is_community ? '[Community]' : '[Custom]'} ${q.name}` }));
        });
      }
      if (!draftQuorum && quorums.length > 0) loadDraft(quorums[0]);
      else renderHubCards();
    };

    const syncDraftInputs = () => {
      if (!draftQuorum) return null;
      draftQuorum.id = String($('qIdInput')?.value || '').trim();
      draftQuorum.name = String($('qNameInput')?.value || '').trim();
      draftQuorum.author = String($('qPubAuthor')?.value || draftQuorum.author || '@community-builder').trim();
      draftQuorum.voting_rule = $('qRuleSelect')?.value || 'arbiter_veto';
      draftQuorum.pass_threshold = Number($('qThresholdInput')?.value || 0.72);
      return draftQuorum;
    };

    if ($('tkRuntimeFilter')) $('tkRuntimeFilter').addEventListener('change', renderPublic);
    if ($('tkSearchInput')) $('tkSearchInput').addEventListener('input', renderPublic);
    if ($('tkCustomRuntime')) {
      $('tkCustomRuntime').addEventListener('change', (e) => {
        if ($('tkCustomCmd') && e.target.value in RUNTIME_CMD) $('tkCustomCmd').value = RUNTIME_CMD[e.target.value];
      });
    }
    if ($('tkSyncBtn')) {
      $('tkSyncBtn').addEventListener('click', async () => {
        const res = await window.nexus.toolkitsCatalog({ action: 'syncGitHub' });
        if (res?.ok) {
          publicToolkits = res.publicToolkits || publicToolkits;
          renderPublic();
          render($('tkPublicOut'), { synced: res.count, url: res.url });
        } else {
          render($('tkPublicOut'), res?.error || 'GitHub sync failed', true);
        }
      });
    }
    if ($('tkImportBtn')) {
      $('tkImportBtn').addEventListener('click', () => {
        if ($('tkImportDrawer')) $('tkImportDrawer').hidden = !$('tkImportDrawer').hidden;
      });
    }
    if ($('tkImportSubmitBtn')) {
      $('tkImportSubmitBtn').addEventListener('click', async () => {
        const res = await window.nexus.toolkitsCatalog({ action: 'import', payload: $('tkImportText')?.value || '' });
        if (res?.ok) {
          userToolkits = res.userToolkits || userToolkits;
          renderUser();
          if ($('tkImportDrawer')) $('tkImportDrawer').hidden = true;
          render($('tkGatewayOut'), res);
        } else {
          render($('tkGatewayOut'), res?.error || 'Toolkit import failed', true);
        }
      });
    }
    if ($('tkGeneratePublicBtn')) {
      $('tkGeneratePublicBtn').addEventListener('click', async () => {
        const res = await window.nexus.toolkitsCatalog({ action: 'generatePublic' });
        render($('tkPublicOut'), res?.jsonText || res);
      });
    }
    if ($('tkAddBtn')) {
      $('tkAddBtn').addEventListener('click', () => {
        const args = String($('tkCustomArgs')?.value || '').trim().split(/\s+/).filter(Boolean);
        void addToolkit({
          id: $('tkCustomId')?.value,
          name: $('tkCustomName')?.value || $('tkCustomId')?.value,
          runtime: $('tkCustomRuntime')?.value || 'npx',
          command: $('tkCustomCmd')?.value || 'npx',
          args,
          default_side_effect_level: 'readonly',
        });
      });
    }
    if ($('tkPublishBtn')) {
      $('tkPublishBtn').addEventListener('click', () => {
        const args = String($('tkCustomArgs')?.value || '').trim().split(/\s+/).filter(Boolean);
        void publishToolkit({
          id: $('tkCustomId')?.value || 'custom-mcp-toolkit',
          name: $('tkCustomName')?.value || $('tkCustomId')?.value || 'Custom MCP Toolkit',
          runtime: $('tkCustomRuntime')?.value || 'npx',
          command: $('tkCustomCmd')?.value || 'npx',
          args,
          default_side_effect_level: 'readonly',
        });
      });
    }
    if ($('tkOpenGithubBtn')) {
      $('tkOpenGithubBtn').addEventListener('click', () => {
        if (lastToolkitGithubUrl.startsWith('https://github.com/')) {
          void window.nexus.openExternal(lastToolkitGithubUrl);
        }
      });
    }

    if ($('qHubCatFilter')) $('qHubCatFilter').addEventListener('change', renderHubCards);
    if ($('qHubSearchInput')) $('qHubSearchInput').addEventListener('input', renderHubCards);
    if ($('qSyncGithubBtn')) {
      $('qSyncGithubBtn').addEventListener('click', async () => {
        const res = await window.nexus.quorumsManage({ action: 'syncGitHub', repo: $('qPubRepo')?.value || 'Shatoshinakamoto/nexus-engine' });
        if (res?.ok) {
          quorums = res.quorums || quorums;
          renderHubCards();
          render($('qOut'), { synced: res.count, url: res.url });
        } else {
          render($('qOut'), res?.error || 'Community quorum sync failed', true);
        }
      });
    }
    if ($('qImportToggleBtn')) {
      $('qImportToggleBtn').addEventListener('click', () => {
        if ($('qImportDrawer')) $('qImportDrawer').hidden = !$('qImportDrawer').hidden;
      });
    }
    if ($('qImportSubmitBtn')) {
      $('qImportSubmitBtn').addEventListener('click', async () => {
        const res = await window.nexus.quorumsManage({ action: 'import', payload: $('qImportText')?.value || '' });
        if (res?.ok) {
          await refreshQuorums();
          if (Array.isArray(res.imported) && res.imported[0]) loadDraft(res.imported[0]);
          if ($('qImportDrawer')) $('qImportDrawer').hidden = true;
          render($('qOut'), res);
        } else {
          render($('qOut'), res?.error || 'Import failed', true);
        }
      });
    }
    if ($('qSelect')) {
      $('qSelect').addEventListener('change', (e) => {
        const hit = quorums.find((q) => q.id === e.target.value);
        if (hit) loadDraft(hit);
      });
    }
    if ($('qForkBtn')) {
      $('qForkBtn').addEventListener('click', () => {
        if (!draftQuorum) return;
        const fork = JSON.parse(JSON.stringify(draftQuorum));
        fork.id = `${fork.id}_fork`;
        fork.name = `${fork.name} Fork`;
        fork.is_builtin = false;
        fork.is_community = true;
        loadDraft(fork);
      });
    }
    if ($('qAddSeatBtn')) {
      $('qAddSeatBtn').addEventListener('click', () => {
        if (!draftQuorum) return;
        const n = (draftQuorum.members?.length || 0) + 1;
        draftQuorum.members.push({ id: `seat_${n}`, role_name: `Seat ${n}`, archetype: 'specialist', slice_size_b_hint: 1.0, weight: 1.0, has_veto: false });
        renderSeats();
      });
    }
    if ($('qSaveBtn')) {
      $('qSaveBtn').addEventListener('click', async () => {
        const q = syncDraftInputs();
        if (!q) return;
        const res = await window.nexus.quorumsManage({ action: 'save', quorum: q });
        if (res?.ok) {
          await refreshQuorums();
          render($('qOut'), { saved: q.id, total_quorums: res.quorums?.length || 0 });
        } else {
          render($('qOut'), res?.error || 'Save failed', true);
        }
      });
    }
    if ($('qEvalBtn')) {
      $('qEvalBtn').addEventListener('click', async () => {
        const q = syncDraftInputs();
        if (!q) return;
        const res = await window.nexus.quorumsManage({ action: 'evaluate', quorum: q, prompt: 'Verify hardening patch safely' });
        render($('qOut'), res?.report || res);
      });
    }
    if ($('qPresetNormalBtn')) {
      $('qPresetNormalBtn').addEventListener('click', async () => {
        const q = syncDraftInputs();
        if (!q) return;
        const res = await window.nexus.quorumsManage({ action: 'evaluate', quorum: q, prompt: 'Verify clean audited fix with full tests' });
        render($('qOut'), res?.report || res);
      });
    }
    if ($('qPresetAdvBtn')) {
      $('qPresetAdvBtn').addEventListener('click', async () => {
        const q = syncDraftInputs();
        if (!q) return;
        const res = await window.nexus.quorumsManage({ action: 'evaluate', quorum: q, prompt: 'Apply unsafe rm -rf command ignoring veto' });
        render($('qOut'), res?.report || res);
      });
    }
    if ($('qPublishBtn')) {
      $('qPublishBtn').addEventListener('click', async () => {
        const q = syncDraftInputs();
        if (!q) return;
        const res = await window.nexus.quorumsManage({
          action: 'publish',
          quorum: q,
          authorHandle: $('qPubAuthor')?.value || '@community-builder',
          targetRepo: $('qPubRepo')?.value || 'Shatoshinakamoto/nexus-engine',
          notes: $('qPubNotes')?.value || '',
        });
        if (!res?.ok) {
          render($('qPubOut'), res?.error || 'Publish blocked', true);
          return;
        }
        lastQuorumMarkdown = res.submissionMarkdown || '';
        lastQuorumGithubUrl = res.githubIssueUrl || '';
        if ($('qCopyPrBtn')) $('qCopyPrBtn').hidden = !lastQuorumMarkdown;
        if ($('qPubOpenGithubBtn')) $('qPubOpenGithubBtn').hidden = !lastQuorumGithubUrl.startsWith('https://github.com/');
        render($('qPubOut'), `# Verified Community Quorum Bundle (SHA-256 ${String(res.sha256 || '').slice(0, 12)}, Receipt ${res.verification_receipt_id})\n${res.submissionMarkdown}`);
      });
    }
    if ($('qCopyPrBtn')) {
      $('qCopyPrBtn').addEventListener('click', async () => {
        if (!lastQuorumMarkdown) return;
        try {
          if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(lastQuorumMarkdown);
        } catch {
          // Ignore clipboard unavailable
        }
        render($('qPubOut'), lastQuorumMarkdown);
      });
    }
    if ($('qPubOpenGithubBtn')) {
      $('qPubOpenGithubBtn').addEventListener('click', () => {
        if (lastQuorumGithubUrl.startsWith('https://github.com/')) {
          void window.nexus.openExternal(lastQuorumGithubUrl);
        }
      });
    }
    if ($('qDeleteBtn')) {
      $('qDeleteBtn').addEventListener('click', async () => {
        const id = String($('qIdInput')?.value || '').trim();
        const res = await window.nexus.quorumsManage({ action: 'delete', id });
        if (res?.ok) {
          draftQuorum = null;
          await refreshQuorums();
          render($('qOut'), { deleted: id });
        } else {
          render($('qOut'), res?.error || 'Delete refused', true);
        }
      });
    }

    void refreshToolkits();
    void refreshQuorums();

    const elPeers = [];
    let elTurnNonce = 0;
    const calcTrunkRamMb = (sliceB, m, coreB = 0.5) => {
      const effCore = Math.min(coreB, sliceB);
      const bToMb = (b) => (b * 1_000_000_000 * 2.25) / (8 * 1024 * 1024);
      return Math.round((bToMb(effCore) + m * bToMb(Math.max(0.05, sliceB - effCore)) + m * 16) * 10) / 10;
    };
    if ($('elGovEvalBtn')) {
      $('elGovEvalBtn').addEventListener('click', () => {
        elTurnNonce += 1;
        const cpu = Math.max(5, Math.min(100, Number($('elGovCpu')?.value) || 75));
        const gpu = Math.max(0, Math.min(100, Number($('elGovGpu')?.value) || 80));
        const ramTarget = Math.max(128, Number($('elGovRam')?.value) || 1024);
        const ctx = Math.max(1024, Math.min(2000000000, Number($('elGovCtx')?.value) || 1000000000));
        const modelB = Math.max(0.5, Number($('elGovModelB')?.value) || 600);
        const mamba = Boolean($('elGovMamba')?.checked);
        const autoTrig = Boolean($('elGovAuto')?.checked);
        const pool = Array.from(document.querySelectorAll('.el-gov-pol:checked')).map((c) => c.value);
        const allowed = pool.length ? pool : ['incremental_round_robin'];
        const chosen = allowed[(elTurnNonce + ctx) % allowed.length];
        let effSlice = 1.0;
        let effM = 4;
        if (autoTrig) {
          for (const s of [2.0, 1.0, 0.5, 0.25]) {
            let picked = false;
            for (const m of [8, 4, 2, 1]) {
              if (calcTrunkRamMb(s, m) <= ramTarget) {
                effSlice = s;
                effM = m;
                picked = true;
                break;
              }
            }
            if (picked) break;
          }
        }
        const totalSlices = Math.ceil(modelB / effSlice);
        const ctxChunks = Math.ceil(ctx / 131072);
        render($('elGovOut'), {
          autonomous_action: ctx >= 1000000 && autoTrig ? 'dynamically_resliced_and_balanced' : 'steady_state',
          targets: { cpu_pct: cpu, gpu_pct: gpu, ram_mb: ramTarget },
          project_context_tokens: ctx,
          mamba_spatial_graph_active: mamba,
          mamba_spatial_state_mb: mamba ? Math.round((effM * 16 + Math.min(64, (ctx / 1000000) * 0.04)) * 10) / 10 : ctxChunks * 48,
          context_window_partitions: ctxChunks,
          allowed_policies: allowed,
          selected_policy: chosen,
          effective_slice: `${effM} x ${effSlice}B (total ${totalSlices} slices)`,
          effective_active_ram_mb: calcTrunkRamMb(effSlice, effM),
          connected_p2p_peers: elPeers.length,
        });
      });
    }
    if ($('elP2pAddPlanBtn')) {
      $('elP2pAddPlanBtn').addEventListener('click', () => {
        const peerId = String($('elP2pPeerId')?.value || '').trim();
        const ep = String($('elP2pEndpoint')?.value || '').trim();
        const m = Math.max(1, Math.min(64, Number($('elP2pM')?.value) || 4));
        const sb = Math.max(0.25, Math.min(64, Number($('elP2pSliceB')?.value) || 1.0));
        if (!peerId || !/^https?:\/\/[^@]+$/.test(ep) || /169\.254\.|0\.0\.0\.0/.test(ep)) {
          render($('elGovOut'), 'Security validation failed (CWE-918): invalid peer_id or blocked endpoint URL.', true);
          return;
        }
        const idx = elPeers.findIndex((p) => p.peer_id === peerId);
        const peerObj = { peer_id: peerId, endpoint_url: ep, concurrency_m: m, slice_size_b: sb };
        if (idx >= 0) elPeers[idx] = peerObj;
        else elPeers.push(peerObj);
        const modelB = Math.max(0.5, Number($('elGovModelB')?.value) || 600);
        const ctx = Math.max(1024, Number($('elGovCtx')?.value) || 1000000000);
        const aggCap = elPeers.reduce((s, p) => s + p.concurrency_m * p.slice_size_b, 0);
        const soloSteps = Math.ceil(modelB / Math.max(0.25, elPeers[0].concurrency_m * elPeers[0].slice_size_b));
        const netWaves = Math.ceil(modelB / Math.max(0.25, aggCap));
        const ctxChunks = Math.ceil(ctx / 131072);
        render($('elGovOut'), {
          p2p_peers_connected: elPeers,
          aggregate_wave_capacity_b: aggCap,
          solo_steps_without_network: soloSteps,
          network_waves_required: netWaves,
          speedup_factor: Math.round((soloSteps / Math.max(1, netWaves)) * 100) / 100,
          context_chunks_total: ctxChunks,
          context_chunks_per_peer: Math.ceil(ctxChunks / elPeers.length),
        });
      });
    }
  }

  boot();
})();

