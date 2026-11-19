/**
 * File: desktop/src/renderer/app.js
 * Purpose: Renderer controller. Talks to the main process only through the
 *          `window.nexus` bridge; never touches the network or Node directly.
 */

'use strict';

(() => {
  const $ = (id) => document.getElementById(id);

  const els = {
    dot: $('stateDot'),
    label: $('stateLabel'),
    baseUrl: $('baseUrl'),
    start: $('startBtn'),
    stop: $('stopBtn'),
    healthBtn: $('healthBtn'),
    healthOut: $('healthOut'),
    stateBtn: $('stateBtn'),
    stateOut: $('stateOut'),
    chatInput: $('chatInput'),
    chatModel: $('chatModel'),
    chatBtn: $('chatBtn'),
    chatMeta: $('chatMeta'),
    chatOut: $('chatOut'),
    toolName: $('toolName'),
    toolArgs: $('toolArgs'),
    toolBtn: $('toolBtn'),
    toolOut: $('toolOut'),
    ingestTool: $('ingestTool'),
    ingestPayload: $('ingestPayload'),
    ingestBtn: $('ingestBtn'),
    ingestOut: $('ingestOut'),
    logsBtn: $('logsBtn'),
    logsOut: $('logsOut'),
  };

  function render(output, value, isError = false) {
    const text = typeof value === 'string' ? value : JSON.stringify(value, null, 2);
    output.textContent = text;
    output.classList.toggle('error', isError);
  }

  function setState(state) {
    els.dot.dataset.state = state;
    els.label.textContent = state;
    els.start.disabled = state === 'running' || state === 'starting';
    els.stop.disabled = state === 'stopped' || state === 'failed';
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
    const text = String(value || '').trim();
    if (!text) return {};
    try {
      return JSON.parse(text);
    } catch (error) {
      render(output, `Invalid JSON: ${error.message}`, true);
      throw error;
    }
  }

  // --- lifecycle ---------------------------------------------------------
  els.start.addEventListener('click', async () => {
    setState('starting');
    try {
      await window.nexus.start();
    } catch (error) {
      setState('failed');
      render(els.healthOut, error.message, true);
    }
  });

  els.stop.addEventListener('click', async () => {
    await window.nexus.stop();
    setState('stopped');
  });

  // --- probes ------------------------------------------------------------
  els.healthBtn.addEventListener('click', () => call('health', undefined, els.healthOut));
  els.stateBtn.addEventListener('click', () => call('stateSummary', undefined, els.stateOut));

  els.chatBtn.addEventListener('click', async () => {
    const prompt = String(els.chatInput.value || '').trim();
    if (!prompt) {
      render(els.chatOut, 'Enter a message first', true);
      return;
    }
    els.chatMeta.textContent = 'sending...';
    await call(
      'chat',
      {
        model: String(els.chatModel.value || '').trim() || 'llama3.2',
        messages: [{ role: 'user', content: prompt }],
        stream: false,
      },
      els.chatOut,
      els.chatMeta,
    );
  });

  els.toolBtn.addEventListener('click', async () => {
    let args;
    try {
      args = parseJsonOrNull(els.toolArgs.value, els.toolOut);
    } catch {
      return;
    }
    await call(
      'executeTool',
      { tool_name: String(els.toolName.value || '').trim(), args },
      els.toolOut,
    );
  });

  els.ingestBtn.addEventListener('click', async () => {
    const payload = String(els.ingestPayload.value || '');
    await call(
      'airlockIngest',
      {
        tool_name: String(els.ingestTool.value || '').trim(),
        payload,
      },
      els.ingestOut,
    );
  });

  els.logsBtn.addEventListener('click', async () => {
    const logs = await window.nexus.logs();
    render(
      els.logsOut,
      (logs || []).map((entry) => `[${entry.stream}] ${entry.line}`).join('\n') || 'no output yet',
    );
  });

  // --- events ------------------------------------------------------------
  window.nexus.on('supervisor:state', setState);
  window.nexus.on('supervisor:log', (entry) => {
    if (!entry) return;
    const current = els.logsOut.textContent === '—' ? '' : `${els.logsOut.textContent}\n`;
    els.logsOut.textContent = `${current}[${entry.stream}] ${entry.line}`;
    els.logsOut.scrollTop = els.logsOut.scrollHeight;
  });

  window.nexus
    .status()
    .then((snapshot) => {
      if (!snapshot) return;
      setState(snapshot.state || 'stopped');
      if (snapshot.healthUrl) els.baseUrl.textContent = snapshot.healthUrl.replace('http://', '').replace('/health', '');
    })
    .catch(() => setState('stopped'));
})();
