/**
 * File: scripts/win/cdp.mjs  (TEST TOOLING for workstream W7; never shipped)
 * Purpose: a very small Chrome DevTools Protocol client, so the W7 scenarios can drive the real WebView2 window of an
 *          installed NEXUS Desktop without adding a dependency.
 * Inputs / trust boundary: a loopback debugging port that exists only because the test launched the app with
 *          WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS=--remote-debugging-port=<port>. Output: evaluation results.
 * Security: connects to 127.0.0.1 only; the WebSocket URL from /json/list is refused unless it is on that same
 *          loopback host and port (CWE-918). SECURITY-WARNING: an open debugging port lets any local process drive the
 *          window; tests use it only on a throwaway data folder and close the app afterwards.
 * Dependencies: Node.js 22+ built-ins (fetch, WebSocket).
 */

/**
 * Connects to the app's page.
 * @param {number} port the debugging port. @param {number} [waitMs] how long to wait for the page to appear.
 * @returns {Promise<{send: Function, evaluate: Function, events: object[], close: Function}>}
 * @throws Error when no page appears in time or the offered socket is not on loopback.
 */
export async function connect(port, waitMs = 30000) {
  const end = Date.now() + waitMs;
  let page;
  while (!page && Date.now() < end) {
    try {
      const list = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
      page = list.find((t) => t.type === "page");
    } catch {
      /* not listening yet */
    }
    if (!page) await new Promise((r) => setTimeout(r, 250));
  }
  if (!page) throw new Error(`no page on debugging port ${port}`);
  const url = new URL(page.webSocketDebuggerUrl);
  // SECURITY: allow-list the target to the port we asked for (CWE-918).
  if (!["127.0.0.1", "localhost"].includes(url.hostname) || url.port !== String(port)) throw new Error(`unexpected socket ${url}`);
  const ws = new WebSocket(url);
  await new Promise((ok, fail) => {
    ws.onopen = ok;
    ws.onerror = () => fail(new Error("debugging socket failed"));
  });
  let id = 0;
  const waiting = new Map();
  const events = [];
  ws.onmessage = (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id) {
      const w = waiting.get(msg.id);
      waiting.delete(msg.id);
      if (w) (msg.error ? w.fail(new Error(msg.error.message)) : w.ok(msg.result));
    } else events.push(msg);
  };
  const send = (method, params = {}) =>
    new Promise((ok, fail) => {
      waiting.set(++id, { ok, fail });
      ws.send(JSON.stringify({ id, method, params }));
    });
  /** Evaluates an expression in the page (promises awaited) and returns its value. */
  const evaluate = async (expression) => {
    const r = await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true, userGesture: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description ?? r.exceptionDetails.text);
    return r.result.value;
  };
  await send("Runtime.enable");
  await send("Log.enable");
  return { send, evaluate, events, close: () => ws.close() };
}
