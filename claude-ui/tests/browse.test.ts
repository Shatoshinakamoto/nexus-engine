/**
 * File: claude-ui/tests/browse.test.ts
 * Purpose: NTI-78 checks for the Tools › Browser agent helpers (src/lib/browse.ts) and wiring: the form turns into a
 *          `browse.start` request only with plain site names, a start page on a listed site and private addresses for
 *          an exact listed site; report rows keep page text as capped plain strings; the panel's only bridge calls are
 *          `browse.start`, `browse.status` and `browse.stop` (no approval method exists).
 * Security: CWE-918 (no address ranges from a typed site), CWE-20 (allow-list), CWE-79 (text only), CWE-862 (no
 *           approve call from the window).
 * Dependencies: node:test, node:assert (run with tsx, see package.json "test").
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { MAX_TASK_CHARS, notHere, parseSites, siteCovers, startRequest, stepRows, stopLabel, validSite, type BrowseForm } from "../src/lib/browse";

const base: BrowseForm = { task: "Find the hours", sites: "example.com", startUrl: "", allowHttp: false, privateLines: "", model: "", maxSteps: 15 };

test("site names follow the core's rule", () => {
  for (const ok of ["example.com", "*.example.com", "a-b.example.org", "localhost", "shop.test"]) assert.ok(validSite(ok), ok);
  for (const bad of ["", "10.0.0.1", "example.com:8080", "http://example.com", "[::1]", "-a.example", "ex ample.com", "EXAMPLE.com", "com", "a..b"]) {
    assert.ok(!validSite(bad), bad);
  }
  assert.deepEqual(parseSites(" Example.com, docs.example.com\nexample.com "), ["example.com", "docs.example.com"]);
  assert.ok(siteCovers(["*.example.com"], "example.com") && siteCovers(["*.example.com"], "a.b.example.com"));
  assert.ok(!siteCovers(["*.example.com"], "badexample.com") && !siteCovers(["example.com"], "a.example.com"));
});

test("the panel, the shell, the program and the proxy's route take tasks of the same length", () => {
  const limit = (file: string): number => {
    const m = /const MAX_TASK_CHARS: usize = ([\d_]+);/.exec(readFileSync(new URL(`../../${file}`, import.meta.url), "utf8"));
    return Number((m?.[1] ?? "").replaceAll("_", ""));
  };
  assert.equal(limit("claude-rust/core/src/browse_bridge.rs"), MAX_TASK_CHARS);
  assert.equal(limit("crates/nexus-proxy/src/mcp_nx/browser_agent.rs"), MAX_TASK_CHARS);
  assert.ok(startRequest({ ...base, task: "x".repeat(MAX_TASK_CHARS) }).ok);
  assert.ok(!startRequest({ ...base, task: "x".repeat(MAX_TASK_CHARS + 1) }).ok);
});

test("on Windows the panel says that the agent does not run there, and Start is off", () => {
  assert.match(notHere("win32") ?? "", /Windows.*WSL/);
  for (const p of ["linux", "darwin", ""]) assert.equal(notHere(p), null, p);
  const panel = readFileSync(new URL("../src/components/BrowserAgent.tsx", import.meta.url), "utf8");
  assert.ok(panel.includes('<Callout tone="warn">{blocked}</Callout>') && panel.includes("|| blocked !== null}"));
});

test("the form becomes a checked start request", () => {
  const r = startRequest({ ...base, sites: "shop.test", startUrl: "http://shop.test:8080/", allowHttp: true, privateLines: "shop.test=127.0.0.1:8080", model: " m ", maxSteps: 5 });
  assert.deepEqual(r, {
    ok: true,
    req: { task: "Find the hours", hosts: ["shop.test"], startUrl: "http://shop.test:8080/", allowHttp: true, private: [{ host: "shop.test", address: "127.0.0.1:8080" }], model: "m", maxSteps: 5 },
  });
  const bad = (f: Partial<BrowseForm>) => !startRequest({ ...base, ...f }).ok;
  assert.ok(bad({ task: "  " }));
  assert.ok(bad({ sites: "" }));
  assert.ok(bad({ sites: "192.168.1.1" }));
  assert.ok(bad({ sites: Array.from({ length: 9 }, (_, i) => `h${i}.example`).join(",") }));
  assert.ok(bad({ startUrl: "https://evil.example/" }));
  assert.ok(bad({ startUrl: "http://example.com/" }));
  assert.ok(bad({ startUrl: "https://u:p@example.com/" }));
  assert.ok(bad({ startUrl: "javascript:alert(1)" }));
  assert.ok(bad({ privateLines: "other.example=127.0.0.1:80" }));
  assert.ok(bad({ sites: "*.example.com", privateLines: "*.example.com=127.0.0.1:80" }));
  assert.ok(bad({ maxSteps: 0 }));
  assert.ok(bad({ maxSteps: 51 }));
});

test("report rows are capped plain text", () => {
  const long = "x".repeat(1000);
  const rows = stepRows({
    task: "t", answer: null, stop: "step_budget", seconds: 1, approvals_asked: 1, approvals_granted: 0, writes_passed: [], popups_closed: 0, downloads: [],
    steps: [{ n: 1, action: `<img src=x onerror=alert(1)>${long}`, outcome: "ok", approval: ["form_submit", false], url: "https://example.com", blocked_writes: ["POST https://example.com/a"] }],
  });
  assert.equal(rows.length, 1);
  assert.ok(rows[0].action.length <= 301 && rows[0].action.startsWith("<img"));
  assert.equal(rows[0].approval, "form submit: refused");
  assert.equal(rows[0].blocked, "POST https://example.com/a");
  assert.deepEqual(stepRows(null), []);
  assert.equal(stopLabel("done"), "It finished the task.");
  assert.equal(stopLabel("weird"), "It stopped.");
});

test("the panel only asks, reads and stops; it renders report text as text", () => {
  const src = readFileSync(new URL("../src/components/BrowserAgent.tsx", import.meta.url), "utf8");
  const calls = [...src.matchAll(/bridge\.([a-zA-Z]+)\.([a-zA-Z]+)\(/g)].map((m) => `${m[1]}.${m[2]}`);
  assert.deepEqual([...new Set(calls)].sort(), ["app.info", "browse.start", "browse.status", "browse.stop"]);
  assert.ok(!src.includes("dangerouslySetInnerHTML") && !src.includes("href="));
  const methods = readFileSync(new URL("../src/bridge/methods.ts", import.meta.url), "utf8");
  assert.ok(!/"browse\.(approve|allow|decide)"/.test(methods));
});
