/**
 * File: claude-ui/tests/browse.test.ts
 * Purpose: NTI-78 checks for the Tools › Browser agent helpers (src/lib/browse.ts) and wiring: the form turns into a
 *          `browse.start` request only with plain site names, a start page on a listed site and private addresses for
 *          an exact listed site; report rows keep page text as capped plain strings; the panel's only bridge calls are
 *          `browse.start`, `browse.status` and `browse.stop` (no approval method exists). NTI-110: for a run that an
 *          agent asks for, the window sends the request's id and the person's options, never a task or a site.
 * Security: CWE-918 (no address ranges from a typed site), CWE-20 (allow-list), CWE-79 (text only), CWE-862 (no
 *           approve call from the window).
 * Dependencies: node:test, node:assert (run with tsx, see package.json "test").
 */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { answerCard, MAX_TASK_CHARS, notHere, parseSites, requestStart, scoutNote, siteCovers, startRequest, stepRows, stopLabel, validSite, waitsFor, type BrowseForm } from "../src/lib/browse";
import { createMockBridge } from "../src/bridge/mock";
import type { DesktopConfig } from "../src/bridge/types";
import { configChanges } from "../src/shared/config-diff";
import { defaultConfig, validateConfig } from "../src/shared/config";
import { buildLaunchPlan } from "../src/shared/launch";

const base: BrowseForm = { task: "Find the hours", sites: "example.com", startUrl: "", allowHttp: false, privateLines: "", model: "", maxSteps: 15, maxMinutes: 15, readMenus: true };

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
  const r = startRequest({ ...base, sites: "shop.test", startUrl: "http://shop.test:8080/", allowHttp: true, privateLines: "shop.test=127.0.0.1:8080", model: " m ", maxSteps: 5, maxMinutes: 60 });
  assert.deepEqual(r, {
    ok: true,
    req: { task: "Find the hours", hosts: ["shop.test"], startUrl: "http://shop.test:8080/", allowHttp: true, private: [{ host: "shop.test", address: "127.0.0.1:8080" }], model: "m", maxSteps: 5, maxMinutes: 60 },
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
  for (const maxMinutes of [0, 61, 2.5, Number.NaN]) assert.ok(bad({ maxMinutes }), String(maxMinutes));
  // NTI-134: reading the menus first is the default, so only "off" travels in the request.
  const quiet = startRequest({ ...base, readMenus: false });
  assert.ok(quiet.ok && quiet.req.readMenus === false);
  const usual = startRequest(base);
  assert.ok(usual.ok && !("readMenus" in usual.req));
});

test("report rows are capped plain text", () => {
  const long = "x".repeat(1000);
  const rows = stepRows({
    answer: null, stop: "step_budget", seconds: 1, approvals_asked: 1, approvals_granted: 0, writes_passed: [], popups_closed: 0, downloads: [],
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

test("NTI-134: the pages the agent read by itself are shown as capped plain text", () => {
  const report = {
    answer: "Tomas", stop: "done", seconds: 1, approvals_asked: 0, approvals_granted: 0, writes_passed: [], popups_closed: 0, downloads: [], steps: [],
  };
  // A program from before NTI-134, a run with the reading switched off, and a broken field show nothing.
  assert.equal(scoutNote(null), null);
  assert.equal(scoutNote(report), null);
  assert.equal(scoutNote({ ...report, scouted: [] }), null);
  assert.equal(scoutNote({ ...report, scouted: "x" as unknown as string[] }), null);
  const note = scoutNote({
    ...report,
    scouted: ["/more", "/community", `/<img src=x onerror=alert(1)>${"y".repeat(500)}`, 7 as unknown as string],
    scout_map: true,
    scout_best: "/community/volunteers",
    scout_blocked_writes: Array.from({ length: 12 }, (_, i) => `POST https://example.com/beacon/${i}`),
  });
  assert.ok(note);
  assert.equal(note.count, 3);
  assert.ok(note.pages.startsWith("/more, /community, /<img") && note.pages.length < 400);
  assert.equal(note.best, "/community/volunteers");
  assert.ok(note.blocked.startsWith("POST https://example.com/beacon/0; ") && note.blocked.endsWith("… (2 more)"));
  const many = scoutNote({ ...report, scouted: Array.from({ length: 70 }, (_, i) => `/p${i}`) });
  assert.ok(many && many.count === 70 && many.pages.endsWith("… (10 more)") && !many.pages.includes("/p60,"));
  assert.equal(many.best, "");
  assert.equal(many.blocked, "");
});

test("NTI-156: the answer of a run that did not finish is never shown as a finished task", () => {
  const r = { answer: "555-0177", stop: "done", steps: [], seconds: 1, approvals_asked: 0, approvals_granted: 0, writes_passed: [], popups_closed: 0, downloads: [] };
  assert.deepEqual(answerCard(r), { tone: "ok", title: "It finished the task.", answer: "555-0177", note: null });
  for (const stop of ["step_budget", "time_budget", "failures"]) {
    const late = answerCard({ ...r, stop, late_answer: true });
    assert.equal(late.tone, "warn");
    assert.equal(late.title, stopLabel(stop));
    assert.equal(late.answer, "555-0177");
    assert.match(late.note ?? "", /not finished.*check it/);
  }
  // Without an answer there is nothing to warn about; an unfinished run never turns green.
  assert.deepEqual(answerCard({ ...r, stop: "failures", answer: null }), { tone: "warn", title: stopLabel("failures"), answer: "No answer.", note: null });
  assert.equal(answerCard({ ...r, answer: "  " }).answer, "No answer.");
  const panel = readFileSync(new URL("../src/components/BrowserAgent.tsx", import.meta.url), "utf8");
  assert.ok(panel.includes("{ended.answer}") && panel.includes("{ended.note}"));
});

test("the panel only asks, reads and stops; it renders report text as text", () => {
  const src = readFileSync(new URL("../src/components/BrowserAgent.tsx", import.meta.url), "utf8");
  const calls = [...src.matchAll(/bridge\.([a-zA-Z]+)\.([a-zA-Z]+)\(/g)].map((m) => `${m[1]}.${m[2]}`);
  assert.deepEqual([...new Set(calls)].sort(), ["app.info", "browse.start", "browse.status", "browse.stop"]);
  assert.ok(!src.includes("dangerouslySetInnerHTML") && !src.includes("href="));
  const methods = readFileSync(new URL("../src/bridge/methods.ts", import.meta.url), "utf8");
  assert.ok(!/"browse\.(approve|allow|decide)"/.test(methods));
  // NTI-134: the switch for the agent's own page reading is on the form, with words a person can read.
  assert.ok(src.includes("Read the site's menus first") && src.includes('set("readMenus", v)'));
});

test("NTI-110: a start for an agent's request carries its id and the person's options only", () => {
  const id = "0123456789abcdef0123456789abcdef";
  // Whatever the person typed in the form for a run of their own never goes under an agent's request (CWE-345).
  const typed: BrowseForm = { ...base, task: "my own words", sites: "other.example", startUrl: "https://other.example/", allowHttp: true, privateLines: "other.example=127.0.0.1:80", model: " m-1 ", maxSteps: 7, maxMinutes: 30, readMenus: false };
  assert.deepEqual(requestStart(id, typed), { requestId: id, model: "m-1", maxSteps: 7, maxMinutes: 30, readMenus: false });
  assert.deepEqual(requestStart(id, base), { requestId: id, maxSteps: 15, maxMinutes: 15 });
  for (const n of [0, 61, 1.5, Number.NaN]) assert.deepEqual(requestStart(id, { ...base, maxSteps: n, maxMinutes: n }), { requestId: id }, String(n));
  assert.equal(waitsFor(600_000, 0), "About 10 more minutes");
  assert.equal(waitsFor(60_000, 1), "Less than a minute more");
  for (const past of [0, -5, Number.NaN]) assert.equal(waitsFor(past, 0), "It has run out.");
});

test("NTI-110: the card of agents' requests starts nothing by itself and shows their words as text", async () => {
  const src = readFileSync(new URL("../src/components/BrowserRequests.tsx", import.meta.url), "utf8");
  const calls = [...src.matchAll(/bridge\.([a-zA-Z]+)\.([a-zA-Z]+)\(/g)].map((m) => `${m[1]}.${m[2]}`);
  assert.deepEqual([...new Set(calls)].sort(), ["browse.decline", "browse.requests", "browse.start", "config.set", "services.restart"]);
  // SECURITY: an agent may have copied text from a hostile page into its task (CWE-79, CWE-601).
  assert.ok(!src.includes("dangerouslySetInnerHTML") && !src.includes("href="));
  // The person can always switch it off, also where the browser agent cannot run; on Windows it cannot be switched on.
  assert.ok(src.includes("(blocked !== null && !on)"));
  // The preview has no agent: off by default, nothing waits, and a decline has nothing to answer.
  const b = createMockBridge();
  assert.deepEqual(await b.browse.requests(), { ok: true, enabled: false, requests: [] });
  assert.equal((await b.browse.decline("0123456789abcdef0123456789abcdef")).ok, false);
  assert.equal((await b.config.get()).agentBrowserRuns, undefined);
});

test("NTI-110: the switch is off by default, asks before it goes on, and reaches the proxy only", () => {
  const off = defaultConfig();
  assert.ok(!("agentBrowserRuns" in off));
  const r = validateConfig({ agentBrowserRuns: true });
  assert.ok(r.ok);
  const on: DesktopConfig = r.config;
  assert.equal(on.agentBrowserRuns, true);
  assert.deepEqual(validateConfig({ agentBrowserRuns: false }), { ok: true, config: off }, "left out while off");
  for (const bad of ["true", 1, null, [true], {}]) assert.ok(!validateConfig({ agentBrowserRuns: bad }).ok, String(bad));
  // SECURITY: switching it on is confirmed in the native dialog (NIST CM-5); switching it off is not.
  assert.deepEqual(configChanges(off, on).map((c) => [c.path, c.sensitive]), [["agentBrowserRuns", true]]);
  assert.deepEqual(configChanges(on, off).map((c) => [c.path, c.sensitive]), [["agentBrowserRuns", false]]);
  const env = (c: DesktopConfig, service: "proxy" | "runtime") => {
    const plan = buildLaunchPlan(c, service, { dataDir: "/d/" });
    assert.ok(plan.ok);
    return plan.plan.env.filter((e) => e.name === "NEXUS_BROWSER_AGENT");
  };
  assert.deepEqual(env(on, "proxy"), [{ name: "NEXUS_BROWSER_AGENT", value: "1", secret: false }]);
  assert.deepEqual([env(off, "proxy"), env(on, "runtime")], [[], []]);
});
