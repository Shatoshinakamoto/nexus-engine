/**
 * File: claude-ui/tests/sitelearn.test.ts
 * Purpose: Checks the Learned sites helpers (src/lib/sitelearn.ts) and the bridge rules for the three site-learning
 *          actions: exact `sitesOp` bodies, refusal of hostile input (credentials in links, non-http schemes, bad
 *          requesters, out-of-range windows), the op allow-list (export/import/tick are not window actions) and that
 *          settings never carry the network-trust keys (CWE-915, CWE-918).
 * Inputs: fixed strings. Outputs: node:test results.
 * Security: CWE-20 / CWE-522 input checks, CWE-915 mass assignment, OWASP LLM06 (no op starts a crawl by itself).
 * Dependencies: node:test, node:assert.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { forgetSiteQuestion, learnBody, sitesSignature, learnRefusal, relTime, setRefreshBody, settingsBody, statusLabel } from "../src/lib/sitelearn";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";

test("learn bodies are exact and hostile links are refused", () => {
  const ok = learnBody(" https://docs.example.org/guide/ ", "notes", "", { refreshDays: 7, wholeHost: true, category: "Web/Docs" });
  assert.deepEqual(ok, { body: { op: "learn", learn: { url: "https://docs.example.org/guide/", requested_by: "desktop", catdb: "notes", category: "web/docs", whole_host: true, refresh_days: 7 } } });
  for (const bad of ["ftp://e.org/", "javascript:alert(1)", "https://user:pw@e.org/", "https://e.org/a b", "", "https://" + "a".repeat(3000)]) {
    assert.ok("problem" in learnBody(bad, "notes", "me"), bad);
  }
  assert.ok("problem" in learnBody("https://e.org/", "../x", "me"));
  assert.ok("problem" in learnBody("https://e.org/", "notes", "me\nINJECT"));
  assert.ok("problem" in learnBody("https://e.org/", "notes", "me", { refreshDays: 0 }));
  assert.ok("problem" in learnBody("https://e.org/", "notes", "me", { refreshDays: 366 }));
  assert.ok("problem" in learnBody("https://e.org/", "notes", "me", { category: "../../etc" }));
});

test("render JavaScript is asked per site and its refusals are explained (NTI-11 follow-up)", () => {
  const on = learnBody("https://app.example.org/", "notes", "me", { renderJavascript: true });
  assert.deepEqual(on, { body: { op: "learn", learn: { url: "https://app.example.org/", requested_by: "me", catdb: "notes", render_javascript: true } } });
  // Off by default: the key is left out, not sent as false.
  const off = learnBody("https://app.example.org/", "notes", "me", { renderJavascript: false });
  assert.ok("body" in off && !("render_javascript" in (off.body.learn as Record<string, unknown>)));
  // The bridge passes the key on (the runtime decides; the window cannot turn rendering on in the config).
  const c = resolveEndpoint(RUNTIME_ENDPOINTS as never, "sitesOp", { op: "learn", learn: { url: "https://app.example.org/", requested_by: "me", catdb: "n", render_javascript: true, renderer: "/bin/sh" } });
  assert.deepEqual((c.body as { learn: Record<string, unknown> }).learn, { url: "https://app.example.org/", requested_by: "me", catdb: "n", render_javascript: true });
  // SECURITY: render_javascript is not a window setting: settings bodies drop it (CWE-915).
  assert.deepEqual(settingsBody({ enabled: true, render_javascript: true } as never), { enabled: true });
  assert.match(learnRefusal("refused: render_disabled"), /render_javascript.*sitelearn\.json/);
  assert.match(learnRefusal("render_unavailable"), /nexus-render helper/);
  assert.equal(learnRefusal("bad_config"), "bad_config");
});

test("refresh and settings bodies", () => {
  assert.deepEqual(setRefreshBody(3, 14, false), { body: { op: "set_refresh", site_id: 3, refresh_days: 14, auto_refresh: false } });
  assert.ok("problem" in setRefreshBody(3, 1.5, true));
  assert.ok("problem" in setRefreshBody(0, 7, true));
  assert.deepEqual(settingsBody({ enabled: true, refresh_days: 400 }), { enabled: true });
});

test("bridge: op allow-list, nested learn keys and settings keys", () => {
  const r = (b: unknown) => resolveEndpoint(RUNTIME_ENDPOINTS as never, "sitesOp", b);
  const c = r({ op: "learn", learn: { url: "https://e.org/", requested_by: "me", catdb: "n", insecure_allow_private_hosts: ["10.0.0.1"] }, path: "/x" });
  assert.equal(c.path, "/v1/nexus/catdb/sites/op");
  assert.deepEqual(c.body, { op: "learn", learn: { url: "https://e.org/", requested_by: "me", catdb: "n" } });
  for (const bad of ["export", "import", "tick", "LEARN", "__proto__", ""]) assert.throws(() => r({ op: bad }), /Invalid site operation/, bad);
  const s = resolveEndpoint(RUNTIME_ENDPOINTS as never, "sitesSettingsSet", { enabled: true, insecure_allow_private_hosts: ["10.0.0.1"], use_system_proxy: true, trusted_bundle_keys: ["ab"], extra_root_ca_file: "/x" });
  assert.equal(s.path, "/v1/nexus/catdb/sites/settings");
  assert.deepEqual(s.body, { enabled: true });
  assert.ok(SENSITIVE_RUNTIME_ACTIONS.includes("sitesSettingsSet"));
  assert.ok(!SENSITIVE_RUNTIME_ACTIONS.includes("sitesList"));
});

test("labels", () => {
  assert.equal(statusLabel("idle").label, "Learned");
  assert.equal(statusLabel("<b>x</b>").label, "<b>x</b>");
  assert.equal(relTime(null), "never");
  assert.equal(relTime(1_000 + 3 * 86_400_000, 1_000), "in 3 days");
  assert.equal(relTime(1_000, 1_000 + 2 * 3_600_000), "2 hours ago");
});

test("forget asks first and keeps a long scope short (SL-PC-7)", () => {
  const q = forgetSiteQuestion({ id: 4, scope: "https://semver.org/", pages_learned: 4, catdb: "notes" });
  assert.equal(q, 'Forget site 4 ("https://semver.org/") and the 4 pages it taught notes? This cannot be undone.');
  const long = forgetSiteQuestion({ id: 1, scope: "https://e.org/" + "a".repeat(500), pages_learned: 0, catdb: "x" });
  assert.ok(long.length < 220 && long.includes("..."));
});

test("site signature changes on learned pages, state, new and forgotten sites, not on order (SL-PC-7 recheck)", () => {
  const a = { id: 1, pages_learned: 2, status: "crawling" } as never;
  const b = { id: 2, pages_learned: 0, status: "queued" } as never;
  const base = sitesSignature([a, b]);
  assert.equal(sitesSignature([b, a]), base, "order does not matter");
  assert.notEqual(sitesSignature([{ ...(a as object), pages_learned: 3 } as never, b]), base, "pages learned");
  assert.notEqual(sitesSignature([{ ...(a as object), status: "learned" } as never, b]), base, "state");
  assert.notEqual(sitesSignature([a]), base, "a forgotten site");
  assert.equal(sitesSignature([]), "");
});
