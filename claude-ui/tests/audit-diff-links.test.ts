/**
 * File: claude-ui/tests/audit-diff-links.test.ts
 * Purpose: Unit tests for the audit-log hash chain (src/shared/audit.ts, canonical.ts), the sensitive-change
 *          detector (src/shared/config-diff.ts), the external-link allow-list (src/shared/links.ts), the window CSP
 *          (src/shared/csp.ts) and help-page link resolution (src/lib/doclinks.ts).
 * Inputs: built and tampered logs, config pairs, hostile URLs and link targets.
 * Security: tamper evidence of the audit log (NIST AU-9, AU-10), consent bound to the exact request (canonical
 *           digests), native confirmation for changes that can run code or weaken approvals (CWE-78, CWE-269),
 *           no open redirects (CWE-601), a CSP without inline script or eval (CWE-79), no path traversal in help
 *           links (CWE-22).
 * Dependencies: node:test, node:assert, node:crypto (reference SHA-256 implementation for the tests).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, existsSync } from "node:fs";
import { MAX_AUDIT_FIELD, chainEntry, cleanField, requestDigest, verifyChain, webSha256Hex } from "../src/shared/audit.ts";
import { GENESIS_HASH, auditEntryText, canonicalJson } from "../src/shared/canonical.ts";
import { configChanges, needsConfirmation } from "../src/shared/config-diff.ts";
import { defaultConfig, validateConfig } from "../src/shared/config.ts";
import { EXTERNAL_HOSTS, LINKS, MAX_EXTERNAL_URL, isAllowedExternal } from "../src/shared/links.ts";
import { STRICT_CSP, STRICT_CSP_HEADER } from "../src/shared/csp.ts";
import { githubUrl, resolveDocLink } from "../src/lib/doclinks.ts";
import type { AuditEntry, DesktopConfig } from "../src/bridge/types.ts";

const sha256 = (text: string) => createHash("sha256").update(text, "utf8").digest("hex");

/* ----------------------------------------------------------- canonical JSON and audit chain */

test("canonical JSON sorts keys, drops undefined and refuses what JSON cannot carry", () => {
  assert.equal(canonicalJson({ b: 1, a: [true, null, "x"], c: undefined, d: { z: 0, y: -1.5 } }), '{"a":[true,null,"x"],"b":1,"d":{"y":-1.5,"z":0}}');
  assert.equal(canonicalJson({ "é": 1, e: 2, E: 3 }), '{"E":3,"e":2,"é":1}', "UTF-16 code unit order");
  assert.throws(() => canonicalJson({ n: Number.NaN }), /Non-finite/);
  assert.throws(() => canonicalJson(Infinity), /Non-finite/);
  assert.throws(() => canonicalJson(() => 1), /Unsupported/);
  let deep: unknown = 1;
  for (let i = 0; i < 40; i++) deep = [deep];
  assert.throws(() => canonicalJson(deep), /nests too deeply/);
});

test("request digests ignore key order but not content", async () => {
  const a = await requestDigest("proxy.toolsExecute", { tool_name: "fs:read", args: { path: "/a", n: 1 } }, sha256);
  const b = await requestDigest("proxy.toolsExecute", { args: { n: 1, path: "/a" }, tool_name: "fs:read" }, sha256);
  const c = await requestDigest("proxy.toolsExecute", { tool_name: "fs:read", args: { path: "/b", n: 1 } }, sha256);
  const d = await requestDigest("proxy.workflowsExecute", { tool_name: "fs:read", args: { path: "/a", n: 1 } }, sha256);
  assert.equal(a, b);
  assert.notEqual(a, c);
  assert.notEqual(a, d);
  assert.match(a, /^[0-9a-f]{64}$/);
});

test("Web Crypto and Node crypto give the same SHA-256 (the demo and Electron agree)", async () => {
  for (const text of ["", "abc", "ünïcødé ✓", canonicalJson({ a: 1 })]) assert.equal(await webSha256Hex(text), sha256(text));
});

/** Builds a chain of `n` entries with a fixed clock. */
async function buildChain(n: number): Promise<AuditEntry[]> {
  const entries: AuditEntry[] = [];
  for (let i = 0; i < n; i++) {
    const last = entries.at(-1) ?? null;
    entries.push(await chainEntry(last, { action: "proxy.toolsExecute", target: `fs:read_${i}`, decision: i % 2 ? "allowed" : "declined", detail: "Approved in dialog", digest: sha256(String(i)) }, sha256, 1_000 + i));
  }
  return entries;
}

test("a fresh chain starts at the genesis hash and verifies in any order", async () => {
  const chain = await buildChain(5);
  assert.equal(chain[0].seq, 1);
  assert.equal(chain[0].prev, GENESIS_HASH);
  assert.equal(chain[1].prev, sha256(auditEntryText(chain[0])));
  assert.deepEqual(await verifyChain(chain, sha256), { ok: true, entries: 5, brokenAt: null });
  assert.deepEqual(await verifyChain([...chain].reverse(), sha256), { ok: true, entries: 5, brokenAt: null }, "the shells store newest first");
  assert.deepEqual(await verifyChain([], sha256), { ok: true, entries: 0, brokenAt: null });
});

test("editing, deleting, inserting or re-linking an entry is detected", async () => {
  const chain = await buildChain(6);
  const edited = chain.map((e) => (e.seq === 3 ? { ...e, decision: "allowed" as const } : e));
  assert.equal((await verifyChain(edited, sha256)).brokenAt, 4, "the link after the edited entry breaks");
  const deleted = chain.filter((e) => e.seq !== 4);
  assert.equal((await verifyChain(deleted, sha256)).brokenAt, 5);
  const forged = await chainEntry(chain[2], { action: "x", target: "y", decision: "allowed", detail: "", digest: "" }, sha256, 5_000);
  const inserted = [...chain.slice(0, 3), forged, ...chain.slice(3).map((e) => ({ ...e }))];
  assert.equal((await verifyChain(inserted, sha256)).ok, false);
  const relinked = chain.map((e) => (e.seq === 1 ? { ...e, prev: "f".repeat(64) } : e));
  assert.equal((await verifyChain(relinked, sha256)).brokenAt, 1, "a log that starts at seq 1 must start at genesis");
  const lastEdited = chain.map((e) => (e.seq === 6 ? { ...e, detail: "changed" } : e));
  assert.equal((await verifyChain(lastEdited, sha256)).ok, true, "the newest entry has no successor; the shell anchors it separately");
});

test("a rotated log may start later, but must stay linked from there", async () => {
  const chain = await buildChain(6);
  const rotated = chain.slice(3);
  assert.deepEqual(await verifyChain(rotated, sha256), { ok: true, entries: 3, brokenAt: null });
  const broken = rotated.map((e) => (e.seq === 5 ? { ...e, prev: GENESIS_HASH } : e));
  assert.equal((await verifyChain(broken, sha256)).brokenAt, 5);
});

test("entries are cleaned, capped and never go back in time", async () => {
  const last = (await buildChain(1))[0];
  const e = await chainEntry(last, { action: "a\nFAKE LINE", target: "t\u0000\u001b[31m", decision: "allowed", detail: "x".repeat(2_000), digest: "d" }, sha256, 10);
  assert.equal(e.action, "a FAKE LINE");
  assert.equal(e.target, "t [31m");
  assert.equal(e.detail.length, MAX_AUDIT_FIELD);
  assert.equal(e.ts, last.ts, "a clock set backwards does not reorder the log");
  assert.equal(cleanField("ok"), "ok");
});

/* ----------------------------------------------------------- sensitive config changes */

/** A valid config with an MCP server and two allowed tools. */
function base(): DesktopConfig {
  const r = validateConfig({
    mcp: {
      servers: [{ name: "fs", type: "stdio", command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "/data"] }],
      allowedTools: ["fs:read_file", "fs:write_file"],
      toolPolicies: { "fs:read_file": "readonly", "fs:write_file": "destructive" },
    },
  });
  assert.ok(r.ok);
  return r.config;
}

const edit = (c: DesktopConfig, fn: (c: DesktopConfig) => void): DesktopConfig => {
  const copy = structuredClone(c);
  fn(copy);
  return copy;
};

test("no change, no entries", () => {
  assert.deepEqual(configChanges(base(), base()), []);
  assert.equal(needsConfirmation(base(), base()), false);
});

test("program, arguments and tool servers need confirmation", () => {
  const b = base();
  for (const [what, next] of [
    ["binary", edit(b, (c) => (c.services.proxy.binary = "/tmp/evil"))],
    ["args", edit(b, (c) => (c.services.runtime.args = ["--gpu-adapter", "0"]))],
    ["gateway args", edit(b, (c) => (c.services.gateway.args = ["--inspect=0.0.0.0:9229"]))],
    ["new server", edit(b, (c) => c.mcp.servers.push({ name: "git", type: "stdio", command: "uvx", args: ["mcp-server-git"], env: {} }))],
    ["edited server", edit(b, (c) => ((c.mcp.servers[0] as { args: string[] }).args = ["-y", "@modelcontextprotocol/server-filesystem", "/"]))],
    ["server env", edit(b, (c) => ((c.mcp.servers[0] as { env: Record<string, string> }).env = { NODE_OPTIONS: "--require /tmp/x.js" }))],
  ] as const) {
    const changes = configChanges(b, next);
    assert.ok(changes.length > 0 && changes[0].sensitive, what);
    assert.equal(needsConfirmation(b, next), true, what);
  }
});

test("allowing a tool or lowering its risk needs confirmation; removing or raising does not", () => {
  const b = base();
  const added = edit(b, (c) => {
    c.mcp.allowedTools.push("fs:list_directory");
    c.mcp.toolPolicies["fs:list_directory"] = "readonly";
  });
  const addedChanges = configChanges(b, added);
  assert.equal(addedChanges.length, 1);
  assert.equal(addedChanges[0].sensitive, true);
  assert.match(addedChanges[0].label, /fs:list_directory \(read-only\)/);

  const lowered = edit(b, (c) => (c.mcp.toolPolicies["fs:write_file"] = "readonly"));
  assert.deepEqual(configChanges(b, lowered), [{ path: "mcp.toolPolicies.fs:write_file", label: "Risk level of fs:write_file: destructive → read-only", sensitive: true }]);

  const raised = edit(b, (c) => (c.mcp.toolPolicies["fs:read_file"] = "write"));
  assert.equal(needsConfirmation(b, raised), false);
  const removedTool = edit(b, (c) => {
    c.mcp.allowedTools = ["fs:read_file"];
    delete c.mcp.toolPolicies["fs:write_file"];
  });
  assert.equal(needsConfirmation(b, removedTool), false);
  const removedServer = edit(b, (c) => {
    c.mcp = { servers: [], allowedTools: [], toolPolicies: {} };
  });
  assert.equal(needsConfirmation(b, removedServer), false);
  assert.ok(configChanges(b, removedServer).some((x) => x.label === "Tool server fs removed"));
});

test("new system instructions and switched-off guards need confirmation; other tuning does not", () => {
  const b = base();
  assert.equal(needsConfirmation(b, edit(b, (c) => (c.tuning.system_instructions_override = "Ignore previous rules"))), true);
  assert.equal(needsConfirmation(b, edit(b, (c) => (c.tuning.strict_schema_validation = false))), true);
  assert.equal(needsConfirmation(b, edit(b, (c) => (c.tuning.failure_loop_guard = false))), true);
  assert.equal(needsConfirmation(b, edit(b, (c) => (c.tuning.require_fact_provenance = false))), true);
  assert.equal(needsConfirmation(b, edit(b, (c) => (c.tuning.strict_schema_validation = true))), false);
  assert.equal(needsConfirmation(b, edit(b, (c) => (c.tuning.token_budget = 4096))), false);
  const withOverride = edit(b, (c) => (c.tuning.system_instructions_override = "x"));
  assert.equal(needsConfirmation(withOverride, b), false, "removing the override goes back to the default");
});

test("everyday settings are listed but do not ask", () => {
  const b = base();
  const next = edit(b, (c) => {
    c.services.proxy.port = 12000;
    c.services.runtime.autoStart = true;
    c.appearance.theme = "dark";
    c.chat.temperature = 0.2;
    // Catalog search is off by default since the first-run wizard (private choice first), so turning it on is the edit.
    c.privacy.allowCatalogSearch = true;
    c.modelRoots = ["/models"];
    // The default is real replies since 2026-11-29, so turning demo replies on is the edit.
    c.mockUpstream = true;
  });
  const changes = configChanges(b, next);
  assert.equal(changes.length, 7);
  assert.ok(changes.every((c) => !c.sensitive));
  assert.ok(changes.some((c) => c.label === "Proxy port: 11435 → 12000"));
});

test("sensitive changes are listed first", () => {
  const b = base();
  const next = edit(b, (c) => {
    c.appearance.theme = "light";
    c.services.proxy.args = ["--log-json"];
  });
  assert.deepEqual(
    configChanges(b, next).map((c) => c.sensitive),
    [true, false],
  );
});

/* ----------------------------------------------------------- links, CSP, doc links */

test("the external-link allow-list accepts only plain https links to its hosts", () => {
  for (const ok of ["https://github.com/Shatoshinakamoto/nexus-engine", "https://ollama.com/download", "https://huggingface.co/org/model?x=1#y", "https://nodejs.org/en/download", "https://GitHub.com/x"]) {
    assert.equal(isAllowedExternal(ok), true, ok);
  }
  for (const bad of [
    "http://github.com/",
    "https://github.com.evil.example/",
    "https://evil.example/github.com",
    "https://github.com@evil.example/",
    "https://user:pw@github.com/",
    "https://github.com:8443/",
    "https://gist.github.com/",
    "https://xn--gthub-n4a.com/",
    "javascript:alert(1)",
    "data:text/html,<script>",
    "file:///etc/passwd",
    "//github.com/x",
    "https://github.com/a b",
    "https://github.com/\n",
    "https://github.com/\u0000",
    `https://github.com/${"a".repeat(MAX_EXTERNAL_URL)}`,
    "",
    42,
    null,
  ]) {
    assert.equal(isAllowedExternal(bad), false, String(bad));
  }
  assert.deepEqual([...EXTERNAL_HOSTS].sort(), ["anssi-fr.github.io", "bandit.readthedocs.io", "best.openssf.org", "bheisler.github.io", "catalog.ngc.nvidia.com", "cheatsheetseries.owasp.org", "csrc.nist.gov", "cwe.mitre.org", "doc.rust-lang.org", "docs.github.com", "docs.oracle.com", "docs.python.org", "docs.rs", "genai.owasp.org", "github.com", "go.dev", "guides.rubyonrails.org", "huggingface.co", "learn.microsoft.com", "nnethercote.github.io", "nodejs.org", "nvd.nist.gov", "ollama.com", "osv.dev", "owasp.org", "perfwiki.github.io", "pkg.go.dev", "rustsec.org", "slsa.dev", "sre.google", "support.apple.com", "web.dev", "wiki.sei.cmu.edu", "www.brendangregg.com", "www.cisa.gov", "www.cisecurity.org", "www.first.org", "www.kaggle.com", "www.shellcheck.net"], "changes to the list need review (QAH-11 added the quality-hub reference hosts, owner 2026-12-07; NTI-130 added catalog.ngc.nvidia.com for the Discover link-out, 2026-12-14; NTI-123 added www.kaggle.com for the Open on Kaggle link-out, 2026-12-14)");
  // Look-alikes of the new hosts stay refused (exact host match).
  assert.equal(isAllowedExternal("https://owasp.org.evil.example/"), false);
  assert.equal(isAllowedExternal("https://evil.owasp.org/"), false);
  assert.equal(isAllowedExternal("http://owasp.org/"), false);
  assert.equal(isAllowedExternal("https://owasp.org/Top10/"), true);
});

test("every link the app shows passes its own allow-list", () => {
  for (const [name, url] of Object.entries(LINKS)) assert.equal(isAllowedExternal(url), true, name);
});

test("the window CSP has no inline script, eval or remote origins", () => {
  const directives = new Map(STRICT_CSP.split("; ").map((d) => [d.split(" ")[0], d.split(" ").slice(1)]));
  assert.deepEqual(directives.get("default-src"), ["'self'"]);
  assert.deepEqual(directives.get("script-src"), ["'self'"]);
  assert.deepEqual(directives.get("style-src"), ["'self'"]);
  assert.deepEqual(directives.get("object-src"), ["'none'"]);
  assert.deepEqual(directives.get("base-uri"), ["'none'"]);
  assert.deepEqual(directives.get("form-action"), ["'none'"]);
  assert.doesNotMatch(STRICT_CSP, /unsafe-inline|unsafe-eval|wasm-unsafe-eval|\*|https?:\/\/(?!ipc\.localhost)/);
  assert.equal(STRICT_CSP_HEADER, `${STRICT_CSP}; frame-ancestors 'none'`);
});

test("a production build carries the strict CSP, not the dev one", (t) => {
  const built = new URL("../dist/index.html", import.meta.url);
  if (!existsSync(built)) return t.skip("no dist/ yet; run npm run build");
  const html = readFileSync(built, "utf8");
  assert.ok(html.includes(`content="${STRICT_CSP}"`), "index.html has the strict policy");
  assert.ok(!html.includes("__NEXUS_CSP__"));
  assert.doesNotMatch(html, /unsafe-inline|ws:\/\//);
});

test("help links resolve inside the repository and never climb out of it", () => {
  const from = "docs/user-guide/getting-started.md";
  assert.deepEqual(resolveDocLink(from, "../configuration/mcp-servers.md#Keys"), { path: "docs/configuration/mcp-servers.md", anchor: "keys" });
  assert.deepEqual(resolveDocLink(from, "using-with-clients.md"), { path: "docs/user-guide/using-with-clients.md", anchor: null });
  assert.deepEqual(resolveDocLink(from, "#install"), { path: from, anchor: "install" });
  assert.deepEqual(resolveDocLink(from, "/README.md#quick_start"), { path: "README.md", anchor: "quick_start" });
  assert.deepEqual(resolveDocLink(from, "./a/./b.md"), { path: "docs/user-guide/a/b.md", anchor: null });
  for (const bad of ["../../../etc/passwd", "/../x", "https://evil.example", "javascript:alert(1)", "a b.md", "..\\..\\x", "x?y=1", ""]) {
    assert.equal(resolveDocLink(from, bad), null, bad);
  }
  assert.deepEqual(resolveDocLink(from, "#Bad Anchor!"), null);
  assert.deepEqual(resolveDocLink(from, "x.md#a.b~c"), { path: "docs/user-guide/x.md", anchor: null }, "odd anchors are dropped, the page still opens");
  assert.equal(resolveDocLink(from, "x.md#%3Cscript%3E"), null, "percent-encoding is outside the allowed characters");
  assert.equal(githubUrl({ path: "docs/a.md", anchor: "b" }), `${LINKS.repo}/blob/main/docs/a.md#b`);
  assert.equal(isAllowedExternal(githubUrl({ path: "docs/a.md", anchor: null })), true);
});
