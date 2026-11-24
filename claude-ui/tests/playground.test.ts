/**
 * File: claude-ui/tests/playground.test.ts
 * Purpose: Unit tests for the API playground helpers (src/shared/playground.ts, desktop plan P30).
 * Inputs: every allow-listed action, hostile bodies and ports. Outputs: node:test results.
 * Security: checks that only allow-listed actions are listed (CWE-749), sensitive ones are marked, bodies are
 *           capped and must be objects (CWE-20, CWE-400), curl commands stay on loopback (NIST SC-7) and a body
 *           with shell syntax stays quoted text (CWE-78).
 * Dependencies: node:test, node:assert; node:child_process to check the quoting with a real POSIX shell where one
 *               exists (Linux, macOS). Windows has no /bin/sh, so there the exact single-quote form is checked
 *               instead; the Linux runs still prove it with a real shell.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { MAX_PLAYGROUND_BODY, curlCommand, parseBody, playgroundActions, sampleBody, shellQuote } from "../src/shared/playground.ts";
import { PROXY_ACTIONS, RUNTIME_ACTIONS, SENSITIVE_PROXY_ACTIONS } from "../src/bridge/types.ts";

/** The POSIX shell used to prove the quoting, or null where there is none (Windows). */
const SH = process.platform !== "win32" && existsSync("/bin/sh") ? "/bin/sh" : null;

/**
 * Reads `quoted` back the way a POSIX shell would and returns the single word it makes.
 * With a real shell: `printf %s <quoted>` (argument list, no shell of ours around it; CWE-78). Without one: checks
 * that `quoted` is exactly the single-quote form (each ' written as '\'') and undoes it, so a broken quoting rule
 * still fails on Windows.
 */
function readBack(quoted: string): string {
  if (SH) return execFileSync(SH, ["-c", `printf %s ${quoted}`]).toString();
  assert.match(quoted, /^'(?:[^']|'\\'')*'$/, "single-quoted, with each quote written as '\\''");
  return quoted.slice(1, -1).replaceAll("'\\''", "'");
}

test("the playground lists exactly the allow-listed actions and marks sensitive ones", () => {
  const rows = playgroundActions();
  assert.deepEqual(rows.filter((r) => r.table === "proxy").map((r) => r.action), [...PROXY_ACTIONS]);
  assert.deepEqual(rows.filter((r) => r.table === "runtime").map((r) => r.action), [...RUNTIME_ACTIONS]);
  for (const r of rows.filter((x) => x.table === "proxy")) assert.equal(r.sensitive, SENSITIVE_PROXY_ACTIONS.includes(r.action as never), r.action);
  const root = rows.find((r) => r.action === "sessionRootSet");
  assert.ok(root?.sensitive && root.method === "POST" && root.path === "/nexus/sessions/fs-root");
  for (const r of rows) assert.ok(r.path.startsWith("/") || r.path === "(needs a body)", r.action);
});

test("bodies must be small JSON objects", () => {
  assert.deepEqual(parseBody("  "), { ok: true, body: null });
  assert.deepEqual(parseBody('{"a":1}'), { ok: true, body: { a: 1 } });
  for (const bad of ["[1]", "null", "3", '"x"', "{", "{'a':1}"]) assert.equal(parseBody(bad).ok, false, bad);
  assert.equal(parseBody(`{"p":"${"x".repeat(MAX_PLAYGROUND_BODY)}"}`).ok, false);
  for (const r of playgroundActions()) assert.equal(parseBody(sampleBody(r.table, r.action)).ok, true, r.action);
});

test("curl commands stay on loopback and keep shell syntax as text", () => {
  const get = curlCommand("proxy", "memoriesList", { session_id: "a b&x=1", limit: 5 }, 11435);
  assert.ok(get.ok);
  assert.match(get.command, /^curl -s 'http:\/\/127\.0\.0\.1:11435\/nexus\/memories\?session_id=a\+b%26x%3D1&limit=5'$/);
  const bad = curlCommand("proxy", "health", null, 99999);
  assert.ok(bad.ok && bad.command.includes(":11435/"), "an out-of-range port falls back to the default");
  assert.equal(curlCommand("proxy", "__proto__", null, 11435).ok, false);
  const hostile = "it's $(touch /tmp/pwn) `id`; rm -rf ~";
  const post = curlCommand("proxy", "sessionRootSet", { session_id: "s", root: hostile, extra: 1 }, 11435);
  assert.ok(post.ok);
  assert.ok(!post.command.includes("extra"), "keys the route does not use are dropped");
  // A real shell must read the quoted text back unchanged, without running anything.
  const echoed = readBack(shellQuote(hostile));
  assert.equal(echoed, hostile);
});

test("file text added to a message cannot close its own code fence", async () => {
  const { fenceFile } = await import("../src/components/WorkspacePanel.tsx");
  const text = "a\n```\nnot code any more\n````\n";
  const fenced = fenceFile("src/x`y.md", text);
  const fence = fenced.split("\n")[1];
  assert.equal(fence, "`````", "one longer than the longest run inside");
  assert.ok(fenced.startsWith("src/x_y.md:\n"), "the label keeps only safe characters");
  assert.ok(fenced.endsWith(`${fence}\n`));
});

test("the demo diff matches the shell's prefix and suffix rule", async () => {
  const { demoLineDiff } = await import("../src/bridge/mock.ts");
  assert.deepEqual([demoLineDiff("a\nb\nc\nd\n", "a\nB\nc\nd\ne\n").added, demoLineDiff("a\nb\nc\nd\n", "a\nB\nc\nd\ne\n").removed], [4, 3]);
  assert.equal(demoLineDiff("same\n", "same\n").diff, "");
});

test("connection ids and node helper commands are safe to use", async () => {
  const { connectionId, nodeHelperCommands } = await import("../src/views/Connections.tsx");
  assert.equal(connectionId("Lab Gateway (EU)!", []), "lab-gateway-eu");
  assert.equal(connectionId("Lab Gateway", ["lab-gateway"]), "lab-gateway-2");
  assert.equal(connectionId("😀", []), "connection");
  const c = nodeHelperCommands(11435, "~/.config/nexus/p2p-token");
  assert.ok(c.serve.includes("--profile p2p-ai") && !c.serve.includes("--host"), "the helper never exposes the proxy by itself");
  assert.ok(c.check.includes("http://127.0.0.1:11435/nexus/p2p/profile"));
  const hostile = nodeHelperCommands(11435, "/tmp/x'; rm -rf ~; echo '");
  // A real shell reads the quoted path back as one word, without running anything.
  const word = readBack(hostile.serve.split("--p2p-token-file ")[1].split(" --port")[0]);
  assert.equal(word, "/tmp/x'; rm -rf ~; echo '");
});
