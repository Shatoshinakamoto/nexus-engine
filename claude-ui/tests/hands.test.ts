/**
 * File: claude-ui/tests/hands.test.ts
 * Purpose: Checks the Remote hands helpers (src/lib/hands.ts) and the bridge rules of the three presence actions:
 *          fixed bodies whatever the caller sends, only "away" is sensitive, a malformed runtime answer reads as
 *          unknown (never away), unsafe paths are not put into the copied command.
 * Inputs: fixed values. Outputs: node:test results.
 * Security: CWE-20 / CWE-73 (no caller-chosen path or field), CWE-636 (fail toward the person), CWE-88 (argument
 *           injection through the shown path), NIST AC-3 (re-allowing remote hands needs confirmation).
 * Dependencies: node:test, node:assert.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { providerFlag, readPresence, stateLine } from "../src/lib/hands";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";

test("bridge: fixed bodies, the caller cannot add a path or flip the value", () => {
  const r = (a: string, b: unknown) => resolveEndpoint(RUNTIME_ENDPOINTS as never, a, b);
  const hostile = { here: false, file: "/etc/passwd", path: "../../x" };
  const here = r("handsPresenceHere", hostile);
  assert.deepEqual([here.method, here.path, here.body], ["POST", "/v1/nexus/hands/presence", { here: true }]);
  const away = r("handsPresenceAway", { here: true, file: "C:\\x" });
  assert.deepEqual([away.method, away.path, away.body], ["POST", "/v1/nexus/hands/presence", { here: false }]);
  const get = r("handsPresenceGet", hostile);
  assert.deepEqual([get.method, get.path, get.body], ["GET", "/v1/nexus/hands/presence", undefined]);
});

test("only away is sensitive; here must never wait for a confirmation", () => {
  for (const a of ["handsPresenceGet", "handsPresenceHere", "handsPresenceAway"]) {
    assert.ok((RUNTIME_ACTIONS as readonly string[]).includes(a), a);
  }
  const s = SENSITIVE_RUNTIME_ACTIONS as readonly string[];
  assert.ok(s.includes("handsPresenceAway"));
  assert.ok(!s.includes("handsPresenceHere"));
  assert.ok(!s.includes("handsPresenceGet"));
});

test("runtime answer: checked shape, malformed reads as unknown and never as away", () => {
  assert.deepEqual(readPresence({ here: true, file: "/m/.nexus-hands/here.flag" }), { here: true, file: "/m/.nexus-hands/here.flag" });
  assert.deepEqual(readPresence({ here: false, file: "/m/x" }), { here: false, file: "/m/x" });
  for (const bad of [null, undefined, "here", [], {}, { here: "false" }, { here: 0 }, { error: "io" }]) {
    assert.equal(readPresence(bad).here, null, JSON.stringify(bad));
    assert.equal(readPresence(bad).file, "");
  }
  assert.equal(readPresence({ here: true, file: 7 }).file, "");
  assert.equal(readPresence({ here: true, file: "x".repeat(2000) }).file, "");
  assert.match(stateLine(readPresence({})), /could not be read/);
  assert.match(stateLine({ here: true, file: "" }), /here/);
  assert.match(stateLine({ here: false, file: "" }), /away/);
});

test("copied flag: quoted path, unsafe paths give nothing", () => {
  assert.equal(providerFlag("C:\\models\\.nexus-hands\\here.flag"), '--presence-file "C:\\models\\.nexus-hands\\here.flag"');
  assert.equal(providerFlag("/home/me/my models/.nexus-hands/here.flag"), '--presence-file "/home/me/my models/.nexus-hands/here.flag"');
  for (const bad of ["", 'a" --allow-http "', "a\nb", "a`id`", "a$(id)", "a\u2028b", "x".repeat(2000)]) {
    assert.equal(providerFlag(bad), "", JSON.stringify(bad));
  }
});
