import assert from "node:assert/strict";
import { test } from "node:test";
import {
  EPHEMERAL_FLAG,
  P2P_CONTROL_FLAG,
  hasRuntimeFlag,
  parseMaxSessions,
  parseRamBudget,
  withRuntimeFlag,
} from "../src/lib/runtimeLoad";
import { keepWarmEnabled } from "../src/lib/layoutPrefs";

test("runtime CLI flags toggle cleanly without disturbing other args", () => {
  const base = ["--ram-budget-mb", "4096"];
  assert.equal(hasRuntimeFlag(base, P2P_CONTROL_FLAG), false);
  const withP2p = withRuntimeFlag(base, P2P_CONTROL_FLAG, true);
  assert.equal(hasRuntimeFlag(withP2p, P2P_CONTROL_FLAG), true);
  assert.deepEqual(withP2p, ["--ram-budget-mb", "4096", P2P_CONTROL_FLAG]);

  const withBoth = withRuntimeFlag(withP2p, EPHEMERAL_FLAG, true);
  assert.equal(hasRuntimeFlag(withBoth, EPHEMERAL_FLAG), true);
  assert.deepEqual(withRuntimeFlag(withBoth, P2P_CONTROL_FLAG, false), [
    "--ram-budget-mb",
    "4096",
    EPHEMERAL_FLAG,
  ]);
});

test("resource cap parsers validate ranges and reject bad input", () => {
  assert.deepEqual(parseRamBudget(""), { ok: true, value: null });
  assert.deepEqual(parseRamBudget("8192"), { ok: true, value: 8192 });
  assert.equal(parseRamBudget("100").ok, false);
  assert.deepEqual(parseMaxSessions("4"), { ok: true, value: 4 });
  assert.equal(parseMaxSessions("65").ok, false);
});

test("keepWarmEnabled defaults to false (NED-09 no-preload default)", () => {
  assert.equal(keepWarmEnabled(), false);
});
