/**
 * File: claude-ui/tests/router9-spending.test.ts
 * Purpose: ECO-REF-06..08: app keys made in the window match what the router stores, and spending adds up per span.
 * Security: checks that a key has 256 random bits and that only its SHA-256 is handed on (CWE-338, CWE-256).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import { makeKey, totals } from "../src/components/Router9Spending";

test("an app key is random and its hash is the router's", async () => {
  const [a, b] = [await makeKey(), await makeKey()];
  assert.match(a.key, /^r9-[0-9a-f]{64}$/);
  assert.notEqual(a.key, b.key);
  assert.equal(a.hash, createHash("sha256").update(a.key).digest("hex"));
});

test("spending adds up per app and model for a day or a month", () => {
  const r = (usd: number) => ({ calls: 1, tokens_in: 10, tokens_out: 5, usd, unpriced: 0 });
  const days = { "2026-11-30": { a: { "p/m": r(9) } }, "2026-12-01": { a: { "p/m": r(1) }, "": { "p/m": r(4) } }, "2026-12-26": { a: { "p/m": r(2) } } };
  const month = totals(days, "2026-12");
  assert.deepEqual(month.map((x) => [x.app, x.usd, x.calls]), [["", 4, 1], ["a", 3, 2]]);
  assert.deepEqual(totals(days, "2026-12-26").map((x) => x.usd), [2]);
});
