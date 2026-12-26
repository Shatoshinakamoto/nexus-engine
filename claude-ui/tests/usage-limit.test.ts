/**
 * File: claude-ui/tests/usage-limit.test.ts
 * Purpose: SHP-15 in the desktop: the typed limit (lib/usageLimit.ts), the note in the chats (UsageLimitNote.tsx) and the
 *          switch form of "Held for review" (HeldTurns.tsx).
 * Security: malformed and hostile values are no limit (CWE-20, CWE-79); nothing is preselected or sent by itself (LLM06).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { HeldTurn } from "../src/bridge/develop-types";
import UsageLimitNote from "../src/components/UsageLimitNote";
import { HeldTurnsCard } from "../src/components/develop/HeldTurns";
import { cleanLimit } from "../src/lib/usageLimit";

test("only the shell's shape is a limit", () => {
  assert.deepEqual(cleanLimit({ code: "insufficient_quota", retryAfter: 60 }), { code: "insufficient_quota", retryAfter: 60 });
  assert.deepEqual(cleanLimit({ code: "billing_error", retryAfter: -1 }), { code: "billing_error", retryAfter: null });
  assert.deepEqual(cleanLimit({ code: "billing_error", retryAfter: 1e99 }), { code: "billing_error", retryAfter: null });
  for (const bad of [undefined, null, "insufficient_quota", {}, { code: 1 }, { code: "<b>" }, { code: "a".repeat(41) }, []]) assert.equal(cleanLimit(bad), null);
});

test("the note offers both choices and picks no model by itself", () => {
  let sent = 0;
  const html = renderToStaticMarkup(
    createElement(UsageLimitNote, {
      limit: { code: "insufficient_quota", retryAfter: null },
      current: "one",
      models: [{ value: "one", label: "one" }, { value: "two", label: "<i>two</i>" }],
      busy: false,
      onSwitch: () => sent++,
    }),
  );
  assert.equal(sent, 0);
  assert.match(html, /Switch and share the context/);
  assert.match(html, /Stay with this model/);
  assert.match(html, /disabled=""/, "nothing is picked yet");
  assert.doesNotMatch(html, /value="one"/, "the limited model is not offered");
  assert.doesNotMatch(html, /<i>/);
});

test("a held run with a limit can switch; a background thread and other turns cannot", () => {
  const h: HeldTurn = { id: "tn_00000000000000a3", session: "0123456789abcdef", uncertain: false, origin: "person", kind: "model", what: "q", title: "T", files: [], changed: 0, limit: { code: "quota_exceeded", until: null } };
  const html = (x: HeldTurn) => renderToStaticMarkup(createElement(HeldTurnsCard, { held: [x], busy: false, decide: () => {} }));
  assert.match(html(h), /Endpoint to go on with/);
  assert.match(html(h), /Send again/);
  assert.doesNotMatch(html({ ...h, limit: null }), /Endpoint to go on with/);
  assert.doesNotMatch(html({ ...h, session: "th_0000000000000001" }), /Endpoint to go on with/);
});
