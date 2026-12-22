/**
 * File: claude-ui/tests/settings-share.test.ts
 * Purpose: Checks what Settings › Backup promises about the settings export and import: only sections that carry
 *          something can be picked, and the text about the preview matches what the shell sends (every change, in
 *          claude-rust/core/src/settings_plan.rs).
 * Security: a card must not claim more than the import list shows, because the person decides from it (CWE-451,
 *           NIST AC-3). Plan lines come from an untrusted file and must be drawn as text (CWE-79).
 * Dependencies: node:test, react-dom/server.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { createMockBridge } from "../src/bridge/mock.ts";
import { SettingsShare } from "../src/components/SettingsShare.tsx";
import { BridgeProvider } from "../src/lib/bridge-context.tsx";

describe("the settings export and import cards", () => {
  const html = renderToStaticMarkup(createElement(BridgeProvider, { bridge: createMockBridge(), children: createElement(SettingsShare) }));

  it("offers no switch for memory files, which the app neither reads nor writes", () => {
    assert.ok(!html.includes("Project memory"), "the switch did nothing until 2026-12-22");
    for (const name of ["Desktop settings", "Routing", "coordinator rules and memory notes", "Connections (addresses and key names)", "Local connectors"]) {
      assert.ok(html.includes(name), name);
    }
  });

  it("says that the preview lists every change and that nothing happens before the confirmation", () => {
    assert.ok(html.includes("Preview lists every change; nothing happens until you confirm it."), html.slice(-900));
  });
});
