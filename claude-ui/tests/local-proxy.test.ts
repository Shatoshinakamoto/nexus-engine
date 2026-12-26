/**
 * File: claude-ui/tests/local-proxy.test.ts
 * Purpose: Tests of the local proxy address on the IDE / ADE page, and of the page texts that people read.
 * Inputs: fixed values and the source text of the views. Outputs: node:test results.
 * Trust boundary: none (no network, no files outside the repository).
 * Security: the address stays on this computer whatever the saved port holds (CWE-20, CWE-923).
 * Dependencies: node:test, node:assert, node:fs.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { localProxyAddress } from "../src/lib/localProxy.ts";
import { defaultConfig } from "../src/shared/config.ts";

test("the proxy address falls back to the saved port and then to the default port", () => {
  assert.equal(defaultConfig().services.proxy.port, 11435);
  assert.equal(localProxyAddress("http://127.0.0.1:12000", 11435), "http://127.0.0.1:12000");
  assert.equal(localProxyAddress(undefined, 12001), "http://127.0.0.1:12001");
  for (const bad of [undefined, 0, -1, 65536, 1.5, Number.NaN]) {
    assert.equal(localProxyAddress(undefined, bad), "http://127.0.0.1:11435");
  }
});

test("the IDE / ADE page names no port of its own", () => {
  const page = readFileSync(new URL("../src/views/Develop.tsx", import.meta.url), "utf8");
  assert.ok(page.includes("localProxyAddress(proxySvc?.url, savedProxyPort)"));
  assert.ok(!page.includes("127.0.0.1:4000"));
});

test("titles, labels and hints hold no plan row number", () => {
  // Only texts in these attributes are read. Comments may name a plan row.
  const attribute = /\b(?:title|subtitle|label|description|hint)=(?:"([^"]*)"|\{`([^`]*)`\})/g;
  const planRow = /\((?:DEV|HX|DR|NED|NX|RTM|UNX|DK|MDC|NTI|ALR|PRC|MPR)-[A-Z0-9]/;
  const root = new URL("../src/", import.meta.url);
  const found: string[] = [];
  for (const name of readdirSync(root, { recursive: true }) as string[]) {
    if (!name.endsWith(".tsx")) continue;
    const source = readFileSync(new URL(name.replaceAll("\\", "/"), root), "utf8");
    for (const m of source.matchAll(attribute)) {
      const text = m[1] ?? m[2] ?? "";
      if (planRow.test(text)) found.push(`${name}: ${text}`);
    }
  }
  assert.deepEqual(found, []);
});
