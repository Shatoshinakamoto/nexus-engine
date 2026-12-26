/**
 * File: claude-ui/tests/extras.test.ts
 * Purpose: optional features set in Settings instead of environment variables (easy-use plan row UIX-11).
 * Security: checks that everything is off by default (CWE-1188), that a token never appears in settings or a preview
 *           (CWE-522, CWE-532), and that each switch-on or change asks (NIST CM-5).
 */

import assert from "node:assert/strict";
import { test } from "node:test";
import { defaultConfig, validateConfig } from "../src/shared/config.ts";
import { configChanges } from "../src/shared/config-diff.ts";
import { EXTRAS } from "../src/shared/extras.ts";
import { buildLaunchPlan, launchPreview } from "../src/shared/launch.ts";
import { launchChanged } from "../src/views/Setup.tsx";

const paths = { dataDir: "/data" };
const config = (extras: Record<string, unknown>) => {
  const r = validateConfig({ ...defaultConfig(), extras });
  if (!r.ok) throw new Error(r.error);
  return r.config;
};

test("UIX-11: nothing is on by default, and old settings keep their form", () => {
  assert.equal("extras" in defaultConfig(), false);
  assert.equal("extras" in config({}), false);
  const names = new Set(EXTRAS.map((e) => e.env).filter(Boolean));
  for (const service of ["proxy", "runtime"] as const) {
    const r = launchPreview(defaultConfig(), service, paths);
    assert.ok(r.ok && r.plan.env.every((e) => !names.has(e.name)));
  }
  for (const e of EXTRAS) if (e.needs) assert.equal(EXTRAS.find((s) => s.name === e.needs)?.kind, "switch", e.name);
});

test("UIX-11: a token is only named in settings, is masked in the preview, and reaches the service at its start", () => {
  const c = config({ artex: true, artexAddress: "http://127.0.0.1:8787", artexToken: "ARTEX" });
  const token = (r: ReturnType<typeof buildLaunchPlan>) => (r.ok ? r.plan.env.find((e) => e.name === "NEXUS_ARTEX_TOKEN") : undefined);
  assert.deepEqual(token(launchPreview(c, "proxy", paths)), { name: "NEXUS_ARTEX_TOKEN", value: "•••• (keychain: ARTEX)", secret: true });
  assert.equal(token(buildLaunchPlan(c, "proxy", paths, { resolveSecret: () => "s3" }))?.value, "s3");
  const missing = buildLaunchPlan(c, "proxy", paths, { resolveSecret: () => null });
  assert.ok(missing.ok && token(missing) === undefined, "the proxy still starts");
});

test("UIX-11: turning on or changing asks, turning off does not, and only the service concerned restarts", () => {
  const off = defaultConfig();
  const on = config({ router9: true, benchPicks: true });
  assert.ok(configChanges(off, on).every((c) => c.sensitive));
  assert.ok(configChanges(on, off).every((c) => !c.sensitive));
  const bench = config({ benchPicks: true, benchKey: "ab".repeat(32) });
  assert.equal(launchChanged(off, bench, "runtime"), true);
  assert.equal(launchChanged(off, bench, "proxy"), false);
});
