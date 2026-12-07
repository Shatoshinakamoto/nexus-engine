/**
 * File: claude-ui/tests/drive-health-card.test.ts
 * Purpose: Unit tests for the drive-health card on Runtime › Safeguards (DRV-11): shape checks of the runtime's
 *          `storage/reports` answer, summaries and tones, the endpoint mapping and the honest browser preview.
 * Security: malformed or hostile fields are dropped (CWE-20); no request body is forwarded (CWE-915); the action
 *           is a plain read and not on the sensitive list.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { ago, asDriveHealth, asIntegrity, driveSummary, driveTone, integritySummary, readStorageReports } from "../src/lib/driveHealth";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";
import { createMockBridge } from "../src/bridge/mock";

const nvme = { critical_warning: 0, temperature_c: 44, available_spare_pct: 100, percentage_used: 3, media_errors: 0, data_read_bytes: 1e12 };
const readReport = { drive_kind: "solid_state", bytes_read: 1 << 30, baseline_bytes_per_s: 2e9, slowest_bytes_per_s: 3e8, slow_windows: 2, cooldowns: 1, waited_ms: 4000, volume_warning: false, events: [] };
const writeReport = { config: { min_free_bytes: 16 << 30, slowdown_pause: true }, bytes_written: 1 << 30, write_s: 2, baseline_bytes_per_s: 1e9, slowest_bytes_per_s: 1e8, slow_windows: 0, cooldowns: 0, paused_ms: 0, min_free_seen: 100 << 30 };

test("a full answer is read and summarised", () => {
  const r = readStorageReports({
    read: { finished_at: 1000, report: readReport },
    write: { finished_at: 2000, report: writeReport },
    drive: { temperature_c: 44, warning_c: 75, nvme },
    drive_note: "read",
  });
  assert.ok(r.read && r.write && r.drive);
  assert.match(driveSummary(r), /44 °C now · warning level 75 °C · 3 % of rated wear used/);
  assert.equal(driveTone(r), "ok");
  assert.equal(driveTone({ ...r, drive: { ...r.drive!, temperature_c: 71 } }), "warn");
  assert.equal(driveTone({ ...r, drive: { ...r.drive!, nvme: { ...nvme, media_errors: 2 } } }), "danger");
});

test("switch off and refused readings say so plainly", () => {
  const off = readStorageReports({ read: null, write: null, drive: null, drive_note: "off" });
  assert.match(driveSummary(off), /Turn on/);
  assert.equal(driveTone(off), "neutral");
  const refused = readStorageReports({
    drive: {
      temperature_c: { status: "not_permitted", detail: "access denied" },
      warning_c: { status: "not_available", detail: "" },
      nvme: { status: "not_permitted", detail: "admin" },
    },
    drive_note: "read",
  });
  assert.match(driveSummary(refused), /temperature needs administrator rights · NVMe health needs administrator rights/);
});

test("malformed and hostile parts are dropped", () => {
  assert.equal(asDriveHealth({ temperature_c: 999, warning_c: 70, nvme }), null);
  assert.equal(asDriveHealth({ temperature_c: "44", warning_c: 70, nvme }), null);
  assert.equal(asDriveHealth({ temperature_c: 44, warning_c: 70, nvme: { status: "<script>", detail: "" } }), null);
  const r = readStorageReports({
    read: { finished_at: 5, report: { ...readReport, events: "x" } },
    write: { finished_at: -1, report: writeReport },
    drive: [],
    drive_note: "<img>",
  });
  assert.deepEqual(r, { read: null, write: null, integrity: null, drive: null, drive_note: "off" });
  assert.deepEqual(readStorageReports(null), { read: null, write: null, integrity: null, drive: null, drive_note: "off" });
  const long = asDriveHealth({ temperature_c: { status: "not_available", detail: "x".repeat(5000) }, warning_c: 70, nvme });
  assert.equal((long!.temperature_c as { detail: string }).detail.length, 200);
});

test("ages read naturally", () => {
  assert.equal(ago(1000, 1030), "just now");
  assert.equal(ago(0, 600), "10 min ago");
  assert.equal(ago(0, 7200), "2 h ago");
  assert.equal(ago(0, 3 * 86400), "3 days ago");
});

test("endpoint is a body-less management read, not sensitive", () => {
  assert.ok((RUNTIME_ACTIONS as readonly string[]).includes("storageReports"));
  assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("storageReports"));
  const e = resolveEndpoint(RUNTIME_ENDPOINTS, "storageReports", { path: "C:/evil" });
  assert.equal(e?.method, "GET");
  assert.equal(e?.path, "/v1/nexus/storage/reports");
  assert.equal((e as { body?: unknown })?.body, undefined);
});

test("the browser preview is honest: no run, no drive read", async () => {
  const b = createMockBridge();
  await b.services.start("runtime");
  const r = await b.runtime.call<unknown>("storageReports");
  assert.ok(r.ok);
  assert.deepEqual(readStorageReports(r.data), { read: null, write: null, integrity: null, drive: null, drive_note: "off" });
});

test("integrity outcomes are checked and summarised (DRV-10)", () => {
  const ok = asIntegrity({ finished_at: 5, report: [
    { file: "a-00001-of-00002.gguf", outcome: { verdict: "unchanged", sha256: "x" } },
    { file: "a-00002-of-00002.gguf", outcome: { verdict: "fresh", checked_at: 1 } },
    { file: "C:/Users/x/evil.gguf", outcome: { verdict: "changed" } },
    { file: "b.gguf", outcome: { verdict: "<script>" } },
  ] });
  assert.equal(ok!.items.length, 2, "folders and unknown verdicts are dropped");
  assert.deepEqual(integritySummary(ok), { text: "2 files match their recorded hash (1 checked within 7 days, not re-read)", problem: null });
  const bad = asIntegrity({ finished_at: 5, report: [{ file: "m.gguf", outcome: { verdict: "changed" } }, { file: "n.gguf", outcome: { verdict: "read_mismatch" } }] });
  assert.equal(integritySummary(bad).problem, "changed");
  const warn = asIntegrity({ finished_at: 5, report: [{ file: "n.gguf", outcome: { verdict: "read_mismatch" } }] });
  assert.equal(integritySummary(warn).problem, "read_mismatch");
  assert.match(integritySummary(null).text, /Not checked/);
  assert.equal(asIntegrity({ finished_at: 0, report: [] }), null);
});
