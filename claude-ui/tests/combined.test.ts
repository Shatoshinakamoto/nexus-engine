/**
 * File: claude-ui/tests/combined.test.ts
 * Purpose: UIX-38 "Change a combined model" (lib/combined.ts). The answer below was captured from a real nexus-runtime
 *          on 2026-12-26 (a 0.5B model linked, a small data file packed); fields the screen does not read are left out.
 * Security: malformed descriptions and hostile names are refused (CWE-20, CWE-22).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { addBody, keepReason, nextPartId, parseCombined } from "../src/lib/combined";
import { demoBundle } from "../src/bridge/mockBundle";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints";

const REAL = {
  report: { valid: true },
  composite: {
    active_slot: "B",
    signature: null,
    directory: {
      identity: {
        blobs: [{ byte_len: "491400032", sha256: "74a4" }, { byte_len: "300000", sha256: "21a5" }],
        components: [
          { blob_sha256: "74a4", format: "gguf", id: "backbone", name: "base.gguf", role: "backbone", required: true },
          { blob_sha256: "21a5", format: "gguf", id: "part-1", name: "notes.gguf", role: "data", required: false },
        ],
        licenses: [{ component_id: "backbone", flags: [], spdx_or_family: "Apache-2.0" }],
      },
      location: { blob_locations: [{ sha256: "74a4", storage_mode: "linked", rel_path_hint: "base.gguf" }, { sha256: "21a5", storage_mode: "packed", offset: "12288" }] },
      ledger: { entries: [{ action: "create", generation: "1", summary: "Created composite with 1 component(s)" }, { action: "add-component", generation: "2", prev_directory_offset: "8192", summary: "Added component 'part-1'" }] },
    },
  },
};

test("UIX-38: the runtime's description becomes a list of parts", () => {
  const c = parseCombined(REAL)!;
  assert.deepEqual(c.parts.map((p) => [p.name, p.role, p.bytes, p.linked, p.licence]), [
    ["base.gguf", "backbone", 491_400_032, true, "Apache-2.0"],
    ["notes.gguf", "data", 300_000, false, ""],
  ]);
  assert.equal(c.canUndo, true);
  assert.equal(c.lastChange, "Added component 'part-1'");
  assert.equal(c.signed, false);
  assert.ok(keepReason(c, c.parts[0]), "the only main model stays");
  assert.equal(keepReason(c, c.parts[1]), null);
  for (const bad of [null, [], { composite: 1 }, { composite: { directory: { identity: { components: "x" } } } }]) assert.equal(parseCombined(bad), null);
  assert.equal(parseCombined({ composite: demoBundle() })?.parts.length, 2, "the preview has the shape of the runtime");
});

test("UIX-38: only a plain file name of the models folder can become a part", () => {
  const c = parseCombined(REAL)!;
  const part = { file: "tone.gguf", role: "adapter", licence: "", inside: true };
  assert.equal(nextPartId(c), "part-2");
  assert.deepEqual(addBody("b.nxm", c, part), {
    container_name: "b.nxm",
    add: { id: "part-2", name: "tone.gguf", role: "adapter", format: "gguf", required: false, file_name: "tone.gguf", storage_mode: "packed", license_flags: ["unknown-license"] },
  });
  for (const bad of [{ file: "" }, { file: "../x.gguf" }, { file: "a\\b" }, { file: "b.nxm" }, { file: "base.gguf" }, { role: "boss" }, { licence: "MIT; rm" }]) {
    assert.equal(typeof addBody("b.nxm", c, { ...part, ...bad }), "string", JSON.stringify(bad));
  }
});

test("UIX-38: the shell sends only the documented fields", () => {
  const call = resolveEndpoint(RUNTIME_ENDPOINTS, "compositeRemove", { container_name: "b.nxm", component_id: "part-1", verify_all_blobs: true });
  assert.deepEqual(call.body, { container_name: "b.nxm", component_id: "part-1" });
});
