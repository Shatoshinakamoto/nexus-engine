/**
 * File: claude-ui/tests/local-connectors.test.ts
 * Purpose: Checks local connectors (plan DEV-36): the command-line splitter never invents shell behaviour, the
 *          presets are pinned, Windows gets npx.cmd, the client-side refusals match the shell's (shells, sudo,
 *          inline code, loader variables), and the preview bridge runs the save / tools / call flow.
 * Security: malicious inputs: shell metacharacters, unclosed quotes, `bash -c`, `node -e`, LD_PRELOAD, control and
 *           direction characters (CWE-78, CWE-427, CWE-451).
 * Dependencies: node:test.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { LOCAL_PRESETS, envVarAllowed, forPlatform, isolationConfines, joinCommandLine, localId, localProblem, networkHint, presetArgv, splitCommandLine } from "../src/lib/localConnectors";
import { createMockBridge } from "../src/bridge/mock.ts";

describe("command line", () => {
  it("splits like plain shell words but expands nothing", () => {
    assert.deepEqual(splitCommandLine(`npx -y "@scope/pkg@1.0.0" '/My Notes' a\\ b`), ["npx", "-y", "@scope/pkg@1.0.0", "/My Notes", "a b"]);
    assert.deepEqual(splitCommandLine(`tool $HOME ~/x "a|b" ; rm -rf /`), ["tool", "$HOME", "~/x", "a|b", ";", "rm", "-rf", "/"]);
    assert.deepEqual(splitCommandLine(`x "" ''`), ["x", "", ""]);
    assert.equal(splitCommandLine(`npx "open`), null);
  });
  it("joins back to the same arguments", () => {
    for (const argv of [["npx", "-y", "@modelcontextprotocol/server-filesystem@2.4.2", "/srv/My Notes"], ["uvx", "it's", "{folder}", ""]]) {
      assert.deepEqual(splitCommandLine(joinCommandLine(argv)), argv);
    }
  });
});

describe("network wording", () => {
  it("says the network is off only where a sandbox switches it off (CWE-693)", () => {
    for (const iso of ["bubblewrap", "seatbelt"]) {
      assert.equal(isolationConfines(iso), true);
      assert.match(networkHint(false, iso), /^No network access/);
    }
    for (const iso of ["windows-job", "windows-low-integrity", "none", "", "docker"]) {
      assert.equal(isolationConfines(iso), false, iso);
      assert.match(networkHint(false, iso), /^Not blocked/);
    }
    assert.match(networkHint(true, "none"), /npx/);
  });
});

describe("presets", () => {
  it("pin exact versions and have unique ids", () => {
    assert.equal(new Set(LOCAL_PRESETS.map((p) => p.id)).size, LOCAL_PRESETS.length);
    for (const p of LOCAL_PRESETS) {
      assert.ok(p.argv.some((a) => /@\d+\.\d+\.\d+$|==\d+(\.\d+)+$/.test(a)), `${p.id} pins a version`);
      assert.equal(localProblem(p.argv), null, p.id);
      assert.equal(p.argv.includes("{folder}"), !!p.needsFolder, p.id);
    }
  });
  it("use npx.cmd on Windows and fill the folder", () => {
    const fs = LOCAL_PRESETS.find((p) => p.id === "filesystem")!;
    assert.deepEqual(presetArgv(fs, "C:\\Notes", "windows"), ["npx.cmd", "-y", "@modelcontextprotocol/server-filesystem@2.4.2", "C:\\Notes"]);
    assert.deepEqual(forPlatform(["uvx", "x"], "win32"), ["uvx", "x"]);
    assert.equal(presetArgv(fs, "/srv/n", "linux")[0], "npx");
  });
});

describe("refusals mirror the shell", () => {
  it("refuses shells, privilege raisers, inline code and hidden characters", () => {
    for (const argv of [[], ["bash", "-c", "x"], ["/bin/sh", "x.sh"], ["sudo", "npx"], ["C:\\Windows\\cmd.exe", "/c", "x"], ["node", "-e", "x"], ["python3", "-c", "x"], ["npx", "a\u202eb"], ["npx", "a\nb"]]) {
      assert.notEqual(localProblem(argv), null, JSON.stringify(argv));
    }
    assert.equal(localProblem(["node", "server.js"]), null);
    assert.equal(localProblem(["python3", "-I", "server.py"]), null);
  });
  it("allows key variables but not loader variables", () => {
    for (const v of ["GITHUB_TOKEN", "CONTEXT7_API_KEY", "_X"]) assert.ok(envVarAllowed(v), v);
    for (const v of ["PATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES", "NODE_OPTIONS", "PYTHONPATH", "NPM_CONFIG_PREFIX", "UV_INDEX_URL", "lower", "A-B"]) assert.ok(!envVarAllowed(v), v);
  });
  it("makes stdio- ids", () => {
    assert.equal(localId("Files", []), "stdio-files");
    assert.equal(localId("Files", ["stdio-files"]), "stdio-files-2");
    assert.ok(localId("x".repeat(80), []).length <= 32);
  });
});

describe("preview bridge", () => {
  it("saves, lists tools for and calls a local connector only while Connections are on", async () => {
    const b = createMockBridge();
    const bad = await b.localMcp.save({ id: "stdio-x", name: "X", argv: ["bash", "-c", "x"], env: [], folders: [], network: true });
    assert.equal(bad.ok, false);
    const saved = await b.localMcp.save({ id: "stdio-mem", name: "Memory", argv: ["npx", "-y", "@modelcontextprotocol/server-memory@2.2.3"], env: [], folders: [], network: true });
    assert.equal(saved.ok, true);
    const off = await b.mcp.tools("stdio-mem");
    assert.equal(off.ok, false);
    await b.connections.setEnabled(true);
    const tools = await b.mcp.tools("stdio-mem");
    assert.ok(tools.ok && tools.tools.length > 0);
    const listed = await b.localMcp.list();
    assert.ok(listed.ok && listed.items[0].running === true);
    const call = await b.mcp.call("stdio-mem", "search", { query: "x" });
    assert.ok(call.ok && call.text.includes("local connector Memory"));
    assert.deepEqual(await b.localMcp.stop("stdio-mem"), { ok: true, stopped: true });
    assert.deepEqual(await b.localMcp.remove("stdio-mem"), { ok: true, removed: true });
  });
});
