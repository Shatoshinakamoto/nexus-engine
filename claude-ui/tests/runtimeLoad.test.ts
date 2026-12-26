// File: claude-ui/tests/runtimeLoad.test.ts
// Purpose: NED-10: the "CPU threads" field writes one real option of `nexus-runtime serve`, and options that no runtime
//          ever had (GPU share, number of models) are left out of the start command.
// Security references: CWE-20 (strict number check), CWE-88 (arguments are only removed, never rewritten).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { cpuThreadsFromArgs, parseCpuThreads, withCpuThreads } from "../src/lib/runtimeLoad.ts";
import { runtimeArgs } from "../src/shared/launch.ts";

test("NED-10: the CPU threads field keeps to 1..64 and touches only its own option", () => {
  const base = ["--ram-budget-mb", "8192", "--cpu-threads=2", "--enable-p2p-control"];
  assert.equal(cpuThreadsFromArgs(base), 2);
  const set = withCpuThreads(base, 8);
  assert.deepEqual(set, ["--ram-budget-mb", "8192", "--enable-p2p-control", "--cpu-threads", "8"]);
  assert.equal(cpuThreadsFromArgs(set), 8);
  assert.deepEqual(withCpuThreads(set, null), ["--ram-budget-mb", "8192", "--enable-p2p-control"]);
  assert.deepEqual(parseCpuThreads(""), { ok: true, value: null });
  assert.deepEqual(parseCpuThreads("64"), { ok: true, value: 64 });
  for (const bad of ["0", "65", "257", "-1", "1.5", "1e1", "8; rm", "0x8"]) assert.equal(parseCpuThreads(bad).ok, false, bad);
  for (const bad of [["--cpu-threads"], ["--cpu-threads", "x"], ["--cpu-threads=99"]]) assert.equal(cpuThreadsFromArgs(bad), null);
});

test("NED-10: options the runtime never had are left out of the start, everything else stays in place", () => {
  const saved = ["--max-sessions", "2", "--gpu-share-pct", "50", "--cpu-threads", "4", "--max-concurrent-models=3", "--gpu-share-pct", "--enable-p2p-control"];
  assert.deepEqual(runtimeArgs(saved), ["--max-sessions", "2", "--cpu-threads", "4", "--enable-p2p-control"]);
  assert.deepEqual(runtimeArgs([]), []);
});

/** The page may only write options that the program has: each one must be an argument of `Commands::Serve`. */
test("every runtime option the Settings page writes exists in nexus-runtime serve", () => {
  const main = readFileSync(new URL("../../crates/nexus-runtime/src/main.rs", import.meta.url), "utf8");
  const start = main.indexOf("    Serve {");
  const serve = main.slice(start, main.indexOf("\n    },", start));
  const lib = readFileSync(new URL("../src/lib/runtimeLoad.ts", import.meta.url), "utf8");
  const flags = [...new Set([...lib.matchAll(/_FLAG = "--([a-z0-9-]+)"/g)].map((m) => m[1]!))];
  assert.ok(flags.length >= 4, flags.join(" "));
  for (const f of flags) assert.match(serve, new RegExp(`\\b${f.replaceAll("-", "_")}:`), `--${f}`);
});
