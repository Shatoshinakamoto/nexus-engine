// File: claude-ui/tests/runtimeLoad.test.ts
// Purpose: NED-10: the "CPU threads" field writes one real option of `nexus-runtime serve`, and options that no runtime
//          ever had (GPU share, number of models) are left out of the start command. The fields for scoring on this
//          computer check what is typed, and every option that Settings writes exists in the program.
// Security references: CWE-20 (strict number check), CWE-88 (arguments are only removed, never rewritten).
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { ROUTER9_FLAG } from "../src/lib/proxyEngines.ts";
import {
  BENCH_KEY_FLAG,
  BENCH_RESULTS_FLAG,
  cpuThreadsFromArgs,
  parseBenchKey,
  parseBenchResults,
  parseCpuThreads,
  textOptionFromArgs,
  withCpuThreads,
  withTextOption,
} from "../src/lib/runtimeLoad.ts";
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
  for (const f of [BENCH_KEY_FLAG, BENCH_RESULTS_FLAG]) assert.ok(flags.includes(f.slice(2)), f);
  for (const f of flags) assert.match(serve, new RegExp(`\\b${f.replaceAll("-", "_")}:`), `--${f}`);
});

test("the option for the 9router endpoint exists in nexus-proxy", () => {
  const main = readFileSync(new URL("../../crates/nexus-proxy/src/main.rs", import.meta.url), "utf8");
  assert.match(main, new RegExp(`pub ${ROUTER9_FLAG.slice(2)}: bool`));
});

test("the fields for scoring on this computer check the key and the folder and keep the other options", () => {
  const key = "AB".repeat(32);
  assert.deepEqual(parseBenchKey(` ${key} `), { ok: true, value: key.toLowerCase() });
  assert.deepEqual(parseBenchKey(""), { ok: true, value: "" });
  for (const bad of ["ab", `${key}00`, "g".repeat(64), "--host 0.0.0.0"]) assert.equal(parseBenchKey(bad).ok, false, bad);
  for (const good of ["/data/my results", "C:\\results", "D:/results", "\\\\server\\share"]) assert.deepEqual(parseBenchResults(good), { ok: true, value: good });
  for (const bad of ["results", "~/results", "--host", "/x\u0000y", `/${"a".repeat(480)}`]) assert.equal(parseBenchResults(bad).ok, false, bad);

  const base = ["--cpu-threads", "2", BENCH_RESULTS_FLAG, "/old", "--enable-p2p-control"];
  const set = withTextOption(base, BENCH_RESULTS_FLAG, "/data/my results");
  // One item, so a value never becomes an option of its own.
  assert.deepEqual(set, ["--cpu-threads", "2", "--enable-p2p-control", `${BENCH_RESULTS_FLAG}=/data/my results`]);
  assert.equal(textOptionFromArgs(base, BENCH_RESULTS_FLAG), "/old");
  assert.equal(textOptionFromArgs(set, BENCH_RESULTS_FLAG), "/data/my results");
  assert.equal(textOptionFromArgs(set, BENCH_KEY_FLAG), "");
  assert.deepEqual(withTextOption(set, BENCH_RESULTS_FLAG, ""), ["--cpu-threads", "2", "--enable-p2p-control"]);
});
