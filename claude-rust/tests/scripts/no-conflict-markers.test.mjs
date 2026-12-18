/**
 * File: claude-rust/tests/scripts/no-conflict-markers.test.mjs
 * Purpose: Fails when a file tracked by git still contains merge-conflict markers (a line that starts with seven
 *          "<" or ">" characters followed by a space). A marker that slipped into the Windows installer fragment
 *          stopped every installer build (W7 finding), so this check runs with the normal tests.
 * Run: npm --prefix claude-rust test (Node.js built-in test runner; no dependencies).
 * Security: integrity of committed files (NIST SI-7, CM-3); the scan only reads files named by `git ls-files`
 *           and never runs anything from them.
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const repo = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..");
const BINARY = /\.(png|jpg|jpeg|gif|ico|icns|woff2?|ttf|zip|gz|tgz|db|sqlite|gguf|safetensors|nxm|exe|dll|so|pdf)$/i;
const MARKER = /^(<{7} |>{7} )/m;

/** The repository's tracked files, or null when this is not a git checkout (a source archive). */
function trackedFiles() {
  try {
    return execFileSync("git", ["ls-files", "-z"], { cwd: repo, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 }).split("\0").filter(Boolean);
  } catch {
    return null;
  }
}

test("no tracked file contains merge-conflict markers", (t) => {
  const files = trackedFiles();
  if (!files) return t.skip("not a git checkout");
  const bad = [];
  for (const f of files) {
    if (f.startsWith("HistoryTest/") || BINARY.test(f)) continue;
    const path = join(repo, f);
    try {
      if (statSync(path).size > 8 * 1024 * 1024) continue;
      if (MARKER.test(readFileSync(path, "utf8"))) bad.push(f);
    } catch {
      // A tracked file that is missing or unreadable is not this check's concern.
    }
  }
  assert.deepEqual(bad, [], `conflict markers in: ${bad.join(", ")}`);
});

test("the Windows installer fragment is well-formed enough to build (no markers, one Wix root)", () => {
  const text = readFileSync(join(repo, "claude-rust", "src-tauri", "windows", "msi-install-dir.wxs"), "utf8");
  assert.doesNotMatch(text, MARKER);
  assert.equal((text.match(/<Wix[ >]/g) ?? []).length, 1);
  assert.equal((text.match(/<SetDirectory /g) ?? []).length, 1, "one SetDirectory");
});
