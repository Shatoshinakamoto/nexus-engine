/**
 * File: claude-electron/test/approvals-audit-stores.test.ts
 * Purpose: Unit tests for native approvals (./src/main/approvals.ts), the hash-chained audit log
 *          (./src/main/audit-log.ts), the settings store, the write-only key store, the encrypted vault and the
 *          file helpers.
 * Inputs: scripted dialog answers, tampered log lines, damaged or newer settings files, copied vault slots, a
 *         locked fake keyring, symbolic links planted at data paths.
 * Security: covers plan sections 4.3 (approvals bound to a digest, 120 s expiry, fail closed), 4.7 (read-only newer
 *           settings, AAD-bound vault slots), 9 (no weak key storage) and NIST AU-9/AU-10 (tamper-evident log);
 *           CWE-862, CWE-451, CWE-636, CWE-345, CWE-312, CWE-522, CWE-59, CWE-276, CWE-362.
 * Dependencies: node:test, node:assert, node:fs; test/support/fakes.ts.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { defaultConfig } from "../../claude-ui/src/shared/config.ts";
import { requestDigest } from "../../claude-ui/src/shared/audit.ts";
import { Approvals, NEXT_PAGE_LABEL, quote } from "../src/main/approvals.ts";
import { archivePath, AuditLog, nodeSha256Hex, parseAuditLine } from "../src/main/audit-log.ts";
import { ConfigStore } from "../src/main/config-store.ts";
import { BridgeError } from "../src/main/errors.ts";
import { ensurePrivateDir, readTextCapped, writeFileAtomic } from "../src/main/fsutil.ts";
import { SecretStore } from "../src/main/keychain.ts";
import { MAX_PENDING_APPROVALS } from "../src/main/limits.ts";
import { Vault } from "../src/main/vault.ts";
import { fakeCipher, scriptedDialog, tempDir } from "./support/fakes.ts";

const isCode = (code: string) => (e: unknown) => e instanceof BridgeError && e.code === code;
const mode = (p: string) => statSync(p).mode & 0o777;

/* ------------------------------------------------------------------ approvals */

test("approvals record each decision with the digest of the exact request", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const audit = await AuditLog.open({ path: join(dir, "audit.jsonl") });
  const dialog = scriptedDialog([true, false, "throw"]);
  const a = new Approvals(dialog, audit);
  const req = { action: "proxy.toolsExecute", target: "fs:write", title: "Run the tool fs:write?", detail: ["Risk: writes data"], body: { method: "POST", path: "/nexus/tools/execute", body: { tool_name: "fs:write" } } };
  const allowed = await a.request(req);
  assert.equal(allowed.decision, "allowed");
  assert.equal(allowed.digest, await requestDigest("proxy.toolsExecute", req.body, nodeSha256Hex));
  assert.match(dialog.asked[0].detail, new RegExp(`Request ${allowed.digest.slice(0, 12)}`));
  const other = await a.request({ ...req, body: { ...req.body, body: { tool_name: "fs:delete" } } });
  assert.equal(other.decision, "declined");
  assert.notEqual(other.digest, allowed.digest, "a different request has a different digest");
  const broken = await a.request(req);
  assert.equal(broken.decision, "declined", "a dialog error never counts as consent");
  const entries = await audit.list(10);
  assert.deepEqual(entries.map((e) => e.decision), ["declined", "declined", "allowed"]);
  assert.equal(entries[2].digest, allowed.digest);
  assert.equal((await audit.verify()).ok, true);
});

test("an unanswered approval expires and only one dialog shows at a time", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const audit = await AuditLog.open({ path: join(dir, "audit.jsonl") });
  const dialog = scriptedDialog(["hang", true, true]);
  const a = new Approvals(dialog, audit, 50);
  const req = { action: "config.reset", target: "settings", title: "Reset?", detail: [], body: { reset: true } };
  const results = await Promise.all([a.request(req), a.request(req), a.request(req)]);
  assert.deepEqual(results.map((r) => r.decision), ["expired", "allowed", "allowed"]);
  assert.equal(dialog.maxOpen, 1, "dialogs are shown one after another");
  assert.equal((await audit.list(1))[0].decision, "allowed");
  assert.equal((await audit.list(3))[2].detail, "No answer within 120 seconds");
});

test("at most 5 approvals can wait", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const audit = await AuditLog.open({ path: join(dir, "audit.jsonl") });
  const a = new Approvals(scriptedDialog(Array(10).fill("hang")), audit, 200);
  const req = { action: "secrets.remove", target: "K", title: "Remove?", detail: [], body: { name: "K" } };
  const waiting = Array.from({ length: MAX_PENDING_APPROVALS }, () => a.request(req));
  await assert.rejects(a.request(req), isCode("E_BUSY"));
  await Promise.all(waiting);
});

test("a long request is shown on pages with the allow button only on the last page (CWE-451)", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const audit = await AuditLog.open({ path: join(dir, "audit.jsonl") });
  const dialog = scriptedDialog([true, true, true]);
  const a = new Approvals(dialog, audit);
  const detail = [...Array.from({ length: 20 }, (_, i) => `change ${i + 1}`), "x".repeat(650)];
  const r = await a.request({ action: "config.set", target: "settings", title: "Save these settings?", detail, body: { n: 1 }, allowLabel: "Save" });
  assert.equal(r.decision, "allowed");
  assert.deepEqual(dialog.asked.map((q) => q.allowLabel), [NEXT_PAGE_LABEL, "Save"], "two pages: Next page, then Save");
  assert.match(dialog.asked[0].detail, /^change 1\n/);
  assert.match(dialog.asked[0].detail, /Page 1 of 2/);
  assert.match(dialog.asked[1].detail, /Page 2 of 2/);
  // Nothing is cut: every change and every character of the long line is on a page.
  const shown = dialog.asked.map((q) => q.detail).join("\n");
  for (let i = 1; i <= 20; i++) assert.match(shown, new RegExp(`^change ${i}$`, "m"));
  assert.equal((shown.match(/x/g) ?? []).length, 650);
  assert.doesNotMatch(shown, /…/);
});

test("Cancel on an early page declines, and a request too long to show is refused and recorded", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const audit = await AuditLog.open({ path: join(dir, "audit.jsonl") });
  const dialog = scriptedDialog([false]);
  const a = new Approvals(dialog, audit);
  const pages2 = Array.from({ length: 13 }, (_, i) => `line ${i}`);
  const declined = await a.request({ action: "config.set", target: "settings", title: "Save?", detail: pages2, body: {} });
  assert.equal(declined.decision, "declined");
  assert.equal(dialog.asked.length, 1, "the second page is never shown after Cancel");
  const tooLong = Array.from({ length: 97 }, (_, i) => `line ${i}`);
  await assert.rejects(a.request({ action: "config.set", target: "settings", title: "Save?", detail: tooLong, body: {} }), isCode("E_TOO_LARGE"));
  assert.equal(dialog.asked.length, 1, "nothing is shown for a request that does not fit");
  const [last] = await audit.list(1);
  assert.equal(last.decision, "declined");
  assert.equal(last.detail, "Refused: too long to show in full (97 lines)");
});

test("a long question is also shown in full in the details", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const audit = await AuditLog.open({ path: join(dir, "audit.jsonl") });
  const dialog = scriptedDialog([true]);
  const a = new Approvals(dialog, audit);
  const name = "n".repeat(200);
  await a.request({ action: "proxy.toolsExecute", target: name, title: `Run the tool ${name}?`, detail: ["Risk: writes data"], body: {} });
  assert.ok(dialog.asked[0].message.endsWith("…"), "the title line is shortened");
  assert.ok(dialog.asked[0].detail.replace(/\n {2}/g, "").includes(`Question in full: Run the tool ${name}?`));
});

test("the approvals inbox lists waiting confirmations and can only decline them", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const audit = await AuditLog.open({ path: join(dir, "audit.jsonl") });
  const dialog = scriptedDialog(["hang", "hang"]);
  const seen: number[] = [];
  const a = new Approvals(dialog, audit, 60_000, (items) => seen.push(items.length));
  const req = { action: "secrets.remove", target: "K", title: "Remove the key K?", detail: [], body: { name: "K" } };
  const first = a.request(req);
  const second = a.request({ ...req, title: "Remove the key L?", target: "L" });
  await new Promise((r) => setImmediate(r));
  const pending = a.pending();
  assert.deepEqual(pending.map((p) => [p.title, p.shown]), [["Remove the key K?", true], ["Remove the key L?", false]]);
  assert.match(pending[0].id, /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  // Declining the queued one: it is never shown.
  assert.equal(a.decline(pending[1].id), true);
  assert.equal(a.decline(pending[1].id), false, "only once");
  assert.equal(a.decline("not-an-id"), false);
  // Declining the one on screen closes it.
  assert.equal(a.decline(pending[0].id), true);
  const [r1, r2] = await Promise.all([first, second]);
  assert.deepEqual([r1.decision, r2.decision], ["declined", "declined"]);
  assert.equal(r1.entry.detail, "Declined in Activity");
  assert.equal(dialog.asked.length, 1, "the queued confirmation was never shown");
  assert.deepEqual(a.pending(), []);
  assert.ok(seen.length >= 4 && seen.at(-1) === 0, "every change was reported, ending empty");
});

test("quoted values cannot add lines or reverse text", () => {
  // Bidirectional and line-separator characters are written as escapes so this file itself contains none (CWE-451).
  assert.equal(quote("evil\nAllow?\r\nYes"), "evil Allow? Yes");
  assert.equal(quote("abc\u202edcba\u2066x\u2069\u2028y"), "abc dcba x y");
  assert.equal(quote("x".repeat(200), 10), `${"x".repeat(9)}…`);
  assert.equal(quote({ a: 1 }), '{"a":1}');
});

/* ------------------------------------------------------------------ audit log */

test("the audit log is append-only, owner-only and detects edits", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const path = join(dir, "audit.jsonl");
  const seen: number[] = [];
  const log = await AuditLog.open({ path, onEntry: (e) => seen.push(e.seq) });
  for (let i = 0; i < 4; i++) await log.append({ action: "services.start", target: "proxy", decision: "auto", detail: `start ${i}\nforged line`, digest: "0".repeat(64) });
  assert.deepEqual(seen, [1, 2, 3, 4]);
  if (process.platform !== "win32") assert.equal(mode(path), 0o600);
  assert.equal((await log.list(2))[0].seq, 4, "newest first");
  assert.doesNotMatch(readFileSync(path, "utf8").split("\n")[0], /\\n/, "control characters are removed before writing");
  assert.deepEqual(await log.verify(), { ok: true, entries: 4, brokenAt: null });

  const lines = readFileSync(path, "utf8").split("\n");
  lines[1] = lines[1].replace("start 1", "start X");
  writeFileSync(path, lines.join("\n"));
  const broken = await log.verify();
  assert.equal(broken.ok, false);
  assert.equal(broken.brokenAt, 3, "the entry after the edited one no longer links");

  lines[1] = "{not json";
  writeFileSync(path, lines.join("\n"));
  assert.equal((await log.verify()).brokenAt, 2);
  assert.equal(parseAuditLine('{"seq":1}'), null);
});

test("rotation keeps the chain unbroken across files", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const path = join(dir, "audit.jsonl");
  let log = await AuditLog.open({ path, rotateBytes: 600, keepFiles: 3 });
  for (let i = 0; i < 8; i++) await log.append({ action: "app.openExternal", target: "https://github.com/x", decision: "auto", detail: "Opened", digest: "0".repeat(64) });
  assert.ok(existsSync(archivePath(path, 1)), "the log rotated");
  assert.equal((await log.verify()).ok, true);
  // Re-open (app restart) and continue.
  log = await AuditLog.open({ path, rotateBytes: 600, keepFiles: 3 });
  const next = await log.append({ action: "services.stop", target: "proxy", decision: "auto", detail: "App closed", digest: "0".repeat(64) });
  assert.equal(next.seq, 9);
  assert.equal((await log.verify()).ok, true);
});

/* ------------------------------------------------------------------ settings */

test("settings: defaults on first run, damaged files kept aside, newer files never overwritten", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const hist = join(dir, "config-history");
  mkdirSync(hist);
  const path = join(dir, "claude-desktop.json");
  const first = await ConfigStore.open(path, hist);
  assert.deepEqual(first.get(), defaultConfig());
  if (process.platform !== "win32") assert.equal(mode(path), 0o600);

  writeFileSync(path, "{ broken");
  const damaged = await ConfigStore.open(path, hist, () => 42);
  assert.match(damaged.startupWarning ?? "", /not valid JSON/);
  assert.ok(existsSync(join(dir, "claude-desktop.invalid-42.json")));

  const newer = JSON.stringify({ version: 2, future: true });
  writeFileSync(path, newer);
  const ro = await ConfigStore.open(path, hist);
  assert.match(ro.readOnlyReason ?? "", /newer NEXUS Desktop/);
  await assert.rejects(ro.save(defaultConfig()), isCode("E_NOT_ALLOWED"));
  assert.equal(readFileSync(path, "utf8"), newer, "the newer file is untouched");
});

test("settings: saves are validated, atomic and keep 10 history copies", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const hist = join(dir, "config-history");
  mkdirSync(hist);
  let n = 0;
  const store = await ConfigStore.open(join(dir, "claude-desktop.json"), hist, () => 1_800_000_000_000 + n++ * 1000);
  const changes: string[] = [];
  store.onChange((c, prev) => changes.push(`${prev.appearance.theme}->${c.appearance.theme}`));
  await assert.rejects(store.save({ ...defaultConfig(), services: { ...defaultConfig().services, proxy: { ...defaultConfig().services.proxy, args: ["--host=0.0.0.0"] } } }), isCode("E_BAD_REQUEST"));
  for (let i = 0; i < 12; i++) {
    const c = defaultConfig();
    c.appearance.theme = i % 2 ? "dark" : "light";
    await store.save(c);
  }
  assert.equal(readdirSync(hist).length, 10);
  assert.equal(changes.length, 12);
  assert.equal(store.get().appearance.theme, "dark");
  assert.equal(readdirSync(dir).filter((f) => f.endsWith(".tmp")).length, 0, "no temporary files left");
});

/* ------------------------------------------------------------------ keys */

test("keys are write-only and never stored without a real keyring", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const cipher = fakeCipher(true);
  const path = join(dir, "secrets.json");
  const store = new SecretStore(path, cipher, () => 1000);
  await store.set("HF_TOKEN", "hf_supersecretvalue123");
  assert.deepEqual(await store.list(), [{ name: "HF_TOKEN", setAt: 1000 }]);
  assert.doesNotMatch(readFileSync(path, "utf8"), /hf_supersecretvalue123/, "the value is never written in the clear");
  assert.equal(await store.get("HF_TOKEN"), "hf_supersecretvalue123", "the shell itself can read it for a launch");
  for (const bad of ["", "a b", "../x", "x".repeat(65), "__proto__!"]) await assert.rejects(store.set(bad, "v"), isCode("E_BAD_REQUEST"), bad);
  await assert.rejects(store.set("BIG", "x".repeat(16 * 1024 + 1)), isCode("E_TOO_LARGE"));
  cipher.setAvailable(false);
  await assert.rejects(store.set("OTHER", "v"), isCode("E_KEYCHAIN"));
  await assert.rejects(store.get("HF_TOKEN"), isCode("E_KEYCHAIN"));
  assert.equal(await store.remove("HF_TOKEN"), true);
  assert.equal(await store.remove("HF_TOKEN"), false);
});

/* ------------------------------------------------------------------ vault */

test("the vault encrypts each slot, binds it to its name and fails closed", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const vdir = join(dir, "vault");
  mkdirSync(vdir);
  const keyPath = join(dir, "vault-key.bin");
  const cipher = fakeCipher(true);
  const v = new Vault(vdir, keyPath, cipher);
  assert.equal(await v.read("ledger"), null);
  // Two first writes to different slots at once must share one key (CWE-362).
  await Promise.all([v.write("conversations", [{ id: "c1", title: "Private talk" }]), v.write("ledger", [{ day: "2026-11-23", saved: 5 }])]);
  const reopened = new Vault(vdir, keyPath, cipher);
  assert.deepEqual(await reopened.read("conversations"), [{ id: "c1", title: "Private talk" }]);
  assert.deepEqual(await reopened.read("ledger"), [{ day: "2026-11-23", saved: 5 }]);
  const raw = readFileSync(join(vdir, "conversations.enc"), "utf8");
  assert.doesNotMatch(raw, /Private talk/);
  assert.equal(JSON.parse(raw).alg, "A256GCM");

  copyFileSync(join(vdir, "conversations.enc"), join(vdir, "prompts.enc"));
  await assert.rejects(reopened.read("prompts"), isCode("E_VAULT"), "a slot copied under another name does not open");
  const env = JSON.parse(raw);
  env.ct = Buffer.from(Buffer.from(env.ct, "base64").map((b, i) => (i === 3 ? b ^ 1 : b))).toString("base64");
  writeFileSync(join(vdir, "ledger.enc"), JSON.stringify(env));
  await assert.rejects(reopened.read("ledger"), isCode("E_VAULT"), "a changed byte fails authentication");
  await assert.rejects(Promise.resolve().then(() => v.write("../evil" as never, 1)), isCode("E_BAD_REQUEST"));
  await assert.rejects(Promise.resolve().then(() => v.write("workflows", "x".repeat(8 * 1024 * 1024 + 1))), isCode("E_TOO_LARGE"));
  const locked = new Vault(vdir, keyPath, fakeCipher(false));
  await assert.rejects(locked.read("conversations"), isCode("E_KEYCHAIN"));
});

/* ------------------------------------------------------------------ files */

test("data folders and files are owner-only and symlinks are refused", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  if (process.platform === "win32") return;
  const sub = join(dir, "data");
  mkdirSync(sub, { mode: 0o755 });
  await ensurePrivateDir(sub);
  assert.equal(mode(sub), 0o700, "an existing folder is tightened");
  symlinkSync(sub, join(dir, "link"));
  await assert.rejects(ensurePrivateDir(join(dir, "link")), /symbolic link/);
  await writeFileAtomic(join(sub, "f.json"), "{}");
  assert.equal(mode(join(sub, "f.json")), 0o600);
  writeFileSync(join(dir, "target.txt"), "outside");
  symlinkSync(join(dir, "target.txt"), join(sub, "planted.json"));
  await assert.rejects(readTextCapped(join(sub, "planted.json"), 100), "a planted symlink is not followed");
  await assert.rejects(readTextCapped(join(dir, "target.txt"), 3), /larger than/);
  assert.equal(await readTextCapped(join(sub, "missing.json"), 10), null);
});
