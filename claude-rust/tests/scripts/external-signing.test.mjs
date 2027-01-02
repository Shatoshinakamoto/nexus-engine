/**
 * File: claude-rust/tests/scripts/external-signing.test.mjs
 * Purpose: Unit tests of claude-rust/scripts/external-signing.mjs, which checks installers signed by SignPath after the
 *          build and rewrites the manifest. The rules are pure functions and are tested here on any platform; the
 *          Windows-only parts (msiexec /a, Get-AuthenticodeSignature) run in the CI job and on the owner's PC.
 * Run: npm --prefix claude-rust test (Node.js built-in test runner; no dependencies).
 * Security: negative tests for the fail-closed rules: wrong or look-alike publisher, self-issued or untimestamped
 *           signatures, changed or extra files, already-signed or updater builds (CWE-347, CWE-345, CWE-20, CWE-22).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  MUST_BE_SIGNED,
  PRODUCT_NAME,
  appVersion,
  checkUnsignedManifest,
  SIGNATURE_TABLES,
  commonName,
  compareContents,
  compareDatabases,
  parseIdt,
  judgeExternal,
  judgeVersionInfo,
  locate,
  parseVerifyArgs,
  signedManifest,
  sumsText,
} from "../../scripts/external-signing.mjs";

const script = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "scripts", "external-signing.mjs");
const SP = "CN=SignPath Foundation, O=SignPath Foundation, L=Lewes, S=Delaware, C=US";
const THUMB = "0123456789ABCDEF0123456789ABCDEF01234567";
const good = { status: "Valid", subject: SP, thumbprint: THUMB, selfIssued: false, timestamped: true };
const expect = { publisher: "SignPath Foundation", thumbprint: null };
const h = (c) => c.repeat(64);
const manifest = () => ({
  app: "NEXUS Desktop",
  version: "0.1.0",
  platform: "win32-x64",
  signed: false,
  selfSigned: false,
  updater: null,
  signatures: [],
  installers: [{ file: "nexus-desktop_0.1.0_x64_en-US.msi", built: "NEXUS Desktop_0.1.0_x64_en-US.msi", type: "msi", bytes: 10, sha256: h("a") }],
  sbom: { file: "nexus-desktop-0.1.0.cdx.json", sha256: h("b") },
});

test("the app version comes from [workspace.package] and must be plain x.y.z", () => {
  assert.equal(appVersion('[package]\nversion = "9.9.9"\n[workspace.package]\nversion = "0.1.0"\nedition = "2021"\n'), "0.1.0");
  assert.equal(appVersion(readFileSync(join(dirname(script), "..", "Cargo.toml"), "utf8")).split(".").length, 3, "the real file parses");
  for (const bad of ['[workspace.package]\nversion = "0.1.0-beta"\n', '[workspace.package]\nedition = "2021"\n[x]\nversion = "1.2.3"\n', 'version = "1.2.3"\n', '[workspace.package]\nversion = "1.2.3\\"; x"\n']) {
    assert.throws(() => appVersion(bad), /workspace.package/, bad);
  }
  const r = spawnSync(process.execPath, [script, "version"], { encoding: "utf8" });
  assert.equal(r.status, 0);
  assert.match(r.stdout, /^\d+\.\d+\.\d+\n$/);
});

test("verify options: absolute paths, a plain publisher name, an optional 40-hex thumbprint", () => {
  const base = ["--unsigned", "/u", "--signed", "/s", "--out", "/o", "--publisher", "SignPath Foundation"];
  // resolve(): on Windows "/u" becomes "C:\\u" (found on the owner's PC, 2026-11-24).
  assert.deepEqual(parseVerifyArgs(base), { unsigned: resolve("/u"), signed: resolve("/s"), out: resolve("/o"), publisher: "SignPath Foundation", thumbprint: null, test: false });
  const t = parseVerifyArgs([...base.slice(0, 6), "--test-signing"]);
  assert.equal(t.test, true);
  assert.equal(t.publisher, null);
  assert.throws(() => parseVerifyArgs([...base, "--test-signing"]), /takes no --publisher/);
  assert.throws(() => parseVerifyArgs([...base.slice(0, 6), "--test-signing", "--test-signing"]), /twice/);
  assert.equal(parseVerifyArgs([...base, "--thumbprint", THUMB.toLowerCase()]).thumbprint, THUMB);
  assert.throws(() => parseVerifyArgs(base.slice(0, 6)), /--publisher is required/);
  assert.throws(() => parseVerifyArgs(["--unsigned", "rel", ...base.slice(2)]), /absolute/);
  assert.throws(() => parseVerifyArgs([...base, "--out", "/x"]), /twice/);
  assert.throws(() => parseVerifyArgs([...base, "--sign", "1"]), /unknown option/);
  assert.throws(() => parseVerifyArgs([...base, "--thumbprint"]), /needs a value/);
  assert.throws(() => parseVerifyArgs([...base, "--thumbprint", "abc"]), /40 hex/);
  assert.throws(() => parseVerifyArgs([...base.slice(0, 7), "Sign\nPath"]), /common name/);
  const r = spawnSync(process.execPath, [script, "verify", ...base], { encoding: "utf8" });
  assert.equal(r.status, 1, "fails closed");
  if (process.platform !== "win32") assert.match(r.stderr, /Windows only/);
});

test("the common name is read as one value, quotes and all", () => {
  assert.equal(commonName(SP), "SignPath Foundation");
  assert.equal(commonName('CN="Name, With Comma", O=x'), "Name, With Comma");
  assert.equal(commonName('CN="Say ""hi""", O=x'), 'Say "hi"');
  assert.equal(commonName('O="x, CN=SignPath Foundation", CN=Evil'), "Evil", "a CN inside a quoted O does not count");
  assert.equal(commonName("O=SignPath Foundation"), null);
  assert.equal(commonName("CN=a, CN=b"), null, "two CNs are ambiguous");
  assert.equal(commonName('CN="unterminated'), null);
  assert.equal(commonName(undefined), null);
});

test("only a Valid, timestamped signature by the exact publisher is accepted", () => {
  judgeExternal(expect, "f", good);
  judgeExternal({ ...expect, thumbprint: THUMB }, "f", { ...good, thumbprint: THUMB.toLowerCase() });
  const cases = [
    [{ ...good, status: "UnknownError" }, /UnknownError, not Valid/],
    [{ ...good, status: "HashMismatch" }, /HashMismatch/],
    [{ ...good, status: "NotSigned" }, /NotSigned/],
    [{ ...good, selfIssued: true }, /self-issued/],
    [{ ...good, subject: "CN=SignPath Foundation Fake, O=x" }, /not "SignPath Foundation"/],
    [{ ...good, subject: "CN=signpath foundation" }, /not "SignPath Foundation"/],
    [{ ...good, subject: 'O="CN=SignPath Foundation"' }, /unreadable name/],
    [{ ...good, timestamped: false }, /no timestamp/],
    [null, /missing/],
  ];
  for (const [s, re] of cases) assert.throws(() => judgeExternal(expect, "f", s), re);
  assert.throws(() => judgeExternal({ ...expect, thumbprint: "F".repeat(40) }, "f", good), /another certificate/);
});

test("signed programs must carry the product name and the build's version", () => {
  judgeVersionInfo("0.1.0", "f", { productName: PRODUCT_NAME, productVersion: "0.1.0" });
  assert.throws(() => judgeVersionInfo("0.1.0", "f", { productName: "", productVersion: "0.1.0" }), /product name/);
  assert.throws(() => judgeVersionInfo("0.1.0", "f", { productName: PRODUCT_NAME, productVersion: "0.1.0.0" }), /product version/);
  assert.throws(() => judgeVersionInfo("0.1.0", "f", null), /product name/);
});

test("only an unsigned Windows MSI build without update packages is taken", () => {
  checkUnsignedManifest(manifest());
  const bad = [
    [(m) => (m.platform = "linux-x64"), /not Windows/],
    [(m) => (m.signed = true), /already signed/],
    [(m) => (m.updater = { endpoints: [] }), /update packages/],
    [(m) => (m.version = "0.1"), /x\.y\.z/],
    [(m) => (m.installers = []), /no installer/],
    [(m) => (m.installers[0].type = "nsis"), /only MSI/],
    [(m) => (m.installers[0].file = "..\\x.msi"), /not allowed/],
    [(m) => (m.installers[0].file = "a b.msi"), /not allowed/],
    [(m) => (m.installers[0].sha256 = "x"), /no sha256/],
    [(m) => (m.installers[0].update = { file: "x" }), /update package/],
    [(m) => (m.sbom = { file: "../sbom.json" }), /SBOM/],
  ];
  for (const [edit, re] of bad) {
    const m = manifest();
    edit(m);
    assert.throws(() => checkUnsignedManifest(m), re);
  }
  assert.throws(() => checkUnsignedManifest(null), /not an object/);
});

test("each program to sign is found exactly once inside the unpacked MSI", () => {
  const files = ["PFiles64/NEXUS Desktop/nexus-desktop.exe", "PFiles64/NEXUS Desktop/bin/nexus-proxy.exe", "PFiles64/NEXUS Desktop/bin/nexus-runtime.exe", "PFiles64/NEXUS Desktop/bin/nexus-s2-converter.exe", "PFiles64/NEXUS Desktop/bin/nexus-docconv.exe", "PFiles64/NEXUS Desktop/gateway/nexus-gateway.exe"];
  const found = locate(files, MUST_BE_SIGNED);
  assert.equal(found.get("bin/nexus-proxy.exe"), files[1]);
  assert.throws(() => locate(files.slice(1), MUST_BE_SIGNED), /exactly one nexus-desktop\.exe.*found 0/);
  assert.throws(() => locate([...files, "other/nexus-desktop.exe"], MUST_BE_SIGNED), /found 2/);
  assert.throws(() => locate(["x/evilbin/nexus-proxy.exe"], ["bin/nexus-proxy.exe"]), /found 0/, "a path ending only counts at a folder boundary");
});

test("the service may only add signatures to the named programs", () => {
  const before = new Map([["a/nexus-desktop.exe", h("1")], ["a/gateway/nexus-gateway.exe", h("2")], ["a/res.json", h("3")]]);
  const signable = new Set(["a/nexus-desktop.exe"]);
  compareContents(before, new Map([...before, ["a/nexus-desktop.exe", h("9")]]), signable);
  assert.throws(() => compareContents(before, new Map([...before, ["a/nexus-desktop.exe", h("9")], ["a/extra.dll", h("4")]]), signable), /added: a\/extra\.dll/);
  const removed = new Map([...before, ["a/nexus-desktop.exe", h("9")]]);
  removed.delete("a/res.json");
  assert.throws(() => compareContents(before, removed, signable), /removed: a\/res\.json/);
  assert.throws(() => compareContents(before, new Map([...before, ["a/nexus-desktop.exe", h("9")], ["a/gateway/nexus-gateway.exe", h("8")]]), signable), /must not change were changed.*nexus-gateway/);
  assert.throws(() => compareContents(before, before, signable), /should have been signed are unchanged/);
});

test("the signed manifest and SHA256SUMS describe the signed files", () => {
  const m = manifest();
  const signing = { service: "SignPath", publisher: "SignPath Foundation", thumbprint: THUMB, pinnedThumbprint: false };
  const sigs = [{ file: m.installers[0].file, method: "external", status: "Valid", subject: SP, thumbprint: THUMB, timestamped: true }];
  const next = signedManifest(m, signing, sigs, new Map([[m.installers[0].file, { bytes: 20, sha256: h("c") }]]), ["gateway/nexus-gateway.exe"]);
  assert.equal(next.signed, true);
  assert.equal(next.selfSigned, false);
  assert.deepEqual(next.signing, signing);
  assert.deepEqual(next.unsignedContents, ["gateway/nexus-gateway.exe"]);
  assert.equal(next.installers[0].sha256, h("c"));
  assert.equal(next.installers[0].unsignedSha256, h("a"));
  assert.equal(next.installers[0].bytes, 20);
  assert.equal(m.signed, false, "the input is not changed");
  assert.throws(() => signedManifest(m, signing, sigs, new Map(), []), /was not signed/);
  assert.equal(sumsText(next, h("d")), `${h("c")}  nexus-desktop_0.1.0_x64_en-US.msi\n${h("b")}  nexus-desktop-0.1.0.cdx.json\n${h("d")}  package-manifest.json\n`);
});

test("a test-signed run checks everything but trust, and is never called signed", () => {
  const t = { publisher: null, thumbprint: null, test: true };
  for (const status of ["Valid", "UnknownError", "NotTrusted"]) judgeExternal(t, "f", { ...good, status, subject: "CN=SignPath test", selfIssued: true, timestamped: false });
  for (const status of ["HashMismatch", "NotSigned", "NotSupportedFileFormat", undefined]) assert.throws(() => judgeExternal(t, "f", { ...good, status }), /not an intact test signature/);
  assert.throws(() => judgeExternal(t, "f", { ...good, thumbprint: "" }), /names no certificate/);
  assert.throws(() => judgeExternal({ ...t, thumbprint: THUMB }, "f", { ...good, thumbprint: "F".repeat(40) }), /another certificate/);
  const m = manifest();
  const next = signedManifest(m, { service: "SignPath", test: true, publisher: null, thumbprint: THUMB, pinnedThumbprint: false }, [], new Map([[m.installers[0].file, { bytes: 1, sha256: h("c") }]]), []);
  assert.equal(next.signed, false);
  assert.equal(next.testSigned, true);
});

const FILE_IDT = (proxySize, gwSize) =>
  [
    "File\tComponent_\tFileName\tFileSize\tVersion\tLanguage\tAttributes\tSequence",
    "s72\ts72\tl255\ti4\tS72\tS20\tI2\ti4",
    "File\tFile",
    `f1\tc1\tNEXUS-~1.EXE|nexus-proxy.exe\t${proxySize}\t0.1.0.0\t1033\t512\t1`,
    `f2\tc2\tNEXUS-~2.EXE|nexus-gateway.exe\t${gwSize}\t\t\t512\t2`,
    "",
  ].join("\r\n");

test("an exported MSI table is read as columns and rows", () => {
  const t = parseIdt(FILE_IDT(10, 20));
  assert.deepEqual(t.columns.slice(0, 4), ["File", "Component_", "FileName", "FileSize"]);
  assert.equal(t.rows.length, 2);
  assert.equal(t.rows[0][2], "NEXUS-~1.EXE|nexus-proxy.exe");
  assert.throws(() => parseIdt("x"), /not an exported MSI table/);
});

test("the installer database may differ only in the signature tables and the signed programs' sizes", () => {
  const db = (extra = {}) => new Map(Object.entries({ "File.idt": h("f"), "CustomAction.idt": h("1"), "Binary.idt": h("2"), "Binary/WixCA": h("3"), "Registry.idt": h("4"), ...extra }));
  const signedNames = ["nexus-desktop.exe", "nexus-proxy.exe", "nexus-runtime.exe"];
  // Signing adds signature tables and changes the File table; the signed program grows.
  compareDatabases(db(), db({ "File.idt": h("e"), "MsiDigitalSignature.idt": h("5"), "MsiDigitalCertificate.idt": h("6"), "MsiDigitalCertificate/c0": h("7") }), FILE_IDT(10, 20), FILE_IDT(99, 20), signedNames);
  assert.deepEqual(SIGNATURE_TABLES, ["MsiDigitalSignature", "MsiDigitalCertificate"]);
  const bad = [
    [db({ "CustomAction.idt": h("9") }), /CustomAction\.idt/],
    [db({ "Binary/WixCA": h("9") }), /Binary\/WixCA/],
    [db({ "ServiceInstall.idt": h("9") }), /ServiceInstall\.idt/],
    [new Map([...db()].filter(([k]) => k !== "Registry.idt")), /Registry\.idt/],
  ];
  for (const [after, re] of bad) assert.throws(() => compareDatabases(db(), after, FILE_IDT(10, 20), FILE_IDT(10, 20), signedNames), re);
  assert.throws(() => compareDatabases(db(), db(), FILE_IDT(10, 20), FILE_IDT(10, 21), signedNames), /File table differs for f2 \(FileSize\)/, "an unsigned program may not change size");
  assert.throws(() => compareDatabases(db(), db(), FILE_IDT(10, 20), FILE_IDT(10, 20).replace("0.1.0.0", "9.9.9.9"), signedNames), /\(Version\)/);
  assert.throws(() => compareDatabases(db(), db(), FILE_IDT(10, 20), FILE_IDT(10, 20).replace("\r\nf2", "\r\nf3\tc3\tx|x.dll\t1\t\t\t512\t3\r\nf2"), signedNames), /number of rows/);
  const noFile = new Map([...db()].filter(([k]) => k !== "File.idt"));
  assert.throws(() => compareDatabases(noFile, noFile, "", "", signedNames), /no File table/);
});

test("signed programs get their new hashes in resources and services", () => {
  const m = { ...manifest(), resources: [{ path: "bin/nexus-proxy.exe", sha256: h("1") }, { path: "gateway/nexus-gateway.exe", sha256: h("2") }], services: [{ file: "bin/nexus-proxy.exe", version: "0.1.0", sha256: h("1") }] };
  checkUnsignedManifest(m);
  const signing = { service: "SignPath", test: false, publisher: "SignPath Foundation", thumbprint: THUMB, pinnedThumbprint: false };
  const files = new Map([[m.installers[0].file, { bytes: 2, sha256: h("c") }]]);
  const next = signedManifest(m, signing, [], files, ["gateway/nexus-gateway.exe"], new Map([["bin/nexus-proxy.exe", h("9")]]));
  assert.deepEqual(next.resources[0], { path: "bin/nexus-proxy.exe", sha256: h("9"), unsignedSha256: h("1") });
  assert.deepEqual(next.resources[1], m.resources[1], "the gateway is unchanged");
  assert.equal(next.services[0].sha256, h("9"));
  assert.equal(next.services[0].unsignedSha256, h("1"));
  assert.throws(() => signedManifest(m, signing, [], files, [], new Map([["bin/other.exe", h("9")]])), /not listed in resources/);
  assert.throws(() => checkUnsignedManifest({ ...m, resources: [{ path: "x", sha256: "y" }] }), /resource x: no sha256/);
});
