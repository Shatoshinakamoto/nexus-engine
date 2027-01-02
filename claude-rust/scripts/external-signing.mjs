/**
 * File: claude-rust/scripts/external-signing.mjs
 * Purpose: Checks Windows installers that an outside signing service (SignPath, through the windows-signpath job
 *          of .github/workflows/claude-desktop.yml) signed after package.mjs built them unsigned, and writes a new
 *          package-manifest.json and SHA256SUMS that describe the signed files truthfully. package.mjs cannot do
 *          this itself: with an outside service the signature is added after the build, so the hashes the build
 *          recorded no longer match.
 * Commands:
 *   node claude-rust/scripts/external-signing.mjs version
 *       Prints the app's version from claude-rust/Cargo.toml ([workspace.package]), checked to be x.y.z. The CI job
 *       passes it to SignPath and to the service programs' version resource (NEXUS_PRODUCT_VERSION).
 *   node claude-rust/scripts/external-signing.mjs inspect --msi <absolute path>
 *       Windows only. Prints, as JSON, what the checks would see in one MSI (files, the programs' versions and
 *       signatures, summary information, table names), and checks that exporting the database is repeatable. It
 *       judges nothing; it is for confirming the artifact configuration's paths on a real build.
 *   node claude-rust/scripts/external-signing.mjs verify --unsigned <dir> --signed <dir> --out <dir>
 *       (--publisher <name> [--thumbprint <40 hex>] | --test-signing)
 *       Windows only. <dir> after --unsigned is package.mjs's output (package-manifest.json, the MSI, the SBOM);
 *       --signed holds what SignPath returned; --out must be new or empty.
 *       --test-signing is for a run under SignPath's test-signing policy, whose certificate no computer trusts: only
 *       an intact signature is required (Valid, or the untrusted-root statuses UnknownError and NotTrusted), the
 *       trust, publisher, timestamp and self-issued checks are skipped, all files must share one certificate, and
 *       the file, database and version checks still run. The manifest then says "signed": false, "testSigned": true,
 *       so the result can never pass for a release.
 * Inputs and trust boundaries: the unsigned folder comes from this job's own build; the signed folder comes back from
 *   the outside service and is treated as untrusted until every check below passes.
 * Outputs: in --out, the signed MSI files, the SBOM (unchanged), package-manifest.json ("signed": true,
 *   "selfSigned": false, a "signing" record and one signature record per checked file) and SHA256SUMS.
 * Security:
 *  - Fail closed (NIST SP 800-218 PS.2, CWE-347): the MSI and the programs inside it must have a Valid, timestamped
 *    Authenticode signature whose signer's common name is exactly --publisher (and, with --thumbprint, that
 *    certificate); a self-issued certificate is refused. Any other status, an unexpected file, or a missing file
 *    stops the script and nothing is written to --out except what was already copied (--out is then not to be used).
 *  - The service may only add signatures (CWE-345), checked in two parts:
 *    1. the files: both MSI files are unpacked with an administrative install (msiexec /a, which copies files and
 *       changes nothing on the system), the two file lists must be the same, and every file that is not one of the
 *       programs to be signed must be byte-identical;
 *    2. the installer logic: every table of both MSI databases is exported (WindowsInstaller COM, Database.Export,
 *       binary columns as files) and must be identical, except the signature tables (MsiDigitalSignature,
 *       MsiDigitalCertificate) and the FileSize of the signed programs in the File table.
 *    The bundled gateway (a Node.js single executable, an upstream binary that SignPath's terms say must not be
 *    signed with the project's certificate) must stay exactly as built. Not compared: the summary information
 *    stream (title, author, save time) and streams outside tables, such as the embedded cabinet, whose contents
 *    part 1 checks.
 *  - Each MSI is copied into a private work folder and hashed first; every check, and the copy into --out, uses
 *    that private copy, so the file that is recorded is the file that was checked (CWE-367).
 *  - The signed programs must carry the product name "NEXUS Desktop" and the manifest's version, the metadata rule
 *    of SignPath Foundation's terms.
 *  - The manifest must say the build was unsigned and must not carry update packages: re-signing those after the
 *    Authenticode signature is not supported yet, so such a build is refused instead of shipping a stale .sig.
 *  - Paths are checked (absolute, no links, no quotes or spaces where msiexec parses them; CWE-59, CWE-88), every
 *    program runs from an argument list without a shell (CWE-78), and PowerShell gets file paths through
 *    environment variables, never inside its command text.
 * Dependencies: Node.js built-ins; on Windows msiexec.exe and Windows PowerShell 5.1 (Get-AuthenticodeSignature,
 *   Get-Item VersionInfo), both part of Windows. authenticode() is shared with signing.mjs.
 */

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { authenticode } from "./signing.mjs";

const here = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** The product name every signed program must carry (SignPath Foundation: "Set all product name attributes to your
 * project's name"). It is the Tauri productName, which Tauri writes into nexus-desktop.exe. */
export const PRODUCT_NAME = "NEXUS Desktop";

/** Programs inside the MSI that the outside service must sign, as path endings inside the unpacked MSI. */
export const MUST_BE_SIGNED = ["nexus-desktop.exe", "bin/nexus-proxy.exe", "bin/nexus-runtime.exe", "bin/nexus-s2-converter.exe", "bin/nexus-docconv.exe"];

/** Programs inside the MSI that must stay exactly as built (upstream binaries; not signed with our certificate). */
export const MUST_STAY_UNCHANGED = ["gateway/nexus-gateway.exe"];

/** A plain x.y.z version; anything else is refused before it reaches SignPath or a resource file (CWE-20). */
const VERSION = /^\d{1,5}\.\d{1,5}\.\d{1,5}$/;

/** Installer file names package.mjs writes ("nexus-desktop_0.1.0_x64_en-US.msi"): no spaces, quotes or separators. */
const MSI_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,200}\.msi$/;

/** Prints a message and stops with exit code 1. */
function fail(message) {
  process.stderr.write(`external-signing: ${message}\n`);
  process.exit(1);
}

/**
 * The app's version from the text of claude-rust/Cargo.toml.
 * @param {string} text the file's text. @returns {string} x.y.z.
 * @throws {Error} when [workspace.package] has no plain x.y.z version.
 */
export function appVersion(text) {
  const start = text.indexOf("[workspace.package]");
  if (start < 0) throw new Error("no [workspace.package] section");
  const section = text.slice(start + 1);
  const end = section.search(/^\[/m);
  const m = /^version = "([^"]*)"$/m.exec(end < 0 ? section : section.slice(0, end));
  if (!m || !VERSION.test(m[1])) throw new Error("no plain x.y.z version in [workspace.package]");
  return m[1];
}

/**
 * Parses the verify command's options.
 * @param {string[]} argv the arguments after "verify". @returns {{unsigned: string, signed: string, out: string,
 * publisher: string|null, thumbprint: string|null, test: boolean}}
 * @throws {Error} on an unknown, repeated or missing option, a relative path, a malformed value, or a publisher
 *   together with --test-signing (CWE-20).
 */
export function parseVerifyArgs(argv) {
  const known = new Set(["--unsigned", "--signed", "--out", "--publisher", "--thumbprint"]);
  const o = {};
  let test = false;
  for (let i = 0; i < argv.length; i += 2) {
    const k = argv[i];
    if (k === "--test-signing") {
      if (test) throw new Error("--test-signing was given twice");
      test = true;
      i -= 1;
      continue;
    }
    const v = argv[i + 1];
    if (!known.has(k)) throw new Error(`unknown option ${k}`);
    if (v === undefined || v.startsWith("--")) throw new Error(`${k} needs a value`);
    if (k in o) throw new Error(`${k} was given twice`);
    o[k] = v;
  }
  for (const k of ["--unsigned", "--signed", "--out"]) if (!(k in o)) throw new Error(`${k} is required`);
  for (const k of ["--unsigned", "--signed", "--out"]) if (!isAbsolute(o[k])) throw new Error(`${k} must be an absolute path`);
  if (test) {
    // SECURITY: a test run names no publisher, so it cannot be mistaken for a check of the real certificate.
    if ("--publisher" in o || "--thumbprint" in o) throw new Error("--test-signing takes no --publisher or --thumbprint");
    return { unsigned: resolve(o["--unsigned"]), signed: resolve(o["--signed"]), out: resolve(o["--out"]), publisher: null, thumbprint: null, test };
  }
  if (!("--publisher" in o)) throw new Error("--publisher is required (or --test-signing)");
  // SECURITY: the publisher is compared exactly; a short printable name only, so a log line cannot be forged (CWE-117).
  if (!/^[\p{L}\p{N} .,&()'-]{2,128}$/u.test(o["--publisher"])) throw new Error("--publisher must be the signer's common name, 2 to 128 plain characters");
  let thumbprint = null;
  if ("--thumbprint" in o) {
    if (!/^[0-9a-fA-F]{40}$/.test(o["--thumbprint"])) throw new Error("--thumbprint must be 40 hex characters");
    thumbprint = o["--thumbprint"].toUpperCase();
  }
  return { unsigned: resolve(o["--unsigned"]), signed: resolve(o["--signed"]), out: resolve(o["--out"]), publisher: o["--publisher"], thumbprint, test };
}

/**
 * The common name (CN) in an X.500 subject as Windows prints it ("CN=SignPath Foundation, O=SignPath Foundation, C=US").
 * @param {string} subject @returns {string|null} the CN, or null when there is none or more than one.
 * Security: a value in quotes may hold commas and doubled quotes; it is read as one value, so
 * `O="x, CN=SignPath Foundation"` does not count as a CN (CWE-295, name confusion).
 */
export function commonName(subject) {
  const parts = [];
  let cur = "";
  let quoted = false;
  const s = String(subject ?? "");
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '"') {
      if (quoted && s[i + 1] === '"') { cur += '""'; i++; continue; }
      quoted = !quoted;
      cur += ch;
    } else if (ch === "," && !quoted) {
      parts.push(cur);
      cur = "";
    } else cur += ch;
  }
  if (quoted) return null;
  parts.push(cur);
  const cns = [];
  for (const p of parts) {
    const eq = p.indexOf("=");
    if (eq < 0) continue;
    if (p.slice(0, eq).trim().toUpperCase() !== "CN") continue;
    let v = p.slice(eq + 1).trim();
    if (v.startsWith('"') && v.endsWith('"') && v.length >= 2) v = v.slice(1, -1).replaceAll('""', '"');
    cns.push(v);
  }
  return cns.length === 1 ? cns[0] : null;
}

/**
 * Decides whether one file's signature, as Get-AuthenticodeSignature read it, is the outside service's.
 * @param {{publisher: string|null, thumbprint: string|null, test?: boolean}} expect @param {string} file for the
 *   message. @param {{status: string, subject: string, thumbprint: string, selfIssued?: boolean, timestamped?: boolean}} s
 * @throws {Error} when it is not acceptable.
 * Security (CWE-347, CWE-345): Valid only (Windows trusts the chain), a timestamp (the signature outlives the
 *   certificate), the exact publisher name, never a self-issued certificate, and the pinned thumbprint when given.
 *   In a test run only an intact signature is required (Valid, or the untrusted-root statuses UnknownError and
 *   NotTrusted); HashMismatch, NotSigned and the rest still fail, and every file must have the same certificate.
 */
export function judgeExternal(expect, file, s) {
  if (expect.test) {
    const intact = s?.status === "Valid" || s?.status === "UnknownError" || s?.status === "NotTrusted";
    if (!intact) throw new Error(`${file}: the signature is ${s?.status || "missing"}, not an intact test signature`);
    if (!/^[0-9A-Fa-f]{40}$/.test(String(s.thumbprint ?? ""))) throw new Error(`${file}: the signature names no certificate`);
    if (expect.thumbprint && String(s.thumbprint).toUpperCase() !== expect.thumbprint) throw new Error(`${file}: signed with another certificate (${s.thumbprint})`);
    return;
  }
  if (s?.status !== "Valid") throw new Error(`${file}: the signature is ${s?.status || "missing"}, not Valid`);
  if (s.selfIssued === true) throw new Error(`${file}: signed with a self-issued certificate`);
  const cn = commonName(s.subject);
  if (cn !== expect.publisher) throw new Error(`${file}: signed by "${cn ?? "an unreadable name"}", not "${expect.publisher}"`);
  if (expect.thumbprint && String(s.thumbprint ?? "").toUpperCase() !== expect.thumbprint) throw new Error(`${file}: signed with another certificate (${s.thumbprint || "none"})`);
  if (s.timestamped !== true) throw new Error(`${file}: the signature has no timestamp`);
}

/**
 * Checks a signed program's version resource against the product name and version (SignPath Foundation's metadata
 * rule). @param {string} version @param {string} file @param {{productName: string, productVersion: string}} v
 * @throws {Error} when either differs.
 */
export function judgeVersionInfo(version, file, v) {
  if (v?.productName !== PRODUCT_NAME) throw new Error(`${file}: product name is "${v?.productName ?? ""}", not "${PRODUCT_NAME}"`);
  if (v.productVersion !== version) throw new Error(`${file}: product version is "${v.productVersion ?? ""}", not "${version}"`);
}

/**
 * Checks that package.mjs's manifest describes an unsigned Windows build of MSI installers only.
 * @param {object} m the parsed package-manifest.json. @throws {Error} otherwise.
 * Security: refuses a build that is already signed, carries update packages (their minisign .sig would no longer
 *   match the signed installer), or has installer names that could leave the folder (CWE-22).
 */
export function checkUnsignedManifest(m) {
  if (!m || typeof m !== "object") throw new Error("the manifest is not an object");
  if (!String(m.platform ?? "").startsWith("win32-")) throw new Error(`the manifest is for ${m.platform}, not Windows`);
  if (m.signed !== false) throw new Error("the manifest says the build is already signed");
  if (m.updater !== null) throw new Error("the build has update packages; re-signing them after the Authenticode signature is not supported yet");
  if (!VERSION.test(String(m.version ?? ""))) throw new Error("the manifest has no plain x.y.z version");
  if (!Array.isArray(m.installers) || m.installers.length === 0) throw new Error("the manifest lists no installer");
  for (const i of m.installers) {
    if (i.type !== "msi") throw new Error(`${i.file}: only MSI installers can be signed by the outside service (NSIS cannot be signed inside)`);
    if (!MSI_NAME.test(String(i.file ?? ""))) throw new Error(`installer name ${i.file} is not allowed`);
    if (!/^[0-9a-f]{64}$/.test(String(i.sha256 ?? ""))) throw new Error(`${i.file}: no sha256 in the manifest`);
    if (i.update) throw new Error(`${i.file}: has an update package`);
  }
  for (const r of m.resources ?? []) if (!/^[0-9a-f]{64}$/.test(String(r?.sha256 ?? ""))) throw new Error(`resource ${r?.path}: no sha256 in the manifest`);
  if (!m.sbom || !/^[A-Za-z0-9._-]+\.cdx\.json$/.test(String(m.sbom.file ?? ""))) throw new Error("the manifest has no valid SBOM entry");
}

/**
 * Finds each wanted path ending in an unpacked MSI's file list.
 * @param {string[]} files relative paths with "/" separators. @param {string[]} endings wanted endings.
 * @returns {Map<string, string>} ending -> the one matching path. @throws {Error} on none or several matches.
 */
export function locate(files, endings) {
  const out = new Map();
  for (const e of endings) {
    const hits = files.filter((f) => f.toLowerCase() === e.toLowerCase() || f.toLowerCase().endsWith(`/${e.toLowerCase()}`));
    if (hits.length !== 1) throw new Error(`expected exactly one ${e} in the installer, found ${hits.length}`);
    out.set(e, hits[0]);
  }
  return out;
}

/**
 * Compares the unpacked unsigned and signed MSI contents.
 * @param {Map<string,string>} before relative path -> sha256 of the unsigned build.
 * @param {Map<string,string>} after relative path -> sha256 of what the service returned.
 * @param {Set<string>} signable relative paths the service was meant to sign.
 * @throws {Error} when a file was added or removed, or any other file changed.
 * Security (CWE-345, CWE-494): the outside service may only add signatures to the programs named for it.
 */
export function compareContents(before, after, signable) {
  const added = [...after.keys()].filter((k) => !before.has(k));
  const removed = [...before.keys()].filter((k) => !after.has(k));
  if (added.length || removed.length) throw new Error(`the signed installer has other files (added: ${added.join(", ") || "none"}; removed: ${removed.join(", ") || "none"})`);
  const changed = [...before.keys()].filter((k) => !signable.has(k) && before.get(k) !== after.get(k));
  if (changed.length) throw new Error(`files that must not change were changed: ${changed.join(", ")}`);
  const unsignedSame = [...signable].filter((k) => before.get(k) === after.get(k));
  if (unsignedSame.length) throw new Error(`programs that should have been signed are unchanged: ${unsignedSame.join(", ")}`);
}

/** Tables that signing itself writes, so they may differ. */
export const SIGNATURE_TABLES = ["MsiDigitalSignature", "MsiDigitalCertificate"];

/**
 * Parses an exported MSI table (.idt: tab-separated, three header lines, CRLF). @param {string} text
 * @returns {{columns: string[], rows: string[][]}}
 */
export function parseIdt(text) {
  const lines = String(text).split(/\r?\n/);
  if (lines.length < 3) throw new Error("not an exported MSI table");
  const columns = lines[0].split("\t");
  const rows = lines.slice(3).filter((l) => l.length).map((l) => l.split("\t"));
  return { columns, rows };
}

/**
 * Compares two exported MSI databases.
 * @param {Map<string,string>} before exported file (relative path) -> sha256, unsigned MSI.
 * @param {Map<string,string>} after the same for the signed MSI.
 * @param {string} fileBefore text of File.idt of the unsigned MSI. @param {string} fileAfter the same, signed.
 * @param {string[]} signedNames long file names of the programs meant to be signed ("nexus-proxy.exe").
 * @throws {Error} when a table or binary stream was added, removed or changed, other than the signature tables and
 *   the FileSize of the signed programs.
 * Security (CWE-345): a service that may only add signatures cannot change custom actions, registry rows, sequences
 *   or embedded binaries without this check failing.
 */
export function compareDatabases(before, after, fileBefore, fileAfter, signedNames) {
  const sig = (k) => SIGNATURE_TABLES.some((t) => k === `${t}.idt` || k.startsWith(`${t}/`));
  const keys = new Set([...before.keys(), ...after.keys()].filter((k) => !sig(k)));
  const changed = [...keys].filter((k) => k !== "File.idt" && before.get(k) !== after.get(k));
  if (changed.length) throw new Error(`the installer database differs: ${changed.sort().join(", ")}`);
  if (!before.has("File.idt") || !after.has("File.idt")) throw new Error("the installer database has no File table");
  const a = parseIdt(fileBefore);
  const b = parseIdt(fileAfter);
  if (a.columns.join("\t") !== b.columns.join("\t")) throw new Error("the File table's columns differ");
  const nameCol = a.columns.indexOf("FileName");
  const sizeCol = a.columns.indexOf("FileSize");
  if (nameCol < 0 || sizeCol < 0) throw new Error("the File table has no FileName or FileSize column");
  if (a.rows.length !== b.rows.length) throw new Error("the File table has a different number of rows");
  const signed = new Set(signedNames.map((n) => n.toLowerCase()));
  const longName = (v) => String(v).split("|").pop().toLowerCase();
  const sorted = (rows) => [...rows].sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0));
  const ra = sorted(a.rows);
  const rb = sorted(b.rows);
  for (let n = 0; n < ra.length; n++) {
    const x = ra[n];
    const y = rb[n];
    const mayResize = signed.has(longName(x[nameCol]));
    for (let c = 0; c < a.columns.length; c++) {
      if (c === sizeCol && mayResize) continue;
      if (x[c] !== y[c]) throw new Error(`the File table differs for ${x[0]} (${a.columns[c]})`);
    }
  }
}

/**
 * The manifest of the signed build.
 * @param {object} m the unsigned manifest (already checked). @param {object} signing {service, test, publisher,
 *   thumbprint, pinnedThumbprint}. @param {object[]} signatures one record per checked file.
 * @param {Map<string,{bytes:number, sha256:string}>} files installer name -> the signed file's size and hash.
 * @param {string[]} unsignedContents programs left unsigned.
 * @param {Map<string,string>} [signedPrograms] bundled path ("bin/nexus-proxy.exe") -> SHA-256 after signing. The
 *   matching resources[] and services[] entries get that hash, with the build's hash kept as unsignedSha256.
 * @returns {object} the new manifest. Everything else (commit, tools, SBOM, the gateway) is carried over unchanged.
 * @throws {Error} when an installer was not signed, or a signed program has no resources[] entry.
 * Security: the manifest lists the hashes of the files really shipped, never stale ones (CWE-345, NIST AU-10).
 */
export function signedManifest(m, signing, signatures, files, unsignedContents, signedPrograms = new Map()) {
  const resources = (m.resources ?? []).map((r) => (signedPrograms.has(r.path) ? { ...r, sha256: signedPrograms.get(r.path), unsignedSha256: r.sha256 } : r));
  for (const path of signedPrograms.keys()) if (!resources.some((r) => r.path === path)) throw new Error(`${path} is signed but not listed in resources`);
  const services = (m.services ?? []).map((x) => (signedPrograms.has(x.file) ? { ...x, sha256: signedPrograms.get(x.file), unsignedSha256: x.sha256 } : x));
  return {
    ...m,
    // SECURITY: a test-signed build is never "signed": its certificate is SignPath's untrusted test one (CWE-345).
    signed: signing.test !== true,
    testSigned: signing.test === true,
    // SECURITY: a trusted certificate authority's chain, never the self-signed method (CWE-345).
    selfSigned: false,
    signing,
    signatures,
    unsignedContents,
    resources,
    services,
    installers: m.installers.map((i) => {
      const f = files.get(i.file);
      if (!f) throw new Error(`${i.file} was not signed`);
      return { ...i, bytes: f.bytes, sha256: f.sha256, unsignedSha256: i.sha256 };
    }),
  };
}

/** The SHA256SUMS text: the installers, the SBOM and the manifest, in package.mjs's format. */
export function sumsText(m, manifestSha256) {
  const lines = m.installers.map((i) => `${i.sha256}  ${i.file}`);
  lines.push(`${m.sbom.sha256}  ${m.sbom.file}`);
  lines.push(`${manifestSha256}  package-manifest.json`);
  return `${lines.join("\n")}\n`;
}

/** SHA-256 of a file, hex. */
function sha256(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

/** A regular file that is not a link (CWE-59). */
function regularFile(path) {
  const st = lstatSync(path, { throwIfNoEntry: false });
  if (!st || st.isSymbolicLink() || !st.isFile()) throw new Error(`${path} is not a regular file`);
  return st;
}

/** Every regular file under a folder as path -> sha256, with "/" separators; links are refused (CWE-59). */
function hashTree(root, skip = () => false) {
  const out = new Map();
  const walk = (dir) => {
    for (const name of readdirSync(dir).sort()) {
      const full = join(dir, name);
      const st = lstatSync(full);
      if (st.isSymbolicLink()) throw new Error(`${full} is a link`);
      const rel = relative(root, full).split("\\").join("/");
      if (st.isDirectory()) walk(full);
      else if (st.isFile() && !skip(rel)) out.set(rel, sha256(full));
    }
  };
  walk(root);
  return out;
}

/** Runs a program from an argument list, without a shell (CWE-78). */
function run(cmd, args, env = process.env) {
  return spawnSync(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], shell: false, env, windowsHide: true });
}

/**
 * Unpacks an MSI into a new folder with an administrative install (msiexec /a): files are copied, nothing is
 * installed or registered. @param {string} msi absolute path. @param {string} target a new, empty folder.
 * Security: msiexec parses PROPERTY=value itself, so the folder may hold no spaces, quotes or semicolons (CWE-88).
 */
function unpackMsi(msi, target) {
  if (/[\s";]/.test(target) || /[\s";]/.test(msi)) throw new Error(`paths given to msiexec may not hold spaces, quotes or semicolons: ${target}`);
  const log = `${target}.log`;
  const r = run("msiexec.exe", ["/a", msi, "/qn", `TARGETDIR=${target}`, "/L*v", log]);
  if (r.status !== 0) {
    // The work folder is removed afterwards, so the end of msiexec's log (UTF-16) is printed now, control characters
    // removed so it cannot forge log lines (CWE-117).
    let tail = "";
    try {
      tail = readFileSync(log).toString("utf16le").split(/\r?\n/).slice(-40).map((l) => l.replace(/[\u0000-\u001f\u007f]/g, " ")).join("\n");
    } catch {
      tail = "(no log was written)";
    }
    process.stderr.write(`external-signing: end of the msiexec log for ${msi}:\n${tail}\n`);
    throw new Error(`msiexec /a failed for ${msi} with exit code ${r.status}`);
  }
}

/**
 * Exports every table of an MSI database into a new folder (one .idt file per table; binary columns as files in a
 * folder named after the table) through the WindowsInstaller COM object, read-only.
 * @param {string} msi absolute path. @param {string} target a new folder.
 * Security: both paths reach PowerShell through environment variables, never inside its command text (CWE-78); the
 *   database is opened read-only (msiOpenDatabaseModeReadOnly = 0).
 */
export const EXPORT_SCRIPT = [
  "$ErrorActionPreference = 'Stop'",
  "$i = New-Object -ComObject WindowsInstaller.Installer",
  "$call = { param($o, $m, $a) $o.GetType().InvokeMember($m, [Reflection.BindingFlags]::InvokeMethod, $null, $o, $a) }",
  "$get = { param($o, $p, $a) $o.GetType().InvokeMember($p, [Reflection.BindingFlags]::GetProperty, $null, $o, $a) }",
  "$db = & $call $i 'OpenDatabase' @($env:NEXUS_MSI, 0)",
  "$v = & $call $db 'OpenView' @('SELECT `Name` FROM `_Tables`')",
  "& $call $v 'Execute' $null | Out-Null",
  "$names = @()",
  "while ($true) { $r = & $call $v 'Fetch' $null; if ($null -eq $r) { break }; $names += (& $get $r 'StringData' @(1)) }",
  "& $call $v 'Close' $null | Out-Null",
  "foreach ($n in $names) { if ($n -notmatch '^[A-Za-z_][A-Za-z0-9_.]{0,63}$') { throw \"unexpected table name\" }; & $call $db 'Export' @($n, $env:NEXUS_OUT, \"$n.idt\") | Out-Null }",
  "$names.Count",
].join("; ");

function exportMsiDatabase(msi, target) {
  mkdirSync(target);
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toUpperCase() !== "PSMODULEPATH"));
  const r = run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", EXPORT_SCRIPT], { ...env, NEXUS_MSI: msi, NEXUS_OUT: target });
  if (r.status !== 0) throw new Error(`could not export the database of ${msi}: ${(r.stderr || "").trim().slice(0, 300)}`);
}

/** The product name and version of a program, read with PowerShell (path through the environment; CWE-78). */
function versionInfo(file) {
  const script = "$v = (Get-Item -LiteralPath $env:NEXUS_VERIFY_FILE).VersionInfo; [pscustomobject]@{productName=[string]$v.ProductName; productVersion=[string]$v.ProductVersion} | ConvertTo-Json -Compress";
  // Windows PowerShell 5.1 with its own modules (see signing.mjs authenticode()).
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toUpperCase() !== "PSMODULEPATH"));
  const r = run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], { ...env, NEXUS_VERIFY_FILE: file });
  if (r.status !== 0) throw new Error(`could not read the version of ${file}`);
  return JSON.parse(r.stdout.trim());
}

/** The output folder must be new or empty; nothing is overwritten (CWE-73). */
function prepareOut(out) {
  if (existsSync(out)) {
    const st = lstatSync(out);
    if (st.isSymbolicLink() || !st.isDirectory()) throw new Error(`${out} is not a folder`);
    if (readdirSync(out).length) throw new Error(`${out} is not empty`);
  } else mkdirSync(out, { recursive: true });
}

/**
 * The verify command: checks the signed MSI files and writes the signed build's manifest and SHA256SUMS.
 * @param {ReturnType<typeof parseVerifyArgs>} o
 */
function verify(o) {
  if (process.platform !== "win32") throw new Error("verify runs on Windows only (msiexec and Authenticode)");
  const manifestPath = join(o.unsigned, "package-manifest.json");
  regularFile(manifestPath);
  const m = JSON.parse(readFileSync(manifestPath, "utf8"));
  checkUnsignedManifest(m);
  const expect = { publisher: o.publisher, thumbprint: o.thumbprint, test: o.test };

  // SECURITY: the folder that came back from the service holds exactly the expected MSI files, nothing else.
  const wanted = new Set(m.installers.map((i) => i.file));
  const returned = readdirSync(o.signed).sort();
  const extra = returned.filter((n) => !wanted.has(n));
  if (extra.length) throw new Error(`the signed folder holds unexpected files: ${extra.join(", ")}`);
  for (const n of wanted) if (!returned.includes(n)) throw new Error(`the signed folder has no ${n}`);
  // The unsigned build is unchanged since package.mjs hashed it, and so is the SBOM.
  for (const i of m.installers) {
    regularFile(join(o.unsigned, i.file));
    if (sha256(join(o.unsigned, i.file)) !== i.sha256) throw new Error(`${i.file}: the unsigned file no longer matches its manifest hash`);
  }
  regularFile(join(o.unsigned, m.sbom.file));
  if (sha256(join(o.unsigned, m.sbom.file)) !== m.sbom.sha256) throw new Error("the SBOM no longer matches its manifest hash");

  const work = mkdtempSync(join(workRoot(), "nexus-msi-"));
  const signatures = [];
  const files = new Map();
  const unsignedContents = new Set();
  const signedPrograms = new Map();
  try {
    const privateSigned = new Map();
    for (const [n, i] of m.installers.map((x, k) => [k, x])) {
      // SECURITY: private copies, hashed before any check; every later step reads only these (CWE-367).
      const unsignedMsi = privateCopy(join(o.unsigned, i.file), join(work, `in-u${n}`));
      if (sha256(unsignedMsi) !== i.sha256) throw new Error(`${i.file}: the unsigned file no longer matches its manifest hash`);
      const signedMsi = privateCopy(join(o.signed, i.file), join(work, `in-s${n}`));
      const signedHash = sha256(signedMsi);
      privateSigned.set(i.file, signedMsi);

      const outer = authenticode(signedMsi);
      judgeExternal(expect, i.file, outer);
      // A test run pins the first file's certificate, so every other file must carry the same one.
      if (o.test && !expect.thumbprint) expect.thumbprint = String(outer.thumbprint).toUpperCase();
      signatures.push({ file: i.file, method: o.test ? "external-test" : "external", status: outer.status, subject: outer.subject, thumbprint: outer.thumbprint, timestamped: outer.timestamped === true });

      // Part 1: the files inside.
      const before = join(work, `u${n}`);
      const after = join(work, `s${n}`);
      unpackMsi(unsignedMsi, before);
      unpackMsi(signedMsi, after);
      // The administrative image also holds a copy of the package itself at its root; only that file is skipped.
      const skip = (rel) => !rel.includes("/") && rel.toLowerCase() === i.file.toLowerCase();
      const b = hashTree(before, skip);
      const a = hashTree(after, skip);
      const signedPaths = locate([...a.keys()], MUST_BE_SIGNED);
      const fixedPaths = locate([...a.keys()], MUST_STAY_UNCHANGED);
      compareContents(b, a, new Set(signedPaths.values()));

      // Part 2: the installer database (custom actions, registry, sequences, binary streams).
      const dbBefore = join(work, `db-u${n}`);
      const dbAfter = join(work, `db-s${n}`);
      exportMsiDatabase(unsignedMsi, dbBefore);
      exportMsiDatabase(signedMsi, dbAfter);
      const fileIdt = (dir) => (existsSync(join(dir, "File.idt")) ? readFileSync(join(dir, "File.idt"), "latin1") : "");
      compareDatabases(hashTree(dbBefore), hashTree(dbAfter), fileIdt(dbBefore), fileIdt(dbAfter), MUST_BE_SIGNED.map((e) => e.split("/").pop()));

      for (const [ending, rel] of signedPaths) {
        const full = join(after, ...rel.split("/"));
        const sig = authenticode(full);
        judgeExternal(expect, `${i.file}:${rel}`, sig);
        judgeVersionInfo(m.version, `${i.file}:${rel}`, versionInfo(full));
        signatures.push({ file: `${i.file}:${rel}`, method: o.test ? "external-test" : "external", status: sig.status, subject: sig.subject, thumbprint: sig.thumbprint, timestamped: sig.timestamped === true });
        // The bundled path as package.mjs records it (bin/nexus-proxy.exe); the app program is not a resource.
        if (ending.includes("/")) signedPrograms.set(ending, a.get(rel));
      }
      // Programs left unsigned (the gateway, and any other .exe or .dll), recorded so the manifest says so openly.
      const signedSet = new Set(signedPaths.values());
      for (const rel of a.keys()) if (/\.(exe|dll)$/i.test(rel) && !signedSet.has(rel)) unsignedContents.add(rel);
      if (![...fixedPaths.values()].every((rel) => unsignedContents.has(rel))) throw new Error("the gateway program was not left unsigned");
      files.set(i.file, { bytes: statSync(signedMsi).size, sha256: signedHash });
    }

    prepareOut(o.out);
    for (const i of m.installers) copyFileSync(privateSigned.get(i.file), join(o.out, i.file));
    copyFileSync(join(o.unsigned, m.sbom.file), join(o.out, m.sbom.file));
    // SECURITY: the copies are hashed again, so the manifest describes the files that are really in --out.
    for (const i of m.installers) if (sha256(join(o.out, i.file)) !== files.get(i.file).sha256) throw new Error(`${i.file} changed while being copied`);
    if (sha256(join(o.out, m.sbom.file)) !== m.sbom.sha256) throw new Error("the SBOM changed while being copied");
    const signing = { service: "SignPath", test: o.test, publisher: o.publisher, thumbprint: signatures[0].thumbprint.toUpperCase(), pinnedThumbprint: o.thumbprint !== null };
    const next = signedManifest(m, signing, signatures, files, [...unsignedContents].sort(), signedPrograms);
    writeFileSync(join(o.out, "package-manifest.json"), `${JSON.stringify(next, null, 2)}\n`);
    writeFileSync(join(o.out, "SHA256SUMS"), sumsText(next, sha256(join(o.out, "package-manifest.json"))));
    for (const x of signatures) process.stdout.write(`external-signing: ${x.file}: ${x.status}, ${commonName(x.subject) ?? "no single common name"}\n`);
    if (o.test) process.stdout.write("external-signing: TEST-SIGNED: not for release; the manifest says signed: false\n");
    process.stdout.write(`external-signing: done: ${o.out}\n`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

/** The folder for private work copies: RUNNER_TEMP in GitHub Actions when it is absolute, else the system's. */
function workRoot() {
  return process.env.RUNNER_TEMP && isAbsolute(process.env.RUNNER_TEMP) ? process.env.RUNNER_TEMP : tmpdir();
}

/** Copies a regular file (not a link) into a new folder under the same name and returns the copy's path. */
function privateCopy(src, folder) {
  regularFile(src);
  mkdirSync(folder);
  const dest = join(folder, basename(src));
  copyFileSync(src, dest);
  regularFile(dest);
  return dest;
}

/**
 * The inspect command: shows what the checks would see in one MSI, without judging it. Used to confirm the paths of
 * the artifact configuration and the version resources on a real build (for example on the owner's PC), and to read
 * the summary information for a SignPath restriction on the MSI itself.
 * @param {string} msi absolute path of an MSI file.
 */
function inspect(msi) {
  if (process.platform !== "win32") throw new Error("inspect runs on Windows only (msiexec and Authenticode)");
  if (!isAbsolute(msi) || !MSI_NAME.test(basename(msi))) throw new Error("--msi must be the absolute path of an .msi file with a plain name");
  const work = mkdtempSync(join(workRoot(), "nexus-msi-"));
  try {
    const copy = privateCopy(msi, join(work, "in"));
    const image = join(work, "image");
    unpackMsi(copy, image);
    const tree = hashTree(image, (rel) => !rel.includes("/") && rel.toLowerCase() === basename(msi).toLowerCase());
    const report = { msi: basename(msi), sha256: sha256(copy), signature: authenticode(copy), summary: summaryInfo(copy), programs: {}, files: [...tree.keys()] };
    for (const [ending, rel] of [...locate([...tree.keys()], MUST_BE_SIGNED), ...locate([...tree.keys()], MUST_STAY_UNCHANGED)]) {
      const full = join(image, ...rel.split("/"));
      report.programs[ending] = { path: rel, version: versionInfo(full), signature: authenticode(full) };
    }
    const db1 = join(work, "db1");
    const db2 = join(work, "db2");
    exportMsiDatabase(copy, db1);
    exportMsiDatabase(copy, db2);
    const t1 = hashTree(db1);
    // The same file exported twice must compare equal, or the database check could never pass.
    compareDatabases(t1, hashTree(db2), readFileSync(join(db1, "File.idt"), "latin1"), readFileSync(join(db2, "File.idt"), "latin1"), MUST_BE_SIGNED.map((e) => e.split("/").pop()));
    report.tables = [...t1.keys()].filter((k) => k.endsWith(".idt")).sort();
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

/** Title, subject and author from an MSI's summary information (read-only, path through the environment). */
function summaryInfo(msi) {
  const script = [
    "$ErrorActionPreference = 'Stop'",
    "$i = New-Object -ComObject WindowsInstaller.Installer",
    "$db = $i.GetType().InvokeMember('OpenDatabase', [Reflection.BindingFlags]::InvokeMethod, $null, $i, @($env:NEXUS_MSI, 0))",
    "$si = $db.GetType().InvokeMember('SummaryInformation', [Reflection.BindingFlags]::GetProperty, $null, $db, @(0))",
    "$p = { param($n) [string]$si.GetType().InvokeMember('Property', [Reflection.BindingFlags]::GetProperty, $null, $si, @($n)) }",
    "[pscustomobject]@{title=(& $p 2); subject=(& $p 3); author=(& $p 4); keywords=(& $p 5)} | ConvertTo-Json -Compress",
  ].join("; ");
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toUpperCase() !== "PSMODULEPATH"));
  const r = run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], { ...env, NEXUS_MSI: msi });
  if (r.status !== 0) throw new Error(`could not read the summary information of ${msi}`);
  return JSON.parse(r.stdout.trim());
}

/** Command-line entry. */
function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  try {
    if (cmd === "version") {
      if (rest.length) throw new Error("version takes no options");
      process.stdout.write(`${appVersion(readFileSync(join(here, "Cargo.toml"), "utf8"))}\n`);
    } else if (cmd === "verify") verify(parseVerifyArgs(rest));
    else if (cmd === "inspect") {
      if (rest.length !== 2 || rest[0] !== "--msi") throw new Error("usage: external-signing.mjs inspect --msi <absolute path>");
      inspect(resolve(rest[1]));
    } else throw new Error("usage: external-signing.mjs version | inspect --msi <file> | verify --unsigned <dir> --signed <dir> --out <dir> (--publisher <name> [--thumbprint <hex>] | --test-signing)");
  } catch (e) {
    fail(e.message);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
