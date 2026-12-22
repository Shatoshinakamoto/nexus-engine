/**
 * File: claude-rust/scripts/signing.mjs
 * Purpose: Code signing for the NEXUS Desktop installers (plan section 10.4, step N4). package.mjs calls it when it
 *          gets --sign: it reads the signing settings from the environment, turns them into the Tauri configuration
 *          that signs the app and its installers, and afterwards checks each signature with the system's own tool.
 *          Without --sign, it makes sure no signing setting is present, so an installer is never signed by accident
 *          while its manifest says "signed": false.
 * Inputs (environment only, so nothing lands in shell history or the build log; NIST SP 800-53 IA-5, CWE-214):
 *   Windows (signtool, either kind of key):
 *     NEXUS_SIGNTOOL           absolute path of signtool.exe (Windows SDK); must be a regular file.
 *     NEXUS_SIGN_TIMESTAMP_URL https URL of the certificate authority's RFC 3161 timestamp service.
 *     and exactly one of:
 *     NEXUS_SIGN_CERT_SHA1     certificate thumbprint (40 hex) of a certificate in the Windows store, for example on a
 *                              hardware token. The thumbprint only names the certificate (signtool's /sha1 option);
 *                              the signature itself uses SHA-256.
 *     NEXUS_SIGN_DLIB + NEXUS_SIGN_DMDF
 *                              Azure Trusted Signing: absolute paths of Azure.CodeSigning.Dlib.dll and of its
 *                              metadata JSON (endpoint, account, certificate profile). The key stays in Microsoft's
 *                              hardware security module; sign-in comes from the Azure identity of the session.
 *     NEXUS_SIGN_SELF_SIGNED=1 (only with NEXUS_SIGN_CERT_SHA1): the certificate is the owner's own self-signed one
 *                              (owner's choice of 2026-11-24, "Unknown publisher" accepted). The timestamp URL is
 *                              then optional, and the check after the build accepts the "root not trusted" status
 *                              of that one self-issued certificate instead of Valid; the manifest says
 *                              "selfSigned": true. Windows shows such installers as from an unknown publisher.
 *   macOS: APPLE_SIGNING_IDENTITY ("Developer ID Application: …"), and for notarisation either
 *     APPLE_API_ISSUER + APPLE_API_KEY + APPLE_API_KEY_PATH or APPLE_ID + APPLE_PASSWORD + APPLE_TEAM_ID. The Tauri CLI
 *     reads these itself.
 *   Linux: Tauri does not sign deb or rpm packages, so --sign is refused there (the SHA256SUMS file carries the
 *     integrity; signed package repositories are a later step).
 * Outputs: a configuration overlay fragment; a list of verified signatures for package-manifest.json.
 * Security:
 *  - Fail closed: --sign with a missing, partial or malformed setting stops before anything is built, and a
 *    signature that the system's verifier does not call valid stops the script after the build (NIST SP 800-218
 *    PS.2, CWE-347).
 *  - A self-signed run is never presented as trusted: it needs its own switch, only the named self-issued
 *    certificate is accepted, a broken hash (HashMismatch) still fails, and the manifest records it (CWE-345).
 *  - SHA-256 file digests and SHA-256 timestamps only (NIST SP 800-131A; SHA-1 is never used to sign).
 *  - signtool runs from an argument list that Tauri passes to the program directly (its signCommand object form),
 *    never through a shell (CWE-78). Paths must be absolute regular files, not links (CWE-59, CWE-426).
 *  - No secret is read here: the certificate's private key never leaves the token, the Windows store or Azure, and
 *    the Apple keys are read by the Tauri CLI. Only names and thumbprints go into the manifest.
 * Dependencies: Node.js built-ins; signtool (Windows SDK) and PowerShell's Get-AuthenticodeSignature on Windows,
 *   codesign, spctl and xcrun stapler on macOS.
 */

import { spawnSync } from "node:child_process";
import { existsSync, lstatSync, readdirSync } from "node:fs";
import { dirname, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { servicePrograms } from "./service-programs.mjs";

/** Entitlements of the bundled gateway on macOS: V8 needs JIT under the hardened runtime, nothing else. */
const GATEWAY_ENTITLEMENTS = join(dirname(fileURLToPath(import.meta.url)), "..", "src-tauri", "gateway.entitlements.plist");

/** Every environment variable that would make the build code-sign something. Update signing (TAURI_SIGNING_PRIVATE_KEY)
 * has its own rules in update-signing.mjs. */
export const SIGNING_VARS = [
  "NEXUS_SIGNTOOL",
  "NEXUS_SIGN_TIMESTAMP_URL",
  "NEXUS_SIGN_CERT_SHA1",
  "NEXUS_SIGN_DLIB",
  "NEXUS_SIGN_DMDF",
  "NEXUS_SIGN_SELF_SIGNED",
  "APPLE_SIGNING_IDENTITY",
  "APPLE_CERTIFICATE",
];

/**
 * An absolute path that names a regular file (not a link).
 * @param {string} name the variable's name, for the message. @param {string | undefined} value its value.
 * @returns {string} the path. @throws {Error} when it is not one.
 * Security: CWE-59 (no link), CWE-426 (no search through PATH or the current folder).
 */
function regularFile(name, value) {
  if (!value || !isAbsolute(value)) throw new Error(`${name} must be an absolute path`);
  let st;
  try {
    st = lstatSync(value);
  } catch {
    throw new Error(`${name} names a file that does not exist`);
  }
  if (st.isSymbolicLink() || !st.isFile()) throw new Error(`${name} must be a regular file, not a link or a folder`);
  return value;
}

/**
 * An https URL without user name or password.
 * @param {string} name the variable's name. @param {string | undefined} value its value.
 * @returns {string} the URL as given. @throws {Error} when it is not one.
 * Security: a timestamp over plain http could be altered on the way; credentials in a URL would be logged (CWE-319,
 * CWE-532).
 */
function httpsUrl(name, value) {
  let u;
  try {
    u = new URL(value ?? "");
  } catch {
    throw new Error(`${name} must be an https URL`);
  }
  if (u.protocol !== "https:" || u.username || u.password) throw new Error(`${name} must be an https URL without a user name or password`);
  return value;
}

/**
 * Checks the environment for this run.
 * @param {{sign: boolean, platform: string, env: Record<string, string | undefined>}} input
 * @returns {null | {platform: "win32", method: "certificate" | "trusted-signing" | "self-signed", overlay: object, signtool: string, thumbprint?: string} | {platform: "darwin", method: "developer-id", overlay: object, identity: string, notarize: boolean}}
 *   null when nothing is signed; otherwise what package.mjs needs.
 * @throws {Error} with a plain message when the settings do not fit (fail closed).
 */
export function signingPlan({ sign, platform, env }) {
  const present = SIGNING_VARS.filter((v) => env[v] !== undefined && env[v] !== "");
  if (!sign) {
    // SECURITY: without --sign, no signing setting may be present: the manifest must say what really happened.
    if (present.length) throw new Error(`${present.join(", ")} ${present.length === 1 ? "is" : "are"} set, but --sign was not given; unset ${present.length === 1 ? "it" : "them"} or pass --sign`);
    return null;
  }
  if (platform === "win32") {
    for (const v of ["APPLE_SIGNING_IDENTITY", "APPLE_CERTIFICATE"]) if (env[v]) throw new Error(`${v} is a macOS setting; unset it on Windows`);
    const signtool = regularFile("NEXUS_SIGNTOOL", env.NEXUS_SIGNTOOL);
    const self = env.NEXUS_SIGN_SELF_SIGNED ?? "";
    // SECURITY: an explicit switch with one allowed value, so a typo never silently changes what is accepted (CWE-20).
    if (self !== "" && self !== "1") throw new Error("NEXUS_SIGN_SELF_SIGNED must be 1 or unset");
    const selfSigned = self === "1";
    const byCert = Boolean(env.NEXUS_SIGN_CERT_SHA1);
    const byAzure = Boolean(env.NEXUS_SIGN_DLIB || env.NEXUS_SIGN_DMDF);
    if (byCert === byAzure) throw new Error("set either NEXUS_SIGN_CERT_SHA1 (a certificate in the Windows store) or NEXUS_SIGN_DLIB and NEXUS_SIGN_DMDF (Azure Trusted Signing), not both and not neither");
    if (selfSigned && !byCert) throw new Error("NEXUS_SIGN_SELF_SIGNED needs NEXUS_SIGN_CERT_SHA1, the thumbprint of your own certificate");
    // A trusted certificate's signature must carry a timestamp, or it stops being valid when the certificate expires.
    // A self-signed one may sign offline; a timestamp is still added when a URL is given.
    const timestamp = selfSigned && !env.NEXUS_SIGN_TIMESTAMP_URL ? null : httpsUrl("NEXUS_SIGN_TIMESTAMP_URL", env.NEXUS_SIGN_TIMESTAMP_URL);
    // Every signature: SHA-256 file digest, RFC 3161 timestamp with SHA-256 (NIST SP 800-131A).
    const args = ["sign", "/fd", "sha256", ...(timestamp ? ["/tr", timestamp, "/td", "sha256"] : [])];
    let method;
    let thumbprint;
    if (byCert) {
      thumbprint = env.NEXUS_SIGN_CERT_SHA1.replace(/\s/g, "").toUpperCase();
      // SECURITY: allow-list check of the thumbprint (CWE-20); it names the certificate, it is not a digest used for signing.
      if (!/^[0-9A-F]{40}$/.test(thumbprint)) throw new Error("NEXUS_SIGN_CERT_SHA1 must be 40 hexadecimal characters");
      args.push("/sha1", thumbprint);
      method = selfSigned ? "self-signed" : "certificate";
    } else {
      const dlib = regularFile("NEXUS_SIGN_DLIB", env.NEXUS_SIGN_DLIB);
      const dmdf = regularFile("NEXUS_SIGN_DMDF", env.NEXUS_SIGN_DMDF);
      args.push("/dlib", dlib, "/dmdf", dmdf);
      method = "trusted-signing";
    }
    args.push("/v", "%1");
    // Tauri's object form runs the program with these arguments directly, with "%1" replaced by each file.
    return { platform, method, signtool, args, thumbprint, timestamped: Boolean(timestamp), overlay: { windows: { signCommand: { cmd: signtool, args } } } };
  }
  if (platform === "darwin") {
    for (const v of ["NEXUS_SIGNTOOL", "NEXUS_SIGN_CERT_SHA1", "NEXUS_SIGN_DLIB", "NEXUS_SIGN_DMDF", "NEXUS_SIGN_SELF_SIGNED"]) if (env[v]) throw new Error(`${v} is a Windows setting; unset it on macOS`);
    const identity = env.APPLE_SIGNING_IDENTITY ?? "";
    // SECURITY: only a Developer ID certificate gives an app that Gatekeeper opens outside the App Store; an ad hoc
    // ("-") or development identity would be "signed" without meaning anything to the person installing it.
    if (!/^Developer ID Application: .{1,200}$/.test(identity)) throw new Error('APPLE_SIGNING_IDENTITY must be a "Developer ID Application: …" identity');
    const api = ["APPLE_API_ISSUER", "APPLE_API_KEY", "APPLE_API_KEY_PATH"].every((v) => env[v]);
    const appleId = ["APPLE_ID", "APPLE_PASSWORD", "APPLE_TEAM_ID"].every((v) => env[v]);
    if (!api && !appleId) throw new Error("notarisation needs APPLE_API_ISSUER, APPLE_API_KEY and APPLE_API_KEY_PATH, or APPLE_ID, APPLE_PASSWORD and APPLE_TEAM_ID");
    if (api) regularFile("APPLE_API_KEY_PATH", env.APPLE_API_KEY_PATH);
    return { platform, method: "developer-id", identity, notarize: true, overlay: { macOS: { signingIdentity: identity, hardenedRuntime: true } } };
  }
  throw new Error("--sign is not available on this system: Tauri does not sign deb or rpm packages (SHA256SUMS carries their integrity)");
}

/**
 * Runs a program from an argument list and returns its result.
 * @param {string} cmd the program. @param {string[]} args its arguments. @param {object} [env] its environment.
 * Security: no shell (CWE-78).
 */
function run(cmd, args, env = process.env) {
  return spawnSync(cmd, args, { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], shell: false, env });
}

/**
 * The service programs among the staged files, sorted: exactly the ones that package.mjs bundles on this system.
 * @param {string} platform "win32" or "darwin". @param {string[]} names file names in the staging bin/ folder.
 * @returns {string[]} the names to sign.
 * Security: taken from the same fixed list as the bundling, so a service program cannot be shipped unsigned in a
 * signed installer (CWE-347, CWE-345).
 */
export function servicesToSign(platform, names) {
  const exe = platform === "win32" ? ".exe" : "";
  const ours = new Set(servicePrograms(platform).map((p) => p.name + exe));
  return names.filter((n) => ours.has(n)).sort();
}

/**
 * Signs the programs that Tauri packs as resources (the single-executable gateway and the service programs), which
 * Tauri itself does not sign. Runs before the Tauri CLI, in this script's own staging folder.
 * @param {object} plan what signingPlan returned. @param {string} staging the staging folder (gateway/, bin/).
 * @returns {{file: string, path: string}[]} the signed files, for verifySignatures.
 * @throws {Error} when signing a file fails (fail closed).
 * Security: argument lists only (CWE-78); macOS programs get the hardened runtime and a secure timestamp, and the
 * gateway only the JIT entitlement V8 needs (least privilege, NIST SP 800-53 CM-7).
 */
export function signStaged(plan, staging) {
  const files = [];
  const exe = plan.platform === "win32" ? ".exe" : "";
  const gateway = join(staging, "gateway", `nexus-gateway${exe}`);
  if (existsSync(gateway)) files.push({ file: `gateway/nexus-gateway${exe}`, path: gateway, gateway: true });
  const bin = join(staging, "bin");
  if (existsSync(bin)) for (const name of servicesToSign(plan.platform, readdirSync(bin))) files.push({ file: `bin/${name}`, path: join(bin, name) });
  for (const f of files) {
    let r;
    if (plan.platform === "win32") {
      r = run(plan.signtool, plan.args.map((a) => (a === "%1" ? f.path : a)));
    } else {
      const ent = f.gateway ? ["--entitlements", GATEWAY_ENTITLEMENTS] : [];
      r = run("codesign", ["--force", "--options", "runtime", "--timestamp", ...ent, "--sign", plan.identity, f.path]);
    }
    if (r.status !== 0) throw new Error(`signing ${f.file} failed: ${(r.stderr || r.stdout || "").trim().slice(0, 300)}`);
  }
  return files.map(({ file, path }) => ({ file, path }));
}

/**
 * Reads one file's Authenticode signature with PowerShell.
 * @param {string} file absolute path of a signed file.
 * @returns {{status: string, subject: string, thumbprint: string, selfIssued: boolean, timestamped: boolean}}
 * Security: the path goes in through an environment variable that the fixed script reads, never inside the
 * command text, so a file name cannot add PowerShell code (CWE-78; with -Command, extra arguments would be joined
 * into the command text).
 */
export function authenticode(file) {
  const script = "$s = Get-AuthenticodeSignature -LiteralPath $env:NEXUS_VERIFY_FILE; [pscustomobject]@{status=[string]$s.Status; subject=[string]$s.SignerCertificate.Subject; thumbprint=[string]$s.SignerCertificate.Thumbprint; selfIssued=($null -ne $s.SignerCertificate -and $s.SignerCertificate.Subject -eq $s.SignerCertificate.Issuer); timestamped=($null -ne $s.TimeStamperCertificate)} | ConvertTo-Json -Compress";
  // Windows PowerShell 5.1 with its own modules: a PSModulePath inherited from PowerShell 7 breaks its module
  // loading (CouldNotAutoloadMatchingModule, seen on the owner's PC), so the variable is left out.
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toUpperCase() !== "PSMODULEPATH"));
  const r = run("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], { ...env, NEXUS_VERIFY_FILE: file });
  if (r.status !== 0) throw new Error(`Get-AuthenticodeSignature failed for ${file}`);
  return JSON.parse(r.stdout.trim());
}

/**
 * Decides whether one file's Authenticode signature, as Get-AuthenticodeSignature read it, is acceptable.
 * @param {object} plan what signingPlan returned. @param {string} file the file's name, for the message.
 * @param {{status: string, thumbprint: string, selfIssued?: boolean, timestamped?: boolean}} s the read-back signature.
 * @throws {Error} when it is not acceptable.
 * Security (CWE-347, CWE-345): a trusted method needs Valid and a timestamp. The self-signed method accepts, besides
 *   Valid (the owner trusts the certificate on this computer), only UnknownError or NotTrusted, the statuses of an
 *   intact signature whose root is not trusted, and only from a self-issued certificate with the planned thumbprint.
 *   HashMismatch, NotSigned and every other status fail in both cases.
 */
export function judgeAuthenticode(plan, file, s) {
  const thumbprint = String(s?.thumbprint ?? "").toUpperCase();
  if (plan.thumbprint && thumbprint !== plan.thumbprint) throw new Error(`${file}: signed with another certificate (${s?.thumbprint || "none"})`);
  if (plan.method === "self-signed") {
    const untrustedRoot = (s.status === "UnknownError" || s.status === "NotTrusted") && s.selfIssued === true;
    if (s.status !== "Valid" && !untrustedRoot) throw new Error(`${file}: the signature is ${s.status}, not an intact self-signed one`);
    if (plan.timestamped && !s.timestamped) throw new Error(`${file}: a timestamp was asked for, but the signature has none`);
    return;
  }
  if (s.status !== "Valid") throw new Error(`${file}: the signature is ${s.status}, not Valid`);
  if (!s.timestamped) throw new Error(`${file}: the signature has no timestamp, so it would stop being valid when the certificate expires`);
}

/**
 * Checks the signature of every installer (and, on Windows, of the program inside), after the build.
 * @param {object} plan what signingPlan returned. @param {{file: string, path: string}[]} files the files to check.
 * @returns {object[]} one record per file for the manifest.
 * @throws {Error} when any signature is not valid (fail closed; CWE-347).
 */
export function verifySignatures(plan, files) {
  const out = [];
  for (const f of files) {
    if (plan.platform === "win32") {
      const s = authenticode(f.path);
      judgeAuthenticode(plan, f.file, s);
      out.push({ file: f.file, method: plan.method, status: s.status, subject: s.subject, thumbprint: s.thumbprint, timestamped: s.timestamped === true });
    } else {
      // codesign checks the signature and every nested program; spctl asks Gatekeeper whether it would open it, which
      // needs the notarisation ticket.
      const c = run("codesign", ["--verify", "--deep", "--strict", "--verbose=2", f.path]);
      if (c.status !== 0) throw new Error(`${f.file}: codesign --verify failed: ${(c.stderr || "").trim().slice(0, 300)}`);
      const type = f.path.endsWith(".dmg") ? ["--type", "open", "--context", "context:primary-signature"] : ["--type", "execute"];
      const g = run("spctl", ["--assess", ...type, "--verbose=2", f.path]);
      if (g.status !== 0) throw new Error(`${f.file}: Gatekeeper refuses it: ${(g.stderr || "").trim().slice(0, 300)}`);
      out.push({ file: f.file, method: plan.method, status: "Valid", subject: plan.identity, gatekeeper: (g.stderr || "").trim().split("\n")[0] });
    }
  }
  return out;
}
