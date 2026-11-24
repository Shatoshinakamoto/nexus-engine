/**
 * File: claude-rust/scripts/update-signing.mjs
 * Purpose: Update signing for the in-app updater of NEXUS Desktop (plan section 10.4, "update feed"). package.mjs
 *          calls updatePlan() with its --update-pubkey and --update-endpoint options. With them, the build embeds the
 *          updater's public key and feed address in the app (the `plugins.updater` configuration) and has the Tauri
 *          CLI sign each update package with the matching minisign private key. Without them, the app has no updater
 *          at all and no update-signing setting may be present.
 * Inputs:
 *   --update-pubkey <file>     the public key file `tauri signer generate` wrote (`<name>.key.pub`): base64 text of a
 *                              minisign public key. It is public and is committed into the app.
 *   --update-endpoint <url>    https address of the feed (latest.json); may be given more than once; Tauri's
 *                              {{target}}, {{arch}} and {{current_version}} placeholders are allowed.
 *   TAURI_SIGNING_PRIVATE_KEY (environment) the private key, or the path of its file; read by the Tauri CLI only.
 *   TAURI_SIGNING_PRIVATE_KEY_PASSWORD (environment, optional) its password; read by the Tauri CLI only.
 * Outputs: {pubkey, endpoints, overlay} for package.mjs, or null.
 * Security:
 *  - Fail closed: a half setting (key without feed, feed without key, options without the private key, private key
 *    without options) stops the build before anything is made (NIST SP 800-218 PS.2, CWE-494).
 *  - The feed must be https without user name or password, and the embedded config turns `requireSignedVersion` on,
 *    so a feed cannot pair a newer version number with an older validly signed package (CWE-319, CWE-757). The
 *    plugin's "dangerous" switches are never set; the app refuses a config that sets them (src-tauri/src/updates.rs).
 *  - The private key is never read, printed or copied here; it stays in the environment for the Tauri CLI (IA-5,
 *    CWE-532). Only the public key and the feed address reach the manifest.
 *  - The public key file must be a regular file (no link) of at most 4 KB whose content decodes to a minisign
 *    Ed25519 public key (CWE-59, CWE-20).
 * Dependencies: Node.js built-ins only.
 */

import { lstatSync, readFileSync } from "node:fs";
import { isAbsolute } from "node:path";

/** Environment variables the Tauri CLI reads to sign update packages. */
export const UPDATE_KEY_VARS = ["TAURI_SIGNING_PRIVATE_KEY", "TAURI_SIGNING_PRIVATE_KEY_PASSWORD", "TAURI_SIGNING_PRIVATE_KEY_PATH"];

/** Longest accepted feed address. */
const MAX_URL = 2048;

/**
 * Reads and checks a minisign public key file as `tauri signer generate` writes it.
 * @param {string} file absolute path. @returns {string} the base64 text Tauri's `pubkey` setting takes.
 * @throws {Error} when it is not one.
 * Security: allow-list format check (CWE-20); no link (CWE-59); size cap (CWE-400).
 */
export function readPubkey(file) {
  if (!file || !isAbsolute(file)) throw new Error("--update-pubkey must be an absolute path");
  let st;
  try {
    st = lstatSync(file);
  } catch {
    throw new Error("--update-pubkey names a file that does not exist");
  }
  if (st.isSymbolicLink() || !st.isFile()) throw new Error("--update-pubkey must be a regular file, not a link or a folder");
  if (st.size > 4096) throw new Error("--update-pubkey is too large to be a public key");
  const text = readFileSync(file, "utf8").trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) throw new Error("--update-pubkey is not a Tauri public key file (base64 text expected)");
  const lines = Buffer.from(text, "base64").toString("utf8").split("\n").map((l) => l.trim()).filter(Boolean);
  // A minisign public key: a comment line, then base64 of "Ed" + 8-byte key id + 32-byte Ed25519 key (42 bytes).
  const raw = lines.length === 2 && lines[0].startsWith("untrusted comment:") ? Buffer.from(lines[1], "base64") : null;
  if (!raw || raw.length !== 42 || raw[0] !== 0x45 || raw[1] !== 0x64) {
    throw new Error("--update-pubkey does not hold a minisign Ed25519 public key; use the .pub file from `tauri signer generate`");
  }
  return text;
}

/**
 * Checks one feed address.
 * @param {string} value @returns {string} @throws {Error}
 * Security: https only, no credentials (they would be embedded in the app and logged), length cap (CWE-319,
 * CWE-798, CWE-400).
 */
export function feedUrl(value) {
  let u;
  try {
    u = new URL(value ?? "");
  } catch {
    throw new Error("--update-endpoint must be an https URL");
  }
  if (u.protocol !== "https:" || u.username || u.password) throw new Error("--update-endpoint must be an https URL without a user name or password");
  if (value.length > MAX_URL) throw new Error("--update-endpoint is too long");
  return value;
}

/**
 * Decides whether this build gets an updater.
 * @param {{pubkeyFile: string | null, endpoints: string[], env: Record<string, string | undefined>}} input
 * @returns {null | {pubkey: string, endpoints: string[], overlay: object}} null when the build has no updater.
 * @throws {Error} with a plain message when the options and the environment do not fit (fail closed).
 */
export function updatePlan({ pubkeyFile, endpoints, env }) {
  const keySet = UPDATE_KEY_VARS.filter((v) => env[v] !== undefined && env[v] !== "");
  if (!pubkeyFile && endpoints.length === 0) {
    // SECURITY: an update-signing key without the options would sign packages for an app that cannot check them.
    if (keySet.length) throw new Error(`${keySet.join(", ")} ${keySet.length === 1 ? "is" : "are"} set, but --update-pubkey and --update-endpoint were not given; unset ${keySet.length === 1 ? "it" : "them"} or give both options`);
    return null;
  }
  if (!pubkeyFile) throw new Error("--update-endpoint needs --update-pubkey");
  if (endpoints.length === 0) throw new Error("--update-pubkey needs at least one --update-endpoint");
  if (!env.TAURI_SIGNING_PRIVATE_KEY && !env.TAURI_SIGNING_PRIVATE_KEY_PATH) {
    throw new Error("TAURI_SIGNING_PRIVATE_KEY (the update-signing private key, or its file's path) must be set with --update-pubkey");
  }
  const pubkey = readPubkey(pubkeyFile);
  const checked = [...new Set(endpoints.map(feedUrl))];
  return {
    pubkey,
    endpoints: checked,
    overlay: {
      bundle: { createUpdaterArtifacts: true },
      // SECURITY: requireSignedVersion binds the version to the signature (downgrade protection, CWE-757).
      plugins: { updater: { pubkey, endpoints: checked, requireSignedVersion: true } },
    },
  };
}
