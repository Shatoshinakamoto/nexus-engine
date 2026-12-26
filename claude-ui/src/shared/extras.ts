/**
 * File: claude-ui/src/shared/extras.ts
 * Purpose: the optional features that needed an environment variable before (easy-use plan row UIX-11): one list with
 *          every switch and value, the words Settings shows, how each is checked, and which variable of which service
 *          it becomes. `claude-rust/core/src/extras.rs` holds the same list and decides; the parity fixtures compare
 *          both.
 * Inputs: the untrusted `extras` object of the settings; key-store values only through the caller's lookup.
 * Outputs: a cleaned object (only what is set), and environment entries for shared/launch.ts.
 * Security: everything is off until switched on (NIST CM-7, CWE-1188); unknown names are dropped and every value is
 *           checked against its own rule (CWE-20); a secret is stored as the name of a key-store entry, never as its
 *           value (CWE-522); a plain `http://` address must be this computer, because a token goes with it (CWE-319).
 * Dependencies: ./setup (hidden characters) only.
 */

import { isHiddenOrControl } from "./setup";

export type ExtraKind = "switch" | "address" | "key" | "line" | "hex" | "folder" | "gigabytes";
type ExtraService = "proxy" | "runtime" | null;

export interface Extra {
  name: string;
  label: string;
  kind: ExtraKind;
  /** The switch that must be on for this value to be used ("" for none). */
  needs: string;
  service: ExtraService;
  /** The environment variable ("" when the switch only guards other values, or the app itself reads it). */
  env: string;
  hint: string;
}

const x = (name: string, label: string, kind: ExtraKind, needs: string, service: ExtraService, env: string, hint: string): Extra => ({ name, label, kind, needs, service, env, hint });

/** Every extra, in the order of the settings page (the same order as `EXTRAS` in extras.rs). */
export const EXTRAS: readonly Extra[] = [
  x("a2aClient", "Outside agents (A2A)", "switch", "", null, "", "Give tasks to agents on other computers that you allowed, on the Develop page. Offline Mode still blocks them."),
  x("otherAccounts", "Other accounts may use the services", "switch", "", null, "", "Lets everybody who is signed in on this computer use your runtime and proxy, with your models and your safeguards. Your chats and keys stay yours."),
  x("database", "SQLite-NX database", "switch", "", "proxy", "NEXUS_SQLITE_NX", "A database with history and code search inside the proxy. Without a seal key it is kept in memory only."),
  x("databaseKey", "SQLite-NX seal key", "key", "database", "proxy", "NEXUS_SQLITE_NX_SEAL_KEY", "Keeps the database on disk. The stored key must be at least 64 hexadecimal digits."),
  x("gatewaySetupDir", "P2P gateway setup folder", "folder", "", "runtime", "NEXUS_P2P_GATEWAY_SETUP_DIR", "The deploy/volunteer folder with setup.sh, to run your own gateway from this app. Also turn on the P2P-AI control routes in Services."),
  x("modelMemory", "Memory for models (GB)", "gigabytes", "", "runtime", "NEXUS_RESIDENCY_BUDGET_MB", "The most memory all loaded models may take together. Empty: the runtime decides. off: no limit."),
  x("artex", "ARTEX", "switch", "", "proxy", "NEXUS_ARTEX", "Connects your own ARTEX server for security tests you are allowed to run."),
  x("artexAddress", "ARTEX address", "address", "artex", "proxy", "NEXUS_ARTEX_ENDPOINT", "Where your ARTEX server answers."),
  x("artexToken", "ARTEX token", "key", "artex", "proxy", "NEXUS_ARTEX_TOKEN", "The key it was stored under in Settings › Keys."),
  x("artexAuthorized", "ARTEX authorization", "line", "artex", "proxy", "NEXUS_ARTEX_AUTHORIZED", "Write which engagement you are authorized for. It is recorded with every test."),
  x("decepticon", "Decepticon", "switch", "", "proxy", "NEXUS_DECEPTICON", "Security audits in steps, with your yes before each active check."),
  x("decepticonAddress", "Decepticon address", "address", "decepticon", "proxy", "NEXUS_DECEPTICON_ENDPOINT", "Only for a separate Decepticon server on a private address."),
  x("decepticonToken", "Decepticon token", "key", "decepticon", "proxy", "NEXUS_DECEPTICON_TOKEN", "The key it was stored under in Settings › Keys."),
  x("decepticonAuthorized", "Decepticon authorization", "line", "decepticon", "proxy", "NEXUS_DECEPTICON_AUTHORIZED", "Write which engagement you are authorized for. It is recorded with every audit."),
  x("decepticonRules", "Decepticon rules (SHA-256)", "hex", "decepticon", "proxy", "NEXUS_DECEPTICON_ROE_SHA256", "The checksum of your signed rules of engagement, if you have them."),
];

export type Extras = Record<string, boolean | string>;

// SECURITY: a closed form without user name, password, query or fragment (CWE-20, CWE-522); linear, no nested
// repetition (CWE-1333). The same patterns as extras.rs.
const ADDRESS = /^https?:\/\/(?:[A-Za-z0-9.-]{1,253}|\[[0-9A-Fa-f:.]{2,45}\])(?::[0-9]{1,5})?(?:\/[A-Za-z0-9._~/-]{0,200})?$/;
const THIS_COMPUTER = /^http:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::|\/|$)/;

/** Checks one text value that is not empty. @returns why it is refused, or null. */
export function extraProblem(kind: ExtraKind, s: string): string | null {
  if (s.length > 1024) return "must be text up to 1024 characters";
  // SECURITY: these would hide what the native question shows, or split a log line (CWE-451, CWE-117).
  for (const ch of s) if (isHiddenOrControl(ch.codePointAt(0) ?? 0)) return "must not contain control or invisible characters";
  switch (kind) {
    case "address":
      if (!ADDRESS.test(s)) return "must be an address such as http://127.0.0.1:8787";
      return s.startsWith("http://") && !THIS_COMPUTER.test(s) ? "must use https:// unless it is on this computer" : null;
    case "key":
      return /^[A-Za-z0-9_.-]{1,64}$/.test(s) ? null : "must be the name of a stored key";
    case "line":
      return s.length > 500 ? "must be text up to 500 characters" : null;
    case "hex":
      return /^[0-9A-Fa-f]{64}$/.test(s) ? null : "must be 64 hexadecimal digits";
    // 1 GB to 16 TB: the range the runtime accepts for its budget (crates/nexus-runtime/src/residency.rs).
    case "gigabytes":
      return s === "off" || (/^[1-9][0-9]{0,4}$/.test(s) && Number(s) <= 16384) ? null : "must be a whole number of GB from 1 to 16384, or off";
    case "folder":
      return !/^(?:\/|[A-Za-z]:[\\/])/.test(s) || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(s) ? "must be an absolute folder path" : null;
    default:
      return null;
  }
}

/**
 * Validates the optional `extras` section.
 * @param fail called with the key and the reason; it must throw (shared/config.ts passes its own).
 * @returns only what is set: `true` for a switch that is on, text for a value; in the order of `EXTRAS`.
 */
export function checkExtras(v: unknown, fail: (key: string, why: string) => never): Extras {
  const out: Extras = {};
  if (v === undefined) return out;
  if (typeof v !== "object" || v === null || Array.isArray(v)) fail("extras", "must be an object");
  for (const e of EXTRAS) {
    const raw = Object.hasOwn(v as object, e.name) ? (v as Record<string, unknown>)[e.name] : undefined;
    if (raw === undefined || raw === null) continue;
    if (e.kind === "switch") {
      if (typeof raw !== "boolean") fail(`extras.${e.name}`, "must be true or false");
      if (raw) out[e.name] = true;
      continue;
    }
    if (typeof raw !== "string") fail(`extras.${e.name}`, "must be text");
    const s = (raw as string).trim();
    if (s.length === 0) continue;
    const why = extraProblem(e.kind, s);
    if (why) fail(`extras.${e.name}`, why);
    out[e.name] = e.kind === "hex" ? s.toLowerCase() : s;
  }
  return out;
}

/**
 * The lock of the runtime and the proxy (UIX-21): they answer only the account that runs this app, unless the person
 * allowed the others. SECURITY: closed is what happens without a setting (CWE-1188, NIST AC-3).
 */
export function lockEnvironment(extras: Extras | undefined): { name: string; value: string; secret: boolean }[] {
  return extras?.otherAccounts === true ? [] : [{ name: "NEXUS_ONLY_MY_ACCOUNT", value: "1", secret: false }];
}

/** The extras a service uses now: its own, with their switch on. */
export function usedExtras(extras: Extras | undefined, service: string): { extra: Extra; value: boolean | string }[] {
  const all = extras ?? {};
  return EXTRAS.filter((e) => e.service === service && e.env !== "" && all[e.name] !== undefined && (e.needs === "" || all[e.needs] === true)).map((extra) => ({ extra, value: all[extra.name] }));
}

/**
 * The environment entries of one service.
 * @param key looks up a key-store entry; null leaves that variable out, and the feature then says its token is missing.
 */
export function extraEnvironment(extras: Extras | undefined, service: string, key: (name: string) => string | null): { name: string; value: string; secret: boolean }[] {
  return usedExtras(extras, service).flatMap(({ extra, value }): { name: string; value: string; secret: boolean }[] => {
    // The runtime reads MiB, and 0 as "no limit".
    if (extra.kind === "gigabytes") return [{ name: extra.env, value: value === "off" ? "0" : String(Number(value) * 1024), secret: false }];
    if (extra.kind !== "key") return [{ name: extra.env, value: value === true ? "1" : String(value), secret: false }];
    const found = key(String(value));
    return found === null ? [] : [{ name: extra.env, value: found, secret: true }];
  });
}
