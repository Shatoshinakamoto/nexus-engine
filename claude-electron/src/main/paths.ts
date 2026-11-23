/**
 * File: claude-electron/src/main/paths.ts
 * Purpose: The layout of NEXUS Desktop's data folder (plan section 4.2) and the bundle id it is named after.
 * Inputs: the data root chosen at start-up (Electron's userData folder, renamed to the bundle id).
 * Outputs: absolute paths for every store.
 * Security: every store lives inside one owner-only folder created by `ensureLayout` (CWE-276, NIST AC-3); no
 *           path is ever built from renderer input. The Electron and Rust variants use different folders, so two
 *           apps never append to one hash-chained audit log (plan section 4.2).
 * Dependencies: node:path, ./fsutil.
 */

import { join } from "node:path";
import { ensurePrivateDir } from "./fsutil.ts";

/** Reverse-DNS id of this variant: data folder name, keychain service name, Windows AppUserModelID. */
export const BUNDLE_ID = "dev.nexusengine.claude-electron";
export const PRODUCT_NAME = "NEXUS Desktop";
/**
 * The Rust (Tauri) variant: its data folder name and how the first-run wizard names it when offering to import its
 * settings (plan section 5.5). Both variants are called NEXUS Desktop, so the wizard adds which one.
 */
export const OTHER_BUNDLE_ID = "dev.nexusengine.claude-rust";
export const OTHER_APP_NAME = "NEXUS Desktop (Rust version)";

export interface DataLayout {
  root: string;
  config: string;
  configHistory: string;
  audit: string;
  secrets: string;
  vaultKey: string;
  vaultDir: string;
  servicesDir: string;
  pids: string;
  logsDir: string;
  diagnosticsDir: string;
}

/** Paths of every store under `root`. */
export function layout(root: string): DataLayout {
  return {
    root,
    config: join(root, "claude-desktop.json"),
    configHistory: join(root, "config-history"),
    audit: join(root, "audit.jsonl"),
    secrets: join(root, "secrets.json"),
    vaultKey: join(root, "vault-key.bin"),
    vaultDir: join(root, "vault"),
    servicesDir: join(root, "services"),
    pids: join(root, "services", "pids.json"),
    logsDir: join(root, "logs"),
    diagnosticsDir: join(root, "diagnostics"),
  };
}

/** Creates the root and every sub-folder with owner-only permissions. */
export async function ensureLayout(l: DataLayout): Promise<void> {
  await ensurePrivateDir(l.root);
  for (const dir of [l.configHistory, l.vaultDir, l.servicesDir, l.logsDir, l.diagnosticsDir]) await ensurePrivateDir(dir);
}
