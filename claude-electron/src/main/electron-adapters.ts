/**
 * File: claude-electron/src/main/electron-adapters.ts
 * Purpose: The small Electron-specific pieces the shell modules take as injected dependencies: the native
 *          confirmation dialog, the OS key store (safeStorage), the HTTP client for catalog search (net.fetch),
 *          the MCP gateway runner (utilityProcess) and the free-disk check. Everything else in src/main/ is plain
 *          Node.js and is unit-tested without Electron.
 * Inputs: approval questions from ./approvals; strings to encrypt; catalog URLs already checked by ./catalog-search;
 *         the gateway launch plan from claude-ui shared/launch.ts.
 * Outputs: DialogPort, OsCipher, Fetcher and Spawner implementations.
 * Security:
 *  - Dialogs default to Cancel (defaultId and cancelId are the Cancel button), have no link-style buttons and close
 *    as cancelled when their 120 s timer fires (CWE-451, CWE-636).
 *  - safeStorage is used only when OS encryption is available and, on Linux, the backend is a real keyring; the
 *    `basic_text` and `unknown` backends are refused, so keys are never stored in a form any local program can
 *    read back (CWE-312, CWE-522; plan section 9.3).
 *  - Catalog requests go through Chromium's network stack with the system proxy and certificate store, never
 *    through a custom protocol handler, with redirects refused and no credentials (CWE-295, CWE-601, CWE-918).
 *  - The gateway runs in a utilityProcess: Electron's own Node.js without the RunAsNode fuse, with the launch
 *    plan's environment only (NODE_OPTIONS, ELECTRON_* and inherited NEXUS_* removed; CWE-15, CWE-454).
 * Dependencies: electron (dialog, safeStorage, net, utilityProcess), node:fs, ./spawn, ./service-logs.
 */

import { dialog, net, safeStorage, utilityProcess, type BrowserWindow } from "electron";
import { promises as fsp } from "node:fs";
import type { DialogPort } from "./approvals.ts";
import type { Fetcher } from "./catalog-search.ts";
import type { OsCipher } from "./keychain.ts";
import { LineSplitter } from "./service-logs.ts";
import { childEnv, type ChildHandle, type Spawner } from "./spawn.ts";

/**
 * Native question dialog for ./approvals. `dialog.showMessageBox` is looked up on every call (not captured), so
 * the headless smoke test can answer it through Playwright without any test hook in the product code.
 */
export function electronDialog(window: () => BrowserWindow | null): DialogPort {
  return {
    async confirm({ title, message, detail, allowLabel, signal }) {
      const win = window();
      const options = {
        type: "question" as const,
        title,
        message,
        detail,
        // SECURITY: Cancel is button 0, the default and the Esc answer (CWE-451).
        buttons: ["Cancel", allowLabel],
        defaultId: 0,
        cancelId: 0,
        noLink: true,
        normalizeAccessKeys: false,
        signal,
      };
      const result = win && !win.isDestroyed() ? await dialog.showMessageBox(win, options) : await dialog.showMessageBox(options);
      return result.response === 1;
    },
  };
}

/** Backends that only obfuscate (Chromium's Linux fallback) or could not be identified. */
const WEAK_BACKENDS = new Set(["basic_text", "unknown"]);

/** OS key store through Electron safeStorage (call after `app` is ready). */
export function electronCipher(platform = process.platform): OsCipher {
  return {
    status() {
      if (!safeStorage.isEncryptionAvailable()) return { ok: false, reason: "the operating system did not provide an encryption key." };
      if (platform === "linux") {
        const backend = safeStorage.getSelectedStorageBackend();
        // SECURITY: refuse the plain-text fallback (CWE-312, plan section 9.3).
        if (WEAK_BACKENDS.has(backend)) return { ok: false, reason: `no keyring is running (Chromium selected the "${backend}" backend).` };
        return { ok: true, backend };
      }
      return { ok: true, backend: platform === "darwin" ? "macOS Keychain" : platform === "win32" ? "Windows DPAPI" : platform };
    },
    encrypt: (plain) => safeStorage.encryptString(plain),
    decrypt: (data) => safeStorage.decryptString(data),
  };
}

/** Catalog HTTP client: Electron's net.fetch (system proxy and certificates), never a custom protocol. */
export const electronFetcher: Fetcher = (url, init) => net.fetch(url, { ...init, bypassCustomProtocolHandlers: true });

/** Free bytes on the volume that holds `dir`, or null when the platform cannot tell. */
export async function freeBytes(dir: string): Promise<number | null> {
  try {
    const st = await fsp.statfs(dir);
    return Number(st.bavail) * Number(st.bsize);
  } catch {
    return null;
  }
}

/**
 * Runs the bundled MCP gateway with utilityProcess.fork (plan section 4.9). `program` is the gateway script.
 * Stopping sends the platform's terminate signal; a forced stop kills the process by id.
 */
export const utilityGatewaySpawner: Spawner = {
  spawn(plan, program) {
    const child = utilityProcess.fork(program, plan.args.slice(1), {
      cwd: plan.cwd,
      env: childEnv(process.env, plan),
      stdio: "pipe",
      serviceName: "NEXUS MCP Gateway",
    });
    const exitCbs: ((code: number | null, signal: string | null) => void)[] = [];
    const lineCbs: ((stream: "stdout" | "stderr", line: string) => void)[] = [];
    let exited = false;
    // utilityProcess reports its PID after its `spawn` event; the supervisor waits for this before recording it.
    const spawned = new Promise<void>((resolve) => {
      child.once("spawn", () => resolve());
      child.once("exit", () => resolve());
    });
    const out = new LineSplitter((l) => lineCbs.forEach((cb) => cb("stdout", l)));
    const err = new LineSplitter((l) => lineCbs.forEach((cb) => cb("stderr", l)));
    child.stdout?.on("data", (c: Buffer) => out.push(c));
    child.stderr?.on("data", (c: Buffer) => err.push(c));
    child.on("exit", (code) => {
      if (exited) return;
      exited = true;
      out.end();
      err.end();
      exitCbs.forEach((cb) => cb(code, null));
    });
    const handle: ChildHandle = {
      get pid() {
        return child.pid ?? null;
      },
      spawned,
      onExit: (cb) => void exitCbs.push(cb),
      onLine: (cb) => void lineCbs.push(cb),
      kill(signal) {
        if (exited) return;
        if (signal === "SIGKILL" && child.pid) {
          try {
            process.kill(child.pid, "SIGKILL");
            return;
          } catch {
            // Fall through to the utilityProcess API.
          }
        }
        child.kill();
      },
    };
    return handle;
  },
};
