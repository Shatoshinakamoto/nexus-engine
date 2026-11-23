/**
 * File: claude-electron/src/main/config-store.ts
 * Purpose: Loads and saves `claude-desktop.json` (plan section 4.7): validated on every load and write with the
 *          shared validator, written atomically, with the last 10 saved versions kept in `config-history/`.
 * Inputs: the file on disk (may be edited by hand, damaged, or written by a newer app version) and validated
 *         configs from the bridge layer, which asks for confirmation first when a change is sensitive.
 * Outputs: the current DesktopConfig and change notifications.
 * Security:
 *  - Allow-list validation on load and save (claude-ui shared/config.ts; CWE-20, ASVS V5.1); unknown keys are
 *    dropped, secrets are not part of the schema (CWE-798).
 *  - A file written by a newer version opens read only and is never overwritten, so a downgrade cannot destroy
 *    settings (CWE-345 integrity; plan section 4.7). A damaged file is moved aside, not deleted.
 *  - 64 KiB cap before parsing (CWE-400); atomic write with mode 0600 (CWE-367, CWE-276).
 * Dependencies: node:fs, node:path, ./fsutil, claude-ui shared/config.ts.
 */

import { promises as fsp } from "node:fs";
import { join } from "node:path";
import type { DesktopConfig } from "../../../claude-ui/src/bridge/types.ts";
import { CONFIG_VERSION, MAX_CONFIG_BYTES, defaultConfig, validateConfig } from "../../../claude-ui/src/shared/config.ts";
import { fail } from "./errors.ts";
import { readTextCapped, writeFileAtomic } from "./fsutil.ts";
import { CONFIG_HISTORY_KEEP } from "./limits.ts";

export class ConfigStore {
  private current: DesktopConfig = defaultConfig();
  /** Why the settings cannot be saved right now (newer file version), or null. */
  readOnlyReason: string | null = null;
  /** Shown once in the log at start-up when the file had to be replaced by defaults. */
  startupWarning: string | null = null;
  private listeners = new Set<(c: DesktopConfig, prev: DesktopConfig) => void>();
  private queue: Promise<unknown> = Promise.resolve();

  private constructor(
    private readonly path: string,
    private readonly historyDir: string,
    private readonly now: () => number,
  ) {}

  /** Opens the store, creating the file with defaults on first run. */
  static async open(path: string, historyDir: string, now: () => number = Date.now): Promise<ConfigStore> {
    const store = new ConfigStore(path, historyDir, now);
    await store.load();
    return store;
  }

  private async load(): Promise<void> {
    let text: string | null = null;
    try {
      text = await readTextCapped(this.path, MAX_CONFIG_BYTES);
    } catch {
      await this.moveAside("it is larger than 64 KiB or not a regular file");
      return;
    }
    if (text === null) {
      this.current = defaultConfig();
      await writeFileAtomic(this.path, this.serialise(this.current));
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      await this.moveAside("it is not valid JSON");
      return;
    }
    const version = (parsed as { version?: unknown })?.version;
    if (typeof version === "number" && version > CONFIG_VERSION) {
      // SECURITY: never overwrite settings written by a newer version (plan section 4.7, CWE-345).
      this.current = defaultConfig();
      this.readOnlyReason = `Settings were saved by a newer NEXUS Desktop (format ${version}). They are left untouched and the app runs with defaults; update the app to use them.`;
      return;
    }
    const r = validateConfig(parsed);
    if (!r.ok) {
      await this.moveAside(r.error);
      return;
    }
    this.current = r.config;
  }

  /** Keeps a damaged file under a new name and starts from defaults. */
  private async moveAside(why: string): Promise<void> {
    const aside = this.path.replace(/\.json$/, "") + `.invalid-${this.now()}.json`;
    try {
      await fsp.rename(this.path, aside);
    } catch {
      // The file may have vanished; defaults are used either way.
    }
    this.current = defaultConfig();
    this.startupWarning = `The settings file could not be used (${why}). It was kept as ${aside} and defaults were loaded.`;
    await writeFileAtomic(this.path, this.serialise(this.current));
  }

  private serialise(c: DesktopConfig): string {
    return `${JSON.stringify(c, null, 2)}\n`;
  }

  /** A copy of the current settings. */
  get(): DesktopConfig {
    return structuredClone(this.current);
  }

  /** Called after every successful save with the new and previous settings. */
  onChange(listener: (c: DesktopConfig, prev: DesktopConfig) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  /**
   * Validates and saves. The caller has already asked for confirmation when the change is sensitive.
   * @throws BridgeError E_BAD_REQUEST (validation) or E_NOT_ALLOWED (read-only file).
   */
  save(next: unknown): Promise<DesktopConfig> {
    const run = this.queue.then(async () => {
      if (this.readOnlyReason) fail("E_NOT_ALLOWED", this.readOnlyReason);
      const r = validateConfig(next);
      if (!r.ok) fail("E_BAD_REQUEST", r.error);
      await this.keepHistory();
      await writeFileAtomic(this.path, this.serialise(r.config));
      const prev = this.current;
      this.current = r.config;
      for (const l of this.listeners) l(this.get(), prev);
      return this.get();
    });
    this.queue = run.catch(() => undefined);
    return run;
  }

  /** Copies the file being replaced into config-history/ and keeps the newest CONFIG_HISTORY_KEEP copies. */
  private async keepHistory(): Promise<void> {
    try {
      const stamp = new Date(this.now()).toISOString().replace(/[:.]/g, "-");
      await fsp.copyFile(this.path, join(this.historyDir, `${stamp}.json`));
      const files = (await fsp.readdir(this.historyDir)).filter((f) => /^\d{4}-.*\.json$/.test(f)).sort();
      for (const old of files.slice(0, Math.max(0, files.length - CONFIG_HISTORY_KEEP))) await fsp.rm(join(this.historyDir, old), { force: true });
    } catch {
      // History is a convenience; a failure here never blocks saving.
    }
  }

  /** Text for the export button. Secrets are never part of the config, so nothing has to be removed. */
  exportJson(): string {
    return this.serialise(this.current);
  }
}
