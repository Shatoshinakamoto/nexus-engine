/**
 * File: claude-electron/src/main/keychain.ts
 * Purpose: Write-only storage for API keys and tokens the person adds in Settings › Keys (for example a Hugging
 *          Face token used by an MCP server as `${secret:HF_TOKEN}`). Values are encrypted with the operating
 *          system's protected key store through Electron's safeStorage (macOS Keychain, Windows DPAPI, Linux Secret
 *          Service or KWallet) and kept as ciphertext in `secrets.json`.
 * Inputs: a name and a value from the renderer (untrusted); lookups by the shell itself at service start.
 * Outputs: names with the time they were set, never values; values only to the shell's launcher.
 * Security:
 *  - Write-only from the renderer: `list` returns names and dates; there is no bridge method that reads a value
 *    (CWE-200, CWE-522, plan section 9).
 *  - Refuses to store anything when OS-backed encryption is missing or, on Linux, when Chromium fell back to the
 *    `basic_text` backend, which is only obfuscation (CWE-312 cleartext storage, CWE-522; plan section 9.3).
 *  - Names follow `^[A-Za-z0-9_.-]{1,64}$`, values are capped at 16 KiB and at most 256 keys are kept (CWE-20,
 *    CWE-400). Prototype-named keys are refused by using a Map and own-property checks (CWE-1321).
 *  - The file is written atomically with mode 0600 (CWE-276).
 * Dependencies: ./fsutil, ./errors, ./limits; the OS cipher is injected (Electron safeStorage in the app).
 */

import { readTextCapped, writeFileAtomic } from "./fsutil.ts";
import { BridgeError, fail } from "./errors.ts";
import { MAX_SECRET_BYTES, MAX_SECRETS, SECRET_NAME } from "./limits.ts";
import type { SecretMeta } from "../../../claude-ui/src/bridge/types.ts";

/** OS-backed string encryption (Electron safeStorage in the app, a stub in tests). */
export interface OsCipher {
  status(): { ok: true; backend: string } | { ok: false; reason: string };
  encrypt(plain: string): Buffer;
  decrypt(data: Buffer): string;
}

interface StoredSecret {
  setAt: number;
  ct: string;
}

const MAX_FILE_BYTES = 8 * 1024 * 1024;

/** Message used whenever the keychain cannot be used, with the next step for the person. */
export function keychainUnavailable(reason: string): BridgeError {
  return new BridgeError("E_KEYCHAIN", `Secure key storage is not available: ${reason} Unlock or install a keyring (for example GNOME Keyring or KWallet), then try again.`);
}

export class SecretStore {
  private items = new Map<string, StoredSecret>();
  private loaded = false;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly path: string,
    private readonly cipher: OsCipher,
    private readonly now: () => number = Date.now,
  ) {}

  private serial<T>(task: () => Promise<T>): Promise<T> {
    const run = this.queue.then(task, task);
    this.queue = run.catch(() => undefined);
    return run;
  }

  private async load(): Promise<void> {
    if (this.loaded) return;
    const text = await readTextCapped(this.path, MAX_FILE_BYTES);
    this.items = new Map();
    if (text !== null) {
      const parsed = JSON.parse(text) as { v?: unknown; items?: Record<string, unknown> };
      if (parsed?.v !== 1 || !parsed.items || typeof parsed.items !== "object") throw new Error("secrets.json has an unknown format");
      for (const [name, raw] of Object.entries(parsed.items)) {
        const r = raw as Partial<StoredSecret>;
        if (SECRET_NAME.test(name) && typeof r?.ct === "string" && typeof r.setAt === "number") this.items.set(name, { setAt: r.setAt, ct: r.ct });
      }
    }
    this.loaded = true;
  }

  private async save(): Promise<void> {
    const items: Record<string, StoredSecret> = {};
    for (const [name, s] of [...this.items].sort(([a], [b]) => (a < b ? -1 : 1))) items[name] = s;
    await writeFileAtomic(this.path, `${JSON.stringify({ v: 1, items }, null, 2)}\n`);
  }

  /** Whether values can be stored now (shown as a state in Settings › Keys). */
  status(): { ok: true; backend: string } | { ok: false; reason: string } {
    return this.cipher.status();
  }

  /** Names and dates only (write-only store). */
  list(): Promise<SecretMeta[]> {
    return this.serial(async () => {
      await this.load();
      return [...this.items].map(([name, s]) => ({ name, setAt: s.setAt })).sort((a, b) => a.name.localeCompare(b.name));
    });
  }

  /**
   * Stores or replaces a value.
   * @throws BridgeError E_BAD_REQUEST, E_TOO_LARGE or E_KEYCHAIN.
   */
  set(name: unknown, value: unknown): Promise<void> {
    return this.serial(async () => {
      if (typeof name !== "string" || !SECRET_NAME.test(name)) fail("E_BAD_REQUEST", "Key names use letters, digits, dot, dash or underscore (up to 64).");
      if (typeof value !== "string" || value.length === 0) fail("E_BAD_REQUEST", "Enter the key's value.");
      if (Buffer.byteLength(value) > MAX_SECRET_BYTES) fail("E_TOO_LARGE", "Key values can be at most 16 KiB.");
      // SECURITY: never fall back to plain or obfuscated storage (CWE-312, plan section 9.3).
      const st = this.cipher.status();
      if (!st.ok) throw keychainUnavailable(st.reason);
      await this.load();
      if (!this.items.has(name) && this.items.size >= MAX_SECRETS) fail("E_TOO_LARGE", `At most ${MAX_SECRETS} keys can be stored.`);
      let ct: string;
      try {
        ct = this.cipher.encrypt(value).toString("base64");
      } catch {
        throw keychainUnavailable("the keyring refused to encrypt.");
      }
      this.items.set(name, { setAt: this.now(), ct });
      await this.save();
    });
  }

  /** Removes a key; true when it existed. The bridge asks for confirmation before calling this. */
  remove(name: unknown): Promise<boolean> {
    return this.serial(async () => {
      if (typeof name !== "string" || !SECRET_NAME.test(name)) fail("E_BAD_REQUEST", "Unknown key name.");
      await this.load();
      const existed = this.items.delete(name);
      if (existed) await this.save();
      return existed;
    });
  }

  /** True when a key with this name is stored (used before asking to remove it). */
  has(name: string): Promise<boolean> {
    return this.serial(async () => {
      await this.load();
      return this.items.has(name);
    });
  }

  /**
   * Decrypts one value for the shell's own use (service launch). Never exposed to the renderer.
   * @returns null when no such key exists.
   * @throws BridgeError E_KEYCHAIN when the keyring cannot decrypt it.
   */
  get(name: string): Promise<string | null> {
    return this.serial(async () => {
      await this.load();
      const s = this.items.get(name);
      if (!s) return null;
      const st = this.cipher.status();
      if (!st.ok) throw keychainUnavailable(st.reason);
      try {
        return this.cipher.decrypt(Buffer.from(s.ct, "base64"));
      } catch {
        throw keychainUnavailable("the stored key could not be decrypted with this keyring.");
      }
    });
  }

  /** Values for several names at once (launch plans resolve every `${secret:NAME}` before a start). */
  async resolveMany(names: readonly string[]): Promise<Map<string, string | null>> {
    const out = new Map<string, string | null>();
    for (const name of names) out.set(name, await this.get(name));
    return out;
  }
}
