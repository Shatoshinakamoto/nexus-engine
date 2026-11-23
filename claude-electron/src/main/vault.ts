/**
 * File: claude-electron/src/main/vault.ts
 * Purpose: Encrypted local storage for app data the interface keeps between sessions: conversations, the token
 *          savings ledger, saved workflows and prompts (bridge `vault.read` / `vault.write`). One file per slot in
 *          `<data>/vault/<name>.enc`.
 * Inputs: a slot name from the renderer (checked against VAULT_NAMES) and a JSON value (untrusted, size-capped).
 * Outputs: the decrypted value, or a coded error. The interface keeps data in memory only when this fails.
 * Security:
 *  - AES-256-GCM (NIST SP 800-38D, FIPS 197) from Node's crypto (OpenSSL); a fresh random 96-bit IV for every
 *    write; the 128-bit tag is checked on read, so any change to a file is detected (CWE-353, NIST SC-28).
 *  - The slot name and envelope version are bound as additional authenticated data, so a file copied into
 *    another slot does not open (CWE-345; plan section 4.7).
 *  - The 256-bit key comes from a CSPRNG (crypto.randomBytes) and is stored only wrapped by the OS key store
 *    (safeStorage); without it, writes fail with E_KEYCHAIN instead of writing plain text (CWE-312, CWE-321,
 *    NIST SP 800-57 key protection).
 *  - Slot names come from a fixed allow-list, never from paths (CWE-22); values are capped at 8 MiB (CWE-400).
 *  - Decryption failures return E_VAULT without any ciphertext or key detail (CWE-209).
 * Dependencies: node:crypto, ./fsutil, ./keychain (OsCipher), claude-ui bridge/types (VAULT_NAMES).
 */

import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { promises as fsp } from "node:fs";
import { join } from "node:path";
import { MAX_VAULT_BYTES, VAULT_NAMES, type VaultName } from "../../../claude-ui/src/bridge/types.ts";
import { BridgeError, fail } from "./errors.ts";
import { readTextCapped, writeFileAtomic } from "./fsutil.ts";
import { keychainUnavailable, type OsCipher } from "./keychain.ts";

const ALG = "aes-256-gcm";
const IV_BYTES = 12;
const TAG_BYTES = 16;
const KEY_BYTES = 32;

interface Envelope {
  v: 1;
  alg: "A256GCM";
  iv: string;
  ct: string;
}

/** Additional authenticated data for one slot. */
export function vaultAad(name: VaultName): Buffer {
  return Buffer.from(`nexus-vault/v1/${name}`, "utf8");
}

/** Encrypts a JSON text for a slot. Exported for tests. */
export function seal(key: Buffer, name: VaultName, plain: string): Envelope {
  const iv = randomBytes(IV_BYTES);
  const cipher = createCipheriv(ALG, key, iv, { authTagLength: TAG_BYTES });
  cipher.setAAD(vaultAad(name));
  const ct = Buffer.concat([cipher.update(plain, "utf8"), cipher.final(), cipher.getAuthTag()]);
  return { v: 1, alg: "A256GCM", iv: iv.toString("base64"), ct: ct.toString("base64") };
}

/**
 * Decrypts an envelope for a slot.
 * @throws BridgeError E_VAULT for any tampering, wrong slot, wrong key or unknown format.
 */
export function open(key: Buffer, name: VaultName, envelope: unknown): string {
  const bad = () => new BridgeError("E_VAULT", "Saved data could not be opened. Restore a backup or start fresh; the file was left as it is.");
  const e = envelope as Partial<Envelope> | null;
  if (!e || e.v !== 1 || e.alg !== "A256GCM" || typeof e.iv !== "string" || typeof e.ct !== "string") throw bad();
  const iv = Buffer.from(e.iv, "base64");
  const data = Buffer.from(e.ct, "base64");
  if (iv.length !== IV_BYTES || data.length < TAG_BYTES) throw bad();
  try {
    const decipher = createDecipheriv(ALG, key, iv, { authTagLength: TAG_BYTES });
    decipher.setAAD(vaultAad(name));
    decipher.setAuthTag(data.subarray(data.length - TAG_BYTES));
    return Buffer.concat([decipher.update(data.subarray(0, data.length - TAG_BYTES)), decipher.final()]).toString("utf8");
  } catch {
    throw bad();
  }
}

export function isVaultName(name: unknown): name is VaultName {
  return typeof name === "string" && (VAULT_NAMES as readonly string[]).includes(name);
}

export class Vault {
  private key: Buffer | null = null;
  private queue = new Map<VaultName, Promise<unknown>>();
  /** Key loads run one at a time across all slots (see loadKey). */
  private keyChain: Promise<unknown> = Promise.resolve();

  constructor(
    private readonly dir: string,
    private readonly keyPath: string,
    private readonly cipher: OsCipher,
  ) {}

  /**
   * Loads the wrapped key, or creates one when `create` is true. Returns null when there is none yet.
   * Loads are serialised: without that, the first writes to two different slots could each create a key, and the
   * slot sealed with the key that lost the race could never be opened again (CWE-362 race condition).
   */
  private loadKey(create: boolean): Promise<Buffer | null> {
    if (this.key) return Promise.resolve(this.key);
    const run = this.keyChain.then(() => this.loadKeyOnce(create));
    this.keyChain = run.catch(() => undefined);
    return run;
  }

  private async loadKeyOnce(create: boolean): Promise<Buffer | null> {
    if (this.key) return this.key;
    const st = this.cipher.status();
    if (!st.ok) throw keychainUnavailable(st.reason);
    let wrapped: Buffer | null = null;
    try {
      wrapped = await fsp.readFile(this.keyPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    if (wrapped) {
      let key: Buffer;
      try {
        key = Buffer.from(this.cipher.decrypt(wrapped), "base64");
      } catch {
        throw keychainUnavailable("the vault key could not be unwrapped with this keyring.");
      }
      if (key.length !== KEY_BYTES) throw new BridgeError("E_VAULT", "The vault key is damaged. Restore a backup or start fresh.");
      this.key = key;
      return key;
    }
    if (!create) return null;
    // SECURITY: 256-bit key from the CSPRNG, stored only wrapped by the OS key store (NIST SP 800-57, CWE-321).
    const key = randomBytes(KEY_BYTES);
    await writeFileAtomic(this.keyPath, this.cipher.encrypt(key.toString("base64")));
    this.key = key;
    return key;
  }

  private slot(name: VaultName): string {
    return join(this.dir, `${name}.enc`);
  }

  private serial<T>(name: VaultName, task: () => Promise<T>): Promise<T> {
    const prev = this.queue.get(name) ?? Promise.resolve();
    const run = prev.then(task, task);
    this.queue.set(name, run.catch(() => undefined));
    return run;
  }

  /** Reads a slot; `null` when nothing was saved yet. */
  read(name: unknown): Promise<unknown> {
    if (!isVaultName(name)) fail("E_BAD_REQUEST", "Unknown storage slot.");
    return this.serial(name, async () => {
      const text = await readTextCapped(this.slot(name), MAX_VAULT_BYTES * 2);
      if (text === null) return null;
      const key = await this.loadKey(false);
      if (!key) throw new BridgeError("E_VAULT", "Saved data exists but its key is missing. Restore a backup or start fresh.");
      let envelope: unknown;
      try {
        envelope = JSON.parse(text);
      } catch {
        throw new BridgeError("E_VAULT", "Saved data could not be opened. Restore a backup or start fresh; the file was left as it is.");
      }
      return JSON.parse(open(key, name, envelope));
    });
  }

  /** Writes a slot atomically. Writes to one slot run one at a time, in order. */
  write(name: unknown, value: unknown): Promise<void> {
    if (!isVaultName(name)) fail("E_BAD_REQUEST", "Unknown storage slot.");
    let plain: string;
    try {
      plain = JSON.stringify(value ?? null);
    } catch {
      fail("E_BAD_REQUEST", "The data could not be saved as JSON.");
    }
    if (Buffer.byteLength(plain) > MAX_VAULT_BYTES) fail("E_TOO_LARGE", "This data is larger than 8 MiB and was not saved.");
    return this.serial(name, async () => {
      const key = await this.loadKey(true);
      await writeFileAtomic(this.slot(name), JSON.stringify(seal(key!, name, plain)));
    });
  }
}
