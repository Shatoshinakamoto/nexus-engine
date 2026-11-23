/**
 * File: claude-electron/src/main/fsutil.ts
 * Purpose: Small file helpers every store in the shell uses: owner-only folders, atomic writes (temporary file,
 *          flush, rename), and reads with a size cap.
 * Inputs: paths built by the shell itself (never taken from the renderer), data to write.
 * Outputs: files on disk with owner-only permissions.
 * Security:
 *  - Folders are created 0700 and files 0600 on Linux and macOS, so other local users cannot read settings, the
 *    audit log or encrypted data (CWE-276 incorrect default permissions, CWE-732, NIST AC-3). On Windows the
 *    per-user profile folder's ACL already limits access to the person.
 *  - Writes go to a uniquely named temporary file opened with O_EXCL (`wx`), are flushed with fsync and then
 *    renamed over the target, so a crash never leaves a half-written file and a planted file or symlink with the
 *    temporary name is refused (CWE-367 TOCTOU, CWE-59).
 *  - Reads refuse files above a caller-given size before reading them (CWE-400).
 * Dependencies: node:fs, node:path, node:crypto (random temporary names).
 */

import { randomBytes } from "node:crypto";
import { promises as fsp, constants as FS } from "node:fs";
import { dirname, join } from "node:path";

const POSIX = process.platform !== "win32";

/** Creates `dir` (and parents) with owner-only permissions; tightens an existing folder's mode on POSIX. */
export async function ensurePrivateDir(dir: string): Promise<void> {
  await fsp.mkdir(dir, { recursive: true, mode: 0o700 });
  if (POSIX) {
    // SECURITY: an existing folder created by an older tool may be group/world readable (CWE-276).
    const st = await fsp.lstat(dir);
    if (st.isSymbolicLink()) throw new Error(`Refusing to use a symbolic link as a data folder: ${dir}`);
    if ((st.mode & 0o077) !== 0) await fsp.chmod(dir, 0o700);
  }
}

/**
 * Writes `data` to `path` atomically with mode 0600.
 * @param path target file; its folder must already exist.
 * @param data text or bytes.
 */
export async function writeFileAtomic(path: string, data: string | Uint8Array): Promise<void> {
  const tmp = join(dirname(path), `.${randomBytes(8).toString("hex")}.tmp`);
  // SECURITY: `wx` (O_CREAT|O_EXCL) fails if anything already exists at the temporary path (CWE-59, CWE-367).
  const handle = await fsp.open(tmp, "wx", 0o600);
  try {
    await handle.writeFile(data);
    await handle.sync();
  } finally {
    await handle.close();
  }
  try {
    await fsp.rename(tmp, path);
  } catch (error) {
    await fsp.rm(tmp, { force: true });
    throw error;
  }
}

/**
 * Reads a whole text file if it exists and is not larger than `maxBytes`.
 * @returns the text, or null when the file does not exist.
 * @throws Error when the file is too large or is not a regular file.
 */
export async function readTextCapped(path: string, maxBytes: number): Promise<string | null> {
  let handle;
  try {
    // SECURITY: O_NOFOLLOW where available, so a symlink planted at a store path is not followed (CWE-59).
    handle = await fsp.open(path, FS.O_RDONLY | (FS.O_NOFOLLOW ?? 0));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
    throw error;
  }
  try {
    const st = await handle.stat();
    if (!st.isFile()) throw new Error(`Not a regular file: ${path}`);
    if (st.size > maxBytes) throw new Error(`File is larger than ${maxBytes} bytes: ${path}`);
    return await handle.readFile({ encoding: "utf8" });
  } finally {
    await handle.close();
  }
}

/** True when `path` exists (any type, symlinks not followed). */
export async function exists(path: string): Promise<boolean> {
  try {
    await fsp.lstat(path);
    return true;
  } catch {
    return false;
  }
}
