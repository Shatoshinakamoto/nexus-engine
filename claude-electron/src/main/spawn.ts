/**
 * File: claude-electron/src/main/spawn.ts
 * Purpose: Operating-system helpers for the service supervisor: finding a service program, starting it without
 *          a shell in its own process group, stopping the whole group, reading a program's version, checking
 *          whether a port is taken, and the Linux process facts used by the orphan check (plan section 4.8).
 * Inputs: launch plans built by claude-ui shared/launch.ts from the validated config.
 * Outputs: ChildHandle objects; absolute program paths; version strings.
 * Security:
 *  - Programs start with `spawn(file, args)` and `shell: false`; arguments are an array and never joined into a
 *    command line (CWE-78, STIG APSC-DV-002510).
 *  - Bare program names are looked up only in absolute PATH entries; empty, "." and relative entries are skipped,
 *    so a program planted in the current folder is never run (CWE-427 uncontrolled search path). Absolute paths
 *    must point at a regular executable file.
 *  - Children get the parent's environment minus `NODE_OPTIONS`, `ELECTRON_*` and every inherited `NEXUS_*`
 *    variable, then exactly the variables of the launch plan, so settings outside the app cannot change a
 *    service's bind address, database or upstream (CWE-15, CWE-454). On Windows the names are compared without
 *    case, as Windows itself does, so "node_options" cannot slip past the check (CWE-178).
 *  - The loopback names are always added to `NO_PROXY`/`no_proxy`, so an HTTP proxy configured in the environment
 *    never receives the traffic the services send each other on 127.0.0.1 (prompts, tool results), while it still
 *    applies to internet hosts (CWE-668, CWE-200, NIST SC-7).
 *  - Each child leads its own process group (POSIX), so stop signals reach helpers it started; on Windows
 *    `taskkill /T` ends the tree (no orphaned helpers, CWE-404).
 *  - The orphan check reads `/proc/<pid>/exe` and the start time in `/proc/<pid>/stat`, so a reused PID that now
 *    belongs to another program is never stopped (CWE-283 unverified ownership).
 * Dependencies: node:child_process, node:fs, node:net, node:path.
 */

import { execFile, spawn as nodeSpawn, type ChildProcess } from "node:child_process";
import { constants as FS, promises as fsp } from "node:fs";
import net from "node:net";
import { delimiter, isAbsolute, join } from "node:path";
import type { LaunchPlan } from "../../../claude-ui/src/shared/launch.ts";
import { LineSplitter } from "./service-logs.ts";

/** A running service process, as the supervisor sees it. */
export interface ChildHandle {
  readonly pid: number | null;
  /**
   * Resolves once the operating system process exists (or failed to). Only Electron's utilityProcess needs it: it
   * reports its PID after its `spawn` event, not at once. Absent when `pid` is known right after `spawn()`.
   */
  readonly spawned?: Promise<void>;
  onExit(cb: (code: number | null, signal: string | null) => void): void;
  onLine(cb: (stream: "stdout" | "stderr", line: string) => void): void;
  /** Sends SIGTERM (graceful) or SIGKILL (forced) to the process and its group. */
  kill(signal: "SIGTERM" | "SIGKILL"): void;
}

export interface Spawner {
  /** Starts `program` with the plan's args, env and cwd. */
  spawn(plan: LaunchPlan, program: string): ChildHandle;
}

/**
 * The environment of a service process: the app's own variables without the ones a child must not inherit, then
 * the launch plan's variables, then `NO_PROXY` with the loopback names.
 * @param base the app's environment (`process.env`).
 * @param plan the launch plan; its variables replace inherited ones of the same name.
 * @param windows compare names without case, as Windows does (defaults to the current platform).
 * @returns a plain object for `spawn({ env })`.
 */
export function childEnv(base: NodeJS.ProcessEnv, plan: LaunchPlan, windows = process.platform === "win32"): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(base)) {
    if (v === undefined) continue;
    // SECURITY: NODE_OPTIONS could preload code into a Node child; ELECTRON_RUN_AS_NODE changes what an Electron
    // binary does; inherited NEXUS_* settings would override the launch plan's choices (CWE-15, CWE-454). Windows
    // treats names without regard to case, so there "node_options" is NODE_OPTIONS and is dropped too (CWE-178).
    const name = windows ? k.toUpperCase() : k;
    if (name === "NODE_OPTIONS" || name.startsWith("ELECTRON_") || name.startsWith("NEXUS_")) continue;
    // Windows: one spelling for the proxy bypass list, so the merge below keeps the person's own entries.
    env[windows && name === "NO_PROXY" && k !== "no_proxy" ? "NO_PROXY" : k] = v;
  }
  for (const e of plan.env) {
    // Windows: Node passes only the first of several spellings (in sort order), so an inherited variant of a plan
    // variable is removed rather than left to compete with the plan's value.
    if (windows) for (const k of Object.keys(env)) if (k !== e.name && k.toUpperCase() === e.name.toUpperCase()) delete env[k];
    env[e.name] = e.value;
  }
  // SECURITY: loopback traffic between the services must never reach an HTTP proxy from the environment (Node 24
  // honours HTTP_PROXY when NODE_USE_ENV_PROXY is set; Rust HTTP clients read it by default). Both spellings are
  // set because programs differ in which one they read (CWE-668, NIST SC-7).
  const noProxy = noProxyWithLoopback([env.NO_PROXY, env.no_proxy]);
  env.NO_PROXY = noProxy;
  env.no_proxy = noProxy;
  return env;
}

/** Loopback names every service must reach directly. */
export const LOOPBACK_NAMES = ["127.0.0.1", "localhost", "::1"] as const;

/**
 * Merges NO_PROXY lists and appends the loopback names, keeping the person's own entries in order.
 * @param lists comma-separated NO_PROXY values (undefined entries are ignored).
 * @returns the merged list without duplicates (compared without case).
 */
export function noProxyWithLoopback(lists: readonly (string | undefined)[]): string {
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (entry: string) => {
    const e = entry.trim();
    if (e.length === 0 || seen.has(e.toLowerCase())) return;
    seen.add(e.toLowerCase());
    out.push(e);
  };
  for (const list of lists) if (list) list.split(",").forEach(add);
  LOOPBACK_NAMES.forEach(add);
  return out.join(",");
}

function wrapChild(child: ChildProcess, group: boolean): ChildHandle {
  const exitCbs: ((code: number | null, signal: string | null) => void)[] = [];
  const lineCbs: ((stream: "stdout" | "stderr", line: string) => void)[] = [];
  let exited = false;
  const out = new LineSplitter((l) => lineCbs.forEach((cb) => cb("stdout", l)));
  const err = new LineSplitter((l) => lineCbs.forEach((cb) => cb("stderr", l)));
  child.stdout?.on("data", (c: Buffer) => out.push(c));
  child.stderr?.on("data", (c: Buffer) => err.push(c));
  const finish = (code: number | null, signal: string | null) => {
    if (exited) return;
    exited = true;
    out.end();
    err.end();
    exitCbs.forEach((cb) => cb(code, signal));
  };
  child.on("exit", (code, signal) => finish(code, signal));
  // A spawn failure (for example EACCES) arrives as "error" without "exit".
  child.on("error", () => finish(null, "SPAWN_ERROR"));
  return {
    get pid() {
      return child.pid ?? null;
    },
    onExit: (cb) => void exitCbs.push(cb),
    onLine: (cb) => void lineCbs.push(cb),
    kill(signal) {
      if (exited || child.pid === undefined) return;
      killTree(child.pid, signal, group, () => child.kill(signal));
    },
  };
}

/** Signals a process tree: the POSIX process group, or `taskkill /T` on Windows. */
export function killTree(pid: number, signal: "SIGTERM" | "SIGKILL", group: boolean, fallback: () => void): void {
  if (process.platform === "win32") {
    const root = process.env.SystemRoot ?? "C:\\Windows";
    const args = ["/PID", String(pid), "/T", ...(signal === "SIGKILL" ? ["/F"] : [])];
    // SECURITY: absolute path to the system taskkill, arguments as an array, no shell (CWE-78, CWE-427).
    const tk = nodeSpawn(join(root, "System32", "taskkill.exe"), args, { shell: false, windowsHide: true, stdio: "ignore" });
    tk.on("error", fallback);
    return;
  }
  try {
    if (group) process.kill(-pid, signal);
    else process.kill(pid, signal);
  } catch {
    fallback();
  }
}

/** Starts services as ordinary child processes (proxy, runtime, and the gateway when run with Node.js). */
export const nodeSpawner: Spawner = {
  spawn(plan, program) {
    const group = process.platform !== "win32";
    const child = nodeSpawn(program, plan.args, {
      cwd: plan.cwd,
      env: childEnv(process.env, plan),
      // SECURITY: no shell, ever (CWE-78).
      shell: false,
      // Own process group on POSIX, so a stop reaches the whole tree; no console window on Windows.
      detached: group,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    return wrapChild(child, group);
  },
};

async function isExecutableFile(path: string): Promise<boolean> {
  try {
    const st = await fsp.stat(path);
    if (!st.isFile()) return false;
    if (process.platform === "win32") return true;
    await fsp.access(path, FS.X_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Resolves a configured program to an absolute path.
 * @param name a bare program name (looked up on PATH and in `extraDirs` first) or an absolute path.
 * @param extraDirs folders searched before PATH (the app's bundled `bin/` folder in packaged builds).
 * @returns the absolute path, or null when no executable is found.
 */
export async function resolveProgram(name: string, extraDirs: readonly string[] = [], pathEnv = process.env.PATH ?? ""): Promise<string | null> {
  if (isAbsolute(name)) return (await isExecutableFile(name)) ? name : null;
  // SECURITY: a bare name never contains a separator (the config validator enforces this); refuse anyway.
  if (/[\\/]/.test(name)) return null;
  const exts = process.platform === "win32" ? ["", ".exe"] : [""];
  // SECURITY: only absolute search folders; "" and "." would mean the current folder (CWE-427).
  const dirs = [...extraDirs, ...pathEnv.split(delimiter)].filter((d) => d.length > 0 && isAbsolute(d));
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = join(dir, name + ext);
      if (await isExecutableFile(candidate)) return candidate;
    }
  }
  return null;
}

/** Reads `<program> --version` (3 s, 4 KiB) and returns the first x.y.z found. */
export function programVersion(program: string): Promise<string | null> {
  return new Promise((resolve) => {
    execFile(program, ["--version"], { timeout: 3000, maxBuffer: 4096, windowsHide: true, shell: false, env: { PATH: process.env.PATH ?? "" } }, (error, stdout) => {
      if (error) return resolve(null);
      const m = /(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)/.exec(String(stdout));
      resolve(m ? m[1] : null);
    });
  });
}

/** True when something accepts TCP connections on 127.0.0.1:`port` within 500 ms. */
export function portInUse(port: number): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = net.connect({ host: "127.0.0.1", port });
    const done = (used: boolean) => {
      socket.destroy();
      resolve(used);
    };
    socket.setTimeout(500, () => done(false));
    socket.once("connect", () => done(true));
    socket.once("error", () => done(false));
  });
}

/** Linux only: the executable and kernel start time of a process, used to recognise our own children. */
export async function procIdentity(pid: number): Promise<{ exe: string; startTicks: string } | null> {
  if (process.platform !== "linux" || !Number.isInteger(pid) || pid <= 1) return null;
  try {
    const exe = await fsp.readlink(`/proc/${pid}/exe`);
    const stat = await fsp.readFile(`/proc/${pid}/stat`, "utf8");
    // Field 22 (starttime) comes after the parenthesised command name, which may itself contain spaces.
    const rest = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
    const startTicks = rest[19];
    return startTicks ? { exe, startTicks } : null;
  } catch {
    return null;
  }
}

/** True when a process with this PID exists. */
export function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

/** A handle for a service left running by the previous session and matched by the orphan check. */
export function adoptedHandle(pid: number, pollMs = 500): ChildHandle {
  const exitCbs: ((code: number | null, signal: string | null) => void)[] = [];
  const timer = setInterval(() => {
    if (!pidAlive(pid)) {
      clearInterval(timer);
      exitCbs.forEach((cb) => cb(null, null));
    }
  }, pollMs);
  timer.unref?.();
  return {
    pid,
    onExit: (cb) => void exitCbs.push(cb),
    onLine: () => undefined,
    kill: (signal) => killTree(pid, signal, process.platform !== "win32", () => undefined),
  };
}
