// =============================================================================
// File: packages/mcp-gateway/src/host/containment.ts
// Purpose: Starts a stdio MCP server inside a container, a small VM or a Linux namespace sandbox instead of directly
//          on the person's computer (TRC-4, MCP-ROUTE-02). The gateway talks to it over the same stdin/stdout.
// Inputs: the operator's `contain` settings of one server (NEXUS_MCP_SERVERS), the server's command, args and env.
// Outputs: the program to start in place of the command, how contained it is, and a clean-up step.
// Trust boundaries: the settings are the operator's own, but the program they start is somebody else's code and its
//          arguments may be steered by a model. The assets are the person's files, keys, network and other programs.
// Security controls (CWE-250, CWE-269, CWE-668, CWE-22, CWE-88, CWE-400, NIST SP 800-190, NIST AC-6/SC-7/SC-39):
//   - Deny by default: no network, no folder, a read-only root file system, no Linux capability, no new privileges,
//     never root, limits on memory, processors and processes. Only what `contain` names is added.
//   - Fail closed: a wrong setting, a missing program or a missing image stops the start; nothing falls back to a
//     direct start (CWE-636).
//   - No folder that would give the computer away: not the home folder or anything above it, not key folders, not
//     system folders, not a container engine's socket (CWE-552). Links are followed before the check (CWE-59).
//   - Values of environment variables never appear in a command line, only their names (CWE-214).
//   - No shell: every part is its own argument (CWE-78).
// Dependencies: Node standard library only; Docker, Podman or bubblewrap must be installed by the person.
// =============================================================================

import { randomBytes } from 'node:crypto';
import { execFile } from 'node:child_process';
import { accessSync, constants, realpathSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import path from 'node:path';

/** How a server is kept apart from this computer. `vm` = a container with its own kernel (Kata or krun). */
export type ContainmentKind = 'docker' | 'podman' | 'bubblewrap';
/** What a person is told about where a tool runs: bubblewrap counts as `container`; `remote` = another computer. */
export type RunsIn = 'host' | 'container' | 'vm' | 'remote';

/** One folder of this computer that the server may use. */
export interface ContainedFolder {
  /** Absolute path on this computer; it appears under the same path inside (Windows: `C:\x` becomes `/mnt/c/x`). */
  path: string;
  /** Default false: read only. */
  write?: boolean;
}

/** The `contain` part of a stdio server's settings. */
export interface ContainmentOptions {
  with: ContainmentKind;
  /** Image for docker and podman; it must be on this computer already. Refused for bubblewrap. */
  image?: string;
  /** Default false: no network at all. */
  network?: boolean;
  folders?: ContainedFolder[];
  /** Another container runtime: `runsc` (gVisor, still a container) or a VM runtime. */
  runtime?: string;
  memory_mb?: number;
  cpus?: number;
}

/** What to start in place of the server's own command. */
export interface ContainedLaunch {
  command: string;
  args: string[];
  env: Record<string, string>;
  runsIn: RunsIn;
  /** Removes what a killed client may leave behind. Never throws. */
  cleanup: () => Promise<void>;
}

/** Runtimes that give each container its own kernel. */
const VM_RUNTIMES = new Set(['kata', 'kata-runtime', 'io.containerd.kata.v2', 'krun']);
const RUNTIMES = new Set(['runsc', ...VM_RUNTIMES]);
const KEYS = new Set(['with', 'image', 'network', 'folders', 'runtime', 'memory_mb', 'cpus']);
// name[:tag][@sha256:...]; it can never start with a dash and be read as a flag (CWE-88).
const IMAGE = /^[a-z0-9][a-z0-9._:/-]{0,199}(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(?:@sha256:[0-9a-f]{64})?$/;
const MAX_FOLDERS = 8;
const PIDS = 256;
/** Names inside the home folder that hold keys, sign-ins or start-up files. */
const PRIVATE_NAMES = ['.ssh', '.aws', '.azure', '.gnupg', '.kube', '.docker', '.config', '.local', '.password-store',
  '.mozilla', '.nexus', '.claude', '.codex', '.gemini', 'AppData', 'Library'];
const SYSTEM_DIRS = ['/bin', '/boot', '/dev', '/etc', '/lib', '/lib64', '/proc', '/root', '/run', '/sbin', '/sys',
  '/usr', '/var/run', '/var/lib', '/System', '/Library', '/private/etc', '/private/var/run'];
// SECURITY: these change the program that builds the wall (Docker's client, the loader, bubblewrap), not the server
// inside it, so a server's own settings may not carry them (CWE-426, CWE-427).
const ENGINE_ENV = /^(?:PATH|HOME|USERPROFILE|TMPDIR|TMP|TEMP|(?:DOCKER|CONTAINER|CONTAINERS|PODMAN|BUILDAH|LD|DYLD|XDG)_?.*)$/i;

/** A refusal of this file. Its text holds only the server's name and fixed words, so it may be logged (CWE-209). */
export class ContainmentError extends Error {}

function fail(name: string, what: string): never {
  throw new ContainmentError(`MCP server '${name}': ${what}`);
}

function whole(value: unknown, low: number, high: number): boolean {
  return typeof value === 'number' && Number.isInteger(value) && value >= low && value <= high;
}

/**
 * Checks the `contain` settings of one server without touching the disk.
 * @param name The server's name, for the message.
 * @param raw The value from the settings.
 * @returns The checked settings.
 * @throws Error on any unknown key or value, so a typing mistake never means "less contained".
 */
export function parseContainment(name: string, raw: unknown): ContainmentOptions {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) fail(name, 'contain must be an object');
  const v = raw as Record<string, unknown>;
  const unknown = Object.keys(v).find((key) => !KEYS.has(key));
  if (unknown !== undefined) fail(name, 'contain has an unknown setting');
  if (v.with !== 'docker' && v.with !== 'podman' && v.with !== 'bubblewrap') {
    fail(name, 'contain.with must be docker, podman or bubblewrap');
  }
  const engine = v.with !== 'bubblewrap';
  if (engine ? typeof v.image !== 'string' || !IMAGE.test(v.image) : v.image !== undefined) {
    fail(name, engine ? 'contain.image must name a container image' : 'contain.image is only for docker and podman');
  }
  if (v.network !== undefined && typeof v.network !== 'boolean') fail(name, 'contain.network must be true or false');
  if (v.runtime !== undefined && (!engine || typeof v.runtime !== 'string' || !RUNTIMES.has(v.runtime))) {
    fail(name, `contain.runtime must be one of ${[...RUNTIMES].join(', ')}, with docker or podman`);
  }
  // SECURITY: bubblewrap sets no limits, so asking it for one is refused instead of being quietly ignored.
  if (v.memory_mb !== undefined && (!engine || !whole(v.memory_mb, 64, 65536))) {
    fail(name, 'contain.memory_mb must be 64 to 65536, with docker or podman');
  }
  if (v.cpus !== undefined && (!engine || !whole(v.cpus, 1, 64))) {
    fail(name, 'contain.cpus must be 1 to 64, with docker or podman');
  }
  if (v.folders !== undefined) {
    if (!Array.isArray(v.folders) || v.folders.length > MAX_FOLDERS) fail(name, `contain.folders takes at most ${MAX_FOLDERS} folders`);
    for (const f of v.folders as unknown[]) {
      const o = f as Record<string, unknown> | null;
      if (!o || typeof o !== 'object' || Array.isArray(o) || Object.keys(o).some((k) => k !== 'path' && k !== 'write') ||
          typeof o.path !== 'string' || o.path.length > 1024 || (o.write !== undefined && typeof o.write !== 'boolean')) {
        fail(name, 'every contain.folders entry must be {path, write?}');
      }
      // SECURITY: a comma, quote or line break would add options to the engine's mount text (CWE-88).
      if (/[,"'\0\r\n]/.test(o.path)) fail(name, 'a folder path has a character that cannot be used here');
    }
  }
  return v as unknown as ContainmentOptions;
}

/** Whether `child` is `parent` or lies in it. Windows and macOS paths are compared without upper and lower case. */
function within(child: string, parent: string): boolean {
  const fold = (p: string): string => (process.platform === 'linux' ? p : p.toLowerCase());
  const rel = path.relative(fold(parent), fold(child));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

/** The path a folder has inside the container. */
export function insidePath(hostPath: string): string {
  const drive = /^([A-Za-z]):[\\/]*(.*)$/.exec(hostPath);
  if (!drive) return hostPath;
  const rest = (drive[2] ?? '').replace(/[\\/]+/g, '/').replace(/\/$/, '');
  return `/mnt/${(drive[1] ?? '').toLowerCase()}${rest ? `/${rest}` : ''}`;
}

/**
 * Whether a real path is a system folder, holds one, or (Windows) is a whole drive, a network path or another
 * person's folder. What lies in the person's own home folder is judged by {@link PRIVATE_NAMES} instead.
 */
export function systemFolder(real: string, home: string): boolean {
  if (/^[A-Za-z]:/.test(real) || real.startsWith('\\\\')) {
    if (/^(?:[A-Za-z]:\\?|\\\\.*)$/.test(real)) return true;
    return /^[A-Za-z]:\\(?:Windows|Program Files(?: \(x86\))?|ProgramData|Users)(?:\\|$)/i.test(real) && !within(real, home);
  }
  return SYSTEM_DIRS.some((d) => within(d, real) || (within(real, d) && !(within(home, d) && within(real, home))));
}

/**
 * Checks one folder on the disk and returns its real path.
 * @param name The server's name.
 * @param folder The folder from the settings.
 * @param home The person's home folder; injectable for tests.
 * @throws Error when the folder is missing, or would hand over keys, the home folder or the system.
 */
export function checkFolder(name: string, folder: string, home: string = homedir()): string {
  if (!path.isAbsolute(folder)) fail(name, 'a folder must be given with its whole path');
  let real: string;
  try {
    real = realpathSync(folder); // SECURITY: a link is judged by where it leads (CWE-59).
    if (!statSync(real).isDirectory()) fail(name, 'a contain.folders entry is not a folder');
  } catch (error) {
    if (error instanceof ContainmentError) throw error;
    return fail(name, 'a contain.folders entry does not exist');
  }
  // Link targets can bring in characters that the settings check already refused.
  if (/[,"'\0\r\n]/.test(real)) fail(name, 'a folder path has a character that cannot be used here');
  let realHome = home;
  try { realHome = realpathSync(home); } catch { /* a service user may have no home folder */ }
  if (within(realHome, real)) fail(name, 'the whole home folder, or a folder above it, cannot be shared with a tool');
  if (PRIVATE_NAMES.some((n) => within(real, path.join(realHome, n)))) {
    fail(name, 'a folder with keys or app settings cannot be shared with a tool');
  }
  if (systemFolder(real, realHome)) fail(name, 'a system folder cannot be shared with a tool');
  return real;
}

/** Where a checked stdio server runs, without starting it. */
export function runsIn(contain: ContainmentOptions | undefined): RunsIn {
  if (!contain) return 'host';
  return contain.runtime && VM_RUNTIMES.has(contain.runtime) ? 'vm' : 'container';
}

/** Finds a program in PATH, as an absolute path; undefined when it is not there. */
function findProgram(command: string, searchPath: string): string | undefined {
  const names = process.platform === 'win32' && !/\.exe$/i.test(command) ? [`${command}.exe`] : [command];
  const dirs = path.isAbsolute(command) ? [''] : command.includes('/') || command.includes('\\') ? [] : searchPath.split(path.delimiter);
  for (const dir of dirs) {
    if (dir !== '' && !path.isAbsolute(dir)) continue; // SECURITY: never a program from the current folder (CWE-426).
    for (const n of names) {
      const full = dir === '' ? n : path.join(dir, n);
      try {
        accessSync(full, constants.X_OK);
        if (statSync(full).isFile()) return full;
      } catch { /* not here */ }
    }
  }
  return undefined;
}

/** Replaces folders of this computer in an argument by their path inside (only differs on Windows or for links). */
function insideArg(arg: string, folders: { given: string; inside: string }[]): string {
  for (const f of folders) {
    if (arg === f.given) return f.inside;
    if (arg.startsWith(f.given) && /[\\/]/.test(arg.charAt(f.given.length))) {
      return `${f.inside}/${arg.slice(f.given.length + 1).replace(/\\/g, '/')}`;
    }
  }
  return arg;
}

/**
 * Builds the contained start of one stdio server.
 * @param name The server's name (letters, digits, _ and -; checked by the caller).
 * @param command The server's own command, as it is called inside.
 * @param args Its arguments.
 * @param extraEnv The environment entries configured for this server; their values reach only the server.
 * @param base The small environment that every stdio server gets.
 * @param raw The `contain` settings.
 * @returns What to start instead.
 * @throws Error when anything needed is missing or not allowed. The caller must not start the server then.
 */
export function containedLaunch(
  name: string, command: string, args: string[], extraEnv: Record<string, string>, base: Record<string, string>, raw: unknown,
): ContainedLaunch {
  const c = parseContainment(name, raw);
  if (/[\0\r\n]/.test(command) || command.startsWith('-')) fail(name, 'the command has a character that cannot be used here');
  for (const key of Object.keys(extraEnv)) {
    if (ENGINE_ENV.test(key)) fail(name, `the variable ${key} cannot be set for a contained server`);
  }
  const folders = (c.folders ?? []).map((f) => {
    const real = checkFolder(name, f.path);
    return { given: f.path.replace(/(?<=.)[\\/]+$/, ''), real, inside: insidePath(f.path.replace(/(?<=.)[\\/]+$/, '')), write: f.write === true };
  });
  for (const f of folders) {
    // SECURITY: a link such as /tmp/x -> /data may not cover a system folder of the sandbox itself.
    if (SYSTEM_DIRS.some((d) => within(f.inside, d)) && f.inside !== f.real) fail(name, 'a system folder cannot be shared with a tool');
  }
  const inner = args.map((a) => insideArg(a, folders));
  const searchPath = base.PATH ?? '';
  const env = { ...base, ...extraEnv };

  if (c.with === 'bubblewrap') {
    if (process.platform !== 'linux') fail(name, 'bubblewrap works on Linux only; choose docker or podman');
    const bwrap = findProgram('bwrap', searchPath);
    if (!bwrap) fail(name, 'bubblewrap (bwrap) is not installed');
    const program = findProgram(command, searchPath);
    if (!program) fail(name, 'the command was not found');
    return { command: bwrap, args: bwrapArgs(program, inner, folders, c.network === true), env, runsIn: 'container', cleanup: async () => {} };
  }

  // The images' own /root is closed to everybody but root, and the server is never root: what is mounted below it cannot
  // be reached. Found on a computer where the gateway runs as root, whose home folder that is.
  if (folders.some((f) => within(f.inside, '/root'))) {
    fail(name, 'a folder under /root cannot be used with docker or podman, because the server inside is not root; move it, for example to /srv');
  }
  const engine = findProgram(c.with, searchPath);
  if (!engine) fail(name, `${c.with} is not installed`);
  // XDG_RUNTIME_DIR lets a rootless engine find its own socket; it is not passed into the container.
  if (process.env.XDG_RUNTIME_DIR) env.XDG_RUNTIME_DIR = process.env.XDG_RUNTIME_DIR;
  const box = `nexus-mcp-${name.toLowerCase().replace(/[^a-z0-9]/g, '-')}-${randomBytes(6).toString('hex')}`;
  // The person's own number, so files written into a shared folder stay theirs; never root (CWE-250).
  const uid = process.getuid?.() ?? 0;
  const user = uid > 0 ? `${uid}:${process.getgid?.() ?? uid}` : '65532:65532';
  const run = ['run', '--rm', '--interactive', '--init', '--name', box,
    // SECURITY: no silent download: what runs is what the person fetched (CWE-494).
    '--pull', 'never',
    '--network', c.network === true ? 'bridge' : 'none',
    '--read-only', '--tmpfs', '/tmp:rw,nosuid,nodev,size=256m,mode=1777',
    '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
    '--user', user, '--pids-limit', String(PIDS), '--memory', `${c.memory_mb ?? 1024}m`, '--memory-swap', `${c.memory_mb ?? 1024}m`,
    '--cpus', String(c.cpus ?? 2), '--log-driver', 'none', '--workdir', '/tmp', '--env', 'HOME=/tmp'];
  // Rootless podman maps the person to root inside; this keeps their number, so the user above is really theirs.
  if (c.with === 'podman' && uid > 0) run.push('--userns', 'keep-id');
  if (c.runtime) run.push('--runtime', c.runtime);
  for (const f of folders) {
    run.push('--mount', `type=bind,source=${f.real},target=${f.inside}${f.write ? '' : ',readonly'}`);
  }
  // SECURITY: names only; the engine's client reads the values from its own environment (CWE-214).
  for (const key of Object.keys(extraEnv)) run.push('--env', key);
  run.push('--entrypoint', command, c.image as string, ...inner);
  return {
    command: engine, args: run, env, runsIn: runsIn(c),
    cleanup: () => new Promise((resolve) => {
      // A client that was killed cannot stop its container; removing one that is already gone is no error here.
      execFile(engine, ['rm', '--force', box], { env, timeout: 8_000, windowsHide: true }, () => resolve());
    }),
  };
}

/** How much of a contained server's last error output is looked at. */
export const START_TAIL_BYTES = 4096;

/**
 * Why a contained server ended before it answered, from the end of its error output.
 * SECURITY: only fixed sentences are returned. The output itself is somebody else's text and may hold paths or keys, so it
 * never reaches a log or a screen (CWE-532, CWE-117).
 * @param name The server's name.
 * @param tail At most the last {@link START_TAIL_BYTES} of its error output.
 * @returns The refusal to show.
 */
export function startFailure(name: string, tail: string): ContainmentError {
  const reasons: [RegExp, string][] = [
    [/no such image|unable to find image|image not known|image .*not found|does not resolve to an image/i,
      'its container image is not on this computer; pull it first'],
    [/cannot connect to the docker daemon|failed to connect to the docker api|cannot connect to podman|docker daemon is not running/i,
      'the container engine does not answer; is it started?'],
    [/unknown or invalid runtime|runtime .*not found|invalid runtime/i, 'the chosen container runtime is not registered in the engine'],
    [/executable file not found|exec:? .*no such file|execvp/i, 'its command does not exist inside the container'],
    [/permission denied|EACCES|operation not permitted|EPERM/i,
      'something it needs is closed to the user inside the container; check who may read the shared folder'],
    [/cannot find module|no such file or directory|ENOENT|can't open file/i,
      'a file it needs is not there inside the container; share the folder that holds it, and let other users read it'],
  ];
  const found = reasons.find(([pattern]) => pattern.test(tail));
  return new ContainmentError(`MCP server '${name}': ${found ? found[1] : 'it ended inside the container before it answered; try its command there by hand'}`);
}

/** The arguments for bubblewrap: a new, empty view of the computer with the system's programs read-only. */
function bwrapArgs(program: string, inner: string[], folders: { real: string; inside: string; write: boolean }[], network: boolean): string[] {
  const out = ['--unshare-all', ...(network ? ['--share-net'] : []), '--die-with-parent', '--new-session', '--cap-drop', 'ALL'];
  // Usually a merged /usr: /bin, /lib and /lib64 are links into it and are made as binds of what they lead to.
  for (const d of ['/usr', '/bin', '/sbin', '/lib', '/lib64', '/etc/ld.so.cache', '/etc/alternatives']) out.push('--ro-bind-try', d, d);
  if (network) for (const f of ['/etc/resolv.conf', '/etc/hosts', '/etc/nsswitch.conf', '/etc/ssl', '/etc/pki']) out.push('--ro-bind-try', f, f);
  out.push('--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--setenv', 'HOME', '/tmp', '--setenv', 'TMPDIR', '/tmp');
  const real = realpathSync(program);
  if (!within(real, '/usr') && !within(real, '/bin')) {
    // A program from somewhere else: its installation (…/bin and …/lib) when that is outside the home folder,
    // otherwise only the one file, because folders in the home folder hold other things too.
    const top = path.dirname(path.dirname(real));
    const whole = path.basename(path.dirname(real)) === 'bin' && top !== '/' && !within(top, homedir()) && !within(homedir(), top);
    const bound = whole ? top : real;
    out.push('--ro-bind', bound, bound);
  }
  for (const f of folders) out.push(f.write ? '--bind' : '--ro-bind', f.real, f.inside);
  // The command keeps its own path: a program started through a link may look at the name it was called by.
  out.push('--chdir', '/tmp', '--', real, ...inner);
  return out;
}
