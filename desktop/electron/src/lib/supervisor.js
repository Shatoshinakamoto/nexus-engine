/**
 * File: desktop/src/lib/supervisor.js
 * Purpose: Supervises the nexus-proxy child process for the desktop app:
 *          spawn, readiness polling against /health, bounded restart with
 *          exponential backoff, log ring buffer, and clean shutdown.
 *
 * Security:
 *  - Arguments are passed as an array (never a shell string), so no shell
 *    interpolation of user-controlled values can occur.
 *  - `shell` is always false; the binary path is resolved by the caller.
 *  - Only loopback health URLs are probed.
 */

'use strict';

const { spawn } = require('node:child_process');
const { EventEmitter } = require('node:events');

const defaultSpawn = spawn;

function backoffDelay(attempt, baseMs = 500, maxMs = 15000) {
  const exp = Math.min(maxMs, baseMs * Math.pow(2, Math.max(0, attempt - 1)));
  return exp;
}

/**
 * @param {{
 *   binaryPath?: string,
 *   args?: string[],
 *   env?: Record<string,string>,
 *   cwd?: string,
 *   healthUrl?: string,
 *   fetchImpl?: Function,
 *   spawnImpl?: Function,
 *   maxRestarts?: number,
 *   readinessTimeoutMs?: number,
 *   pollIntervalMs?: number,
 *   logLimit?: number,
 * }} [options]
 */
function createSupervisor(options = {}) {
  const binaryPath = options.binaryPath || 'nexus-proxy';
  const args = options.args || [];
  const env = { ...process.env, ...(options.env || {}) };
  const cwd = options.cwd || process.cwd();
  const healthUrl = options.healthUrl || 'http://127.0.0.1:11435/health';
  const allowRemote = options.allowRemote === true;
  let parsedHealthUrl;
  try {
    parsedHealthUrl = new URL(healthUrl);
  } catch {
    throw new Error(`Invalid supervisor healthUrl: ${healthUrl}`);
  }
  const loopbackHosts = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
  if (!allowRemote && (!['http:', 'https:'].includes(parsedHealthUrl.protocol) || !loopbackHosts.has(parsedHealthUrl.hostname.toLowerCase()))) {
    throw new Error(`Refusing non-loopback supervisor healthUrl: ${healthUrl}`);
  }

  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const spawnImpl = options.spawnImpl || defaultSpawn;
  const maxRestarts = options.maxRestarts ?? 3;
  const readinessTimeoutMs = options.readinessTimeoutMs ?? 10000;
  const pollIntervalMs = options.pollIntervalMs ?? 250;
  const logLimit = Math.max(1, Number(options.logLimit ?? 400) || 400);

  const emitter = new EventEmitter();
  const logs = [];
  let child = null;
  let state = 'stopped';
  let restarts = 0;
  let stopping = false;
  let abortedStartup = false;
  let restartTimer = null;

  function scrubSensitiveLine(text) {
    return String(text)
      .replace(/-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g, '[REDACTED_PEM]')
      .replace(/(https?:\/\/)[^@\s/]+:[^@\s/]+@/gi, '$1[REDACTED]:[REDACTED]@')
      .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]')
      .replace(/\b(sk-[A-Za-z0-9_-]{10,}|gh[pousr]_[A-Za-z0-9]{10,}|xox[baprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{16,})/g, '[REDACTED_TOKEN]')
      .replace(/([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD)=)[^\s"']+/gi, '$1[REDACTED]');
  }

  function log(line, stream = 'info') {
    const entry = { at: Date.now(), stream, line: scrubSensitiveLine(String(line).replace(/\s+$/, '')) };
    if (!entry.line) return;
    logs.push(entry);
    while (logs.length > logLimit) logs.shift();
    emitter.emit('log', entry);
  }

  function setState(next) {
    if (state === next) return;
    state = next;
    emitter.emit('state', next);
  }

  function snapshot() {
    return {
      state,
      restarts,
      pid: child ? child.pid ?? null : null,
      logs: logs.slice(-logLimit),
      logLimit,
      binaryPath,
      args: args.slice(),
      healthUrl,
    };
  }

  async function waitForHealth() {
    const deadline = Date.now() + readinessTimeoutMs;
    while (Date.now() < deadline) {
      if (stopping) {
        throw new Error('Supervisor stopped while waiting for health');
      }
      try {
        const response = await fetchImpl(healthUrl, { method: 'GET' });
        if (response && response.ok) {
          const body = await response.json().catch(() => null);
          if (body && body.status === 'ok') return body;
        }
      } catch {
        // proxy not listening yet
      }
      await new Promise((resolve) => setTimeout(resolve, pollIntervalMs));
    }
    throw new Error(`nexus-proxy did not become healthy within ${readinessTimeoutMs}ms`);
  }

  function start() {
    if (child) return Promise.resolve(snapshot());
    if (restartTimer) {
      clearTimeout(restartTimer);
      restartTimer = null;
    }
    stopping = false;
    abortedStartup = false;
    setState('starting');

    return new Promise((resolve, reject) => {
      let settled = false;
      let stdoutBuf = '';
      let stderrBuf = '';

      try {
        child = spawnImpl(binaryPath, args, {
          cwd,
          env,
          shell: false,
          stdio: ['ignore', 'pipe', 'pipe'],
        });
      } catch (error) {
        child = null;
        setState('stopped');
        reject(error);
        return;
      }

      const activeChild = child;
      const flushBuf = (stream, isFinal = false) => {
        const buf = stream === 'stdout' ? stdoutBuf : stderrBuf;
        const parts = buf.split(/\r?\n/);
        const rem = isFinal ? '' : (parts.pop() ?? '');
        if (stream === 'stdout') stdoutBuf = rem;
        else stderrBuf = rem;
        for (const line of parts) log(line, stream);
        if (isFinal && rem) log(rem, stream);
      };
      const onData = (stream) => (chunk) => {
        if (stream === 'stdout') stdoutBuf += String(chunk);
        else stderrBuf += String(chunk);
        flushBuf(stream, false);
      };
      if (activeChild.stdout) activeChild.stdout.on('data', onData('stdout'));
      if (activeChild.stderr) activeChild.stderr.on('data', onData('stderr'));

      activeChild.on('error', (error) => {
        log(`spawn error: ${error.message}`, 'stderr');
        if (!settled) {
          settled = true;
          if (child === activeChild) child = null;
          setState('stopped');
          reject(error);
        }
      });

      activeChild.on('exit', (code, signal) => {
        flushBuf('stdout', true);
        flushBuf('stderr', true);
        const wasStopping = stopping;
        const wasAborted = abortedStartup;
        if (child === activeChild) child = null;
        log(`nexus-proxy exited (code=${code ?? 'null'} signal=${signal ?? 'none'})`, 'stderr');
        if (wasAborted) {
          setState('failed');
          emitter.emit('exit', { code, signal });
          return;
        }
        if (wasStopping) {
          setState('stopped');
          emitter.emit('exit', { code, signal });
          return;
        }
        if (restarts >= maxRestarts) {
          setState('failed');
          emitter.emit('exit', { code, signal });
          return;
        }
        restarts += 1;
        const delay = backoffDelay(restarts);
        setState('restarting');
        log(`restarting in ${delay}ms (attempt ${restarts}/${maxRestarts})`, 'info');
        restartTimer = setTimeout(() => {
          restartTimer = null;
          if (!stopping) start().catch((error) => log(`restart failed: ${error.message}`, 'stderr'));
        }, delay);
      });

      waitForHealth()
        .then((health) => {
          if (abortedStartup || stopping || child !== activeChild) return;
          settled = true;
          setState('running');
          emitter.emit('health', health);
          resolve(snapshot());
        })
        .catch((error) => {
          settled = true;
          abortedStartup = true;
          if (restartTimer) {
            clearTimeout(restartTimer);
            restartTimer = null;
          }
          log(error.message, 'stderr');
          if (child === activeChild) {
            child = null;
            try {
              activeChild.kill('SIGKILL');
            } catch {
              /* ignore */
            }
          }
          setState('failed');
          reject(error);
        });
    });
  }

  function stop() {
    stopping = true;
    abortedStartup = false;
    if (restartTimer) {
      clearTimeout(restartTimer);
      restartTimer = null;
    }
    const active = child;
    if (!active) {
      setState('stopped');
      return Promise.resolve(snapshot());
    }
    return new Promise((resolve) => {
      let resolved = false;
      const finish = () => {
        if (!resolved) {
          resolved = true;
          if (child === active) child = null;
          setState('stopped');
          resolve(snapshot());
        }
      };
      active.once('exit', finish);
      try {
        active.kill('SIGTERM');
      } catch (error) {
        log(`kill failed: ${error.message}`, 'stderr');
        finish();
      }
      setTimeout(() => {
        if (child === active) {
          try {
            active.kill('SIGKILL');
          } catch {
            /* already gone */
          }
        }
        finish();
      }, 3000).unref?.();
    });
  }

  return {
    start,
    stop,
    snapshot,
    on: (event, handler) => {
      emitter.on(event, handler);
      return () => emitter.off(event, handler);
    },
    get state() {
      return state;
    },
    get logs() {
      return logs.slice();
    },
  };
}

module.exports = { createSupervisor, backoffDelay };
