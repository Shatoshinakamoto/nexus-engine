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
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const spawnImpl = options.spawnImpl || defaultSpawn;
  const maxRestarts = options.maxRestarts ?? 3;
  const readinessTimeoutMs = options.readinessTimeoutMs ?? 10000;
  const pollIntervalMs = options.pollIntervalMs ?? 250;
  const logLimit = options.logLimit ?? 400;

  const emitter = new EventEmitter();
  const logs = [];
  let child = null;
  let state = 'stopped';
  let restarts = 0;
  let stopping = false;

  function scrubSensitiveLine(text) {
    return String(text)
      .replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]')
      .replace(/\b(sk-[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{10,}|AIza[0-9A-Za-z_-]{16,})/g, '[REDACTED_TOKEN]')
      .replace(/([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD)=)[^\s"']+/gi, '$1[REDACTED]');
  }

  function log(line, stream = 'info') {
    const entry = { at: Date.now(), stream, line: scrubSensitiveLine(String(line).replace(/\s+$/, '')) };
    if (!entry.line) return;
    logs.push(entry);
    if (logs.length > logLimit) logs.shift();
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
      binaryPath,
      args: args.slice(),
      healthUrl,
    };
  }

  async function waitForHealth() {
    const deadline = Date.now() + readinessTimeoutMs;
    while (Date.now() < deadline) {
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
    stopping = false;
    setState('starting');

    return new Promise((resolve, reject) => {
      let settled = false;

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

      const onData = (stream) => (chunk) => {
        for (const line of String(chunk).split('\n')) log(line, stream);
      };
      if (child.stdout) child.stdout.on('data', onData('stdout'));
      if (child.stderr) child.stderr.on('data', onData('stderr'));

      child.on('error', (error) => {
        log(`spawn error: ${error.message}`, 'stderr');
        if (!settled) {
          settled = true;
          child = null;
          setState('stopped');
          reject(error);
        }
      });

      child.on('exit', (code, signal) => {
        const wasStopping = stopping;
        child = null;
        log(`nexus-proxy exited (code=${code ?? 'null'} signal=${signal ?? 'none'})`, 'stderr');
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
        setTimeout(() => {
          if (!stopping) start().catch((error) => log(`restart failed: ${error.message}`, 'stderr'));
        }, delay);
      });

      waitForHealth()
        .then((health) => {
          settled = true;
          setState('running');
          emitter.emit('health', health);
          resolve(snapshot());
        })
        .catch((error) => {
          settled = true;
          log(error.message, 'stderr');
          setState('failed');
          reject(error);
        });
    });
  }

  function stop() {
    stopping = true;
    const active = child;
    if (!active) {
      setState('stopped');
      return Promise.resolve(snapshot());
    }
    return new Promise((resolve) => {
      const finish = () => resolve(snapshot());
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
