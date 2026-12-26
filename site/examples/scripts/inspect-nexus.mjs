#!/usr/bin/env node
/**
 * NEXUS example script: inspect-nexus.mjs
 *
 * Purpose
 *     Show what is inside the NEXUS model files (.nexus, .nxm, .dbrt) in the models folder of a running
 *     runtime, and which other models the runtime opens directly (GGUF, safetensors, Ollama, LM Studio).
 *
 * Usage
 *     node inspect-nexus.mjs [--base http://127.0.0.1:11436]
 *
 *     --base   runtime address; only http://127.0.0.1:<port> or http://localhost:<port> (default :11436)
 *
 * Environment
 *     NEXUS_MANAGEMENT_TOKEN   only needed when the runtime was started with the same variable. Read from the
 *                              environment so that it never shows up in the process list (CWE-214).
 *
 * Exit codes: 0 finished; 1 the runtime could not be reached or refused the list; 2 bad argument.
 *
 * Requests (no model is loaded, converted or changed; checking a bundle makes the runtime create its small folder
 * .nexus-component-store in the models folder when it is missing)
 *     GET  /health
 *     GET  /nexus/models/list                    the NEXUS files, one summary each
 *     GET  /nexus/models/inspect?model=<name>    the header of one file
 *     POST /v1/nexus/composites/verify           parts of a .nxm 2.1 bundle; reads the whole file to check it
 *     GET  /v1/models                            also lists the models that are opened directly
 *
 * Trust boundary
 *     Talks only to a runtime on this computer. Names and notes inside model files were written by strangers,
 *     so they are treated as text and cleaned before they are printed.
 *
 * Security controls
 *     - CWE-918: the address is parsed and must be plain http to a loopback host, without path, query or user.
 *     - CWE-601: redirects are refused, so a request cannot be sent on to another host.
 *     - CWE-400: every request has a time limit.
 *     - CWE-150: control characters are removed before printing, so a file name cannot rewrite the terminal.
 * Dependencies: none (Node.js 18 or newer has fetch).
 */

/** Longest wait for one answer. Checking a bundle reads all of it, so this is generous. */
const TIMEOUT_MS = 120_000;

/**
 * Return a safe base address or throw.
 * @param {string} raw address from the command line
 * @returns {string} origin such as "http://127.0.0.1:11436"
 * Security: loopback http only (CWE-918).
 */
function checkedBase(raw) {
  const u = new URL(raw);
  const loopback = u.hostname === '127.0.0.1' || u.hostname === 'localhost';
  if (u.protocol !== 'http:' || !loopback || u.username || u.password || u.pathname !== '/' || u.search || u.hash) {
    throw new Error('use http://127.0.0.1:<port> or http://localhost:<port>');
  }
  return u.origin;
}

/**
 * Make any value safe to print: one line, no control characters, at most 160 characters.
 * Security: stops terminal escape sequences that hide in names (CWE-150).
 */
const clean = (v) => String(v ?? 'unknown').replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').slice(0, 160);

/** Bytes as MiB with one decimal. */
const mib = (n) => `${(Number(n) / 1048576).toFixed(1)} MiB`;

/**
 * Send one request and return the parsed JSON, or throw with the runtime's own message.
 * @param {string} base  checked origin
 * @param {string} path  path and query, already encoded
 * @param {object} [body]  when given, the request is a POST with this JSON body
 */
async function ask(base, path, body) {
  const headers = {};
  if (body) headers['content-type'] = 'application/json'; // the runtime answers 415 without it
  // SECURITY: the token goes only to the checked loopback address and is never printed (CWE-532).
  if (process.env.NEXUS_MANAGEMENT_TOKEN) headers.authorization = `Bearer ${process.env.NEXUS_MANAGEMENT_TOKEN}`;
  const res = await fetch(base + path, {
    method: body ? 'POST' : 'GET',
    headers,
    body: body ? JSON.stringify(body) : undefined,
    redirect: 'error', // SECURITY: never follow a redirect to another host (CWE-601)
    signal: AbortSignal.timeout(TIMEOUT_MS), // SECURITY: a stuck server cannot hold the script (CWE-400)
  });
  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error(`HTTP ${res.status}: ${clean(text)}`);
  }
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${clean(data?.error?.message ?? data?.error)}`);
  return data;
}

/** Print the parts of a .nxm 2.1 bundle after the runtime has checked the fingerprint of every packed part. */
async function showBundle(base, name) {
  // verify_all_blobs makes the runtime read the packed parts. Without it only the table of contents is checked.
  const r = await ask(base, '/v1/nexus/composites/verify', { container_name: name, verify_all_blobs: true });
  const { identity, location } = r.composite.directory;
  const report = r.report;
  console.log(`  kind:      bundle with ${identity.components.length} part(s), generation ${clean(report.generation)}`);
  console.log(`  checked:   ${report.valid ? `ok, ${report.verified_blobs} packed part(s) read` : 'DAMAGED, do not use this file'}`);
  console.log(`  signature: ${report.signature_verified ? 'valid' : 'none, or not checked'}`);
  for (const c of identity.components) {
    const where = location.blob_locations.find((b) => b.sha256 === c.blob_sha256);
    const licence = identity.licenses?.find((l) => l.component_id === c.id)?.spdx_or_family;
    console.log(`  part:      ${clean(c.id)}`);
    console.log(`             role ${clean(c.role)}, format ${clean(c.format)}, ${mib(where?.byte_len ?? 0)}, ${clean(where?.storage_mode)}, licence ${clean(licence)}`);
  }
}

/** Print the header of a .nexus, .nxm 2.0 or .dbrt model. This does not check the weights. */
function showModel(info) {
  const m = info.manifest;
  const a = m.architecture;
  // Count the stored number types, for example "F32 x48" or "Q8_0 x169, F16 x1".
  const types = {};
  for (const t of Object.values(m.tensors ?? {})) types[t.dtype] = (types[t.dtype] ?? 0) + 1;
  console.log(`  model:     ${clean(a.family)}, ${clean(a.num_layers)} layers, ${clean(a.vocab_size)} word pieces, context ${clean(a.max_seq_len)}`);
  console.log(`  tensors:   ${Object.entries(types).map(([k, n]) => `${clean(k)} x${n}`).join(', ') || 'unknown'}`);
  console.log(`  made from: ${clean(m.source?.origin)} (${clean(m.source?.format)})`);
}

/** Read the arguments, list the files, then show each one. */
async function main() {
  const args = process.argv.slice(2);
  let base;
  try {
    if (args.length && (args.length !== 2 || args[0] !== '--base')) throw new Error('the only option is --base <address>');
    base = checkedBase(args[1] ?? 'http://127.0.0.1:11436');
  } catch (err) {
    console.error(`inspect-nexus.mjs: ${err.message}`);
    process.exitCode = 2;
    return;
  }

  const health = await ask(base, '/health');
  console.log(`Runtime ${clean(health.version)}: ${clean(health.status)}\n`);

  const { models } = await ask(base, '/nexus/models/list');
  for (const file of models) {
    console.log(`${clean(file.name)}  (${clean(file.format)}, ${mib(file.file_size_bytes)})`);
    try {
      const info = await ask(base, `/nexus/models/inspect?model=${encodeURIComponent(file.name)}`);
      // A bundle (.nxm 2.1) has no model of its own in the header, so its parts are listed instead.
      if (info.manifest) showModel(info);
      else await showBundle(base, file.name);
    } catch (err) {
      console.log(`  could not be inspected: ${err.message}`); // one bad file must not stop the list
    }
    console.log('');
  }

  const direct = (await ask(base, '/v1/models')).data.filter((m) => m.nexus_direct);
  console.log(`Opened directly, without a NEXUS file: ${direct.length}`);
  for (const m of direct) console.log(`  ${clean(m.id)}  (${clean(m.nexus_direct.source)})`);
}

// When the output is cut off early (for example by "| head"), stop quietly instead of with a stack trace.
process.stdout.on('error', (err) => process.exit(err.code === 'EPIPE' ? 0 : 1));

main().catch((err) => {
  // SECURITY: one plain line, no stack trace (CWE-209).
  console.error(`inspect-nexus.mjs: ${err.cause?.code ?? err.message}`);
  process.exitCode = 1;
});
