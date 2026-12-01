/**
 * File: site/tools/vendor.mjs
 * Purpose: copy the three.js browser build from the pinned dev dependency into
 *          site/vendor/three/, so the Visual Lab loads it from the site's own
 *          origin (the CSP allows scripts from 'self' only).
 *
 * Inputs:  node_modules/three (version pinned in package.json / package-lock.json).
 * Outputs: site/vendor/three/{three.module.js, three.core.js, LICENSE, VERSION}.
 *
 * Security controls:
 *   - Supply chain (SLSA, NIST SP 800-161): the version must equal the pinned one,
 *     and the SHA-256 of every copied file is printed and written to VERSION so a
 *     reviewer can compare it with the npm tarball (npm verifies the lockfile
 *     integrity hash on install).
 *   - CSP script-src 'self': no CDN is used at run time.
 *   - Writes only inside site/vendor/three (CWE-22).
 *
 * Dependencies: Node.js standard library only.
 *
 * Usage: node vendor.mjs
 */

import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const SRC = join(HERE, 'node_modules', 'three');
const DEST = join(HERE, '..', 'vendor', 'three');

const pinned = JSON.parse(readFileSync(join(HERE, 'package.json'), 'utf8')).devDependencies.three;
const installed = JSON.parse(readFileSync(join(SRC, 'package.json'), 'utf8')).version;
// SECURITY: refuse to vendor anything other than the reviewed, pinned version.
if (installed !== pinned) {
  console.error(`three ${installed} is installed but package.json pins ${pinned}; run npm ci first`);
  process.exit(1);
}

mkdirSync(DEST, { recursive: true });
const files = [['build/three.module.js', 'three.module.js'], ['build/three.core.js', 'three.core.js'], ['LICENSE', 'LICENSE']];
const lines = [`three ${installed} (npm), copied by site/tools/vendor.mjs`, ''];
for (const [from, to] of files) {
  copyFileSync(join(SRC, from), join(DEST, to));
  const sum = createHash('sha256').update(readFileSync(join(DEST, to))).digest('hex');
  lines.push(`${sum}  ${to}`);
  console.log(`${to}  sha256 ${sum}`);
}
writeFileSync(join(DEST, 'VERSION'), `${lines.join('\n')}\n`);
