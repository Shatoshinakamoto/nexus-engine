#!/usr/bin/env node
/**
 * File: sites2/tools/vendor.mjs
 * Purpose: copy the two web fonts of the sites2 prototype from the pinned dev
 *          dependencies into sites2/assets/fonts/, so pages load them from the
 *          site's own origin. The site is served with `font-src 'self'`; no font
 *          service is contacted when a page is opened, so no visitor address is
 *          sent to a third party.
 *
 * Inputs:  node_modules/@fontsource-variable/{inter,space-grotesk}
 *          (versions pinned in package.json, integrity hashes in package-lock.json).
 * Outputs: sites2/assets/fonts/{inter-latin.woff2, space-grotesk-latin.woff2,
 *          LICENSE-inter.txt, LICENSE-space-grotesk.txt, VERSION}.
 *
 * Trust boundary: the npm packages are third-party input. Only the latin-subset
 *          variable .woff2 file and the licence text of each are copied; no
 *          script or stylesheet of a package is used.
 *
 * Security controls:
 *   - Supply chain (SLSA, NIST SP 800-161, SSDF PS.3): the installed version must
 *     equal the pinned one, and the SHA-256 of every copied file is printed and
 *     written to VERSION so a reviewer can compare it with the npm tarball.
 *   - CWE-829: fonts are served from 'self'; no remote font, no CDN.
 *   - CWE-22: writes only inside sites2/assets/fonts; source names are constants.
 *   - CWE-434: a copied font must start with the `wOF2` signature.
 *
 * Dependencies: Node.js standard library only.
 *
 * Usage: npm ci --ignore-scripts && node vendor.mjs
 * Exit codes: 0 copied; 1 a version or signature check failed.
 */

import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const DEST = join(HERE, '..', 'assets', 'fonts');
const pins = JSON.parse(readFileSync(join(HERE, 'package.json'), 'utf8')).devDependencies;

/** The fonts to vendor: package name, the file inside it, and the names written to assets/fonts. */
const FONTS = [
  { pkg: '@fontsource-variable/inter', file: 'files/inter-latin-wght-normal.woff2', out: 'inter-latin.woff2', licence: 'LICENSE-inter.txt' },
  { pkg: '@fontsource-variable/space-grotesk', file: 'files/space-grotesk-latin-wght-normal.woff2', out: 'space-grotesk-latin.woff2', licence: 'LICENSE-space-grotesk.txt' },
];

/**
 * SHA-256 of a file as lower-case hex.
 * @param {string} path absolute path of an existing file
 * @returns {string} 64 hex characters
 */
const digest = (path) => createHash('sha256').update(readFileSync(path)).digest('hex');

mkdirSync(DEST, { recursive: true });
const lines = ['Web fonts copied by sites2/tools/vendor.mjs. Both are licensed under the SIL Open Font License 1.1.', ''];
for (const font of FONTS) {
  const src = join(HERE, 'node_modules', font.pkg);
  const installed = JSON.parse(readFileSync(join(src, 'package.json'), 'utf8')).version;
  // SECURITY: refuse to vendor anything other than the reviewed, pinned version.
  if (installed !== pins[font.pkg]) {
    console.error(`${font.pkg} ${installed} is installed but package.json pins ${pins[font.pkg]}; run npm ci --ignore-scripts first`);
    process.exit(1);
  }
  const bytes = readFileSync(join(src, font.file));
  // SECURITY: only a real WOFF2 file is copied into the published folder (CWE-434).
  if (bytes.subarray(0, 4).toString('latin1') !== 'wOF2') {
    console.error(`${font.pkg}: ${font.file} is not a WOFF2 file`);
    process.exit(1);
  }
  copyFileSync(join(src, font.file), join(DEST, font.out));
  copyFileSync(join(src, 'LICENSE'), join(DEST, font.licence));
  lines.push(`${font.pkg} ${installed} (npm)`);
  for (const name of [font.out, font.licence]) {
    const sum = digest(join(DEST, name));
    lines.push(`  ${sum}  ${name}`);
    console.log(`${name}  sha256 ${sum}`);
  }
}
writeFileSync(join(DEST, 'VERSION'), `${lines.join('\n')}\n`);
