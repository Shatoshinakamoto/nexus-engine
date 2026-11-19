#!/usr/bin/env node
'use strict';

// tsc does not preserve executable permissions. Windows npm installs create
// their own shims, while POSIX users need the compiled entry point executable.
const fs = require('node:fs');
const target = process.argv[2];
if (!target || process.argv.length !== 3) {
  console.error('Usage: node make-executable.cjs <compiled-entry>');
  process.exit(1);
}
try {
  const stat = fs.statSync(target);
  if (!stat.isFile()) throw new Error(`Not a file: ${target}`);
  if (process.platform !== 'win32') fs.chmodSync(target, stat.mode | 0o111);
} catch (error) {
  console.error(`Cannot prepare executable ${target}: ${error.message}`);
  process.exit(1);
}
