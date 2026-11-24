'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const root = path.resolve(__dirname, '../../..');
const helper = path.join(root, 'scripts', 'make-executable.cjs');

test('CLI build scripts preserve compiler failure and use the portable executable helper', () => {
  for (const dir of ['packages/nexus-cli', 'deprecated/nexus-desktop', 'benchmarks/baseline-runner']) {
    const { scripts } = JSON.parse(fs.readFileSync(path.join(root, dir, 'package.json'), 'utf8'));
    assert.equal(scripts.build, 'tsc -p tsconfig.json && node ../../scripts/make-executable.cjs dist/index.js');
  }
});

test('a failed TypeScript compile stops the build before the executable helper', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-build-failure-'));
  try {
    const cwd = path.join(dir, 'packages', 'test-package');
    const bin = path.join(dir, 'bin');
    const scripts = path.join(dir, 'scripts');
    const marker = path.join(dir, 'helper-ran');
    fs.mkdirSync(cwd, { recursive: true });
    fs.mkdirSync(bin);
    fs.mkdirSync(scripts);
    const shim = process.platform === 'win32' ? 'tsc.cmd' : 'tsc';
    fs.writeFileSync(path.join(bin, shim), process.platform === 'win32'
      ? '@echo off\r\nexit /b 42\r\n'
      : '#!/bin/sh\nexit 42\n', { mode: 0o755 });
    fs.writeFileSync(path.join(scripts, 'make-executable.cjs'), `require('node:fs').writeFileSync(${JSON.stringify(marker)}, 'ran');`);
    const result = spawnSync('tsc -p tsconfig.json && node ../../scripts/make-executable.cjs dist/index.js', {
      cwd,
      shell: true,
      encoding: 'utf8',
      env: { ...process.env, PATH: `${bin}${path.delimiter}${process.env.PATH || ''}` },
    });
    assert.equal(result.status, 42, result.stderr);
    assert.equal(fs.existsSync(marker), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('executable helper handles compiled files and rejects missing ones', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nexus-executable-'));
  try {
    const target = path.join(dir, 'entry.js');
    fs.writeFileSync(target, '#!/usr/bin/env node\n', { mode: 0o644 });
    const result = spawnSync(process.execPath, [helper, target], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
    if (process.platform !== 'win32') assert.equal(fs.statSync(target).mode & 0o111, 0o111);
    assert.notEqual(spawnSync(process.execPath, [helper, path.join(dir, 'missing')]).status, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
