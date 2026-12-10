#!/usr/bin/env node
/**
 * Personal-name check: no file in this repository names a person.
 *
 * A comment such as "approved by <name>" or a test fixture with a real person's name or address does not belong
 * here. This scans every git-tracked file for the names below and fails on any hit. Fix the hit (drop the
 * attribution, use example data); never add an exception to get a build through.
 *
 * Not scanned: this file (it has to name what it looks for), LICENSE and NOTICE (the copyright holder is named there
 * on purpose).
 *
 *   node scripts/personal-name-scan.mjs
 */
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const SELF = relative(ROOT, fileURLToPath(import.meta.url));

/** Case-insensitive; a name anywhere in a word counts (it also catches e-mail addresses). */
const NAMES = ['andreas', 'schadauer', 'sublin'];

const EXCLUDED = new Set([SELF, 'LICENSE', 'NOTICE']);

const tracked = execFileSync('git', ['ls-files', '-z'], { cwd: ROOT, encoding: 'utf8' })
  .split('\0')
  .filter(Boolean)
  .filter((file) => !EXCLUDED.has(file));

if (tracked.length < 50) {
  console.error(`personal-name-scan: only ${tracked.length} files in scope — check that this runs inside the git checkout`);
  process.exit(1);
}

const pattern = new RegExp(NAMES.join('|'), 'i');
const hits = [];
for (const file of tracked) {
  let text;
  try {
    text = readFileSync(join(ROOT, file), 'utf8');
  } catch {
    continue; // listed by git but deleted in the working tree
  }
  if (text.includes('\0')) continue; // binary
  text.split('\n').forEach((line, i) => {
    if (pattern.test(line)) hits.push(`${file}:${i + 1}: ${line.trim().slice(0, 160)}`);
  });
}

if (hits.length) {
  console.error(`Personal names found (${hits.length}):\n`);
  for (const h of hits) console.error(`  ✗ ${h}`);
  console.error('\nRemove the name (drop the attribution, or use example data such as owner@example.com).');
  process.exit(1);
}

console.log(`No personal names in ${tracked.length} files.`);
