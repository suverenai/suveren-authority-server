#!/usr/bin/env node
/**
 * Dependency licence check: no copyleft licence among the packages in package-lock.json.
 *
 * This repository is Apache-2.0. A dependency under GPL, LGPL, AGPL, SSPL or EUPL would put conditions on how the
 * Authority Server may be distributed, so any such package fails the check. Every package in the lockfile counts,
 * also optional ones for other platforms and dev-only tools, because the lockfile is what `npm ci` installs.
 *
 * Allowed with a note (printed on every run):
 *   - MPL-2.0: file-level copyleft; fine as long as the package's own files are not modified (lightningcss, a Next.js
 *     build dependency, is MPL-2.0).
 *   - CC-BY-4.0: caniuse-lite's data licence; attribution only.
 *
 * A licence expression with OR passes when at least one alternative is free of copyleft ("(MIT OR GPL-3.0)" is fine,
 * the MIT side is chosen). A package whose lockfile entry has no licence is looked up in its installed package.json
 * (old-style `licenses: [{ type }]`); if there is still none, the check fails, because an unknown licence is not a
 * checked one.
 *
 *   node scripts/check-dependency-licences.mjs
 */
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

/** Copyleft licences that fail the check. GPL also matches LGPL and AGPL. */
const COPYLEFT = /GPL|SSPL|EUPL/i;
/** Allowed, but listed so the exception stays visible. */
const NOTED = { 'MPL-2.0': 'file-level copyleft, allowed while its files stay unmodified', 'CC-BY-4.0': 'data licence, attribution only' };

/** The licence string of a package, from the lockfile or else its installed package.json. */
function licenceOf(path, entry) {
  if (typeof entry.license === 'string' && entry.license) return entry.license;
  const installed = join(ROOT, path, 'package.json');
  if (!existsSync(installed)) return null;
  const pkg = JSON.parse(readFileSync(installed, 'utf8'));
  if (typeof pkg.license === 'string' && pkg.license) return pkg.license;
  if (pkg.license && typeof pkg.license.type === 'string') return pkg.license.type;
  if (Array.isArray(pkg.licenses) && pkg.licenses.length) {
    return pkg.licenses.map((l) => (typeof l === 'string' ? l : l.type)).join(' OR ');
  }
  return null;
}

/** True when the SPDX expression can be used without a copyleft licence. */
function isCopyleftFree(expression) {
  const alternatives = expression.replace(/[()]/g, ' ').split(/\s+OR\s+/i);
  return alternatives.some((alt) => !COPYLEFT.test(alt));
}

const lock = JSON.parse(readFileSync(join(ROOT, 'package-lock.json'), 'utf8'));
if (lock.lockfileVersion < 2 || !lock.packages) {
  console.error('check-dependency-licences: package-lock.json has no "packages" map (lockfileVersion 2 or 3 needed)');
  process.exit(1);
}

const failures = [];
const notes = [];
let checked = 0;
for (const [path, entry] of Object.entries(lock.packages)) {
  if (!path.includes('node_modules/') || entry.link) continue; // the root and the workspaces are our own code
  checked++;
  const name = path.slice(path.lastIndexOf('node_modules/') + 'node_modules/'.length);
  const licence = licenceOf(path, entry);
  if (!licence) {
    failures.push(`${name}@${entry.version}: no licence found`);
  } else if (!isCopyleftFree(licence)) {
    failures.push(`${name}@${entry.version}: ${licence}`);
  } else if (NOTED[licence]) {
    notes.push(`${name}@${entry.version}: ${licence} (${NOTED[licence]})`);
  }
}

if (checked < 50) {
  console.error(`check-dependency-licences: only ${checked} packages in package-lock.json — check that this runs at the repo root`);
  process.exit(1);
}

for (const n of notes) console.log(`  note  ${n}`);
if (failures.length) {
  console.error(`\nCopyleft or unknown dependency licences (${failures.length}):\n`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  console.error('\nReplace the dependency, or ask the owner before adding any exception here.');
  process.exit(1);
}
console.log(`No copyleft licence among ${checked} dependencies (${notes.length} allowed with a note).`);
