#!/usr/bin/env node
/**
 * Import boundary guard for apps/as.
 *
 * apps/as is self-contained. It once lived in a monorepo beside a marketing
 * site (apps/web, package @suveren/web) and a shared package
 * (packages/shared, package @suveren/shared); its own copy of the shared code
 * is apps/as/src/shared. This check fails if any of those imports come back,
 * by package name or by a relative path out of apps/as.
 *
 * No mocks: reads the real files and parses real import statements (a small
 * hand-rolled parser, not a bundler).
 *
 * Run: node scripts/check-boundaries.mjs
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const AS_ROOT = path.join(ROOT, 'apps', 'as');
const AS_SRC = path.join(AS_ROOT, 'src');

const CANDIDATE_SUFFIXES = ['', '.ts', '.tsx', '.js', '/index.ts', '/index.tsx'];

function resolveCandidate(basePath) {
  for (const suffix of CANDIDATE_SUFFIXES) {
    const candidate = basePath + suffix;
    if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) return candidate;
  }
  return null;
}

/** Extract every module specifier a file imports — static, type-only, re-export, and dynamic. */
function extractImportSpecifiers(source) {
  const specifiers = [];
  for (const m of source.matchAll(/(?:^|\n)\s*(?:import|export)(?:\s+type)?\s+(?:[^'";]*?\s+from\s+)?['"]([^'"]+)['"]/g)) {
    specifiers.push(m[1]);
  }
  for (const m of source.matchAll(/\bimport\(\s*['"]([^'"]+)['"]\s*\)/g)) {
    specifiers.push(m[1]);
  }
  return specifiers;
}

function allFilesUnder(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...allFilesUnder(full));
    else if (/\.(ts|tsx)$/.test(entry.name)) out.push(full);
  }
  return out;
}

function resolveAliasOrRelative(fromFile, specifier, ownSrcRoot) {
  if (specifier.startsWith('.')) {
    return resolveCandidate(path.resolve(path.dirname(fromFile), specifier));
  }
  if (specifier.startsWith('@/')) {
    return resolveCandidate(path.join(ownSrcRoot, specifier.slice(2)));
  }
  return null; // bare specifier — not a same-zone file
}

const problems = [];

/**
 * @param {string} zoneName
 * @param {string} srcRoot
 * @param {string[]} forbiddenBareExact  — bare specifiers (or their subpaths) that must never appear
 */
function checkAppZone(zoneName, srcRoot, forbiddenBareExact) {
  const files = allFilesUnder(srcRoot);
  if (files.length < 5) {
    problems.push(`${zoneName}: found suspiciously few files (${files.length}) under ${path.relative(ROOT, srcRoot)} — check the path`);
  }
  for (const file of files) {
    const rel = path.relative(ROOT, file);
    const source = fs.readFileSync(file, 'utf8');
    for (const specifier of extractImportSpecifiers(source)) {
      const bareHit = forbiddenBareExact.find((pkg) => specifier === pkg || specifier.startsWith(`${pkg}/`));
      if (bareHit) {
        problems.push(`${rel}: imports '${specifier}' — forbidden in ${zoneName} (matches '${bareHit}')`);
        continue;
      }
      const resolved = resolveAliasOrRelative(file, specifier, srcRoot);
      if (resolved && !resolved.startsWith(AS_ROOT + path.sep)) {
        problems.push(`${rel}: imports '${specifier}' which resolves to ${path.relative(ROOT, resolved)} — ${zoneName} must not reach outside apps/as`);
      }
    }
  }
}

checkAppZone('apps/as', AS_SRC, ['@suveren/web', '@suveren/shared']);

if (problems.length) {
  console.error(`Boundary check failed (${problems.length}):\n`);
  for (const p of problems) console.error(`  ✗ ${p}`);
  process.exit(1);
}

console.log('Boundaries check out — apps/as imports nothing from apps/web or @suveren/shared and stays inside apps/as.');
