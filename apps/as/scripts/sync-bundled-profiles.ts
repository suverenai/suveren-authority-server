/**
 * Refresh apps/as/bundled-profiles/ from a hap-profiles checkout (doc/
 * self-hosted-as.md §7 — profiles bundled into each release).
 *
 * Why committed, not generated at build/Docker time: this app's Docker build
 * (item 9) has no network access to GitHub and — once suveren-as is its own
 * repository, checked out on its own in CI or by a customer — no sibling
 * hap-profiles checkout either. A `prebuild` step that reads a sibling
 * directory would work on this machine today and break on literally every
 * other build environment. Committing the snapshot means "clone this repo,
 * build the image" always has profiles; this script is how a maintainer
 * refreshes that snapshot by hand before a release, from a real hap-profiles
 * checkout — not part of `npm run build`.
 *
 * Copies ONLY what apps/as/src/lib/profile-fetcher.ts's manifest format
 * needs: index.json (repository + profileId → relative path) and exactly
 * the .profile.json files it points at — not the whole hap-profiles tree
 * (its test-results/, README.md, etc. have no business in this image).
 *
 * Usage:
 *   npx tsx scripts/sync-bundled-profiles.ts [--source /path/to/hap-profiles]
 *
 * Default --source: ../../../hap-profiles relative to this repo's root
 * (i.e. a sibling checkout, the layout this AS's own development machine
 * already uses — see CLAUDE.md's repository map). Refuses (exit 1) if that
 * path has no index.json and none was given explicitly.
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync, rmSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

interface Manifest {
  repository: string;
  profiles: Record<string, string>;
}

function parseArgs(argv: string[]): { source?: string } {
  const out: { source?: string } = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--source') out.source = argv[++i];
  }
  return out;
}

function defaultSourceDir(): string {
  // this file → apps/as/scripts → apps/as → apps → <repo root> → workspace
  // parent (sibling checkouts, e.g. hap-profiles) — four levels up.
  const repoRoot = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
  return join(repoRoot, '..', 'hap-profiles');
}

function main() {
  const { source } = parseArgs(process.argv.slice(2));
  const sourceDir = source ?? defaultSourceDir();
  const sourceIndexPath = join(sourceDir, 'index.json');

  if (!existsSync(sourceIndexPath)) {
    console.error(`Refusing: no index.json at ${sourceIndexPath}`);
    console.error('Pass --source /path/to/hap-profiles (a checkout with index.json at its root).');
    process.exit(1);
  }

  const manifest: Manifest = JSON.parse(readFileSync(sourceIndexPath, 'utf8'));
  const targetDir = join(dirname(fileURLToPath(import.meta.url)), '..', 'bundled-profiles');

  // Clean slate — a profile removed from the manifest must not linger here.
  if (existsSync(targetDir)) rmSync(targetDir, { recursive: true, force: true });
  mkdirSync(targetDir, { recursive: true });

  let copied = 0;
  const missing: string[] = [];
  for (const relPath of Object.values(manifest.profiles)) {
    const srcFile = join(sourceDir, relPath);
    if (!existsSync(srcFile)) {
      missing.push(relPath);
      continue;
    }
    const destFile = join(targetDir, relPath);
    mkdirSync(dirname(destFile), { recursive: true });
    writeFileSync(destFile, readFileSync(srcFile));
    copied++;
  }

  writeFileSync(join(targetDir, 'index.json'), JSON.stringify(manifest, null, 2) + '\n');

  console.log(`Bundled ${copied} profile file(s) from ${sourceDir} → ${targetDir}`);
  if (missing.length > 0) {
    console.error(`Manifest references ${missing.length} file(s) not found on disk:`);
    for (const m of missing) console.error(`  - ${m}`);
    process.exit(1);
  }
}

main();
