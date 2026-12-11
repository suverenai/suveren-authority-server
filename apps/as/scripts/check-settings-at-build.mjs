// `npm run build` runs this before `next build`. Only on a Vercel build (VERCEL=1), which has the target
// environment's settings: the server's start-up checks run here, so a production deployment without a required
// setting, or with the wrong company mode for its database, fails at build and the previous deployment keeps
// serving. A preview has no database of its own: it is checked without the database setting and the company-mode
// check (src/selfhost/settings-check.ts). Every other build (the Docker image, CI, local) has no runtime settings and
// skips it; those servers check at start.
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createRequire } from 'node:module';

if (process.env.VERCEL !== '1') process.exit(0);

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const out = mkdtempSync(join(tmpdir(), 'suveren-settings-check-'));
try {
  await build({
    absWorkingDir: root,
    entryPoints: { check: 'src/selfhost/settings-check.ts' },
    outdir: out,
    bundle: true,
    platform: 'node',
    target: 'node22',
    format: 'cjs',
    tsconfig: 'tsconfig.json',
    external: ['pg-native'],
    logLevel: 'warning',
  });
  // The checks are the production ones: a Vercel build runs with the target environment's settings.
  process.env.NODE_ENV = 'production';
  const { checkSettingsAtBuild } = createRequire(import.meta.url)(join(out, 'check.js'));
  const r = await checkSettingsAtBuild(process.env.VERCEL_ENV);
  for (const l of r.lines) console.log(l);
  if (!r.ok) {
    console.error('[AS] Build stopped: this deployment would refuse to start with these settings.');
    process.exitCode = 1;
  } else {
    console.log('[AS] Settings checked at build: ok.');
  }
} finally {
  rmSync(out, { recursive: true, force: true });
}
