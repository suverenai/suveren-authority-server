// Bundles the self-hosted runtime (src/selfhost/*) into plain node files under dist-runtime/, so start.js and
// the `suveren-as` command run without tsx (the image has none). Self-contained: no node_modules needed beside it.
// Usage: node scripts/build-runtime.mjs   (the Dockerfile builder stage runs it)
import { build } from 'esbuild';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
await build({
  absWorkingDir: root,
  entryPoints: { boot: 'src/selfhost/boot.ts', cli: 'src/selfhost/cli-main.ts' },
  outdir: 'dist-runtime',
  bundle: true,
  platform: 'node',
  target: 'node22',
  format: 'cjs',
  tsconfig: 'tsconfig.json',
  external: ['pg-native'],
  logLevel: 'info',
  legalComments: 'none',
});
