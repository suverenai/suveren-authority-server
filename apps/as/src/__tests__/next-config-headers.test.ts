/**
 * A route that answers with a device-key page (lib/device-keys/page-shell.ts) sets X-Frame-Options and Referrer-Policy
 * itself. next.config.mjs's baseline for those two keys must skip exactly those routes and keep every other path:
 * Next 14 sent both values, Next 15 replaces the route's value with the baseline's.
 */
import { describe, it, expect } from 'vitest';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, sep } from 'node:path';

const config = (await import('../../next.config.mjs')).default as { headers: () => Promise<Array<{ source: string; headers: Array<{ key: string; value: string }> }>> };

describe('next.config.mjs baseline headers', () => {
  it('skips exactly the device-key pages for X-Frame-Options and Referrer-Policy; the rest is unchanged', async () => {
    const entries = await config.headers();
    const has = (e: { headers: Array<{ key: string }> }, k: string) => e.headers.some((h) => h.key === k);
    const everywhere = entries.find((e) => e.source === '/:path*')!;
    expect(everywhere.headers.map((h) => h.key).sort()).toEqual(['Strict-Transport-Security', 'X-Content-Type-Options']);
    const guarded = entries.find((e) => has(e, 'X-Frame-Options'))!;
    expect(guarded.headers).toEqual([
      { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
      { key: 'X-Frame-Options', value: 'SAMEORIGIN' },
    ]);
    const group = /^\/:path\((.*)\)$/.exec(guarded.source)![1];
    const re = new RegExp(`^${group}$`);
    for (const skipped of ['connect', 'connect/signin', 'recover', 'recover/link', 'recover/app', 'api/connect/authorize', 'api/devices/recovery/authorize', 'api/devices/recovery/link']) expect(re.test(skipped), skipped).toBe(false);
    for (const kept of ['', 'login', 'dashboard', 'connect/other', 'connectx', 'recover/callback', 'api/connect/token', 'api/connect/signin/start', 'api/devices/recovery/start', 'recover/appx', 'recoverx', 'x/connect']) expect(re.test(kept), kept).toBe(true);
  });

  it('skips every route that answers with a device-key page (found through its imports, also indirect ones)', async () => {
    const entries = await config.headers();
    const guarded = entries.find((e) => e.headers.some((h) => h.key === 'X-Frame-Options'))!;
    const re = new RegExp(`^${/^\/:path\((.*)\)$/.exec(guarded.source)![1]}$`);
    const srcDir = join(__dirname, '..');
    const appDir = join(srcDir, 'app');
    const pageShell = join(srcDir, 'lib', 'device-keys', 'page-shell.ts');
    /** The source file an import names (`@/…` or relative), or null for a package. */
    const resolve = (from: string, spec: string): string | null => {
      const base = spec.startsWith('@/') ? join(srcDir, spec.slice(2)) : spec.startsWith('.') ? join(from, '..', spec) : null;
      if (!base) return null;
      for (const c of [`${base}.ts`, `${base}.tsx`, join(base, 'index.ts')]) if (existsSync(c)) return c;
      return null;
    };
    const reaches = new Map<string, boolean>();
    /** True when the file imports page-shell.ts, directly or through other source files. */
    const reachesPageShell = (file: string, path: Set<string> = new Set()): boolean => {
      if (file === pageShell) return true;
      const known = reaches.get(file);
      if (known !== undefined) return known;
      if (path.has(file)) return false;
      path.add(file);
      const specs = [...readFileSync(file, 'utf8').matchAll(/from '([^']+)'/g)].map((m) => m[1]);
      const r = specs.some((spec) => {
        const target = resolve(file, spec);
        return target !== null && reachesPageShell(target, path);
      });
      path.delete(file);
      reaches.set(file, r);
      return r;
    };
    const routes: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const p = join(dir, name);
        if (statSync(p).isDirectory()) walk(p);
        else if (name === 'route.ts' && reachesPageShell(p)) routes.push(relative(appDir, join(p, '..')).split(sep).join('/'));
      }
    };
    walk(appDir);
    expect(routes.length).toBeGreaterThanOrEqual(8);
    for (const r of routes) expect(re.test(r), r).toBe(false);
  });
});
