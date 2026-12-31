/**
 * A route that answers with a device-key page (lib/device-keys/page-shell.ts) sets X-Frame-Options and Referrer-Policy
 * itself. next.config.mjs's baseline for those two keys must skip exactly those routes and keep every other path:
 * Next 14 sent both values, Next 15 replaces the route's value with the baseline's.
 */
import { describe, it, expect } from 'vitest';
import { readdirSync, readFileSync, statSync } from 'node:fs';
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

  it('skips every route that answers with a device-key page (found by its import, so a new one cannot be missed)', async () => {
    const entries = await config.headers();
    const guarded = entries.find((e) => e.headers.some((h) => h.key === 'X-Frame-Options'))!;
    const re = new RegExp(`^${/^\/:path\((.*)\)$/.exec(guarded.source)![1]}$`);
    const appDir = join(__dirname, '..', 'app');
    const routes: string[] = [];
    const walk = (dir: string) => {
      for (const name of readdirSync(dir)) {
        const p = join(dir, name);
        if (statSync(p).isDirectory()) walk(p);
        else if (name === 'route.ts' && /device-keys\/(page-shell|recovery-page|connect-page)'/.test(readFileSync(p, 'utf8'))) {
          routes.push(relative(appDir, join(p, '..')).split(sep).join('/'));
        }
      }
    };
    walk(appDir);
    expect(routes.length).toBeGreaterThanOrEqual(8);
    for (const r of routes) expect(re.test(r), r).toBe(false);
  });
});
