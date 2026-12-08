/**
 * Next 14 appends a route handler's own headers after next.config.mjs's headers, so a path whose handler sets
 * X-Frame-Options / Referrer-Policy itself would send both values. The baseline for those two keys must skip
 * exactly the device-key pages and keep every other path.
 */
import { describe, it, expect } from 'vitest';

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
    for (const skipped of ['connect', 'connect/signin', 'recover', 'recover/link', 'api/connect/authorize']) expect(re.test(skipped), skipped).toBe(false);
    for (const kept of ['', 'login', 'dashboard', 'connect/other', 'connectx', 'recover/callback', 'api/connect/token', 'api/connect/signin/start', 'api/devices/recovery/link', 'recoverx', 'x/connect']) expect(re.test(kept), kept).toBe(true);
  });
});
