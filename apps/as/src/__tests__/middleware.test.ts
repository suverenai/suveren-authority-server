/**
 * middleware.ts — dashboard auth guard (unchanged) + self-hosted noindex
 * (new). The noindex header deliberately lives here, not in
 * next.config.mjs's headers(): middleware runs per-request and reads
 * process.env then, so SUVEREN_EDITION works as a pure runtime setting
 * (`docker run -e SUVEREN_EDITION=self-hosted` against an image built
 * without it set) — confirmed by an actual build+run, see the commit this
 * test ships with.
 */
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { NextRequest } from 'next/server';

describe('middleware.ts', () => {
  beforeEach(() => {
    vi.resetModules();
  });
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('adds X-Robots-Tag: noindex when SUVEREN_EDITION=self-hosted', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    const { middleware } = await import('../middleware');
    const res = middleware(new NextRequest('http://localhost/login'));
    expect(res.headers.get('x-robots-tag')).toBe('noindex');
  });

  it('does not add the header on master (SUVEREN_EDITION unset)', async () => {
    vi.stubEnv('SUVEREN_EDITION', '');
    const { middleware } = await import('../middleware');
    const res = middleware(new NextRequest('http://localhost/login'));
    expect(res.headers.get('x-robots-tag')).toBeNull();
  });

  it('this is a runtime check, not build-time: reading process.env again reflects a changed value', async () => {
    vi.stubEnv('SUVEREN_EDITION', '');
    const { middleware } = await import('../middleware');
    expect(middleware(new NextRequest('http://localhost/login')).headers.get('x-robots-tag')).toBeNull();

    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    expect(middleware(new NextRequest('http://localhost/login')).headers.get('x-robots-tag')).toBe('noindex');
  });

  it('still redirects /dashboard to /login without a session cookie (unchanged)', async () => {
    const { middleware } = await import('../middleware');
    const res = middleware(new NextRequest('http://localhost/dashboard'));
    expect(res.status).toBe(307);
    expect(res.headers.get('location')).toContain('/login');
  });

  it('does not redirect /dashboard when a session cookie is present (unchanged)', async () => {
    const { middleware } = await import('../middleware');
    const req = new NextRequest('http://localhost/dashboard', {
      headers: { cookie: 'hap-session=some-token' },
    });
    const res = middleware(req);
    expect(res.status).not.toBe(307);
  });

  it('self-hosted: API answers are no-store (a shared cache must not serve one origin\'s answer to another)', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    const { middleware } = await import('../middleware');
    const res = middleware(new NextRequest('http://localhost/api/as/pubkey', { headers: { origin: 'https://evil.example' } }));
    expect(res.headers.get('cache-control')).toBe('no-store');
  });

  it('self-hosted: pages are not given no-store by the middleware', async () => {
    vi.stubEnv('SUVEREN_EDITION', 'self-hosted');
    const { middleware } = await import('../middleware');
    expect(middleware(new NextRequest('http://localhost/login')).headers.get('cache-control')).toBeNull();
  });

  it('hosted: API answers are unchanged (no Cache-Control from the middleware)', async () => {
    vi.stubEnv('SUVEREN_EDITION', '');
    const { middleware } = await import('../middleware');
    const res = middleware(new NextRequest('http://localhost/api/as/pubkey'));
    expect(res.headers.get('cache-control')).toBeNull();
  });
});
