/**
 * Redirects to the Authority Server's own pages behind a TLS-terminating reverse proxy (a self-hosted AS): Next sees
 * `http://host`, so a Location built from request.url sent the browser to plain http on the proxy's https port. Every such
 * redirect is now relative; the browser keeps the scheme and host it used.
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { NextRequest } from 'next/server';
import { relativeRedirect, localPath } from '../lib/relative-redirect';
import { GET as welcome } from '../app/api/auth/welcome/route';
import { GET as verifyEmail } from '../app/api/auth/verify-email/route';
import { GET as publicReceipt } from '../app/api/as/public-receipt/[id]/route';
import { GET as receiptByContent } from '../app/api/as/receipts/by-content/[hash]/route';
import { middleware } from '../middleware';

/** What Next builds behind the proxy: the forwarded Host with the plain-http scheme of the inner hop. */
const behindProxy = (path: string, init?: ConstructorParameters<typeof NextRequest>[1]) => new NextRequest(`http://as.example.test:8443${path}`, init);
const location = (r: Response) => r.headers.get('location');

describe('relativeRedirect', () => {
  it('answers with the path only, never a scheme or host', () => {
    const r = relativeRedirect('/login?error=link-expired');
    expect(r.status).toBe(307);
    expect(location(r)).toBe('/login?error=link-expired');
    expect(localPath(new URL('/register/waitlisted?name=A%20B', 'http://local'))).toBe('/register/waitlisted?name=A%20B');
  });
  it('refuses anything that is not a path on this server (no open redirect)', () => {
    for (const bad of ['https://evil.example/', '//evil.example/x', 'evil', '/\\evil.example']) expect(() => relativeRedirect(bad)).toThrow();
  });
});

describe('the AS\'s own redirects behind a TLS-terminating proxy keep the browser\'s scheme', () => {
  it('welcome without a token → /login, relative', async () => {
    const r = await welcome(behindProxy('/api/auth/welcome'));
    expect(location(r)).toBe('/login?error=missing-token');
  });
  it('verify-email without a token → /register, relative', async () => {
    const r = await verifyEmail(behindProxy('/api/auth/verify-email'));
    expect(location(r)).toBe('/register?error=missing-token');
  });
  it('the old receipt addresses → the ticket addresses, relative, 308', async () => {
    const a = await publicReceipt(behindProxy('/api/as/public-receipt/abc'), { params: { id: 'abc' } } as never);
    expect(a.status).toBe(308);
    expect(location(a)).toBe('/api/as/public-ticket/abc');
    const b = await receiptByContent(behindProxy('/api/as/receipts/by-content/sha256:1'), { params: { hash: 'sha256:1' } } as never);
    expect(location(b)).toBe('/api/as/tickets/by-content/sha256%3A1');
  });
  it('the dashboard without a session → /login, ABSOLUTE https on the browser\'s host (middleware: relative throws in Next\'s wrapper)', async () => {
    const r = await middleware(behindProxy('/dashboard'));
    expect(r?.status).toBe(307);
    expect(location(r!)).toBe('https://as.example.test:8443/login');
  });
  it('loopback hosts stay http (dev, e2e)', async () => {
    const r = await middleware(new NextRequest('http://localhost:4100/dashboard/mandates'));
    expect(location(r!)).toBe('http://localhost:4100/login');
    // Next's NextURL shows 127.0.0.1 as localhost (it does the same to every middleware Location); still http.
    const r6 = await middleware(new NextRequest('http://127.0.0.1:4100/dashboard'));
    expect(location(r6!)).toBe('http://localhost:4100/login');
  });
});

/**
 * The middleware as Next really runs it: through dist/server/web/adapter.js, which parses every middleware Location with
 * `new NextURL(location)` and no base. A relative Location threw "Invalid URL" there (a 500 for anyone signed out opening
 * /dashboard on next 14.2.35) while a direct call to middleware() passed — so this test calls the wrapper.
 */
describe('the dashboard guard through Next\'s middleware wrapper', () => {
  // The wrapper reads `self` (it runs in the edge sandbox); in node it is globalThis, with no __BUILD_MANIFEST (= middleware, not edge rendering).
  beforeAll(async () => {
    const g = globalThis as unknown as { self?: unknown; AsyncLocalStorage?: unknown };
    g.self ??= globalThis;
    g.AsyncLocalStorage ??= (await import('node:async_hooks')).AsyncLocalStorage;
  });
  const runThroughAdapter = async (url: string) => {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const { adapter } = require('next/dist/server/web/adapter');
    const u = new URL(url);
    const result = await adapter({
      handler: middleware,
      page: '/middleware',
      request: { headers: { host: u.host }, method: 'GET', url, nextConfig: {}, geo: {}, ip: undefined, signal: new AbortController().signal },
    });
    return result.response as Response;
  };
  it('signed out on /dashboard → 307 to /login, no throw', async () => {
    const r = await runThroughAdapter('http://as.example.test:8443/dashboard');
    expect(r.status).toBe(307);
    expect(location(r)).toBe('https://as.example.test:8443/login');
  });
  it('a relative Location would throw in the wrapper (the fault this guards against)', async () => {
    // eslint-disable-next-line @typescript-eslint/no-var-requires
    const { adapter } = require('next/dist/server/web/adapter');
    await expect(adapter({
      handler: () => relativeRedirect('/login'),
      page: '/middleware',
      request: { headers: { host: 'as.example.test' }, method: 'GET', url: 'http://as.example.test/dashboard', nextConfig: {}, geo: {}, ip: undefined, signal: new AbortController().signal },
    })).rejects.toThrow(/Invalid URL/);
  });
});
