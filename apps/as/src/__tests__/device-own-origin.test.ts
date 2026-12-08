/**
 * refuseCrossSite behind a TLS-terminating reverse proxy (a self-hosted Authority Server, a dev lane behind Tailscale):
 * Next sees `http://host` while the browser sends `Origin: https://host`. The operator's configured public address
 * (NEXT_PUBLIC_SITE_URL → SITE_URL) counts as the AS's own origin; forwarded headers never do.
 */
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { NextRequest } from 'next/server';

const PUBLIC = 'https://as.example.test:8443';
let refuseCrossSite: (r: NextRequest) => void;
let ownOrigins: (r: NextRequest) => string[];

beforeAll(async () => {
  vi.stubEnv('NEXT_PUBLIC_SITE_URL', PUBLIC);
  vi.resetModules();
  ({ refuseCrossSite, ownOrigins } = await import('../lib/device-keys/enrolment'));
});

function req(headers: Record<string, string>): NextRequest {
  // What Next builds behind the proxy: the Host the proxy forwarded, with the plain-http scheme of the inner hop.
  return new NextRequest('http://as.example.test:8443/api/devices/recovery/link', { method: 'POST', headers });
}

const refused = (r: NextRequest): boolean => { try { refuseCrossSite(r); return false; } catch { return true; } };

describe('refuseCrossSite behind a TLS-terminating proxy', () => {
  it('the configured public origin is the AS\'s own: its own page\'s POST passes', () => {
    expect(ownOrigins(req({}))).toEqual(['http://as.example.test:8443', PUBLIC]);
    expect(refused(req({ origin: PUBLIC, 'sec-fetch-site': 'same-origin' }))).toBe(false);
  });

  it('a foreign origin is still refused, and so is a cross-site fetch', () => {
    expect(refused(req({ origin: 'https://evil.example', 'sec-fetch-site': 'cross-site' }))).toBe(true);
    expect(refused(req({ origin: 'https://evil.example' }))).toBe(true);
    expect(refused(req({ origin: PUBLIC, 'sec-fetch-site': 'cross-site' }))).toBe(true);
    expect(refused(req({ origin: 'null', 'sec-fetch-site': 'same-origin' }))).toBe(true);
  });

  it('forwarded headers do not make another origin the AS\'s own', () => {
    const forged = req({ origin: 'https://evil.example', 'x-forwarded-proto': 'https', 'x-forwarded-host': 'evil.example', 'sec-fetch-site': 'same-origin' });
    expect(refused(forged)).toBe(true);
    expect(ownOrigins(forged)).not.toContain('https://evil.example');
  });
});
