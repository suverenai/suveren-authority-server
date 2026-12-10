/**
 * The Connect cookies' `__Host-` prefix is decided by the server's configuration, never by `x-forwarded-proto`
 * (lib/device-keys/connect.ts, isSecureRequest).
 *
 * Twin: on the hosted service (Vercel: VERCEL set, no SUVEREN_PUBLIC_URL) every request a browser can make arrives over
 * HTTPS with `x-forwarded-proto: https` set by Vercel, and the name is the same as under the former header rule. Self-
 * hosted (SUVEREN_PUBLIC_URL set): the address's scheme decides, whatever a proxy sends or leaves out.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { CONNECT_BIND_COOKIE, CONNECT_SESSION_COOKIE, connectCookieName, isSecureRequest } from '../lib/device-keys/connect';

afterEach(() => { vi.unstubAllEnvs(); });

function request(url: string, forwardedProto?: string): NextRequest {
  return new NextRequest(url, { headers: forwardedProto === undefined ? {} : { 'x-forwarded-proto': forwardedProto } });
}

/** The rule before this change, kept here only to compare the hosted names against it. */
function formerIsSecure(r: NextRequest): boolean {
  const proto = r.headers.get('x-forwarded-proto')?.split(',')[0].trim();
  return (proto ?? r.nextUrl.protocol.replace(':', '')) === 'https';
}

const BASES = [CONNECT_SESSION_COOKIE, CONNECT_BIND_COOKIE];

describe('Connect cookie name: hosted (Vercel)', () => {
  it('twin: a hosted request (https, x-forwarded-proto https, as Vercel sends it) gets the same name as before', () => {
    vi.stubEnv('VERCEL', '1');
    vi.stubEnv('SUVEREN_PUBLIC_URL', '');
    for (const r of [request('https://www.suveren.ai/api/connect/authorize', 'https'), request('https://suveren.ai/connect', 'https')]) {
      for (const base of BASES) {
        const former = formerIsSecure(r) ? `__Host-${base}` : base;
        expect(connectCookieName(base, r)).toBe(former);
        expect(connectCookieName(base, r)).toBe(`__Host-${base}`);
      }
    }
  });

  it('hosted: the header no longer decides (absent, http, or several values: still __Host-)', () => {
    vi.stubEnv('VERCEL', '1');
    vi.stubEnv('SUVEREN_PUBLIC_URL', '');
    for (const r of [request('http://internal/api/connect/authorize'), request('https://x/connect', 'http'), request('https://x/connect', 'http, https')]) {
      expect(isSecureRequest(r)).toBe(true);
      expect(connectCookieName(CONNECT_SESSION_COOKIE, r)).toBe(`__Host-${CONNECT_SESSION_COOKIE}`);
    }
  });
});

describe('Connect cookie name: self-hosted (SUVEREN_PUBLIC_URL)', () => {
  it('an https address: __Host- even when the proxy sends no header or http', () => {
    vi.stubEnv('VERCEL', '');
    vi.stubEnv('SUVEREN_PUBLIC_URL', 'https://as.example.com');
    for (const r of [request('http://10.0.0.5:3000/api/connect/authorize'), request('http://10.0.0.5:3000/connect', 'http')]) {
      expect(connectCookieName(CONNECT_BIND_COOKIE, r)).toBe(`__Host-${CONNECT_BIND_COOKIE}`);
    }
  });

  it('an http address (localhost): the bare name, even when a client sends x-forwarded-proto https', () => {
    vi.stubEnv('VERCEL', '');
    vi.stubEnv('SUVEREN_PUBLIC_URL', 'http://localhost:4100');
    for (const r of [request('http://localhost:4100/connect'), request('http://localhost:4100/connect', 'https')]) {
      expect(connectCookieName(CONNECT_SESSION_COOKIE, r)).toBe(CONNECT_SESSION_COOKIE);
    }
  });

  it('an address that does not parse: the prefixed name', () => {
    vi.stubEnv('VERCEL', '');
    vi.stubEnv('SUVEREN_PUBLIC_URL', 'not a url');
    expect(connectCookieName(CONNECT_SESSION_COOKIE, request('http://localhost/connect'))).toBe(`__Host-${CONNECT_SESSION_COOKIE}`);
  });
});

describe('Connect cookie name: local development and tests (neither set)', () => {
  it('the request URL\'s own scheme decides; the header does not', () => {
    vi.stubEnv('VERCEL', '');
    vi.stubEnv('SUVEREN_PUBLIC_URL', '');
    expect(connectCookieName(CONNECT_SESSION_COOKIE, request('https://localhost/connect'))).toBe(`__Host-${CONNECT_SESSION_COOKIE}`);
    expect(connectCookieName(CONNECT_SESSION_COOKIE, request('http://localhost/connect'))).toBe(CONNECT_SESSION_COOKIE);
    expect(connectCookieName(CONNECT_SESSION_COOKIE, request('http://localhost/connect', 'https'))).toBe(CONNECT_SESSION_COOKIE);
  });
});
