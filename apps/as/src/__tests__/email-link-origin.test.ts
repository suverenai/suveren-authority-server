/**
 * Email links point at the Authority Server's own dashboard address when it has one
 * (a local or test server must not send people to production); otherwise at SITE_URL.
 */
import { describe, it, expect, afterEach } from 'vitest';
import { buildConnectSigninUrl, buildWelcomeUrl } from '@/lib/email';

const saved = process.env.SUVEREN_DASHBOARD_ORIGIN;
afterEach(() => {
  if (saved === undefined) delete process.env.SUVEREN_DASHBOARD_ORIGIN;
  else process.env.SUVEREN_DASHBOARD_ORIGIN = saved;
});

describe('email link origin', () => {
  it('uses SUVEREN_DASHBOARD_ORIGIN for the connect and welcome links', () => {
    process.env.SUVEREN_DASHBOARD_ORIGIN = 'https://www.suveren.ai';
    expect(buildConnectSigninUrl('a b')).toBe('https://www.suveren.ai/connect/signin#t=a%20b');
    process.env.SUVEREN_DASHBOARD_ORIGIN = 'https://as.example.com/';
    expect(buildConnectSigninUrl('t')).toBe('https://as.example.com/connect/signin#t=t');
    expect(buildWelcomeUrl('x')).toBe('https://as.example.com/api/auth/welcome?token=x');
  });

  it('falls back to the site address when it is unset or not a valid origin', () => {
    delete process.env.SUVEREN_DASHBOARD_ORIGIN;
    const base = buildConnectSigninUrl('t');
    expect(base.endsWith('/connect/signin#t=t')).toBe(true);
    process.env.SUVEREN_DASHBOARD_ORIGIN = 'not a url';
    expect(buildConnectSigninUrl('t')).toBe(base);
  });
});
