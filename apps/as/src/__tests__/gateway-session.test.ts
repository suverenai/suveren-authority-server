/**
 * Gateway sessions: 30 days, revocable, never for a suspended account.
 *
 * The gateway never stores the API key, so it cannot sign in again by itself.
 * With the old 24 h session it kept looking signed in while every ticket
 * request failed. A gateway (recognised by its version header) now gets a
 * 30-day session; the browser dashboard keeps 24 h. Suspension, deletion and a
 * key change end every gateway session of the account at once.
 */
import { describe, it, expect, beforeEach } from 'vitest';
import { NextRequest } from 'next/server';

const { POST: sessionPOST } = await import('../app/api/auth/session/route');
const { validateSession, revokeGatewaySessions, GATEWAY_SESSION_TTL } = await import('../lib/session');
const { registerUser, generateApiKey, updateUser, renewApiKey } = await import('../lib/users');
const { resolveAuth } = await import('../lib/auth');

function loginRequest(apiKey: string, gateway: boolean): NextRequest {
  const headers: Record<string, string> = { 'x-api-key': apiKey };
  if (gateway) headers['x-suveren-gateway-version'] = '0.9.0';
  return new NextRequest('http://localhost/api/auth/session', { method: 'POST', headers });
}

async function newUserWithKey(): Promise<{ userId: string; apiKey: string }> {
  const email = `u${Math.random().toString(36).slice(2)}@example.com`;
  const { user } = await registerUser('Test User', email);
  const apiKey = await generateApiKey(user.id);
  return { userId: user.id, apiKey };
}

function cookieToken(res: Response): string {
  const set = res.headers.get('set-cookie') ?? '';
  const m = /hap-session=([^;]+)/.exec(set);
  expect(m).not.toBeNull();
  return m![1];
}

function maxAge(res: Response): number {
  const m = /Max-Age=(\d+)/i.exec(res.headers.get('set-cookie') ?? '');
  return m ? Number(m[1]) : NaN;
}

describe('gateway sessions', () => {
  let userId: string;
  let apiKey: string;

  beforeEach(async () => {
    ({ userId, apiKey } = await newUserWithKey());
  });

  it('a gateway gets a 30-day session', async () => {
    const res = await sessionPOST(loginRequest(apiKey, true));
    expect(res.status).toBe(200);
    expect(maxAge(res)).toBe(GATEWAY_SESSION_TTL);
    const body = await res.json();
    const now = Math.floor(Date.now() / 1000);
    expect(body.sessionExpiresAt).toBeGreaterThanOrEqual(now + GATEWAY_SESSION_TTL - 5);
    const s = await validateSession(cookieToken(res));
    expect(s?.userId).toBe(userId);
  });

  it('the browser dashboard keeps 24 hours', async () => {
    const res = await sessionPOST(loginRequest(apiKey, false));
    expect(res.status).toBe(200);
    expect(maxAge(res)).toBe(24 * 60 * 60);
  });

  it('suspension ends gateway sessions and blocks new ones', async () => {
    const token = cookieToken(await sessionPOST(loginRequest(apiKey, true)));
    expect(await validateSession(token)).not.toBeNull();

    await updateUser(userId, { status: 'suspended' });

    expect(await validateSession(token)).toBeNull();
    const again = await sessionPOST(loginRequest(apiKey, true));
    expect(again.status).toBe(401);
  });

  it('a suspended account is refused on the session path, even with a live session', async () => {
    // A browser session is not in the gateway index, so it survives revocation;
    // the suspension check in resolveAuth must still refuse it.
    const token = cookieToken(await sessionPOST(loginRequest(apiKey, false)));
    await updateUser(userId, { status: 'suspended' });
    const req = new NextRequest('http://localhost/api/whatever', { headers: { cookie: `hap-session=${token}` } });
    expect(await resolveAuth(req)).toBeNull();
  });

  it('a key change ends every gateway session', async () => {
    const t1 = cookieToken(await sessionPOST(loginRequest(apiKey, true)));
    const t2 = cookieToken(await sessionPOST(loginRequest(apiKey, true)));
    await renewApiKey(userId);
    expect(await validateSession(t1)).toBeNull();
    expect(await validateSession(t2)).toBeNull();
  });

  it('revokeGatewaySessions leaves browser sessions alone', async () => {
    const gw = cookieToken(await sessionPOST(loginRequest(apiKey, true)));
    const web = cookieToken(await sessionPOST(loginRequest(apiKey, false)));
    expect(await revokeGatewaySessions(userId)).toBe(1);
    expect(await validateSession(gw)).toBeNull();
    expect(await validateSession(web)).not.toBeNull();
  });
});
