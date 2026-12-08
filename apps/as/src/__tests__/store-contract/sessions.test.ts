/**
 * SEAM 5 — sessions end when they should: at their TTL, and at once on
 * suspension, deletion or an API-key change.
 *
 * Browser sessions: 24 h. Gateway sessions: 30 days, listed per user so
 * revokeGatewaySessions can end them all.
 *
 * Expiry is tested by creating a session "in the past" (the application clock
 * is moved back only while the session is created, then restored). The expiry
 * instant is therefore already behind the REAL clock when validateSession runs,
 * so the test holds whether the store compares against the application clock
 * or the database clock (SQL now()). Nothing else is faked.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { newActor, uid } from './harness';
import {
  createSession,
  createGatewaySession,
  validateSession,
  deleteSession,
  revokeGatewaySessions,
  GATEWAY_SESSION_TTL,
} from '../../lib/session';
import { updateUser, deleteUser, renewApiKey, getUserById, getUserByApiKey } from '../../lib/users';
import { resolveAuth } from '../../lib/auth';

const HOUR = 3600;
const DAY = 24 * HOUR;

afterEach(() => {
  vi.useRealTimers();
});

/** Run `fn` with the application clock set `secondsAgo` in the past. */
async function inThePast<T>(secondsAgo: number, fn: () => Promise<T>): Promise<T> {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(Date.now() - secondsAgo * 1000);
  try {
    return await fn();
  } finally {
    vi.useRealTimers();
  }
}

function withCookie(token: string): NextRequest {
  return new NextRequest('http://localhost/api/x', { headers: { cookie: `hap-session=${token}` } });
}
function withKey(apiKey: string): NextRequest {
  return new NextRequest('http://localhost/api/x', { headers: { 'X-API-Key': apiKey } });
}

describe('browser sessions (24 h)', () => {
  it('a fresh session is valid and belongs to its user', async () => {
    const a = await newActor();
    const token = await createSession(a.user.id);
    const s = await validateSession(token);
    expect(s?.userId).toBe(a.user.id);
    expect(s!.expiresAt - s!.createdAt).toBe(DAY);
  });

  it('23 h old: still valid', async () => {
    const a = await newActor();
    const token = await inThePast(23 * HOUR, () => createSession(a.user.id));
    expect((await validateSession(token))?.userId).toBe(a.user.id);
  });

  it('REFUSES a session past its TTL (25 h old)', async () => {
    const a = await newActor();
    const token = await inThePast(25 * HOUR, () => createSession(a.user.id));
    expect(await validateSession(token)).toBeNull();
  });

  it('REFUSES an expired session on the auth path too', async () => {
    const a = await newActor();
    const token = await inThePast(25 * HOUR, () => createSession(a.user.id));
    expect(await resolveAuth(withCookie(token))).toBeNull();
  });

  it('REFUSES a deleted session', async () => {
    const a = await newActor();
    const token = await createSession(a.user.id);
    await deleteSession(token);
    expect(await validateSession(token)).toBeNull();
  });

  it('REFUSES an unknown token', async () => {
    expect(await validateSession(uid('tok'))).toBeNull();
  });
});

describe('gateway sessions (30 days, revocable)', () => {
  it('a gateway session lasts 30 days', async () => {
    const a = await newActor();
    const { token, expiresAt } = await createGatewaySession(a.user.id);
    const s = await validateSession(token);
    expect(s?.userId).toBe(a.user.id);
    expect(s?.expiresAt).toBe(expiresAt);
    expect(s!.expiresAt - s!.createdAt).toBe(GATEWAY_SESSION_TTL);
    expect(GATEWAY_SESSION_TTL).toBe(30 * DAY);
  });

  it('29 days old: still valid', async () => {
    const a = await newActor();
    const { token } = await inThePast(29 * DAY, () => createGatewaySession(a.user.id));
    expect((await validateSession(token))?.userId).toBe(a.user.id);
  });

  it('REFUSES a gateway session past 30 days', async () => {
    const a = await newActor();
    const { token } = await inThePast(31 * DAY, () => createGatewaySession(a.user.id));
    expect(await validateSession(token)).toBeNull();
  });

  it('revokeGatewaySessions ends every gateway session of that user and reports how many', async () => {
    const a = await newActor();
    const t1 = (await createGatewaySession(a.user.id)).token;
    const t2 = (await createGatewaySession(a.user.id)).token;
    expect(await revokeGatewaySessions(a.user.id)).toBe(2);
    expect(await validateSession(t1)).toBeNull();
    expect(await validateSession(t2)).toBeNull();
    expect(await revokeGatewaySessions(a.user.id)).toBe(0);
  });

  it('revokeGatewaySessions does not touch browser sessions or other users', async () => {
    const a = await newActor();
    const b = await newActor();
    const browser = await createSession(a.user.id);
    const other = (await createGatewaySession(b.user.id)).token;
    await createGatewaySession(a.user.id);
    await revokeGatewaySessions(a.user.id);
    expect((await validateSession(browser))?.userId).toBe(a.user.id);
    expect((await validateSession(other))?.userId).toBe(b.user.id);
  });

  it('a gateway session created AFTER a revoke is valid again', async () => {
    const a = await newActor();
    await createGatewaySession(a.user.id);
    await revokeGatewaySessions(a.user.id);
    const { token } = await createGatewaySession(a.user.id);
    expect((await validateSession(token))?.userId).toBe(a.user.id);
  });
});

describe('account changes end sessions', () => {
  it('suspension ends gateway sessions, and the API key and any browser session stop authenticating', async () => {
    const a = await newActor();
    const gw = (await createGatewaySession(a.user.id)).token;
    const browser = await createSession(a.user.id);
    expect(await resolveAuth(withKey(a.apiKey))).not.toBeNull();
    await updateUser(a.user.id, { status: 'suspended' });
    expect(await validateSession(gw)).toBeNull();
    expect(await resolveAuth(withCookie(browser))).toBeNull();
    expect(await resolveAuth(withKey(a.apiKey))).toBeNull();
  });

  it('reactivation does NOT bring the ended gateway session back', async () => {
    const a = await newActor();
    const gw = (await createGatewaySession(a.user.id)).token;
    await updateUser(a.user.id, { status: 'suspended' });
    await updateUser(a.user.id, { status: 'active' });
    expect(await validateSession(gw)).toBeNull();
    expect(await resolveAuth(withKey(a.apiKey))).not.toBeNull();
  });

  it('deletion ends gateway sessions and the account no longer authenticates', async () => {
    const a = await newActor();
    const gw = (await createGatewaySession(a.user.id)).token;
    expect(await deleteUser(a.user.id)).toBe(true);
    expect(await validateSession(gw)).toBeNull();
    expect(await getUserById(a.user.id)).toBeUndefined();
    expect(await resolveAuth(withKey(a.apiKey))).toBeNull();
  });

  it('an API-key change ends gateway sessions; the old key stops working, the new one works', async () => {
    const a = await newActor();
    const gw = (await createGatewaySession(a.user.id)).token;
    const newKey = await renewApiKey(a.user.id);
    expect(await validateSession(gw)).toBeNull();
    expect(await getUserByApiKey(a.apiKey)).toBeUndefined();
    expect((await getUserByApiKey(newKey))?.id).toBe(a.user.id);
  });
});
