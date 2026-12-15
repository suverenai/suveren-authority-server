import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { getUserByApiKey } from '@/lib/users';
import { createSession, createGatewaySession, GATEWAY_SESSION_TTL } from '@/lib/session';
import { apiKeyRetireEnabled } from '@/lib/device-keys/flag';
import { RETIRED_KEY_TEXT } from '@/lib/device-keys/passkey-texts';
import { readClientIdentity } from '@/lib/client-compat';
import { isServerAdmin } from '@/lib/server-admins';
import { adminGate } from '@/lib/admin-passkey';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  await ensureInit();

  const apiKey = request.headers.get('x-api-key');
  if (!apiKey) {
    return NextResponse.json({ error: 'X-API-Key header required' }, { status: 401 });
  }

  const user = await getUserByApiKey(apiKey);
  if (!user || user.status === 'suspended') {
    return NextResponse.json({ error: 'Invalid API key' }, { status: 401 });
  }

  // A retired key (switch on) opens nothing, for a browser or a gateway. Fail closed.
  if (apiKeyRetireEnabled() && user.apiKeyRetiredAt !== undefined) {
    return NextResponse.json({ error: RETIRED_KEY_TEXT, code: 'API_KEY_RETIRED' }, { status: 401 });
  }

  // A Suveren Gateway identifies itself with its version header on every call.
  // It gets a 30-day session (it cannot sign in again by itself); the dashboard
  // in a browser keeps the 24-hour session.
  const isGateway = readClientIdentity(request.headers).gatewayVersion !== null;
  let token: string;
  let sessionExpiresAt: number;
  // Browser only: an administrator without a sign-in passkey goes straight to the admin pages, which offer exactly
  // one thing to a session opened with the key: register a passkey (lib/admin-passkey.ts). A gateway's answer is
  // unchanged.
  let next: string | undefined;
  if (isGateway) {
    ({ token, expiresAt: sessionExpiresAt } = await createGatewaySession(user.id));
  } else {
    token = await createSession(user.id, 'browser', 'apikey');
    sessionExpiresAt = Math.floor(Date.now() / 1000) + 24 * 60 * 60;
    if ((await isServerAdmin(user.id)) && (await adminGate(user.id, 'apikey')) === 'register') next = '/admin/users';
  }

  const response = NextResponse.json({
    user: { id: user.id, name: user.name, email: user.email, did: user.did },
    sessionExpiresAt,
    ...(next ? { next } : {}),
  });

  response.cookies.set('hap-session', token, {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    maxAge: isGateway ? GATEWAY_SESSION_TTL : 24 * 60 * 60,
    path: '/',
  });

  return response;
}
