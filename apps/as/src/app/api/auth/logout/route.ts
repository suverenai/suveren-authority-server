import { NextRequest, NextResponse } from 'next/server';
import { relativeRedirect } from '@/lib/relative-redirect';
import { deleteSession } from '@/lib/session';
import { CONNECT_BIND_COOKIE, CONNECT_COOKIE_NAMES, CONNECT_SESSION_COOKIE } from '@/lib/device-keys/connect';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { endConnectSignin } from '@/lib/device-keys/connect-signin';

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
  const sessionToken = request.cookies.get('hap-session')?.value;

  if (sessionToken) {
    await deleteSession(sessionToken);
  }

  // Device keys on only: a Connect sign-in in this browser ends with the dashboard session (its session,
  // its request row, and its cookies, bare and __Host-). With the flag off nothing below runs and the
  // response is exactly what it was before Connect existed.
  const connectOn = deviceKeysEnabled();
  if (connectOn) {
    const connectSession = request.cookies.get(CONNECT_SESSION_COOKIE)?.value ?? request.cookies.get(`__Host-${CONNECT_SESSION_COOKIE}`)?.value;
    const connectBind = request.cookies.get(CONNECT_BIND_COOKIE)?.value ?? request.cookies.get(`__Host-${CONNECT_BIND_COOKIE}`)?.value;
    if (connectSession || connectBind) await endConnectSignin(connectSession, connectBind);
  }

  const response = relativeRedirect('/');
  response.cookies.delete('hap-session');
  if (connectOn) {
    for (const name of CONNECT_COOKIE_NAMES) {
      response.cookies.set(name, '', { maxAge: 0, path: '/', httpOnly: true, sameSite: 'lax', secure: name.startsWith('__Host-') });
    }
  }
  return response;
}
