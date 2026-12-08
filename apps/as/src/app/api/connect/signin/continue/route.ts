import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse } from '@/lib/device-keys/errors';
import { continueConnectSignin, signinBody, bindCookieOf, sessionCookieOf, noStore } from '@/lib/device-keys/connect-signin';

/**
 * POST /api/connect/signin/continue — one click for a newer Connect request in a browser that is still signed
 * in for Connect (status "again", DEC-91). Re-binds this browser's sign-in to the request the page shows;
 * /api/connect/authorize then uses it once, as always. See lib/device-keys/connect-signin.ts.
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { body, caller } = await signinBody(request);
    const out = await continueConnectSignin(body, bindCookieOf(request), sessionCookieOf(request), caller);
    return noStore(NextResponse.json({
      signed_in: true,
      csrf: out.csrf,
      port: out.port,
      state: out.state,
      code_challenge: out.code_challenge,
      account: out.account,
    }));
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
