import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, refuse } from '@/lib/device-keys/errors';
import { completeConnectSignin, signinBody, bindCookieOf, setSessionCookie, noStore } from '@/lib/device-keys/connect-signin';

/** POST /api/connect/signin/complete — link token or code → a connect-signin session in THIS browser. See lib/device-keys/connect-signin.ts. */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { body, caller } = await signinBody(request);
    if ((body.token === undefined) === (body.code === undefined)) {
      refuse(400, 'MALFORMED', 'send either token or code');
    }
    const s = await completeConnectSignin({ token: body.token, code: body.code, name: body.name, invite_code: body.invite_code }, bindCookieOf(request), caller);
    const res = NextResponse.json({
      signed_in: true,
      csrf: s.csrf,
      port: s.port,
      state: s.state,
      code_challenge: s.code_challenge,
      account: s.account,
    });
    setSessionCookie(res, request, s.sessionToken);
    return noStore(res);
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
