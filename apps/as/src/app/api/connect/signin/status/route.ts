import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse } from '@/lib/device-keys/errors';
import { connectSigninStatus, signinBody, bindCookieOf, sessionCookieOf, callerLimit, noStore, SIGNIN_CALLS_PER_CALLER } from '@/lib/device-keys/connect-signin';

/** POST /api/connect/signin/status — for the waiting page and a reload; changes nothing. See lib/device-keys/connect-signin.ts. */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { body, caller } = await signinBody(request);
    await callerLimit('status', caller, SIGNIN_CALLS_PER_CALLER * 4, 60);
    // The Connect request the page shows (from the gateway's link), if it names one: "done" is only ever about it.
    const current = { port: body.port, state: body.state, code_challenge: body.code_challenge };
    return noStore(NextResponse.json(await connectSigninStatus(bindCookieOf(request), sessionCookieOf(request), current)));
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
