import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse } from '@/lib/device-keys/errors';
import { inspectConnectLink, signinBody, bindCookieOf, callerLimit, noStore, SIGNIN_CALLS_PER_CALLER } from '@/lib/device-keys/connect-signin';

/** POST /api/connect/signin/link — what the emailed link's page shows; changes nothing. See lib/device-keys/connect-signin.ts. */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { body, caller } = await signinBody(request);
    await callerLimit('link', caller, SIGNIN_CALLS_PER_CALLER, 60);
    return noStore(NextResponse.json(await inspectConnectLink(body.token, bindCookieOf(request))));
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
