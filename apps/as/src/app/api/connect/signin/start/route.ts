import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse } from '@/lib/device-keys/errors';
import { startConnectSignin, signinBody, setBindCookie, noStore } from '@/lib/device-keys/connect-signin';

/** POST /api/connect/signin/start — see the contract in lib/device-keys/connect-signin.ts. MUST be dynamic (Postgres). */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { body, caller } = await signinBody(request);
    const { bindSecret } = await startConnectSignin(body as never, caller);
    const res = NextResponse.json(
      { message: 'We sent you a link', link_expires_in: 600, request_expires_in: 900, code_length: 6 },
      { status: 200 },
    );
    setBindCookie(res, request, bindSecret);
    return noStore(res);
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
