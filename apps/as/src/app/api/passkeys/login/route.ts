import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody } from '@/lib/device-keys/errors';
import { refuseCrossSite } from '@/lib/device-keys/enrolment';
import { login } from '@/lib/device-keys/dashboard-passkeys';
import { createSession } from '@/lib/session';
import { getUserById } from '@/lib/users';

/**
 * POST /api/passkeys/login — dashboard sign-in by passkey (plan 6.4; step 17). Body `{ challenge, cred_id,
 * authenticator_data, client_data_json, signature }` (base64url). On success a `browser` dashboard session
 * (24 hours, cookie `hap-session`, the same as today's dashboard sign-in) and 200 `{ user }`. Every refusal is
 * 401 PASSKEY_SIGNIN_REFUSED. Cross-site refused. Flag off: 404.
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    refuseCrossSite(request);
    const body = await jsonBody(request, 16 * 1024);
    const { userId } = await login(body);
    const user = (await getUserById(userId))!;
    const token = await createSession(userId, 'browser', 'passkey');
    const response = NextResponse.json({ user: { id: user.id, name: user.name, email: user.email, did: user.did } });
    response.cookies.set('hap-session', token, {
      httpOnly: true,
      sameSite: 'strict',
      secure: process.env.NODE_ENV === 'production',
      maxAge: 24 * 60 * 60,
      path: '/',
    });
    return response;
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
