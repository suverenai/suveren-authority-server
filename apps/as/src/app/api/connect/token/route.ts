import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { callerKey, rateLimit } from '@/lib/rate-limit';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { redeemConnectCode } from '@/lib/device-keys/connect';

/**
 * POST /api/connect/token — the gateway redeems the authorisation code over
 * HTTPS (device-keys plan 20.18 point 4). Body `{ code, code_verifier,
 * gateway_key }`; answers `{ enrolment_code, expires_at, account: { id, name, email } }` with the
 * enrolment code bound to `gateway_key`. No session: code and PKCE verifier
 * are the authorisation. Rate-limited per caller.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

const LIMIT_PER_CALLER = 30;
const WINDOW_SECONDS = 60;

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const limited = await rateLimit(`connect-token:ip:${callerKey(request)}`, LIMIT_PER_CALLER, WINDOW_SECONDS);
    if (!limited.ok) refuse(429, 'RATE_LIMITED', 'too many attempts', { retry_after: limited.retryAfter });
    const body = await jsonBody(request);
    const res = NextResponse.json(await redeemConnectCode(body), { status: 201 });
    res.headers.set('Cache-Control', 'no-store');
    return res;
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
