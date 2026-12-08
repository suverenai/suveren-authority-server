import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { callerKey, rateLimit } from '@/lib/rate-limit';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { redeemHandoff, RECOVERY_LIMIT_PER_CALLER, RECOVERY_WINDOW_SECONDS } from '@/lib/device-keys/recovery';

/**
 * POST /api/devices/recovery/redeem — the gateway redeems the one-time code over HTTPS
 * (device-keys plan 10; gateway contract). Body `{ code, code_verifier }`; answers
 * `{ head, entry_hash }`. No session: code and PKCE verifier are the authorisation. Single use:
 * any attempt uses the code up. Rate-limited per caller.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const limited = await rateLimit(`recovery-redeem:ip:${callerKey(request)}`, RECOVERY_LIMIT_PER_CALLER, RECOVERY_WINDOW_SECONDS);
    if (!limited.ok) refuse(429, 'RATE_LIMITED', 'too many attempts', { retry_after: limited.retryAfter });
    const body = await jsonBody(request);
    const res = NextResponse.json(await redeemHandoff(body));
    res.headers.set('Cache-Control', 'no-store');
    return res;
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
