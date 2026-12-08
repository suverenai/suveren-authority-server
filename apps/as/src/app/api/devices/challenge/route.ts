import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { callerKey, rateLimit } from '@/lib/rate-limit';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import {
  CHALLENGE_LIMIT_PER_CALLER,
  CHALLENGE_LIMIT_PER_KEY,
  CHALLENGE_WINDOW_SECONDS,
  issueChallenge,
} from '@/lib/device-keys/device-session';

/**
 * POST /api/devices/challenge — `{ key_id }` → `{ nonce, expires_at, aud }`.
 * No authentication; rate-limited per caller and per key id (device-keys plan 6.2).
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';


export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const body = await jsonBody(request);
    const perCaller = await rateLimit(`device-challenge:ip:${callerKey(request)}`, CHALLENGE_LIMIT_PER_CALLER, CHALLENGE_WINDOW_SECONDS);
    const perKey = await rateLimit(`device-challenge:key:${String(body.key_id).slice(0, 64)}`, CHALLENGE_LIMIT_PER_KEY, CHALLENGE_WINDOW_SECONDS);
    if (!perCaller.ok || !perKey.ok) {
      refuse(429, 'RATE_LIMITED', 'too many sign-in challenges', { retry_after: Math.max(perCaller.retryAfter, perKey.retryAfter) });
    }
    return NextResponse.json(await issueChallenge(body.key_id));
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
