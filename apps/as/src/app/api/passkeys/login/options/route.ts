import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, refuse } from '@/lib/device-keys/errors';
import { rateLimit, callerKey } from '@/lib/rate-limit';
import { loginOptions } from '@/lib/device-keys/dashboard-passkeys';

/**
 * POST /api/passkeys/login/options — a single-use challenge (2 minutes) for dashboard sign-in by passkey
 * (plan 6.4; step 17). No session. 200 `{ challenge, rpId, userVerification, timeout, expires_at }`. At most
 * LIMIT per caller address and minute (each answer stores a row): 429 TOO_MANY_REQUESTS. Flag off: 404.
 */
export const dynamic = 'force-dynamic';

const LOGIN_OPTIONS_LIMIT = 30;
const WINDOW_SECONDS = 60;

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { ok, retryAfter } = await rateLimit(`passkey-login-options:${callerKey(request)}`, LOGIN_OPTIONS_LIMIT, WINDOW_SECONDS);
    if (!ok) refuse(429, 'TOO_MANY_REQUESTS', 'too many sign-in attempts from this address; try again shortly', { retry_after: retryAfter });
    return NextResponse.json(await loginOptions());
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
