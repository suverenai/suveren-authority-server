import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { cancelReset } from '@/lib/device-keys/identity-reset';
import { rateLimit, rateLimitCount, callerKey } from '@/lib/rate-limit';
import { validateIdentityCancel } from '@humanagencyp/hap-core/device-keys';

/**
 * POST /api/identity/reset/cancel — an active device of the OLD chain cancels a
 * request for a new root DID (plan 10, DEC-33: any active device).
 * Body `{ request_id, cancel, sig, check? }` (hap-core's signed cancel, with the device's
 * check when it has one, DEC-47). NO session: the signature of an active key of the
 * request's account chain, bound to the request id and the head, is the authentication.
 * Sends no cookie and reads none, so no cross-site check applies. Rate-limited per
 * caller, and only for VALID-SHAPED attempts that failed (the signature is verified first). A request id is never limited,
 * so nobody's junk can stop the person's own device from cancelling.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

const CANCEL_FAILED_LIMIT_PER_CALLER = 20;
const CANCEL_WINDOW_SECONDS = 60;

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const body = await jsonBody(request);
    const { request_id, cancel, sig, check } = body;
    // 1. A cancel of no valid shape is refused with no state read and no counting: it costs nothing.
    if (cancel !== undefined) validateIdentityCancel(cancel);
    // 2. A caller that already failed too many VALID-SHAPED attempts waits. Only that caller: other callers,
    //    and a request id, are never limited by someone else's junk (a validly signed cancel is never blocked by it).
    const key = `identity-cancel:failed:${callerKey(request)}`;
    const failed = await rateLimitCount(key, CANCEL_WINDOW_SECONDS);
    if (failed.count >= CANCEL_FAILED_LIMIT_PER_CALLER) {
      refuse(429, 'RATE_LIMITED', 'too many failed attempts; try again shortly', { retry_after: failed.retryAfter });
    }
    const signed = cancel === undefined ? undefined : { cancel, sig, ...(check === undefined ? {} : { check }) };
    try {
      return NextResponse.json({ request: await cancelReset(request_id, signed) });
    } catch (e) {
      // 3. Verify first, count after: only a valid-shaped cancel that did not verify (or hit no request) counts.
      if (cancel !== undefined) await rateLimit(key, CANCEL_FAILED_LIMIT_PER_CALLER, CANCEL_WINDOW_SECONDS);
      throw e;
    }
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
