import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { callerKey, rateLimit } from '@/lib/rate-limit';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { stageHandoff, RECOVERY_LIMIT_PER_CALLER, RECOVERY_WINDOW_SECONDS } from '@/lib/device-keys/recovery';

/**
 * POST /api/devices/recovery/handoffs — a gateway stages a root-signed entry (`reset` or
 * `rotate-root`) and the PKCE challenge (device-keys plan 10; gateway contract). No session: the
 * entry carries its own proof. Body `{ entry, code_challenge, port, state_hash }`: the loopback port
 * and the hash of the state are fixed HERE, like an OAuth redirect_uri. The entry is verified against
 * the current head exactly as `POST /api/devices/chain` would, NOTHING is appended; it is stored,
 * the account is emailed a single-use 10-minute link, the device-notice seam is called (no channel yet), and
 * `{ handoff_id, expires_at }` answers (201). One open handoff per account: a new one replaces the old.
 * Appending needs the browser session that mailed link mints (/api/devices/recovery/authorize).
 * Rate-limited per caller, and per account for VERIFIED stages only. Everything before the root signature
 * verifies answers the same `404 NO_CHAIN`.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const limited = await rateLimit(`recovery-stage:ip:${callerKey(request)}`, RECOVERY_LIMIT_PER_CALLER, RECOVERY_WINDOW_SECONDS);
    if (!limited.ok) refuse(429, 'RATE_LIMITED', 'too many attempts', { retry_after: limited.retryAfter });
    const body = await jsonBody(request);
    const res = NextResponse.json(await stageHandoff(body, { ip: callerKey(request) }), { status: 201 });
    res.headers.set('Cache-Control', 'no-store');
    return res;
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
