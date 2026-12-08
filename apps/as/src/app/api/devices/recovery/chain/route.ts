import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { callerKey, rateLimit } from '@/lib/rate-limit';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, refuse } from '@/lib/device-keys/errors';
import { lookupRecoveryChain, RECOVERY_LIMIT_PER_CALLER, RECOVERY_WINDOW_SECONDS } from '@/lib/device-keys/recovery';

/**
 * POST /api/devices/recovery/chain — a fresh gateway reads the chain it must extend
 * (device-keys plan 10; the contract in the gateway's device-recovery-contract.ts).
 * No session: the body `{ lookup, sig }` is signed by the root key IN FORCE. EVERY failure is the
 * same `404 NO_CHAIN` (malformed, stale, another Authority Server, unknown or replaced key), so the
 * route is no oracle for which keys or accounts have a chain. Rate-limited per caller.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const limited = await rateLimit(`recovery-lookup:ip:${callerKey(request)}`, RECOVERY_LIMIT_PER_CALLER, RECOVERY_WINDOW_SECONDS);
    if (!limited.ok) refuse(429, 'RATE_LIMITED', 'too many attempts', { retry_after: limited.retryAfter });
    let body: unknown;
    try {
      body = await request.json();
    } catch {
      body = null;
    }
    const chain = await lookupRecoveryChain(typeof body === 'object' && body !== null && !Array.isArray(body) ? (body as Record<string, unknown>) : {});
    const res = NextResponse.json({
      root_did: chain.root_did, entries: chain.entries, head: chain.head,
      ...(chain.pending_identity_reset ? { pending_identity_reset: chain.pending_identity_reset } : {}),
    });
    res.headers.set('Cache-Control', 'no-store');
    return res;
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
