import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { callerKey, rateLimit } from '@/lib/rate-limit';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { PAIRING_BODY_LIMIT, checkPairingId, postMessage } from '@/lib/device-keys/pairing';

/**
 * POST /api/devices/pairings/:id/messages — `{ kind, body, mac }` → 201 `{}` (device-keys plan 4.3, 6.2).
 * No session: the pairing id is the capability. Each kind once, the first one wins (409 KIND_EXISTS); at most 5
 * messages of 8 KB. The server cannot check the MAC (it never holds the key); the receiving device does.
 * Flag off: 404. MUST be dynamic (Postgres).
 */
export const dynamic = 'force-dynamic';

const PAIRING_WRITE_LIMIT = 30;
const PAIRING_WINDOW_SECONDS = 60;

export async function POST(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const id = checkPairingId((await params).id);
    const a = await rateLimit(`pairing-write:ip:${callerKey(request)}`, PAIRING_WRITE_LIMIT, PAIRING_WINDOW_SECONDS);
    const b = await rateLimit(`pairing-write:id:${String(id).slice(0, 32)}`, PAIRING_WRITE_LIMIT, PAIRING_WINDOW_SECONDS);
    if (!a.ok || !b.ok) refuse(429, 'RATE_LIMITED', 'too many messages', { retry_after: Math.max(a.retryAfter, b.retryAfter) });
    await postMessage(id, await jsonBody(request, PAIRING_BODY_LIMIT));
    return NextResponse.json({}, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
