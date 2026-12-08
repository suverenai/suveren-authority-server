import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { callerKey, rateLimit } from '@/lib/rate-limit';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, refuse } from '@/lib/device-keys/errors';
import { checkPairingId, readMailbox } from '@/lib/device-keys/pairing';

/**
 * GET /api/devices/pairings/:id — `{ messages, chain }` (device-keys plan 4.3, 6.2). No session: the pairing id is
 * the capability (derived from the QR's secret). Rate-limited per caller and per id. 404 NO_PAIRING until the
 * mailbox exists and after it expired. Flag off: 404. MUST be dynamic (Postgres).
 */
export const dynamic = 'force-dynamic';

const PAIRING_READ_LIMIT = 120;
const PAIRING_WINDOW_SECONDS = 60;

export async function GET(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const id = checkPairingId((await params).id);
    const a = await rateLimit(`pairing-read:ip:${callerKey(request)}`, PAIRING_READ_LIMIT, PAIRING_WINDOW_SECONDS);
    const b = await rateLimit(`pairing-read:id:${String(id).slice(0, 32)}`, PAIRING_READ_LIMIT, PAIRING_WINDOW_SECONDS);
    if (!a.ok || !b.ok) refuse(429, 'RATE_LIMITED', 'too many reads', { retry_after: Math.max(a.retryAfter, b.retryAfter) });
    return NextResponse.json(await readMailbox(id));
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
