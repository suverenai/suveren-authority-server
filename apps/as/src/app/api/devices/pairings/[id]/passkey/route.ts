import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { callerKey, rateLimit } from '@/lib/rate-limit';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { PAIRING_PASSKEY_BODY_LIMIT, checkPairingId, storePairingPasskey } from '@/lib/device-keys/pairing';

/**
 * POST /api/devices/pairings/:id/passkey — `{ cred_id, pub, rp_id, client_data_json, attestation_object }` → 201 `{}`
 * (device-keys plan 3.2 rule 2a, stage D1). The NEW phone stores its WebAuthn registration under the pairing id; the
 * admitter's `add` of the phone (`POST /api/devices/chain` with `pairing_id`) is stored only with it. No session
 * (the joiner has none): the pairing id is the capability. Checked here for origin, relying party, flags and key;
 * the challenge (bound to the device key) is checked when the `add` arrives. The first registration wins
 * (409 PASSKEY_EXISTS). Flag off: 404. MUST be dynamic (Postgres).
 */
export const dynamic = 'force-dynamic';

const PAIRING_WRITE_LIMIT = 30;
const PAIRING_WINDOW_SECONDS = 60;

export async function POST(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const id = checkPairingId((await params).id);
    const a = await rateLimit(`pairing-passkey:ip:${callerKey(request)}`, PAIRING_WRITE_LIMIT, PAIRING_WINDOW_SECONDS);
    const b = await rateLimit(`pairing-passkey:id:${String(id).slice(0, 32)}`, PAIRING_WRITE_LIMIT, PAIRING_WINDOW_SECONDS);
    if (!a.ok || !b.ok) refuse(429, 'RATE_LIMITED', 'too many requests', { retry_after: Math.max(a.retryAfter, b.retryAfter) });
    await storePairingPasskey(id, await jsonBody(request, PAIRING_PASSKEY_BODY_LIMIT));
    return NextResponse.json({}, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
