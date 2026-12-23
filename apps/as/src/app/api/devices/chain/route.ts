import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { resolveAuth } from '@/lib/auth';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { validateEntryShape, type ChainEntry } from '@humanagencyp/hap-core/device-keys';
import { appendEntry, appendGenesis, getChainByRootDid, isRootSignedEntry } from '@/lib/device-keys/chain-store';
import { resolveDeviceAuth, touchPhoneSession } from '@/lib/device-keys/device-session';
import { openResetOf } from '@/lib/device-keys/identity-reset';

/**
 * GET  /api/devices/chain?did=<root DID>[&since=<seq>] — any signed-in caller
 *      (dashboard, account key or device session). `{ root_did, entries, head }`.
 * POST /api/devices/chain — append one entry.
 *      `{ entry, enrolment_code }` for `genesis` (a phone adds `passkey`: its WebAuthn registration made at the
 *      app address); `{ entry }` with a device
 *      session for `add`, `remove`, `set` (an `add` of a phone adds `pairing_id`, under which the new phone
 *      stored its passkey registration, `POST /api/devices/pairings/:id/passkey`); and
 *      never for a root-signed entry (`reset`, `rotate-root`, `signer: "root"`): those go through /api/devices/recovery/*.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const device = await resolveDeviceAuth(request);
    const signedIn = (await resolveAuth(request)) ?? device;
    if (!signedIn) refuse(401, 'UNAUTHENTICATED', 'Authentication required');
    const did = request.nextUrl.searchParams.get('did');
    if (!did) refuse(400, 'MALFORMED', 'did is required');
    const sinceRaw = request.nextUrl.searchParams.get('since');
    let since: number | undefined;
    if (sinceRaw !== null) {
      if (!/^\d{1,9}$/.test(sinceRaw)) refuse(400, 'MALFORMED', 'since must be a non-negative integer');
      since = Number(sinceRaw);
    }
    const chain = await getChainByRootDid(did, since, signedIn.userId);
    if (!chain) refuse(404, 'NO_CHAIN', 'no device chain for this DID');
    // A device session also learns of an open request for a new root DID of its own account.
    const pending = device ? await openResetOf(device.userId) : null;
    return NextResponse.json({
      root_did: chain.rootDid, entries: chain.entries, head: chain.head,
      ...(chain.retired ? { retired: true } : {}),
      ...(pending ? { pending_identity_reset: { id: pending.id, effective_at: pending.effective_at } } : {}),
    });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const body = await jsonBody(request);
    const entry = body.entry as { op?: unknown } | undefined;
    if (entry && typeof entry === 'object' && entry.op === 'genesis') {
      const { head } = await appendGenesis(body.entry, body.enrolment_code, body.passkey);
      return NextResponse.json({ head }, { status: 201 });
    }
    // A root-signed entry (`reset`, `rotate-root`, `signer: "root"`) is NEVER taken here, whatever session
    // comes with it: it goes through the recovery hand-off (/api/devices/recovery/*), where the person's
    // own browser, a mailed single-use link and the root signature all meet.
    let shaped: ChainEntry | null = null;
    try {
      shaped = validateEntryShape(body.entry);
    } catch {
      shaped = null; // appendEntry refuses it with its own code below
    }
    if (shaped && isRootSignedEntry(shaped)) {
      refuse(403, 'ROOT_ENTRY_VIA_HANDOFF', 'an entry signed by the recovery code is made through the recovery hand-off, not here');
    }
    const device = await resolveDeviceAuth(request);
    if (!device) refuse(401, 'DEVICE_SESSION_REQUIRED', 'a device session of this identity is required');
    const { head } = await appendEntry(body.entry, { device: { userId: device.userId } }, { pairingId: body.pairing_id });
    await touchPhoneSession(device.token); // an entry that was stored is use; a refused one is not
    return NextResponse.json({ head }, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
