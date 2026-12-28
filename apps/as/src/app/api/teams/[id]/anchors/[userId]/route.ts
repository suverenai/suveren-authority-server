import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
 import { anchorForAdmin } from '@/lib/device-keys/team-trust';

/** MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string; userId: string } | Promise<{ id: string; userId: string }> };

/**
 * GET /api/teams/:id/anchors/:userId — the team admin's device session reads one requester's (or member's) latest
 * anchor, so the admin's screen can show "Maria compared your code" and the admin's gateway verifies it against
 * Maria's chain. 200 { user_id, member_did, anchor: { anchor, sig, check, version, hash } | null }. Carried, never vouched.
 */
export async function GET(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id, userId } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const r = await anchorForAdmin(id, caller.userId, userId);
    return NextResponse.json({
      user_id: userId,
      member_did: r.memberDid,
      anchor: r.anchor ? { anchor: r.anchor.anchor, sig: r.anchor.sig, check: r.anchor.check, version: r.anchor.version, hash: r.anchor.hash, stored_at: r.anchor.storedAt, admitted_in_version: r.anchor.admittedInVersion } : null,
    });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
