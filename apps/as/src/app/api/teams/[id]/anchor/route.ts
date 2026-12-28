import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
 import { anchorHead, requireMemberOrRequester, storeAnchor } from '@/lib/device-keys/team-trust';
import { getGroup } from '@/lib/groups-store';

/** MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

/**
 * POST /api/teams/:id/anchor — { anchor, sig, check }: the member's own "I trust this admin for this team".
 * A device session of a member or of a requester with a pending request. Verified with hap-core against the
 * caller's own chain, naming this team and this team's admin (a clearing anchor, admin_did null, needs no check).
 * 201 { stored, version, hash } · 200 same anchor again · 409 ANCHOR_HEAD_MOVED { head } · 409 TEAM_STAGE_MISMATCH.
 *
 * GET /api/teams/:id/anchor — the caller's own latest anchor for this team: { anchor: { anchor, sig, check, version, hash } | null }.
 */
export async function POST(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const body = await jsonBody(request);
    const r = await storeAnchor({ userId: caller.userId, teamId: id, env: { anchor: body.anchor, sig: body.sig, check: body.check } });
    return NextResponse.json({ stored: true, version: r.stored.version, hash: r.stored.hash }, { status: r.status });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

export async function GET(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const group = await getGroup(id);
    if (!group || group.isPersonal) refuse(404, 'NOT_FOUND', 'no such team');
    await requireMemberOrRequester(group, caller.userId);
    const a = await anchorHead(caller.userId, id);
    return NextResponse.json({ anchor: a ? { anchor: a.anchor, sig: a.sig, check: a.check, version: a.version, hash: a.hash, stored_at: a.storedAt, admitted_in_version: a.admittedInVersion } : null });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
