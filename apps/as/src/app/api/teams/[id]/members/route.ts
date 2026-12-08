import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
 import { storeMembersList } from '@/lib/device-keys/team-trust';

/** MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

/**
 * POST /api/teams/:id/members — { list, sigs, request_user_id? } (DEC-73): the admin's device session posts member
 * list version head + 1 that adds people (version 1: the admin alone, made when the team is created).
 * Verified with hap-core; every added DID needs an anchor naming this admin and this team and a pending request
 * naming the same root DID. Stored with the membership in one transaction.
 * 201 { version, hash, added: [did], ended: { mandates, proposals } }
 * 409 LIST_HEAD_MOVED { head } · 409 ANCHOR_REQUIRED · 409 MEMBER_DID_CHANGED · 409 NO_JOIN_REQUEST · 409 TEAM_STAGE_MISMATCH
 * 400 USE_REMOVE (the list removes someone).
 */
export async function POST(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const body = await jsonBody(request);
    if (body.request_user_id !== undefined && typeof body.request_user_id !== 'string') refuse(400, 'MALFORMED', 'request_user_id must be a string');
    const r = await storeMembersList({ teamId: id, adminUserId: caller.userId, env: { list: body.list, sigs: body.sigs }, requestUserId: body.request_user_id as string | undefined });
    return NextResponse.json({ version: r.stored.version, hash: r.stored.hash, added: r.added, ended: r.ended }, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
