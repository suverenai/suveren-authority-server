import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { storeReplacementList } from '@/lib/device-keys/team-changes';

/** MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

/**
 * POST /api/teams/:id/members/replace — { list, sigs } (DEC-73, a member's new identity is a new join): the admin's device
 * session posts list head + 1 that replaces the old DID of each person by the new one. The new DID needs an anchor naming
 * this admin and team (made after the new identity) and an existing membership; the old DID must be one the same account
 * gave up. Nothing else changes in this version.
 * 201 { version, hash, replaced: [{ old_did, new_did }] } · 409 ANCHOR_REQUIRED · 409 NOT_A_REPLACEMENT · 409 LIST_HEAD_MOVED { head }.
 */
export async function POST(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const body = await jsonBody(request);
    const r = await storeReplacementList({ teamId: id, adminUserId: caller.userId, env: { list: body.list, sigs: body.sigs } });
    return NextResponse.json({ version: r.stored.version, hash: r.stored.hash, replaced: r.replaced }, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
