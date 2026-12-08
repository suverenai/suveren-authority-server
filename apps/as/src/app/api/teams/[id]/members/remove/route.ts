import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
 import { storeRemovalList } from '@/lib/device-keys/team-trust';

/** MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

/**
 * POST /api/teams/:id/members/remove — { list, sigs } (DEC-73): the admin's device session posts list version
 * head + 1 WITHOUT the removed people (and adding nobody). The admin stays. The removed accounts are disabled as
 * `members/:userId/disable` does, with the same side effects.
 * 201 { version, hash, removed: [did] } · 409 LIST_HEAD_MOVED { head } · 400 USE_MEMBERS · 400 NOTHING_REMOVED.
 */
export async function POST(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const body = await jsonBody(request);
    const r = await storeRemovalList({ teamId: id, adminUserId: caller.userId, env: { list: body.list, sigs: body.sigs } });
    return NextResponse.json({ version: r.stored.version, hash: r.stored.hash, removed: r.removed }, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
