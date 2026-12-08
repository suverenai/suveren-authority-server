import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { storeResignList } from '@/lib/device-keys/team-changes';

/** MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

/**
 * POST /api/teams/:id/members/resign — { list, sigs } (DEC-73, re-sign rule 20.21.3): the admin's device session posts the
 * SAME members again as head + 1, signed by a device that stays, after the device that signed the head list was removed.
 * 201 { version, hash } · 409 RESIGN_NOT_NEEDED · 400 MEMBERS_CHANGED · 409 LIST_HEAD_MOVED { head }.
 */
export async function POST(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const body = await jsonBody(request);
    const r = await storeResignList({ teamId: id, adminUserId: caller.userId, env: { list: body.list, sigs: body.sigs } });
    return NextResponse.json({ version: r.version, hash: r.hash }, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
