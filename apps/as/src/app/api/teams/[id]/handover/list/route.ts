import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { submitHandoverList } from '@/lib/device-keys/team-changes';

/** MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

/**
 * POST /api/teams/:id/handover/list — { list, sigs: [one] } (DEC-73, step 2 of 3): the proposed NEW admin's device session posts
 * the list he built with the hand-over device the old admin named, signed by his own granting device with its check.
 * 200 { version, hash } · 403 NEW_ADMIN_REQUIRED · 400 HANDOVER_REQUIRED · 400 MEMBERS_CHANGED · 409 LIST_HEAD_MOVED { head }.
 */
export async function POST(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const body = await jsonBody(request);
    const p = await submitHandoverList({ teamId: id, callerUserId: caller.userId, env: { list: body.list, sigs: body.sigs } });
    return NextResponse.json({ version: p.list!.version });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
