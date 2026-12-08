import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { completeHandover } from '@/lib/device-keys/team-changes';

/** MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

/**
 * POST /api/teams/:id/handover/sign — { sigs: [one] } (DEC-73, step 3 of 3): the OLD admin's device session adds her signature
 * (the device the list names, with its check) to the list the new admin signed. hap-core verifies both; the list and
 * `groups.created_by` are stored in one transaction. 200 { version, hash } · 409 LIST_NOT_SIGNED · 404 NO_HANDOVER ·
 * 403 ADMIN_REQUIRED · 409 LIST_HEAD_MOVED (the proposal is dropped).
 */
export async function POST(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const body = await jsonBody(request);
    const r = await completeHandover({ teamId: id, callerUserId: caller.userId, sigs: body.sigs });
    return NextResponse.json({ version: r.version, hash: r.hash });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
