import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
 import { storeLeave } from '@/lib/device-keys/team-trust';
import { isSelfHosted } from '@/lib/config';
import { TEAM_ONLY, TEAM_ONLY_TEXT } from '@/lib/company-team';

/** MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

/**
 * POST /api/teams/:id/leave — { leave, sig } (DEC-73): the member's own signed exit, any active device of the member,
 * signature only (a check is refused). The AS ends the membership at once and carries the leave in `GET .../trust`
 * (`leaves`) so that gateways can apply it before the admin signs the next list. The admin cannot leave.
 * 201 { hash, list_version } · 200 same leave again · 409 ADMIN_CANNOT_LEAVE · 409 LIST_VERSION_AHEAD { head }.
 */
export async function POST(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    // Self-hosted: accounts are team only — no self-leave, signed or not; the administrator removes the account.
    if (isSelfHosted) refuse(403, TEAM_ONLY, TEAM_ONLY_TEXT.leave);
    const body = await jsonBody(request);
    const r = await storeLeave({ userId: caller.userId, teamId: id, env: { leave: body.leave, sig: body.sig, check: body.check } });
    return NextResponse.json({ hash: r.hash, list_version: r.listVersion }, { status: r.status });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
