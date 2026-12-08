import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { teamOffers } from '@/lib/device-keys/team-changes';

/** MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

/**
 * GET /api/teams/:id/offers — what the admin's gateway offers to sign (DEC-73, 20.21.4 "leave and disable", 20.21.3
 * re-sign): `{ head, admin_did, admin_gone, remove: [{ did, name, user_id, reason: left|removed|not_member }],
 * replace: [{ old_did, new_did, name, user_id, anchored }], resign: { signer_key_id } | null }`. Computed from what the
 * AS holds, never stored. The admin gets all of it; an active member only `{ head, admin_did, admin_gone }`.
 * The AS only points; the admin's gateway builds, shows and signs the list.
 */
export async function GET(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    return NextResponse.json(await teamOffers(id, caller.userId));
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
