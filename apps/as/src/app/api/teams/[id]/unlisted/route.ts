import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { teamUnlisted } from '@/lib/device-keys/team-changes';

/** MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

/**
 * GET /api/teams/:id/unlisted — the admin's device session only: the active members the head member list does not name yet,
 * `{ head, admin_did, members: [{ user_id, did | null, name }] }` (no list: every active member but the admin; `did` null: no
 * device chain yet). Read only, computed from what the AS holds, never stored. The admin's gateway shows each person, compares
 * identity codes and signs the next list version (`POST members` takes an existing member that has an anchor).
 * 403 ADMIN_REQUIRED for anyone else. Flag off: 404.
 */
export async function GET(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    return NextResponse.json(await teamUnlisted(id, caller.userId));
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
