import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
import { proposeHandover, pendingHandover, withdrawHandover } from '@/lib/device-keys/team-changes';

/** MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

/**
 * POST /api/teams/:id/handover — { new_admin_did, handover: { key_id, chain_seq, chain_head } } (DEC-73, step 1 of 3): the
 * current admin names the new admin (an active, listed member) and one granting device of her own chain that will sign. Nothing
 * is signed. 201 { expires_at }. A new proposal replaces the old one.
 * GET — the pending proposal for the two admins: { handover: { you: old_admin|new_admin, new_admin_did, proposed_by, handover, list, sigs, expires_at } | null };
 * `list` is null until the new admin posted it (`handover/list`); the old admin then adds her signature (`handover/sign`).
 * DELETE — either admin withdraws it.
 * The one-shot `groups/:id/admin-transfer` with both signatures stays.
 */
export async function POST(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const body = await jsonBody(request);
    if (typeof body.new_admin_did !== 'string') refuse(400, 'MALFORMED', 'new_admin_did is required');
    const p = await proposeHandover({ teamId: id, callerUserId: caller.userId, newAdminDid: body.new_admin_did, handover: body.handover });
    return NextResponse.json({ expires_at: p.expiresAt }, { status: 201 });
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
    const p = await pendingHandover(id, caller.userId);
    return NextResponse.json({ handover: p ? { you: caller.userId === p.proposedBy ? 'old_admin' : 'new_admin', new_admin_did: p.list ? p.list.admin_did : null, proposed_by: p.proposedBy, handover: p.handover, list: p.list, sigs: p.sigs, expires_at: p.expiresAt } : null });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

export async function DELETE(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    await withdrawHandover(id, caller.userId);
    return NextResponse.json({ withdrawn: true });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
