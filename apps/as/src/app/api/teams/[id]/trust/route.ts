import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, jsonBody, refuse } from '@/lib/device-keys/errors';
import { requireDeviceCaller } from '@/lib/device-keys/device-route';
 import { getGroup } from '@/lib/groups-store';
import { adminDidOf, leavesFrom, listHead, listsFrom, requireMemberOrRequester } from '@/lib/device-keys/team-trust';
import { TEAM_TRUST_MAX_LEAVES, TEAM_TRUST_MAX_VERSIONS } from '@humanagencyp/hap-core/device-keys';

/** MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

type Ctx = { params: { id: string } | Promise<{ id: string }> };

/**
 * GET /api/teams/:id/trust?from=<version> — a device session of an active member, the admin, or a join requester
 * (DEC-73, design 20.21.4). The AS only carries; the reader verifies everything with hap-core.
 *
 * 200 { team_id, admin_did, head: { version, hash } | null,
 *       lists: [{ version, hash, list, sigs, stored_at }]   // contiguous from `from` (default 1), at most 256
 *       truncated: boolean, next_from: number | null,       // more versions above the last one returned
 *       leaves: [{ hash, member_did, list_version, leave, sig }],  // leaves naming a version in the same window
 *       leaves_truncated: boolean, leaves_next_after: number | null }  // read on with ?leaves_after=<leaves_next_after> until false
 * A requester (pending request, or a left/removed member) gets { team_id, admin_did, head } only: no history, no names.
 * Optional: leaves_after (cursor), leaves_limit (smaller page).
 * `from` is the caller's pin version: the caller reads from its pin, not from a fixed window.
 * `admin_did` is the root DID of the account the AS holds as admin (null for a team without device keys).
 */
export async function GET(request: NextRequest, ctx: Ctx) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const { id } = await ctx.params;
    const caller = await requireDeviceCaller(request, ['gateway', 'approve-app']);
    const group = await getGroup(id);
    if (!group || group.isPersonal) refuse(404, 'NOT_FOUND', 'no such team');
    const role = await requireMemberOrRequester(group, caller.userId);
    const adminDid = await adminDidOf(group);
    const head = await listHead(id);
    // A requester (or a left member) sees the admin and the head only: no list history, no names.
    if (role === 'requester') {
      return NextResponse.json({ team_id: id, admin_did: head ? head.list.admin_did : adminDid, head: head ? { version: head.version, hash: head.hash } : null });
    }
    const q = new URL(request.url).searchParams;
    const int = (name: string, dflt: number, min: number): number => {
      const raw = q.get(name);
      const n = raw === null ? dflt : Number(raw);
      if (!Number.isSafeInteger(n) || n < min) refuse(400, 'MALFORMED', `${name} must be an integer of at least ${min}`);
      return n;
    };
    const from = int('from', 1, 1);
    const leavesAfter = int('leaves_after', 0, 0);
    const leavesLimit = int('leaves_limit', TEAM_TRUST_MAX_LEAVES, 1);
    const lists = await listsFrom(id, from);
    const last = lists[lists.length - 1];
    const truncated = !!last && !!head && last.version < head.version;
    // Leaves are read for the same window as the lists: a leave naming a version above the last returned one waits for
    // the next page. `leaves_truncated` says more leaves follow `leaves_next_after`; the reader reads on until false.
    const lv = await leavesFrom(id, from, truncated ? last.version : null, leavesAfter, leavesLimit);
    return NextResponse.json({
      team_id: id,
      admin_did: head ? head.list.admin_did : adminDid,
      head: head ? { version: head.version, hash: head.hash } : null,
      lists: lists.map((l) => ({ version: l.version, hash: l.hash, list: l.list, sigs: l.sigs, stored_at: l.storedAt })),
      truncated,
      next_from: truncated ? last.version + 1 : null,
      max_versions: TEAM_TRUST_MAX_VERSIONS,
      leaves: lv.leaves,
      leaves_truncated: lv.truncated,
      leaves_next_after: lv.next_after,
    });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
