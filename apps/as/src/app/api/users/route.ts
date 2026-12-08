import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { getUsersByIds } from '@/lib/users';
import { getUserGroups, getGroupMembers, memberStatus } from '@/lib/groups-store';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

/**
 * The people the caller may see by name: the caller and the members of the caller's own groups (a gateway shows approver and
 * colleague names with it). Signed-in callers only. It used to answer EVERY account (name, email, DID) to anyone, signed in
 * or not; a gateway only ever needed its own team's people.
 */
export async function GET(request: NextRequest) {
  await ensureInit();
  let userId: string;
  try {
    userId = (await requireAuth(request)).userId;
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    throw error;
  }

  const ids = new Set<string>([userId]);
  for (const group of await getUserGroups(userId)) {
    const members = await getGroupMembers(group.id);
    // A disabled member does not see the team's people (they cannot use the group until reactivated).
    const me = members.find((m) => m.userId === userId);
    if (!me || memberStatus(me) === 'disabled') continue;
    for (const member of members) ids.add(member.userId);
  }
  const users = await getUsersByIds([...ids]);

  return NextResponse.json({
    users: users.map(u => ({
      id: u.id,
      name: u.name,
      email: u.email,
      did: u.did,
    })),
  });
}
