import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import { createGroup, getUserGroups, getGroupMember, getActiveTeamMembership, getPersonalGroup } from '@/lib/groups-store';
import { applyMemberSideEffects } from '@/lib/member-side-effects';
import { deleteJoinRequestForUser } from '@/lib/group-join-requests-store';
import { isSelfHosted } from '@/lib/config';
import { TEAM_ONLY, TEAM_ONLY_TEXT } from '@/lib/company-team';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const groups = await getUserGroups(auth.userId);

    // Include user's domains in each group
    const result = await Promise.all(
      groups.map(async (g) => {
        const member = await getGroupMember(g.id, auth.userId);
        return {
          ...g,
          myDomains: member?.domains ?? [],
          isAdmin: g.createdBy === auth.userId,
        };
      }),
    );

    return NextResponse.json({ groups: result });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

export async function POST(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    // Self-hosted: accounts are team only — the company team is made by `suveren-as create-admin`, never here.
    if (isSelfHosted) {
      return NextResponse.json({ error: TEAM_ONLY_TEXT.create, code: TEAM_ONLY }, { status: 403 });
    }
    const { name } = await request.json();

    if (!name) {
      return NextResponse.json({ error: 'Missing required field: name' }, { status: 400 });
    }

    // Phase 1: singleton-team enforcement — one active team per user.
    const existing = await getActiveTeamMembership(auth.userId);
    if (existing) {
      return NextResponse.json(
        { error: 'You already belong to an active team. Leave your current team before creating a new one.' },
        { status: 409 },
      );
    }

    // Follow-up (coordinator review, after WS0-WS2): creating a team
    // supersedes any pending request to join a DIFFERENT team. Deleting the
    // stale request (rather than refusing team creation) is the simpler of
    // the two options the brief named — it needs no new error code or UI
    // handling for what is a rare race, and the creator's own more
    // definitive action is a reasonable thing to let win silently. A no-op
    // when there is no pending request.
    await deleteJoinRequestForUser(auth.userId);

    const { group, inviteCode } = await createGroup(name, auth.userId);

    // Decision 3: creating a team moves the creator too — their own
    // Personal mandates are revoked (kept as history) and their Personal
    // pending proposals are rejected. Same mechanism as the join-confirm
    // path (api/groups/[id]/requests/[userId]/route.ts).
    const personal = await getPersonalGroup(auth.userId);
    const counts = personal
      ? await applyMemberSideEffects(personal.id, auth.userId, `Personal paused: created team "${name}"`)
      : { mandatesRevoked: 0, proposalsRejected: 0 };

    return NextResponse.json(
      { group, inviteCode, ended: { mandates: counts.mandatesRevoked, proposals: counts.proposalsRejected } },
      { status: 201 },
    );
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
