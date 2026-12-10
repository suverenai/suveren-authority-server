import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import { summarizePersonalEnding } from '@/lib/active-workspace';
import { growPersonalEnabled } from '@/lib/grow-personal';
import { getActiveTeamMembership, getPersonalGroup } from '@/lib/groups-store';
import { mandateVersionFor } from '@/lib/hap-version';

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
 * GET /api/groups/create/preview — WS0 (work-plan "Added 2026-10-11"). What
 * the create-team screen shows: the caller's own Personal mandates and
 * pending proposals that creating a team would end (decision 3). No state
 * change.
 *
 * 200 { personalMandates: [...], pendingPersonalProposals: n }
 */
export async function GET(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const { personalMandates, pendingPersonalProposals } = await summarizePersonalEnding(auth.userId);
    // Option B (lib/grow-personal.ts): creating a team keeps the Personal mandates, so nothing ENDS — the two keys a
    // released gateway reads say exactly that. What is kept, and how many need signing again, is additive.
    if (growPersonalEnabled() && !(await getActiveTeamMembership(auth.userId)) && (await getPersonalGroup(auth.userId))) {
      const versions = await Promise.all(personalMandates.map((m) => mandateVersionFor(m.id)));
      return NextResponse.json({
        personalMandates: [],
        pendingPersonalProposals: 0,
        growsInPlace: true,
        keptMandates: personalMandates.map((m, i) => ({ ...m, version: versions[i], signAgain: versions[i] === '0.7' })),
        keptPendingProposals: pendingPersonalProposals,
        signAgain: versions.filter((v) => v === '0.7').length,
      });
    }
    return NextResponse.json({ personalMandates, pendingPersonalProposals });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
