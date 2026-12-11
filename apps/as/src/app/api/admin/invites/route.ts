import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAdmin, AuthError, authErrorOr401 } from '@/lib/auth';
import { createInviteCode, getAllInviteCodes } from '@/lib/registration-store';
import { SITE_URL } from '@/shared/config';
import { adminChange } from '@/lib/admin-in-person';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

/** GET: the API key may read (`requireAdmin`). POST makes a code: the administrator in person (`adminChange`). */
export async function GET(request: NextRequest) {
  await ensureInit();

  try {
    await requireAdmin(request);
  } catch (e) {
    if (e instanceof AuthError) return authErrorOr401(e, e.message);
    throw e;
  }

  const codes = await getAllInviteCodes();
  return NextResponse.json({ codes });
}

export async function POST(request: NextRequest) {
  await ensureInit();

  let admin;
  try {
    admin = await adminChange(request);
  } catch (e) {
    if (e instanceof AuthError) return authErrorOr401(e, e.message);
    throw e;
  }
  if (admin instanceof NextResponse) return admin;

  const body = await request.json().catch(() => ({}));
  const invite = await createInviteCode(admin.userId, {
    maxUses: body.maxUses,
    expiresInHours: body.expiresInHours,
  });

  // Same canonical origin as email links (see lib/email); SP_BASE_URL is no longer read.
  const inviteUrl = `${SITE_URL}/register?invite=${invite.code}`;

  return NextResponse.json({ invite, inviteUrl }, { status: 201 });
}
