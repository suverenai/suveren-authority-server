import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import { setDiscloseIdentityAlways } from '@/lib/users';

/** Touches Postgres — must never be prerendered (see api/as/pubkey/route.ts). */
export const dynamic = 'force-dynamic';

/**
 * The caller's standing identity-disclosure choice, and what it would attach.
 *
 * GET → { always, verified, name, method, verifier, verified_at }
 *   `verified` is true only for a method that can disclose a name (not
 *   self_declared); `name`/`method` are the account's current record.
 * PUT { always: boolean } → the same shape. Only the owner sets it, for
 *   themselves: there is no userId parameter.
 */
function view(user: { discloseIdentityAlways?: boolean; identity?: { verified_name: string; method: string; verifier: string; verified_at: number } }) {
  const idr = user.identity;
  const verified = !!idr && idr.method !== 'self_declared';
  return {
    always: user.discloseIdentityAlways === true,
    verified,
    name: verified ? idr!.verified_name : null,
    method: verified ? idr!.method : null,
    verifier: verified ? idr!.verifier : null,
    verified_at: verified ? idr!.verified_at : null,
  };
}

export async function GET(request: NextRequest) {
  await ensureInit();
  try {
    const auth = await requireAuth(request);
    return NextResponse.json(view(auth.user));
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    console.error('[AS] identity-disclosure GET error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

export async function PUT(request: NextRequest) {
  await ensureInit();
  try {
    const auth = await requireAuth(request);
    const body = await request.json().catch(() => null);
    if (!body || typeof body.always !== 'boolean') {
      return NextResponse.json({ error: 'Missing required field: always (boolean)' }, { status: 400 });
    }
    await setDiscloseIdentityAlways(auth.userId, body.always);
    return NextResponse.json(view({ ...auth.user, discloseIdentityAlways: body.always }));
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    console.error('[AS] identity-disclosure PUT error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
