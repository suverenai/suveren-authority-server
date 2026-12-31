import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { AuthError, unauthorizedResponse, forbiddenResponse } from '@/lib/auth';
import { adminChange } from '@/lib/admin-in-person';
import { getUserById, updateUser } from '@/lib/users';
import { VERIFIER_DID } from '@/lib/config';

/**
 * Operator verification (v0.6 Identity Assurance, `as_vouched`).
 *
 * POST   /api/admin/users/:id/verify  { name }  → mark this in-domain account
 *        verified by the AS operator → assurance `high`, method `as_vouched`.
 * DELETE /api/admin/users/:id/verify            → clear → back to `low`.
 *
 * Admin-only (the operator vouches), and only the administrator in person (`adminChange`, lib/admin-in-person.ts):
 * the API key alone is refused with 403 ADMIN_SIGNIN_REQUIRED. No identity verification service — operator's word.
 * Domain-scoping holds trivially: the operator may only verify its own accounts.
 */
const AS_VERIFIER = VERIFIER_DID;

export async function POST(request: NextRequest, props: { params: Promise<{ userId: string }> }) {
  const params = await props.params;
  await ensureInit();
  try {
    const admin = await adminChange(request);
    if (admin instanceof NextResponse) return admin;
    const body = await request.json().catch(() => ({}));
    const name = typeof body?.name === 'string' ? body.name.trim() : '';
    if (!name) return NextResponse.json({ error: 'name is required' }, { status: 400 });

    const user = await getUserById(params.userId);
    if (!user) return NextResponse.json({ error: 'User not found' }, { status: 404 });

    const updated = await updateUser(params.userId, {
      identity: {
        verified_name: name,
        method: 'as_vouched',
        trust_root: 'as',
        verifier: AS_VERIFIER,
        verified_at: Math.floor(Date.now() / 1000),
      },
    });
    return NextResponse.json({ ok: true, identity: updated?.identity });
  } catch (error) {
    if (error instanceof AuthError) {
      return error.message.includes('Admin') ? forbiddenResponse(error.message) : unauthorizedResponse();
    }
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}

export async function DELETE(request: NextRequest, props: { params: Promise<{ userId: string }> }) {
  const params = await props.params;
  await ensureInit();
  try {
    const admin = await adminChange(request);
    if (admin instanceof NextResponse) return admin;
    const user = await getUserById(params.userId);
    if (!user) return NextResponse.json({ error: 'User not found' }, { status: 404 });
    await updateUser(params.userId, { identity: undefined });
    return NextResponse.json({ ok: true, identity: null });
  } catch (error) {
    if (error instanceof AuthError) {
      return error.message.includes('Admin') ? forbiddenResponse(error.message) : unauthorizedResponse();
    }
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
