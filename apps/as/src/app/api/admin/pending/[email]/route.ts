import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { AuthError, authErrorOr401 } from '@/lib/auth';
import { adminChange } from '@/lib/admin-in-person';
import { deletePendingByEmail } from '@/lib/registration-store';

/**
 * DELETE /api/admin/pending/:email — clear a stuck pending registration so the
 * address can register fresh (the pending state otherwise blocks re-registration
 * for 24h and is invisible in the users/waitlist views).
 */
export async function DELETE(request: NextRequest, props: { params: Promise<{ email: string }> }) {
  const params = await props.params;
  await ensureInit();

  let admin;
  try {
    admin = await adminChange(request);
  } catch (e) {
    if (e instanceof AuthError) return authErrorOr401(e, e.message);
    throw e;
  }
  if (admin instanceof NextResponse) return admin;

  const email = decodeURIComponent(params.email).toLowerCase();
  await deletePendingByEmail(email);

  return NextResponse.json({ message: `Cleared pending registration for ${email}` });
}
