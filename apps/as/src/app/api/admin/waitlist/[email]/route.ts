import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAdmin, AuthError, authErrorOr401 } from '@/lib/auth';
import { removeWaitlistEntry } from '@/lib/registration-store';

export async function DELETE(
  request: NextRequest,
  { params }: { params: { email: string } },
) {
  await ensureInit();

  try {
    await requireAdmin(request);
  } catch (e) {
    if (e instanceof AuthError) return authErrorOr401(e, e.message);
    throw e;
  }

  const email = decodeURIComponent(params.email).toLowerCase();
  await removeWaitlistEntry(email);

  return NextResponse.json({ message: `Removed ${email} from waitlist` });
}
