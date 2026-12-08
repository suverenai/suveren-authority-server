import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAdmin, AuthError, authErrorOr401 } from '@/lib/auth';
import { getWaitlistEntry, updateWaitlistEntry } from '@/lib/registration-store';

export async function POST(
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
  const entry = await getWaitlistEntry(email);

  if (!entry) {
    return NextResponse.json({ error: 'Waitlist entry not found' }, { status: 404 });
  }

  await updateWaitlistEntry(email, { status: 'rejected' });

  return NextResponse.json({ message: `Rejected ${email}` });
}
