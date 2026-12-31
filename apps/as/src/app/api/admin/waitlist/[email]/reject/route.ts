import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { AuthError, authErrorOr401 } from '@/lib/auth';
import { adminChange } from '@/lib/admin-in-person';
import { getWaitlistEntry, updateWaitlistEntry } from '@/lib/registration-store';

export async function POST(request: NextRequest, props: { params: Promise<{ email: string }> }) {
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
  const entry = await getWaitlistEntry(email);

  if (!entry) {
    return NextResponse.json({ error: 'Waitlist entry not found' }, { status: 404 });
  }

  await updateWaitlistEntry(email, { status: 'rejected' });

  return NextResponse.json({ message: `Rejected ${email}` });
}
