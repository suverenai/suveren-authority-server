import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { AuthError, authErrorOr401 } from '@/lib/auth';
import { adminChange } from '@/lib/admin-in-person';
import { removeWaitlistEntry } from '@/lib/registration-store';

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
  await removeWaitlistEntry(email);

  return NextResponse.json({ message: `Removed ${email} from waitlist` });
}
