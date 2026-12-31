import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { AuthError, authErrorOr401 } from '@/lib/auth';
import { adminChange } from '@/lib/admin-in-person';
import { getUserById, updateUser } from '@/lib/users';
import { takeOutOfServiceUnlessLastAdmin } from '@/lib/server-admins';
import { ADMIN_UI } from '@/lib/member-texts';

export async function POST(request: NextRequest, props: { params: Promise<{ userId: string }> }) {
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

  if (!(await getUserById(params.userId))) {
    return NextResponse.json({ error: 'User not found' }, { status: 404 });
  }
  // Self-hosted: the last administrator is never suspended (lib/server-admins.ts). Master: nothing changes.
  if (!(await takeOutOfServiceUnlessLastAdmin(params.userId))) {
    return NextResponse.json({ error: ADMIN_UI.lastAdmin, code: 'LAST_ADMIN' }, { status: 409 });
  }
  const user = await updateUser(params.userId, { status: 'suspended' });
  if (!user) {
    return NextResponse.json({ error: 'User not found' }, { status: 404 });
  }

  return NextResponse.json({ message: `Suspended ${user.email}` });
}
