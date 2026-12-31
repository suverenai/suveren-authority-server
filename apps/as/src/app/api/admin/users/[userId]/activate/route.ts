import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { AuthError, authErrorOr401 } from '@/lib/auth';
import { adminChange } from '@/lib/admin-in-person';
import { updateUser } from '@/lib/users';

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

  const user = await updateUser(params.userId, { status: 'active' });
  if (!user) {
    return NextResponse.json({ error: 'User not found' }, { status: 404 });
  }

  return NextResponse.json({ message: `Activated ${user.email}` });
}
