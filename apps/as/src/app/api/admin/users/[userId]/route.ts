import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAdmin, AuthError, authErrorOr401 } from '@/lib/auth';
import { getUserById, deleteUser } from '@/lib/users';
import { removeWaitlistEntry } from '@/lib/registration-store';

export async function DELETE(
  request: NextRequest,
  { params }: { params: { userId: string } },
) {
  await ensureInit();

  let admin;
  try {
    admin = await requireAdmin(request);
  } catch (e) {
    if (e instanceof AuthError) return authErrorOr401(e, e.message);
    throw e;
  }

  // Prevent self-deletion
  if (params.userId === admin.userId) {
    return NextResponse.json({ error: 'Cannot delete your own account' }, { status: 400 });
  }

  const user = await getUserById(params.userId);
  if (!user) {
    return NextResponse.json({ error: 'User not found' }, { status: 404 });
  }

  await deleteUser(params.userId);
  await removeWaitlistEntry(user.email);

  return NextResponse.json({ message: 'User deleted' });
}
