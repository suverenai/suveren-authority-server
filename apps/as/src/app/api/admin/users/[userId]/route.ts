import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { AuthError, authErrorOr401 } from '@/lib/auth';
import { adminChange } from '@/lib/admin-in-person';
import { getUserById, deleteUser } from '@/lib/users';
import { removeWaitlistEntry } from '@/lib/registration-store';
import { takeOutOfServiceUnlessLastAdmin } from '@/lib/server-admins';
import { ADMIN_UI } from '@/lib/member-texts';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { teamsListingUser } from '@/lib/device-keys/team-trust';

export async function DELETE(request: NextRequest, props: { params: Promise<{ userId: string }> }) {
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

  // Prevent self-deletion
  if (params.userId === admin.userId) {
    return NextResponse.json({ error: 'Cannot delete your own account' }, { status: 400 });
  }

  const user = await getUserById(params.userId);
  if (!user) {
    return NextResponse.json({ error: 'User not found' }, { status: 404 });
  }

  // Self-hosted: the last administrator is never deleted (lib/server-admins.ts). Master: nothing changes.
  if (!(await takeOutOfServiceUnlessLastAdmin(params.userId))) {
    return NextResponse.json({ error: ADMIN_UI.lastAdmin, code: 'LAST_ADMIN' }, { status: 409 });
  }

  // A team's signed member list keeps naming the person until its admin signs the removal on their gateway: say which teams.
  const listed = deviceKeysEnabled() ? await teamsListingUser(params.userId) : [];

  await deleteUser(params.userId);
  await removeWaitlistEntry(user.email);

  return NextResponse.json({ message: 'User deleted', ...(listed.length > 0 ? { listed } : {}) });
}
