import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { resetAdminPasskeys } from '@/lib/admin-passkey';
import { adminInPerson, adminJson } from '@/lib/admin-in-person';
import { ADMIN_PASSKEY, MEMBER_API } from '@/lib/member-texts';

/**
 * DELETE /api/admin/users/:userId/passkeys — break-glass: remove another administrator's sign-in passkeys and end
 * their passkey sign-ins (lib/admin-passkey.ts `resetAdminPasskeys`, logged). They then sign in once with their API
 * key and register a new passkey. 200 `{ removed }`. Refusals: 404 NOT_FOUND, 409 NOT_ADMIN (the account is not an
 * administrator), 409 OWN (your own passkeys). Only the administrator in person (lib/admin-in-person.ts). Both
 * editions.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function DELETE(request: NextRequest, props: { params: Promise<{ userId: string }> }) {
  const params = await props.params;
  await ensureInit();
  const admin = await adminInPerson(request);
  if (admin instanceof NextResponse) return admin;
  const r = await resetAdminPasskeys(params.userId, admin.userId);
  if (r.ok) return adminJson({ removed: r.removed });
  if (r.refusal === 'NOT_FOUND') return adminJson({ error: MEMBER_API.notFound, code: r.refusal }, 404);
  return adminJson({ error: r.refusal === 'OWN' ? ADMIN_PASSKEY.resetOwn : ADMIN_PASSKEY.notAdmin, code: r.refusal }, 409);
}
