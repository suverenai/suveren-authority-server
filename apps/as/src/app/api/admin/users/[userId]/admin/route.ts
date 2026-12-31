import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { isOneCompany } from '@/lib/config';
import { grantServerAdmin, removeServerAdmin, type AdminChangeRefusal } from '@/lib/server-admins';
import { adminInPerson, adminJson } from '@/lib/admin-in-person';
import { ADMIN_UI, MEMBER_API } from '@/lib/member-texts';

/**
 * Self-hosted: administrator rights of one account (lib/server-admins.ts).
 *
 *  POST   → 200 { admin: true, changed }    grant (logged)
 *  DELETE → 200 { admin: false, changed }   remove (logged)
 *  refusals 404 NOT_FOUND, 409 LAST_ADMIN (no other active administrator would remain), 409 SET_ON_SERVER (the account
 *           is an administrator through ADMIN_USER_IDS; only that setting can change it).
 *
 * Only the administrator in person (lib/admin-in-person.ts). 404 on suveren.ai: its administrators are ADMIN_USER_IDS.
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

function refusal(r: AdminChangeRefusal): NextResponse {
  if (r === 'NOT_FOUND') return adminJson({ error: MEMBER_API.notFound, code: r }, 404);
  return adminJson({ error: r === 'LAST_ADMIN' ? ADMIN_UI.lastAdmin : ADMIN_UI.setOnServer, code: r }, 409);
}

export async function POST(request: NextRequest, props: { params: Promise<{ userId: string }> }) {
  const params = await props.params;
  if (!isOneCompany) return NextResponse.json({ error: 'Not found' }, { status: 404 });
  await ensureInit();
  const admin = await adminInPerson(request);
  if (admin instanceof NextResponse) return admin;
  const r = await grantServerAdmin(params.userId, admin.userId);
  return r.ok ? adminJson({ admin: true, changed: r.changed }) : refusal(r.refusal);
}

export async function DELETE(request: NextRequest, props: { params: Promise<{ userId: string }> }) {
  const params = await props.params;
  if (!isOneCompany) return NextResponse.json({ error: 'Not found' }, { status: 404 });
  await ensureInit();
  const admin = await adminInPerson(request);
  if (admin instanceof NextResponse) return admin;
  const r = await removeServerAdmin(params.userId, admin.userId);
  return r.ok ? adminJson({ admin: false, changed: r.changed }) : refusal(r.refusal);
}
