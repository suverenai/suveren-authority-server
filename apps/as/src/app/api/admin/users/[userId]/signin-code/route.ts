import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { isOneCompany } from '@/lib/config';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { getUserById } from '@/lib/users';
import { issueMemberSigninCode, revokeMemberSigninCode } from '@/lib/member-signin-code';
import { adminInPerson, adminJson } from '@/lib/admin-in-person';
import { MEMBER_API } from '@/lib/member-texts';

/**
 * Self-hosted, device keys on: the administrator's one-time sign-in code for one account (lib/member-signin-code.ts).
 *
 *  POST   → 201 { code, expires_at }   a new 6-digit code (replaces an open one), shown to the admin this once.
 *  DELETE → 200 { cancelled }          the open code stops working.
 *
 * Only the administrator in person (lib/admin-in-person.ts): never the API key, a device or a gateway session, so the
 * code never reaches an API a gateway or an AI agent calls. 404 on suveren.ai and while Connect is off.
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

function available(): boolean {
  return isOneCompany && deviceKeysEnabled();
}

export async function POST(request: NextRequest, props: { params: Promise<{ userId: string }> }) {
  const params = await props.params;
  if (!available()) return NextResponse.json({ error: 'Not found' }, { status: 404 });
  await ensureInit();
  const admin = await adminInPerson(request);
  if (admin instanceof NextResponse) return admin;
  const user = await getUserById(params.userId);
  if (!user) return adminJson({ error: MEMBER_API.notFound }, 404);
  if (user.status === 'suspended') return adminJson({ error: MEMBER_API.suspended }, 409);
  const { code, expiresAt } = await issueMemberSigninCode(user.id, admin.userId);
  return adminJson({ code, expires_at: expiresAt }, 201);
}

export async function DELETE(request: NextRequest, props: { params: Promise<{ userId: string }> }) {
  const params = await props.params;
  if (!available()) return NextResponse.json({ error: 'Not found' }, { status: 404 });
  await ensureInit();
  const admin = await adminInPerson(request);
  if (admin instanceof NextResponse) return admin;
  return adminJson({ cancelled: await revokeMemberSigninCode(params.userId) });
}
