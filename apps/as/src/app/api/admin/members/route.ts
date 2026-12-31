import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { isOneCompany } from '@/lib/config';
import { addTeamMember } from '@/lib/company-team';
import { grantServerAdmin } from '@/lib/server-admins';
import { adminInPerson, adminJson } from '@/lib/admin-in-person';
import { emailDeliversToRecipient } from '@/lib/email';
import { isPlainEmailAddress } from '@/lib/email/outgoing';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { MEMBER_API } from '@/lib/member-texts';

/**
 * POST /api/admin/members — self-hosted only: the administrator adds a person to the company team.
 *
 *   in   { name, email, admin?: boolean }   (JSON, from the admin dashboard)
 *   out  201 { user: { id, name, email }, team: { name }, admin, email_delivers, signin_code_available }
 *        `admin: true` makes the person an administrator (lib/server-admins.ts, logged as granted by this admin).
 *   refusals 400 (name/email), 401/403 (not the administrator in person: lib/admin-in-person.ts), 409 (the address
 *        already has an account; nothing made). 404 on suveren.ai.
 *
 * No API key and no sign-in code is made here; the dashboard then offers the sign-in email or a one-time code.
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

const MAX_NAME = 80;

export async function POST(request: NextRequest) {
  if (!isOneCompany) return NextResponse.json({ error: 'Not found' }, { status: 404 });
  await ensureInit();
  const admin = await adminInPerson(request);
  if (admin instanceof NextResponse) return admin;

  if (!/^application\/json\s*(;|$)/i.test(request.headers.get('content-type') ?? '')) {
    return adminJson({ error: 'send application/json' }, 400);
  }
  let body: { name?: unknown; email?: unknown; admin?: unknown };
  try {
    body = await request.json();
  } catch {
    return adminJson({ error: 'send application/json' }, 400);
  }
  const name = typeof body.name === 'string' ? body.name.trim() : '';
  if (!name || name.length > MAX_NAME) return adminJson({ error: MEMBER_API.nameInvalid }, 400);
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : '';
  if (!isPlainEmailAddress(email)) {
    return adminJson({ error: MEMBER_API.emailInvalid }, 400);
  }
  const makeAdmin = body.admin === true;

  const r = await addTeamMember(name, email);
  if (!r.ok) return adminJson({ error: MEMBER_API.exists }, 409);

  if (makeAdmin) {
    const g = await grantServerAdmin(r.user.id, admin.userId);
    if (!g.ok) return adminJson({ error: MEMBER_API.notFound }, 404);
  }
  return adminJson({
    user: r.user,
    team: { name: r.team.group.name },
    admin: makeAdmin,
    email_delivers: emailDeliversToRecipient(),
    signin_code_available: deviceKeysEnabled(),
  }, 201);
}
