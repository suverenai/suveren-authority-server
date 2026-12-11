import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { isSelfHosted } from '@/lib/config';
import { addTeamMember } from '@/lib/company-team';
import { adminInPerson, adminJson } from '@/lib/admin-in-person';
import { emailDeliversToRecipient } from '@/lib/email';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { MEMBER_API } from '@/lib/member-texts';

/**
 * POST /api/admin/members — self-hosted only: the administrator adds a person to the company team.
 *
 *   in   { name, email, admin?: boolean }   (JSON, from the admin dashboard)
 *   out  201 { user: { id, name, email }, team: { name }, email_delivers, signin_code_available,
 *              admin_setting? }   admin_setting: the exact `ADMIN_USER_IDS=...` line, only when `admin` is true.
 *        Admin rights are read from the environment variable ADMIN_USER_IDS only, so this route cannot grant them:
 *        it gives the line to put into the server settings.
 *   refusals 400 (name/email), 401/403 (not the administrator in person: lib/admin-in-person.ts), 409 (the address
 *        already has an account; nothing made). 404 on suveren.ai.
 *
 * No API key and no sign-in code is made here; the dashboard then offers the sign-in email or a one-time code.
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

const MAX_NAME = 80;

export async function POST(request: NextRequest) {
  if (!isSelfHosted) return NextResponse.json({ error: 'Not found' }, { status: 404 });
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
  if (email.length > 254 || !/^[^\s@<>"',;]+@[^\s@<>"',;]+\.[^\s@<>"',;]+$/.test(email)) {
    return adminJson({ error: MEMBER_API.emailInvalid }, 400);
  }
  const makeAdmin = body.admin === true;

  const r = await addTeamMember(name, email);
  if (!r.ok) return adminJson({ error: MEMBER_API.exists }, 409);

  const current = (process.env.ADMIN_USER_IDS ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  return adminJson({
    user: r.user,
    team: { name: r.team.group.name },
    email_delivers: emailDeliversToRecipient(),
    signin_code_available: deviceKeysEnabled(),
    ...(makeAdmin ? { admin_setting: `ADMIN_USER_IDS=${[...current, r.user.id].join(',')}` } : {}),
  }, 201);
}
