import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { AuthError, authErrorOr401 } from '@/lib/auth';
import { adminChange } from '@/lib/admin-in-person';
import { getWaitlistEntry, updateWaitlistEntry, createLoginToken } from '@/lib/registration-store';
import { registerUser } from '@/lib/users';
import { provisionWorkspace } from '@/lib/company-team';
import { sendWelcomeEmail, WELCOME_MAIL_FAILED } from '@/lib/email';
import { sql } from 'kysely';
import { getDb } from '@/lib/db';

export async function POST(request: NextRequest, props: { params: Promise<{ email: string }> }) {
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
  const entry = await getWaitlistEntry(email);

  if (!entry) {
    return NextResponse.json({ error: 'Waitlist entry not found' }, { status: 404 });
  }

  if (entry.status === 'approved') {
    return NextResponse.json({ error: 'Already approved' }, { status: 400 });
  }

  // An address that already has an account (also in another letter case) is
  // done: mark the entry approved, create nothing, send nothing. Before, this
  // threw inside registerUser (a 500), and a mixed-case account got a second one.
  const { rows: existingRows } = await sql<{ id: string }>`
    select id from users where lower(email) = ${email} limit 1
  `.execute(getDb());
  if (existingRows[0]) {
    await updateWaitlistEntry(email, {
      status: 'approved',
      approvedAt: Date.now(),
      approvedBy: admin.userId,
    });
    return NextResponse.json({
      message: `Approved ${email} (already had an account)`,
      userId: existingRows[0].id,
    });
  }

  // Create user account (plainApiKey is not stored, only shown via login link)
  const { user } = await registerUser(entry.name, email);
  await provisionWorkspace(user.id, user.name);

  // Update waitlist entry
  await updateWaitlistEntry(email, {
    status: 'approved',
    approvedAt: Date.now(),
    approvedBy: admin.userId,
  });

  // Generate one-time login token and send welcome email
  const loginToken = await createLoginToken(user.id);
  try {
    await sendWelcomeEmail({ email, name: entry.name }, loginToken);
  } catch (err) {
    // The account exists and the entry is approved; only the mail failed (was a bare 500). The admin can
    // send the login again from the Users page. The reason stays in the server log (message only).
    console.error('[waitlist-approve] welcome email send failed:', err instanceof Error ? err.message : 'error');
    return NextResponse.json({ error: WELCOME_MAIL_FAILED, userId: user.id }, { status: 502 });
  }

  return NextResponse.json({
    message: `Approved ${email}`,
    userId: user.id,
  });
}
