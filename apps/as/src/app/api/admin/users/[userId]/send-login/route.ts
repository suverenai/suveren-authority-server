import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAdminInPerson, AuthError, authErrorOr401 } from '@/lib/auth';
import { refuseCrossSite } from '@/lib/device-keys/enrolment';
import { DeviceRouteError } from '@/lib/device-keys/errors';
import { getUserById } from '@/lib/users';
import { createLoginToken } from '@/lib/registration-store';
import { sendWelcomeEmail, buildWelcomeUrl, emailDeliversToRecipient, SEND_LOGIN_MAIL_FAILED } from '@/lib/email';

/**
 * POST /api/admin/users/:userId/send-login — a one-time dashboard login link for the account: by email, or, when
 * email does not deliver, in the answer for the admin to copy. Needs the administrator's own dashboard sign-in, like
 * the member routes (lib/admin-in-person.ts): a browser session opened with a passkey, sent from this server's own
 * pages. Other callers:
 * 403 `{ error, code: 'ADMIN_SIGNIN_REQUIRED' }` or `{ error, code: 'CROSS_SITE' }`. Every other answer is unchanged.
 */
export async function POST(request: NextRequest, props: { params: Promise<{ userId: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    refuseCrossSite(request);
  } catch (e) {
    if (e instanceof DeviceRouteError) return NextResponse.json({ error: e.message, code: e.code }, { status: e.status });
    throw e;
  }
  try {
    await requireAdminInPerson(request);
  } catch (e) {
    if (e instanceof AuthError && e.code === 'ADMIN_SIGNIN_REQUIRED') {
      return NextResponse.json({ error: e.message, code: e.code }, { status: 403 });
    }
    if (e instanceof AuthError) return authErrorOr401(e, e.message);
    throw e;
  }

  const user = await getUserById(params.userId);
  if (!user) {
    return NextResponse.json({ error: 'User not found' }, { status: 404 });
  }

  const loginToken = await createLoginToken(user.id);
  try {
    await sendWelcomeEmail({ email: user.email, name: user.name }, loginToken);
  } catch (err) {
    // A failed send (mail server down or refusing, wrong settings) was a bare 500. The reason stays in the
    // server log (the message only: no SMTP address or credentials); the admin gets one plain sentence.
    console.error('[send-login] login email send failed:', err instanceof Error ? err.message : 'error');
    return NextResponse.json({ error: SEND_LOGIN_MAIL_FAILED }, { status: 502 });
  }

  // console/none transports don't reach the recipient's inbox (offline
  // installs, or no email configured at all) — surface the same link here so
  // the admin can copy it by hand instead of the login flow being silently
  // broken (self-hosted-as.md §8: login must work fully without email).
  const delivered = emailDeliversToRecipient();
  return NextResponse.json({
    message: delivered
      ? `Login link sent to ${user.email}`
      : `Email is not configured to deliver — copy this link for ${user.email}:`,
    delivered,
    loginUrl: delivered ? undefined : buildWelcomeUrl(loginToken),
  });
}
