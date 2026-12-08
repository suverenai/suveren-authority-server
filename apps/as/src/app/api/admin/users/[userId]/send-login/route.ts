import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAdmin, AuthError, authErrorOr401 } from '@/lib/auth';
import { getUserById } from '@/lib/users';
import { createLoginToken } from '@/lib/registration-store';
import { sendWelcomeEmail, buildWelcomeUrl, emailDeliversToRecipient } from '@/lib/email';

export async function POST(
  request: NextRequest,
  { params }: { params: { userId: string } },
) {
  await ensureInit();

  try {
    await requireAdmin(request);
  } catch (e) {
    if (e instanceof AuthError) return authErrorOr401(e, e.message);
    throw e;
  }

  const user = await getUserById(params.userId);
  if (!user) {
    return NextResponse.json({ error: 'User not found' }, { status: 404 });
  }

  const loginToken = await createLoginToken(user.id);
  await sendWelcomeEmail({ email: user.email, name: user.name }, loginToken);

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
