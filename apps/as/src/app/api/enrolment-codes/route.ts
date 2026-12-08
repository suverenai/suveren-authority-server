import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, refuse } from '@/lib/device-keys/errors';
import { emailLinkSessionUser, issueEnrolmentCode } from '@/lib/device-keys/enrolment';

/**
 * POST /api/enrolment-codes — a one-time code for `genesis` (device-keys plan 6.2).
 * Only for a dashboard session opened from an email link, and only while the
 * account has no device chain. See lib/device-keys/enrolment.ts.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const user = await emailLinkSessionUser(request);
    if (!user) refuse(401, 'EMAIL_LINK_SESSION_REQUIRED', 'sign in with the link from your email first');
    return NextResponse.json(await issueEnrolmentCode(user.id), { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
