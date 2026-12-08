import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, refuse } from '@/lib/device-keys/errors';
import { emailLinkSessionUser, refuseCrossSite } from '@/lib/device-keys/enrolment';
import { resolveDeviceAuth } from '@/lib/device-keys/device-session';
import { openResetOf, requestReset } from '@/lib/device-keys/identity-reset';

/**
 * POST /api/identity/reset — ask for a new root DID without the recovery code
 *      (device-keys plan 10, DEC-21, DEC-33). An email-link session ALONE may do
 *      this; it takes effect after 72 hours. One open request per account.
 * GET  /api/identity/reset — the account's open request, or `{ request: null }`.
 *      Email-link or device session; the session's own account only.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    // The email-link cookie authorises this write; a cookie travels with a cross-site post.
    refuseCrossSite(request);
    const user = await emailLinkSessionUser(request);
    if (!user) refuse(401, 'EMAIL_LINK_SESSION_REQUIRED', 'sign in with the link from your email first');
    return NextResponse.json({ request: await requestReset(user.id) }, { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

export async function GET(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const device = await resolveDeviceAuth(request);
    const userId = device ? device.userId : (await emailLinkSessionUser(request))?.id;
    if (!userId) refuse(401, 'UNAUTHENTICATED', 'sign in with a device or the link from your email first');
    return NextResponse.json({ request: await openResetOf(userId) });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
