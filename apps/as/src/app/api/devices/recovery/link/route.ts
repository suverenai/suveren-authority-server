import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { callerKey, rateLimit } from '@/lib/rate-limit';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, refuse } from '@/lib/device-keys/errors';
import { refuseCrossSite } from '@/lib/device-keys/enrolment';
import { recoveryPage } from '@/lib/device-keys/recovery-page';
import { consumeLink, recoveryCookieName, RECOVERY_LIMIT_PER_CALLER, RECOVERY_WINDOW_SECONDS } from '@/lib/device-keys/recovery';

/**
 * POST /api/devices/recovery/link — the button of /recover/link. Uses the mailed single-use link up
 * and sets the `hap-recovery` cookie: a session valid for THIS recovery only, until the handoff
 * ends (at most 10 minutes). It authorises nothing by itself; the person still presses Confirm on
 * /recover, with a CSRF token derived from this session. Same origin only.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    refuseCrossSite(request);
    const limited = await rateLimit(`recovery-link:ip:${callerKey(request)}`, RECOVERY_LIMIT_PER_CALLER, RECOVERY_WINDOW_SECONDS);
    if (!limited.ok) refuse(429, 'RATE_LIMITED', 'too many attempts', { retry_after: limited.retryAfter });
    let form: FormData;
    try {
      form = await request.formData();
    } catch {
      return refuse(400, 'MALFORMED', 'body must be a form');
    }
    const { session, expiresAt, app } = await consumeLink(form.get('token'));
    // A phone's recovery: the confirm page is the next GET in this same browser (/recover/app), so a reload never posts the
    // link twice. The cookie is set on this answer whatever the page then finds (the link is used up either way).
    const res = app
      // A relative Location: the browser keeps the scheme and host it used. Behind a TLS-terminating proxy Next's own URL is
      // http://host, and an absolute redirect there would send the phone to plain http on the proxy's https port.
      ? new NextResponse(null, { status: 303, headers: { Location: '/recover/app' } })
      // approved 2026-11-30
      : recoveryPage(
        'Go back to the Suveren Gateway page',
        '<p>Go back to the Suveren Gateway page in this browser. It goes on by itself. Nothing has changed yet.</p>',
      );
    // Lax, not Strict: the person arrives from a mail client (a cross-site navigation). A cross-site POST still carries no Lax cookie.
    res.cookies.set(recoveryCookieName(), session, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      path: '/',
      maxAge: Math.max(1, expiresAt - Math.floor(Date.now() / 1000)),
    });
    return res;
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
