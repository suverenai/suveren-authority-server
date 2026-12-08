import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { DeviceRouteError, deviceErrorResponse, refuse } from '@/lib/device-keys/errors';
import { refuseCrossSite } from '@/lib/device-keys/enrolment';
import { claimConnectAuthorization } from '@/lib/device-keys/connect-signin';
import { connectRefusalPage, wantsHtml } from '@/lib/device-keys/connect-page';
import { CONNECT_SESSION_COOKIE, authorizeConnect, connectCookieName, connectErrorRedirect, connectSessionUser, csrfMatches } from '@/lib/device-keys/connect';

/**
 * POST /api/connect/authorize — the "Connect" button of suveren.ai/connect
 * (device-keys plan 20.18 points 3 and 4). A form post with `port`, `state`,
 * `code_challenge` and `csrf`; answers a plain 302 to the loopback redirect.
 * There is no GET: a GET never connects. A refusal after the session, origin and CSRF checks
 * is a 302 to the loopback with `error=<CODE>&state=` (see connect-signin.ts). Only a session made by the
 * browser-bound Connect sign-in may connect (see connect.ts: CONNECT_SESSION_KIND).
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const user = await connectSessionUser(request);
    if (!user) refuse(401, 'CONNECT_SIGNIN_REQUIRED', 'sign in for Connect first');
    // Same-origin only: a form post from another site is refused.
    refuseCrossSite(request);

    let form: FormData;
    try {
      form = await request.formData();
    } catch {
      return refuse(400, 'MALFORMED', 'body must be a form');
    }
    const sessionToken = request.cookies.get(connectCookieName(CONNECT_SESSION_COOKIE, request))!.value;
    if (!csrfMatches(sessionToken, form.get('csrf'))) refuse(403, 'CSRF_INVALID', 'the Connect form is missing its token');

    // Only what this session's sign-in stored is used, and once. A form that differs, or a second
    // authorize with the same session, goes back to the STORED loopback port with an error.
    const claim = await claimConnectAuthorization(sessionToken, {
      port: form.get('port'),
      state: form.get('state'),
      code_challenge: form.get('code_challenge'),
    });
    if (!claim.ok) {
      if (claim.port === undefined) refuse(401, claim.code, 'sign in for Connect first');
      const back = connectErrorRedirect(claim.port, claim.state, claim.code);
      if (!back) refuse(400, claim.code, 'this Connect request cannot be authorized');
      return new NextResponse(null, { status: 302, headers: { Location: back, 'Cache-Control': 'no-store' } });
    }
    const input = claim.input;
    let redirect: string;
    try {
      ({ redirect } = await authorizeConnect(user.id, input));
    } catch (e) {
      // RFC 6749 4.1.2.1: a refusal at this point goes back to the gateway's loopback with the
      // code and the state, so the gateway shows the reason instead of waiting. The port and state
      // are the stored, already validated ones.
      if (e instanceof DeviceRouteError) {
        const back = connectErrorRedirect(input.port, input.state, e.code);
        if (back) return new NextResponse(null, { status: 302, headers: { Location: back, 'Cache-Control': 'no-store' } });
      }
      throw e;
    }
    return new NextResponse(null, { status: 302, headers: { Location: redirect, 'Cache-Control': 'no-store' } });
  } catch (e) {
    // A browser that posted the form gets a page, not raw JSON; a script or gateway keeps the JSON envelope.
    if (e instanceof DeviceRouteError && wantsHtml(request)) return connectRefusalPage(e.status, e.code);
    return deviceErrorResponse(e);
  }
}
