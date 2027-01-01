import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { callerKey, rateLimit } from '@/lib/rate-limit';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse, refuse } from '@/lib/device-keys/errors';
import { refuseCrossSite } from '@/lib/device-keys/enrolment';
import { adminCodePage, codeGonePage, replacedPage } from '@/lib/device-keys/recovery-page';
import { redeemRecoveryCode, recoveryByAdminCode, takesRecoveryCode } from '@/lib/device-keys/recovery-admin-code';
import {
  APP_RETURN_PORT, HANDOFF_ID_PATTERN, matchesStaged, recoveryCookieName, stagedView, RECOVERY_LIMIT_PER_CALLER, RECOVERY_WINDOW_SECONDS,
} from '@/lib/device-keys/recovery';

/**
 * POST /api/devices/recovery/code — a self-hosted server without email: the one-time code from the administrator, typed on
 * /recover (form: handoff, port, state, code) or on the phone's /recover/app (form: mode=app, handoff, code). A right code sets
 * the `hap-recovery` cookie, exactly as the mailed link's button does on a server with email (/api/devices/recovery/link), and
 * goes back to the confirm page. It authorises nothing by itself. Same origin only. 404 on every server that sends email.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  if (!recoveryByAdminCode()) return NextResponse.json({ error: 'Not found' }, { status: 404 });
  await ensureInit();
  try {
    refuseCrossSite(request);
    const limited = await rateLimit(`recovery-code:ip:${callerKey(request)}`, RECOVERY_LIMIT_PER_CALLER, RECOVERY_WINDOW_SECONDS);
    if (!limited.ok) refuse(429, 'RATE_LIMITED', 'too many attempts', { retry_after: limited.retryAfter });
    let form: FormData;
    try {
      form = await request.formData();
    } catch {
      return refuse(400, 'MALFORMED', 'body must be a form');
    }
    const handoff = form.get('handoff');
    if (typeof handoff !== 'string' || !HANDOFF_ID_PATTERN.test(handoff)) return refuse(400, 'MALFORMED', 'handoff is missing');
    const app = form.get('mode') === 'app';
    const view = await stagedView(handoff);
    if (!view || (view.port === APP_RETURN_PORT) !== app) return refuse(404, 'HANDOFF_UNKNOWN', 'unknown recovery hand-off');
    const port = form.get('port');
    const state = form.get('state');
    // The same address the gateway opened: port and state are fixed at stage time and are not for the form to choose.
    if (!app && !matchesStaged(view, port, state)) return refuse(400, 'MALFORMED', 'port and state are not the ones this recovery was started with');

    if (view.status === 'replaced') return replacedPage();
    const r = await redeemRecoveryCode(handoff, form.get('code'), { app });
    if (!r.ok) {
      // Replaced between the look above and the try: the same warning.
      if ((await stagedView(handoff))?.status === 'replaced') return replacedPage();
      return r.why === 'wrong' && (await takesRecoveryCode(handoff))
        ? adminCodePage(view, { handoff, ...(app ? {} : { port: String(view.port), state: state as string }) }, { wrong: true })
        : codeGonePage();
    }
    // A relative Location: the browser keeps the scheme and host it used (behind the TLS proxy Next's own URL is http).
    const res = new NextResponse(null, { status: 303, headers: { Location: app ? '/recover/app' : `/recover?${new URLSearchParams({ handoff, port: String(view.port), state: state as string })}`, 'Cache-Control': 'no-store' } });
    res.cookies.set(recoveryCookieName(), r.session, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      path: '/',
      maxAge: Math.max(1, r.expiresAt - Math.floor(Date.now() / 1000)),
    });
    return res;
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
