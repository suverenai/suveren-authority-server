import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { rateLimit } from '@/lib/rate-limit';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { DeviceRouteError, deviceErrorResponse, refuse } from '@/lib/device-keys/errors';
import { refuseCrossSite } from '@/lib/device-keys/enrolment';
import { appDonePage, codeFirstPage, recoveryPage } from '@/lib/device-keys/recovery-page';
import { recoveryByAdminCode } from '@/lib/device-keys/recovery-admin-code';
import {
  appRefusalStatus,
  authorizeAppHandoff,
  authorizeHandoff,
  requireAppRecoverySession,
  recoveryCsrfMatches,
  requireRecoverySession,
  recoveryCookieName,
  RECOVERY_LIMIT_PER_ACCOUNT_AUTHORIZE,
  RECOVERY_WINDOW_SECONDS,
} from '@/lib/device-keys/recovery';

/**
 * POST /api/devices/recovery/authorize — the button of suveren.ai/recover (step 3 of the
 * gateway's recovery contract). A form post with `handoff`, `port`, `state`, `csrf`. There is no GET:
 * a GET never authorises. In this order:
 *  1. the session the MAILED single-use link minted for exactly this handoff (cookie `hap-recovery`).
 *     No other session counts, however it was opened. Missing: 401 EMAIL_LINK_SESSION_REQUIRED; the
 *     session of another recovery: 403 HANDOFF_OTHER. Both are shown as a page (the person
 *     can fix them), never redirected;
 *  2. same origin (403 CROSS_SITE);
 *  3. the CSRF token derived from that session and the handoff (403 CSRF_INVALID);
 *  4. port and state, which must be the ones fixed at stage time (400 MALFORMED).
 * Then the staged entry is claimed once and appended as `appendEntry(entry, { emailLink })`; answer a
 * plain 302 to `http://127.0.0.1:<stored port>/recover/callback?code&state`, or `?error=<CODE>&state`.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    // The form is read first only to name the handoff; nothing in it is believed before the session is.
    let form: FormData;
    try {
      form = await request.formData();
    } catch {
      return refuse(400, 'MALFORMED', 'body must be a form');
    }
    const handoff = form.get('handoff');
    const sessionValue = request.cookies.get(recoveryCookieName())?.value;
    if (form.get('mode') === 'app') return await authorizeApp(request, form, sessionValue);
    let session;
    try {
      session = await requireRecoverySession(sessionValue, handoff);
    } catch (e) {
      if (e instanceof DeviceRouteError && (e.code === 'EMAIL_LINK_SESSION_REQUIRED' || e.code === 'HANDOFF_OTHER')) {
        if (recoveryByAdminCode()) return codeFirstPage(e.status, e.code);
        return recoveryPage(
          e.code === 'HANDOFF_OTHER' ? 'This link is outdated' : 'Check your email', // HANDOFF_OTHER: approved 2026-11-30
          e.code === 'HANDOFF_OTHER'
            ? '<p>Nothing changed. Open the link from your newest email.</p>'
            : '<p>Nothing changed. Open the link from your email in this browser first, then confirm again.</p>',
          e.status,
          { code: e.code },
        );
      }
      throw e;
    }
    refuseCrossSite(request);
    if (typeof handoff !== 'string' || !recoveryCsrfMatches(sessionValue!, handoff, form.get('csrf'))) {
      refuse(403, 'CSRF_INVALID', 'the recovery form is missing its token');
    }

    const limited = await rateLimit(`recovery-authorize:user:${session.userId}`, RECOVERY_LIMIT_PER_ACCOUNT_AUTHORIZE, RECOVERY_WINDOW_SECONDS);
    if (!limited.ok) refuse(429, 'RATE_LIMITED', 'too many attempts', { retry_after: limited.retryAfter });

    const { redirect } = await authorizeHandoff(session, { port: form.get('port'), state: form.get('state') });
    return new NextResponse(null, { status: 302, headers: { Location: redirect, 'Cache-Control': 'no-store' } });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}

/**
 * The phone's confirm button (`return: "app"`, shown by POST /api/devices/recovery/link): the session the mailed link minted
 * names its one handoff; same origin; the CSRF token of that session and handoff. Then the same claim and append as for a
 * gateway, answered as a page: the phone sees its entry in the chain and goes on by itself.
 */
async function authorizeApp(request: NextRequest, form: FormData, sessionValue: string | undefined) {
  let session;
  try {
    session = await requireAppRecoverySession(sessionValue);
  } catch (e) {
    if (e instanceof DeviceRouteError && (e.code === 'EMAIL_LINK_SESSION_REQUIRED' || e.code === 'HANDOFF_OTHER')) {
      if (recoveryByAdminCode()) return codeFirstPage(e.status, e.code);
      return recoveryPage('Check your email', '<p>Nothing changed. Open the link from your newest email on your phone, then confirm again.</p>', e.status, { code: e.code });
    }
    throw e;
  }
  refuseCrossSite(request);
  if (!recoveryCsrfMatches(sessionValue!, session.idHash, form.get('csrf'))) refuse(403, 'CSRF_INVALID', 'the recovery form is missing its token');
  const limited = await rateLimit(`recovery-authorize:user:${session.userId}`, RECOVERY_LIMIT_PER_ACCOUNT_AUTHORIZE, RECOVERY_WINDOW_SECONDS);
  if (!limited.ok) refuse(429, 'RATE_LIMITED', 'too many attempts', { retry_after: limited.retryAfter });
  const out = await authorizeAppHandoff(session);
  if ('done' in out) return appDonePage();
  return recoveryPage('This recovery did not go through', '<p>Nothing changed. Start again in the Suveren app on your phone.</p>', appRefusalStatus(out.error), { code: out.error }); // DRAFT
}
