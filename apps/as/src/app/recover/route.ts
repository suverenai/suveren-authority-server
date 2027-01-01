import { NextRequest } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { adminCodePage, codeGonePage, confirmActionText, confirmBodyHtml, escapeHtml, recoveryPage } from '@/lib/device-keys/recovery-page';
import { matchesStaged, recoveryCsrfToken, stagedView, recoveryCookieName, RECOVERY_WARNING } from '@/lib/device-keys/recovery';
import { recoveryByAdminCode, takesRecoveryCode } from '@/lib/device-keys/recovery-admin-code';
import { sql } from 'kysely';
import { createHash } from 'crypto';
import { getDb } from '@/lib/db';

/**
 * GET /recover?handoff&port&state — the page the gateway opens in the person's own browser
 * A GET only SHOWS: what the staged entry will do
 * (taken from the stored entry and the account's devices, never from the URL), the six-digit code
 * that tells the person the page and their gateway show the same entry (a consistency check, not a
 * security control), and a form that posts to /api/devices/recovery/authorize.
 *
 * It shows the form ONLY in the browser session that the single-use link mailed to the account
 * minted for THIS handoff. Without it the page says to open the mailed link, and shows nothing of
 * the entry. `port` and `state` must be the ones the gateway fixed when it staged the entry.
 *
 * A server without email (recovery-admin-code.ts) asks for the administrator's one-time code here instead of the link.
 *
 * A route handler rather than a React page: a few lines of static HTML, no script, nothing to
 * hydrate. Wording: RECOVERY_WARNING is reviewed; the other texts are drafts (listed in the work report).
 *
 * MUST be dynamic: it reads the session cookie and Postgres.
 */
export const dynamic = 'force-dynamic';

const BAD_LINK = ['This link does not work', '<p>Nothing changed. Start again on your computer.</p>'] as const;

export async function GET(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  const q = request.nextUrl.searchParams;
  const handoff = q.get('handoff') ?? '';
  const port = q.get('port');
  const state = q.get('state');

  const view = await stagedView(handoff);
  if (!view) return recoveryPage(BAD_LINK[0], BAD_LINK[1], 404);
  // The port and the state are fixed at stage time, like an OAuth redirect_uri: the address cannot change them.
  if (!matchesStaged(view, port, state)) return recoveryPage(BAD_LINK[0], BAD_LINK[1], 400);

  const cookie = request.cookies.get(recoveryCookieName())?.value;
  let bound: string | null = null;
  if (cookie && cookie.length <= 128) {
    const { rows } = await sql<{ id_hash: string }>`
      select id_hash from recovery_handoffs
      where session_hash = ${createHash('sha256').update(cookie, 'utf8').digest('hex')} and session_expires_at > ${Math.floor(Date.now() / 1000)}
    `.execute(getDb());
    bound = rows[0]?.id_hash ?? null;
  }
  const mine = bound !== null && bound === createHash('sha256').update(handoff, 'utf8').digest('hex');

  // The AS cannot know who started the newer one: it says only what it knows.
  if (view.status === 'replaced') {
    return recoveryPage('A newer recovery replaced this one', '<p>A newer recovery was started for your account. If you did not start it, do not continue with it, and replace your master code. Nothing changed.</p>', 410);
  }
  if (view.status === 'failed') return recoveryPage('This recovery did not go through', '<p>Nothing changed. Start again on your computer if you still need it.</p>', 409);
  if (view.status !== 'staged') return recoveryPage('This recovery was already used', '<p>Nothing changes now. Start again on your computer if you need to.</p>', 409);
  if (view.expired) return recoveryPage('This recovery has run out', '<p>A recovery lasts 10 minutes. Nothing changed. Start again on your computer.</p>', 410);
  if (!mine && recoveryByAdminCode()) {
    // Also with a cookie of an earlier change (a recovery, then the next step within its 10 minutes): this one needs its own code.
    return (await takesRecoveryCode(handoff)) ? adminCodePage(view, { handoff, port: port!, state: state! }) : codeGonePage();
  }
  if (bound !== null && !mine) {
    // approved 2026-11-30
    return recoveryPage('This link is outdated', '<p>Nothing changed. Open the link from your newest email.</p>', 403, { code: 'HANDOFF_OTHER' });
  }
  if (!mine) {
    return recoveryPage(
      'Check your email',
      `<p>We sent a link to the email address of your account. Open it in this browser and press the button there. This page reloads by itself and goes on.</p><p>Nothing changes until you do.</p><p class="warn">${escapeHtml(RECOVERY_WARNING)}</p>`,
      401,
      { code: 'EMAIL_LINK_SESSION_REQUIRED', refreshSeconds: 15 },
    );
  }

  const csrf = recoveryCsrfToken(cookie!, handoff);
  const form = `<form method="post" action="/api/devices/recovery/authorize">
<input type="hidden" name="handoff" value="${escapeHtml(handoff)}">
<input type="hidden" name="port" value="${view.port}">
<input type="hidden" name="state" value="${escapeHtml(state!)}">
<input type="hidden" name="csrf" value="${escapeHtml(csrf)}">
<button type="submit">${escapeHtml(confirmActionText(view))}</button></form>`;
  return recoveryPage(confirmActionText(view), confirmBodyHtml(view, form));
}
