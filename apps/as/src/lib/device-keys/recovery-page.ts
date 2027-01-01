/**
 * The few static HTML pages of the recovery hand-off (/recover, /recover/link, and the refusals the
 * person can fix). No script, nothing to hydrate, never cached, never framed, no referrer sent
 * (page-shell.ts). They work with JavaScript off: every step is a plain form post or a reload
 * (the waiting page reloads itself with a meta refresh).
 *
 * The wording is in recovery.ts (RECOVERY_WARNING, reviewed) and in the two route files (drafts,
 * listed in the work report).
 *
 * Nothing here logs: the address of /recover carries the handoff id and the state, so no code path
 * of this hand-off writes a URL or a query string to a log.
 */
import type { NextResponse } from 'next/server';
import { escapeHtml, shell } from './page-shell';
import { APP_RETURN_PORT, RECOVERY_WARNING, RECOVERY_WARNING_APP, appHandoffAppended, recoveryCsrfToken, stagedViewByHash, startedOnLine, startedText, HANDOFF_TTL, type StagedView } from './recovery';
import { recoveryByAdminCode } from './recovery-admin-code';
import { CODE_PAGE } from './recovery-code-texts';

export { escapeHtml };

export function recoveryPage(title: string, bodyHtml: string, status = 200, extra: { code?: string; refreshSeconds?: number; headers?: Record<string, string> } = {}): NextResponse {
  return shell(`<div class="card"><h1>${escapeHtml(title)}</h1>${bodyHtml}</div>`, {
    status,
    tab: title,
    refreshSeconds: extra.refreshSeconds,
    headers: { ...(extra.code ? { 'X-Recovery-Error': extra.code } : {}), ...(extra.headers ?? {}) },
  });
}

/**
 * A server without email: the page that takes the administrator's one-time code (recovery-admin-code.ts). Like "Check your
 * email" it shows nothing of the entry. No automatic reload: it would clear what the person is typing.
 */
export function adminCodePage(view: StagedView, fields: Record<string, string>, opts: { wrong?: boolean } = {}): NextResponse {
  const app = view.port === APP_RETURN_PORT;
  const hidden = Object.entries({ ...fields, ...(app ? { mode: 'app' } : {}) })
    .map(([k, v]) => `<input type="hidden" name="${escapeHtml(k)}" value="${escapeHtml(v)}">`).join('');
  const until = startedText(view.startedAt + HANDOFF_TTL).split(' ')[1];
  return recoveryPage(
    CODE_PAGE.title,
    `${opts.wrong ? `<p class="err" role="alert">${CODE_PAGE.wrong}</p>` : ''}<p>${app ? CODE_PAGE.leadApp : CODE_PAGE.lead}</p>${app ? '' : `<p>${CODE_PAGE.oldGateway}</p>`}
<form method="post" action="/api/devices/recovery/code">${hidden}
<div class="field"><label for="code">${CODE_PAGE.label}</label><input type="text" id="code" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="16" required autofocus></div>
<button type="submit">${CODE_PAGE.button}</button></form>
<p>${CODE_PAGE.until(until)} ${CODE_PAGE.nothingYet}</p><p class="warn">${escapeHtml(app ? RECOVERY_WARNING_APP : RECOVERY_WARNING)}</p>
<p class="hint">${CODE_PAGE.ownServer}<br><code>${escapeHtml(CODE_PAGE.command)}</code></p>`,
    opts.wrong ? 403 : 401,
    { code: opts.wrong ? 'ADMIN_CODE_WRONG' : 'ADMIN_CODE_REQUIRED' },
  );
}

/** A newer one took this one's place: possibly somebody else's, so the page says what to do then. */
export function replacedPage(): NextResponse {
  return recoveryPage('A newer recovery replaced this one', '<p>A newer recovery was started for your account. If you did not start it, do not continue with it, and replace your master code. Nothing changed.</p>', 410);
}

/** The hand-off takes no code any more (too many tries, or it ran out or was used meanwhile). */
export function codeGonePage(): NextResponse {
  return recoveryPage(CODE_PAGE.goneTitle, `<p>${CODE_PAGE.gone}</p>`, 410, { code: 'ADMIN_CODE_GONE' });
}

/** The confirm button was pressed without this hand-off's session: what the person does first. */
export function codeFirstPage(status: number, code: string): NextResponse {
  return recoveryPage(CODE_PAGE.sessionTitle, `<p>${CODE_PAGE.session}</p>`, status, { code });
}

/**
 * What the confirm page's title and button say, by the staged entry's kind. Approved 2026-11-30.
 * A `set` always says "Turn on Touch ID": the entry's check key is `{ type: 'platform', pub }` for Touch ID and for a software
 * key alike, so the AS cannot tell the two apart (the approved "Let this computer give mandates" needs that distinction).
 */
export function confirmActionText(view: Pick<StagedView, 'op'>): string {
  return view.op === 'set' ? 'Turn on Touch ID' : view.op === 'rotate-root' ? 'Replace your master code' : 'Recover your account';
}

/**
 * The body of the confirm page: the warning, when it started, what the staged entry does (from the stored entry
 * and the account's devices, never from the URL), the six-digit code and the form. `app`: the recovery was started on the phone
 * (the code to compare is the phone's).
 */
export function confirmBodyHtml(view: StagedView, formHtml: string, app = false): string {
  const own = (label: string | null) => `<strong>${escapeHtml(label ?? 'a new device')}</strong> (the name the new device gave itself)`;
  const effect = view.op === 'rotate-root'
    ? '<p>This replaces your master code with a new one. Your computers and phones stay as they are.</p>'
    : view.op === 'set'
      // DRAFT wording
      ? `<p>This turns on Touch ID on <strong>${escapeHtml(view.targetLabel ?? 'one of your computers')}</strong>, so it can give mandates and confirm changes. Your other devices and your mandates stay as they are.</p>`
      : `<p>This removes <strong>all</strong> devices from your account:</p><ul>${view.devices.map((d) => `<li>${escapeHtml(d.label)} (${escapeHtml(d.kind)})</li>`).join('')}</ul>` +
      `<p>Then it makes a <strong>new</strong> device the only one: ${own(view.deviceLabel)}.</p>` +
      // True for every account: a mandate counts only while the device that gave it is in the account, and this removes them all.
      '<p><strong>All your mandates stop working.</strong> Your AI can no longer use them. Afterwards you give new ones.</p>';
  // approved 2026-11-30 (no network part; the computer's code line names the Suveren Gateway page and has no hint line).
  // The phone's two code lines are unchanged: the approval covered the computer's page.
  // Where the administrator's one-time code was just typed, the 6 digits to compare are called a number: two "codes" confuse.
  const codeLine = recoveryByAdminCode()
    ? `<p>${CODE_PAGE.compare(app)}</p>`
    : app
    ? '<p>Your phone shows a 6-digit code. It must be this one. If it is a different one, do not confirm.</p>'
    : '<p>Your Suveren Gateway page shows a 6-digit code. It must be this one. If it is a different one, do not confirm.</p>';
  const hint = !app ? '' : recoveryByAdminCode()
    ? `<p class="hint">${CODE_PAGE.appHint}</p>`
    : '<p class="hint">The code only checks that this page and your phone show the same recovery. The email link is what protects your account.</p>';
  return `<p class="warn">${escapeHtml(app ? RECOVERY_WARNING_APP : RECOVERY_WARNING)}</p><p>${escapeHtml(startedOnLine(view.startedAt))}</p>${effect}${codeLine}<p class="code">${escapeHtml(view.confirmCode)}</p>${hint}${formHtml}`;
}

/** The "done" page of a phone's recovery. DRAFT wording. */
export function appDonePage(): NextResponse {
  return recoveryPage('Done', '<p>Your master code is replaced. Go back to the Suveren app on your phone: it shows your new code is in force.</p>');
}

/**
 * The phone's confirm page for a valid app recovery session (GET /recover/app): the form while the handoff is staged, "Done"
 * once its entry is appended, and what is true otherwise, with the statuses of the computer's page (410 ran out or replaced,
 * 409 used or failed). The CSRF token is derived from the session and the handoff's id hash.
 */
export async function appConfirmPage(sessionValue: string, idHash: string): Promise<NextResponse> {
  const view = await stagedViewByHash(idHash);
  if (!view) return recoveryPage('This link does not work', '<p>Nothing changed. Start again in the Suveren app on your phone.</p>', 404, { code: 'HANDOFF_UNKNOWN' });
  if (await appHandoffAppended(idHash)) return appDonePage();
  if (view.status === 'replaced') return recoveryPage('A newer recovery replaced this one', recoveryByAdminCode() ? `<p>${CODE_PAGE.appReplaced}</p>` : '<p>Nothing changed. Open the link from your newest email.</p>', 410, { code: 'HANDOFF_EXPIRED' });
  if (view.status !== 'staged') return recoveryPage('This recovery did not go through', '<p>Nothing changed. Start again in the Suveren app on your phone.</p>', 409, { code: 'HANDOFF_USED' });
  if (view.expired) return recoveryPage('This recovery has run out', '<p>A recovery lasts 10 minutes. Nothing changed. Start again in the Suveren app on your phone.</p>', 410, { code: 'HANDOFF_EXPIRED' });
  const form = `<form method="post" action="/api/devices/recovery/authorize">
<input type="hidden" name="mode" value="app">
<input type="hidden" name="csrf" value="${escapeHtml(recoveryCsrfToken(sessionValue, idHash))}">
<button type="submit">${escapeHtml(confirmActionText(view))}</button></form>`;
  return recoveryPage(confirmActionText(view), confirmBodyHtml(view, form, true));
}
