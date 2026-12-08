import { NextRequest } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { escapeHtml, recoveryPage } from '@/lib/device-keys/recovery-page';
import { linkIsForApp, linkIsUsable, RECOVERY_WARNING, RECOVERY_WARNING_APP } from '@/lib/device-keys/recovery';

/**
 * GET /recover/link?token — the address in the email the account received when a recovery entry was
 * staged. A GET only SHOWS a button (a mail scanner or a preview must not use the single-use link up);
 * the button posts the token to /api/devices/recovery/link, which mints the browser session of THIS
 * recovery. Wording: RECOVERY_WARNING is reviewed; the rest are drafts.
 *
 * MUST be dynamic: it reads Postgres.
 */
export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  const token = request.nextUrl.searchParams.get('token');
  if (!(await linkIsUsable(token))) {
    return recoveryPage('This link does not work', '<p>It was already used, it ran out after 10 minutes, or a newer recovery replaced it. Nothing changed. Start again on your computer.</p>', 410);
  }
  // A phone's recovery (`return: "app"`): the next page confirms at once, on this phone.
  const app = await linkIsForApp(token);
  return recoveryPage(
    'Continue the recovery',
    `<p>Someone who has your master code asked to recover your account. Nothing has changed yet.</p><p class="warn">${escapeHtml(app ? RECOVERY_WARNING_APP : RECOVERY_WARNING)}</p>
${app ? '<p>Press Continue. The next page asks you to confirm.</p>' : '<p>Press Continue in the same browser where your computer opened Suveren.</p>'}
<form method="post" action="/api/devices/recovery/link"><input type="hidden" name="token" value="${escapeHtml(token!)}"><button type="submit">Continue</button></form>`,
  );
}
