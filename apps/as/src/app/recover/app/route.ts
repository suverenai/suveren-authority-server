import { createHash } from 'crypto';
import { NextRequest, type NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { DeviceRouteError } from '@/lib/device-keys/errors';
import { adminCodePage, appConfirmPage, codeFirstPage, codeGonePage } from '@/lib/device-keys/recovery-page';
import { recoveryPage } from '@/lib/device-keys/recovery-page';
import { APP_RETURN_PORT, recoveryCookieName, requireAppRecoverySession, stagedView } from '@/lib/device-keys/recovery';
import { recoveryByAdminCode, takesRecoveryCode } from '@/lib/device-keys/recovery-admin-code';

/**
 * GET /recover/app — the confirm page of a phone's recovery (`return: "app"`). The mailed link's button (POST
 * /api/devices/recovery/link) sets the recovery session and sends the browser here (303), so a reload shows the page again
 * instead of posting twice. A GET only SHOWS: the effect of the staged entry, the six-digit code and the form; it is drawn only
 * for the session the mailed link minted, and that session names its one handoff. An entry already appended shows "Done".
 *
 * A server without email (recovery-admin-code.ts): the phone opens this address with `?handoff=<its own hand-off>`, and the page
 * asks for the administrator's one-time code. The code mints that session in this same browser.
 *
 * MUST be dynamic: it reads the session cookie and Postgres.
 */
export const dynamic = 'force-dynamic';

const namesSession = (session: { idHash: string }, handoff: string): boolean =>
  createHash('sha256').update(handoff, 'utf8').digest('hex') === session.idHash;

/** The page that takes the administrator's code for the phone's own hand-off, or why it takes none. */
async function codePageOf(handoff: string): Promise<NextResponse> {
  const view = await stagedView(handoff);
  if (!view || view.port !== APP_RETURN_PORT) return recoveryPage('This link does not work', '<p>Nothing changed. Start again in the Suveren app on your phone.</p>', 404, { code: 'HANDOFF_UNKNOWN' });
  return (await takesRecoveryCode(handoff)) ? adminCodePage(view, { handoff }) : codeGonePage();
}

export async function GET(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  // Read only on a server without email: everywhere else the address carries nothing and the mailed link's session decides.
  const handoff = recoveryByAdminCode() ? request.nextUrl.searchParams.get('handoff') : null;
  const cookie = request.cookies.get(recoveryCookieName())?.value;
  let session;
  try {
    session = await requireAppRecoverySession(cookie);
  } catch (e) {
    if (e instanceof DeviceRouteError) {
      if (handoff !== null) return codePageOf(handoff);
      if (recoveryByAdminCode()) return codeFirstPage(e.status, e.code);
      return recoveryPage('Check your email', '<p>Nothing changed. Open the link from your newest email on your phone.</p>', e.status, { code: e.code }); // DRAFT
    }
    throw e;
  }
  if (handoff !== null && !namesSession(session, handoff)) return codePageOf(handoff);
  return appConfirmPage(cookie!, session.idHash);
}
