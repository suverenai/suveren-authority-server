import { NextRequest } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { DeviceRouteError } from '@/lib/device-keys/errors';
import { appConfirmPage } from '@/lib/device-keys/recovery-page';
import { recoveryPage } from '@/lib/device-keys/recovery-page';
import { recoveryCookieName, requireAppRecoverySession } from '@/lib/device-keys/recovery';

/**
 * GET /recover/app — the confirm page of a phone's recovery (`return: "app"`, stage D3). The mailed link's button (POST
 * /api/devices/recovery/link) sets the recovery session and sends the browser here (303), so a reload shows the page again
 * instead of posting twice. A GET only SHOWS: the effect of the staged entry, the six-digit code and the form; it is drawn only
 * for the session the mailed link minted, and that session names its one handoff. An entry already appended shows "Done".
 *
 * MUST be dynamic: it reads the session cookie and Postgres.
 */
export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  const cookie = request.cookies.get(recoveryCookieName())?.value;
  let session;
  try {
    session = await requireAppRecoverySession(cookie);
  } catch (e) {
    if (e instanceof DeviceRouteError) {
      return recoveryPage('Check your email', '<p>Nothing changed. Open the link from your newest email on your phone.</p>', e.status, { code: e.code }); // DRAFT
    }
    throw e;
  }
  return appConfirmPage(cookie!, session.idHash);
}
