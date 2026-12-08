import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { connectPage } from '@/lib/device-keys/connect-page';

/**
 * GET /connect/signin#t=<token> — the page the emailed sign-in link opens (CONNECT_SIGNIN_PAGE_PATH in
 * lib/email). The token is in the #fragment, which the browser never sends: it is in no server log and
 * no Referer. The page's script reads it and calls /api/connect/signin/link; a GET itself changes
 * nothing, so a mail scanner that opens the link does not use it up.
 */
export const dynamic = 'force-dynamic';

export function GET() {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  return connectPage('signin');
}
