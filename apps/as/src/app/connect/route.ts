import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { connectPage } from '@/lib/device-keys/connect-page';

/**
 * GET /connect?port&state&code_challenge — the page the gateway opens in the person's own browser
 * (device-keys plan 20.18, DEC-56). A GET only SHOWS: the email step, the waiting step and the
 * "Connect this computer?" form, driven by the JSON routes under /api/connect/signin. A GET never
 * connects. A route handler like /recover, so the page's CSP is exactly its own (connect-page.ts).
 *
 * Needs neither the database nor the session: the static shell reads them through the JSON routes.
 */
export const dynamic = 'force-dynamic';

export function GET() {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  return connectPage('connect');
}
