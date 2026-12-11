import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { deviceErrorResponse } from '@/lib/device-keys/errors';
import { startAdminPasskey } from '@/lib/admin-passkey';
import { adminPasskeyCaller } from '@/lib/admin-passkey-route';

/**
 * POST /api/admin/passkey/options — step 1 of an administrator's own passkey (lib/admin-passkey.ts). An administrator's
 * `browser` dashboard session from this server's pages: opened with the API key only while the account has no sign-in
 * passkey yet (the bootstrap), or opened with a passkey (adding another). 201 `{ request_id, expires_at, publicKey }`
 * (WebAuthn creation options at the dashboard address). Refusals: 409 ADMIN_PASSKEY_EXISTS, 403 ADMIN_REQUIRED,
 * 401 BROWSER_SESSION_REQUIRED, 403 CROSS_SITE, 503 DASHBOARD_ORIGIN_NOT_CONFIGURED. Device keys off: 404.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    const caller = await adminPasskeyCaller(request);
    return NextResponse.json(await startAdminPasskey(caller), { status: 201, headers: { 'Cache-Control': 'no-store' } });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
