import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { deviceKeysEnabled, deviceKeysOff, apiKeyRetireEnabled } from '@/lib/device-keys/flag';
import { deviceErrorResponse } from '@/lib/device-keys/errors';
import { refuseCrossSite } from '@/lib/device-keys/enrolment';
import { requireBrowserSession } from '@/lib/device-keys/admin-session';
import { startRegistration } from '@/lib/device-keys/dashboard-passkeys';

/**
 * POST /api/passkeys/register/options — step 1 of a dashboard passkey (device-keys plan 6.4, DEC-20; step 17).
 * A `browser` dashboard session only (not an email-link session, an account key or a device session); cross-site
 * refused. The account must have a device chain. 201 `{ request_id, expires_at, publicKey }` (WebAuthn creation
 * options). Nothing is stored that can sign in until a granting device approves (POST /api/passkeys/register).
 * Flag off: 404.
 *
 * MUST be dynamic: it touches Postgres (see api/as/pubkey/route.ts).
 */
export const dynamic = 'force-dynamic';

export async function POST(request: NextRequest) {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  await ensureInit();
  try {
    refuseCrossSite(request);
    const userId = await requireBrowserSession(request, { allowEmailLink: apiKeyRetireEnabled() });
    return NextResponse.json(await startRegistration(userId), { status: 201 });
  } catch (e) {
    return deviceErrorResponse(e);
  }
}
