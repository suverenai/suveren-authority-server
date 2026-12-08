import { NextResponse } from 'next/server';
import { deviceKeysEnabled, deviceKeysOff } from '@/lib/device-keys/flag';
import { errorResponse } from '@/lib/error-envelope';
import { vapidKeys } from '@/lib/device-keys/web-push';

/**
 * GET /api/push/key — `{ key }`, the AS's VAPID public key (uncompressed P-256, base64url), which the phone passes
 * to `pushManager.subscribe` as `applicationServerKey` (plan 6.2, step 15). No session. Without a key configured:
 * `503 PUSH_NOT_CONFIGURED`. Flag off: 404.
 */
export const dynamic = 'force-dynamic';

export async function GET() {
  if (!deviceKeysEnabled()) return deviceKeysOff();
  const keys = vapidKeys();
  if (!keys) return errorResponse(503, { code: 'PUSH_NOT_CONFIGURED', message: 'this Authority Server sends no notifications' });
  return NextResponse.json({ key: keys.publicKey }, { headers: { 'cache-control': 'no-store' } });
}
