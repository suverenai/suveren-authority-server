/**
 * The session of the mandate-grant routes (device-keys plan 6.2): a device session,
 * nothing else. A cookie or API key never stores a grant, a body or a receipt; a
 * phone session (`approve-app`) is limited to the routes that name it.
 */
import { sql } from 'kysely';
import type { NextRequest } from 'next/server';
import { getDb } from '../db';
import { resolveDeviceAuth, touchPhoneSession } from './device-session';
import { refuse } from './errors';

export interface DeviceCaller {
  userId: string;
  keyId: string;
  kind: 'gateway' | 'approve-app';
  token: string;
}

/** `touch: false` for a route that refreshes the phone's idle clock itself, after it succeeded. */
export async function requireDeviceCaller(request: NextRequest, kinds: ReadonlyArray<'gateway' | 'approve-app'>, opts: { touch?: boolean } = {}): Promise<DeviceCaller> {
  const session = await resolveDeviceAuth(request);
  if (!session) refuse(401, 'DEVICE_SESSION_REQUIRED', 'a device session of the owner is required');
  const { rows } = await sql<{ kind: string }>`select kind from devices where key_id = ${session.keyId}`.execute(getDb());
  const kind = rows[0]?.kind;
  if (kind !== 'gateway' && kind !== 'approve-app') refuse(401, 'DEVICE_SESSION_REQUIRED', 'a device session of the owner is required');
  if (!kinds.includes(kind)) refuse(403, 'DEVICE_KIND_NOT_ALLOWED', 'this kind of device may not call this route');
  if (opts.touch !== false && request.method !== 'GET' && request.method !== 'HEAD') await touchPhoneSession(session.token);
  return { userId: session.userId, keyId: session.keyId, kind, token: session.token };
}
