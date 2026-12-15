/**
 * An administrator's API key after the passkey (owner decision 2026-12-11). Both run from the server's own command
 * (`suveren-as`), which needs access to the server itself; there is no dashboard button.
 *
 * `rotateAdminKey`: a new key for an administrator, shown once by the command. In one transaction the old key stops
 * working (its hash is replaced), every session the old key opened ends (gateway sessions, and browser sessions opened
 * with the key or of unknown origin), and the change is logged ('key-rotate', self-hosted). Passkey sessions stay.
 * A gateway that keeps its local data locked with the old key cannot open that data any more; a gateway connected
 * with Connect (device keys) does not use the key and is not affected.
 *
 * `adminKeyStatus`: for install.sh. Given a key, whether its account has a sign-in passkey yet. Once it has, install.sh
 * removes the kit's key file (`secrets/admin_api_key`); the key itself keeps working until it is rotated.
 */
import { randomUUID } from 'node:crypto';
import { sql } from 'kysely';
import { getDb } from './db';
import { getUserByApiKey, hashApiKey } from './users';
import { isServerAdmin, logAdminEvent } from './server-admins';
import { hasSignInPasskey } from './admin-passkey';
import { apiKeyRetireEnabled } from './device-keys/flag';

export type KeyRotateRefusal = 'NOT_FOUND' | 'NOT_ADMIN' | 'KEY_RETIRED';

export async function rotateAdminKey(
  userId: string,
  by: string | null,
): Promise<{ ok: true; apiKey: string; endedSessions: number } | { ok: false; refusal: KeyRotateRefusal }> {
  return getDb().transaction().execute(async (trx) => {
    const { rows } = await sql<{ email: string; api_key_retired_at: number | string | null }>`
      select email, api_key_retired_at from users where id = ${userId} for update
    `.execute(trx);
    const user = rows[0];
    if (!user) return { ok: false as const, refusal: 'NOT_FOUND' as const };
    if (!(await isServerAdmin(userId))) return { ok: false as const, refusal: 'NOT_ADMIN' as const };
    // A retired key (SUVEREN_API_KEY_RETIRE on) opens nothing; a new one would not either.
    if (apiKeyRetireEnabled() && user.api_key_retired_at != null) return { ok: false as const, refusal: 'KEY_RETIRED' as const };
    const apiKey = randomUUID();
    await sql`update users set api_key_hash = ${hashApiKey(apiKey)} where id = ${userId}`.execute(trx);
    const { rows: ended } = await sql<{ token: string }>`
      delete from sessions
      where user_id = ${userId}
        and (kind = 'gateway' or (kind = 'browser' and (opened_by = 'apikey' or opened_by is null)))
      returning token
    `.execute(trx);
    await logAdminEvent(trx, 'key-rotate', userId, user.email, by);
    return { ok: true as const, apiKey, endedSessions: ended.length };
  });
}

export type AdminKeyStatus = 'unknown' | 'no-passkey' | 'passkey';

/** For install.sh: the account of `apiKey`, and whether it has a sign-in passkey. Prints nothing about the key. */
export async function adminKeyStatus(apiKey: string): Promise<AdminKeyStatus> {
  const user = await getUserByApiKey(apiKey.trim());
  if (!user) return 'unknown';
  return (await hasSignInPasskey(user.id)) ? 'passkey' : 'no-passkey';
}
