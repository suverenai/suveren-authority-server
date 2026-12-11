/**
 * Administrators act only after a passkey sign-in (owner decision 2026-12-11). Both editions.
 *
 * The rule: every administrator-in-person check (`requireAdminInPerson` in lib/auth.ts, `requireBrowserAdmin` in
 * lib/device-keys/admin-session.ts) and the admin pages (app/admin/layout.tsx) accept only a `browser` dashboard
 * session opened with a passkey (`sessions.opened_by = 'passkey'`, api/passkeys/login). A session opened with the API key
 * or from an email link never passes, whether or not the account has a passkey yet. A passkey needs the person's own
 * device (Touch ID, Face ID, Windows Hello, a security key), so a program that holds the API key cannot pass.
 *
 * Bootstrap. An administrator without a sign-in passkey (kind 'dashboard' or 'admin') signs in once with the API key;
 * the admin pages then offer exactly one thing: register a passkey (`startAdminPasskey`, `finishAdminPasskey`). That
 * stores a `passkeys` row of kind 'admin' at the dashboard address (`SUVEREN_DASHBOARD_ORIGIN`), with no device behind
 * it; sign-in (lib/device-keys/dashboard-passkeys.ts `login`) accepts it while the account is an administrator. Its key
 * may be ES256, RS256 (Windows Hello) or EdDSA, like a dashboard passkey (lib/device-keys/passkey-keys.ts). Once
 * the account has a sign-in passkey, a key-opened session can register no other (`ADMIN_PASSKEY_EXISTS`); a
 * passkey-opened session may add more (a second device, a security key in a drawer). The check and the insert run
 * under a lock on the account row, so two registrations at once cannot both pass the bootstrap. Each registration is
 * logged (self-hosted: `server_admin_events`, 'passkey-add').
 *
 * Break-glass (`resetAdminPasskeys`): another administrator, signed in with a passkey, removes an administrator's
 * sign-in passkeys on the Users page (api/admin/users/:id/passkeys); with no administrator left who can sign in, the
 * server's own command `suveren-as reset-admin-passkey --email <address>` does it (it needs access to the server
 * itself). Both also end that account's passkey-opened sessions and log 'passkey-reset'. The account is then back at
 * the bootstrap: one sign-in with the API key, a new passkey.
 *
 * What this does NOT stop: while an administrator has no passkey yet (right after install, or after a reset), whoever
 * holds the API key may register the first one, and a program driving a browser can use a software authenticator.
 * WebAuthn without attestation cannot tell that from a phone. The window closes with the first passkey; the log shows
 * every registration, and the admin pages show "This account already has a passkey" to the person who comes second.
 */
import { randomBytes } from 'node:crypto';
import { sql } from 'kysely';
import { b64uEncode } from '@humanagencyp/hap-core/device-keys';
import { getDb, type Executor } from './db';
import { getUserById } from './users';
import { isServerAdmin, logAdminEvent } from './server-admins';
import { deviceKeysEnabled } from './device-keys/flag';
import { refuse } from './device-keys/errors';
import { parseRegistration } from './device-keys/passkey-registration';
import { SIGN_IN_ALGS, signInPubKeyCredParams } from './device-keys/passkey-keys';
import {
  dashboardAddress, requireDashboardAddress, userHandleOf, REGISTRATION_TTL, MAX_DASHBOARD_PASSKEYS, MAX_OPEN_REGISTRATIONS,
  type CreationOptions,
} from './device-keys/dashboard-passkeys';
import type { SessionOpenedBy } from './session';
import { ADMIN_PASSKEY } from './member-texts';

const nowSec = () => Math.floor(Date.now() / 1000);

/** The passkey kinds that sign in to the dashboard. 'app' (a phone's check key) does not. */
const SIGN_IN_KINDS = sql`('dashboard', 'admin')`;

/** True when the account has a passkey that signs in to the dashboard (kind 'dashboard' or 'admin'). */
export async function hasSignInPasskey(userId: string, db: Executor = getDb()): Promise<boolean> {
  const { rows } = await sql<{ one: number }>`
    select 1 as one from passkeys where user_id = ${userId} and kind in ${SIGN_IN_KINDS} limit 1
  `.execute(db);
  return rows.length > 0;
}

/** The accounts that have a sign-in passkey (the Users page). */
export async function usersWithSignInPasskey(): Promise<Set<string>> {
  const { rows } = await sql<{ user_id: string }>`select distinct user_id from passkeys where kind in ${SIGN_IN_KINDS}`.execute(getDb());
  return new Set(rows.map((r) => r.user_id));
}

/**
 * What the admin pages show to an administrator's session:
 *   'ok'          opened with a passkey: the admin pages.
 *   'register'    not opened with a passkey, and the account has none yet: register one (the bootstrap).
 *   'signin'      not opened with a passkey, and the account has one: sign in with it.
 *   'unavailable' this server offers no dashboard passkey (SUVEREN_DEVICE_KEYS off or no SUVEREN_DASHBOARD_ORIGIN).
 */
export type AdminGate = 'ok' | 'register' | 'signin' | 'unavailable';

export async function adminGate(userId: string, openedBy: SessionOpenedBy | null | undefined): Promise<AdminGate> {
  if (openedBy === 'passkey') return 'ok';
  if (!deviceKeysEnabled() || !dashboardAddress()) return 'unavailable';
  return (await hasSignInPasskey(userId)) ? 'signin' : 'register';
}

/** The caller of the registration routes: an administrator's `browser` dashboard session (the route checks that). */
export interface AdminPasskeyCaller {
  userId: string;
  openedBy: SessionOpenedBy | null | undefined;
}

/** The bootstrap rule: an administrator, and either signed in with a passkey or without any sign-in passkey yet. */
async function refuseUnlessMayRegister(caller: AdminPasskeyCaller, db: Executor): Promise<void> {
  if (!(await isServerAdmin(caller.userId))) refuse(403, 'ADMIN_REQUIRED', 'admin access required');
  if (caller.openedBy !== 'passkey' && (await hasSignInPasskey(caller.userId, db))) refuse(409, 'ADMIN_PASSKEY_EXISTS', ADMIN_PASSKEY.exists);
}

/** Step 1: the WebAuthn creation options, at the dashboard address. A request row in `passkey_registrations` (10 minutes). */
export async function startAdminPasskey(caller: AdminPasskeyCaller): Promise<CreationOptions> {
  const address = requireDashboardAddress();
  const user = await getUserById(caller.userId);
  if (!user) refuse(401, 'BROWSER_SESSION_REQUIRED', 'sign in to the dashboard');
  await refuseUnlessMayRegister(caller, getDb());
  const now = nowSec();
  const { rows: open } = await sql<{ n: string }>`
    select count(*)::text as n from passkey_registrations where user_id = ${caller.userId} and approved_at is null and expires_at > ${now}
  `.execute(getDb());
  if (Number(open[0]?.n ?? 0) >= MAX_OPEN_REGISTRATIONS) refuse(429, 'TOO_MANY_REQUESTS', `at most ${MAX_OPEN_REGISTRATIONS} passkey requests can wait at once; finish or let one expire`);
  const requestId = b64uEncode(new Uint8Array(randomBytes(16)));
  const challenge = b64uEncode(new Uint8Array(randomBytes(32)));
  await sql`
    insert into passkey_registrations (request_id, user_id, challenge, created_at, expires_at)
    values (${requestId}, ${caller.userId}, ${challenge}, ${now}, ${now + REGISTRATION_TTL})
  `.execute(getDb());
  const { rows: existing } = await sql<{ credential_id: string }>`
    select credential_id from passkeys where user_id = ${caller.userId} and kind in ${SIGN_IN_KINDS}
  `.execute(getDb());
  return {
    request_id: requestId,
    expires_at: now + REGISTRATION_TTL,
    publicKey: {
      challenge,
      rp: { id: address.rpId, name: 'Suveren' },
      // The same opaque user handle as a dashboard passkey (sign-in finds the account by it).
      user: { id: userHandleOf(caller.userId), name: user.email, displayName: user.name },
      // ES256 first; RS256 for Windows Hello; EdDSA. A sign-in passkey only (passkey-keys.ts).
      pubKeyCredParams: signInPubKeyCredParams(),
      authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
      attestation: 'none',
      timeout: REGISTRATION_TTL * 1000,
      excludeCredentials: existing.map((r) => ({ type: 'public-key' as const, id: r.credential_id })),
    },
  };
}

/**
 * Step 2: the browser's registration for `requestId`, verified like a dashboard passkey (passkey-registration.ts
 * `parseRegistration` against the dashboard address; the challenge must be the request's). Stored at once as kind
 * 'admin'. The bootstrap rule is checked again under a lock on the account row.
 */
export async function finishAdminPasskey(caller: AdminPasskeyCaller, requestId: unknown, registration: unknown): Promise<{ cred_id: string }> {
  const address = requireDashboardAddress();
  if (typeof requestId !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(requestId)) refuse(400, 'MALFORMED', 'request_id must be 16 bytes, base64url');
  const parsed = parseRegistration(registration, address, SIGN_IN_ALGS);
  return getDb().transaction().execute(async (trx) => {
    const { rows: users } = await sql<{ email: string }>`select email from users where id = ${caller.userId} for update`.execute(trx);
    if (!users[0]) refuse(401, 'BROWSER_SESSION_REQUIRED', 'sign in to the dashboard');
    await refuseUnlessMayRegister(caller, trx);
    const { rows } = await sql<{ challenge: string; expires_at: number | string; approved_at: number | string | null; cred_id: string | null }>`
      select challenge, expires_at, approved_at, cred_id from passkey_registrations where request_id = ${requestId} and user_id = ${caller.userId}
    `.execute(trx);
    const row = rows[0];
    // Another account's request reads as no request at all.
    if (!row) refuse(404, 'NOT_FOUND', 'no such passkey request');
    if (row.approved_at !== null || row.cred_id !== null) refuse(409, 'PASSKEY_REQUEST_USED', 'this passkey request was used already');
    if (Number(row.expires_at) <= nowSec()) refuse(410, 'PASSKEY_REQUEST_EXPIRED', 'this passkey request expired; start again');
    if (parsed.challenge !== row.challenge) refuse(400, 'PASSKEY_INVALID', 'passkey registration refused: the passkey was not made for this request');
    const { rows: count } = await sql<{ n: string }>`select count(*)::text as n from passkeys where user_id = ${caller.userId} and kind = 'admin'`.execute(trx);
    if (Number(count[0]?.n ?? 0) >= MAX_DASHBOARD_PASSKEYS) refuse(409, 'TOO_MANY_PASSKEYS', `at most ${MAX_DASHBOARD_PASSKEYS} administrator passkeys per account`);
    const now = nowSec();
    await sql`
      update passkey_registrations set cred_id = ${parsed.reg.cred_id}, public_key = ${parsed.reg.pub}, sign_count = ${parsed.signCount},
        credential_at = ${now}, approved_at = ${now}
      where request_id = ${requestId}
    `.execute(trx);
    try {
      await sql`
        insert into passkeys (credential_id, user_id, kind, origin, public_key, sign_count, registered_by_key_id, created_at)
        values (${parsed.reg.cred_id}, ${caller.userId}, 'admin', ${address.origin}, ${parsed.reg.pub}, ${parsed.signCount}, null, ${now})
      `.execute(trx);
    } catch (e) {
      if ((e as { code?: string }).code === '23505') refuse(409, 'PASSKEY_TAKEN', 'this passkey is registered already');
      throw e;
    }
    await logAdminEvent(trx, 'passkey-add', caller.userId, users[0].email, caller.userId);
    return { cred_id: parsed.reg.cred_id };
  });
}

export type PasskeyResetRefusal = 'NOT_FOUND' | 'NOT_ADMIN' | 'OWN';

/**
 * Break-glass: remove an administrator's sign-in passkeys (kinds 'dashboard' and 'admin') and end the account's
 * passkey-opened sessions, in one transaction, logged. `by`: the administrator who does it, or null for the
 * `suveren-as` command. An administrator cannot remove their own (they are signed in with one). The account then
 * signs in once with its API key and registers a new passkey.
 */
export async function resetAdminPasskeys(
  userId: string,
  by: string | null,
): Promise<{ ok: true; removed: number } | { ok: false; refusal: PasskeyResetRefusal }> {
  if (by !== null && by === userId) return { ok: false, refusal: 'OWN' };
  return getDb().transaction().execute(async (trx) => {
    const { rows: users } = await sql<{ email: string }>`select email from users where id = ${userId} for update`.execute(trx);
    if (!users[0]) return { ok: false as const, refusal: 'NOT_FOUND' as const };
    if (!(await isServerAdmin(userId))) return { ok: false as const, refusal: 'NOT_ADMIN' as const };
    const { rows: removed } = await sql<{ credential_id: string }>`
      delete from passkeys where user_id = ${userId} and kind in ${SIGN_IN_KINDS} returning credential_id
    `.execute(trx);
    await sql`delete from sessions where user_id = ${userId} and kind = 'browser' and opened_by = 'passkey'`.execute(trx);
    await logAdminEvent(trx, 'passkey-reset', userId, users[0].email, by);
    return { ok: true as const, removed: removed.length };
  });
}
