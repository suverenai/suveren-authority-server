/**
 * Device chain store.
 *
 * The AS runs the same verification as every other verifier (hap-core's
 * `verifyChain`) over the stored entries plus the new one, inside one
 * transaction that holds the account row locked. Only then does it store the
 * entry and derive the `devices` rows from the verified state. `devices` is
 * never written anywhere else.
 *
 * Who may append which entry:
 * - `genesis`: an account with no chain, with a one-time enrolment code of
 *   that account. No session needed: the code is the authorisation.
 * - `add`, `remove`, `set` signed by a device: a device session of the same
 *   account. The entry itself carries the signer's check (verifyChain).
 * - every entry signed by the root key after genesis (`reset`, `rotate-root`,
 *   root-signed `add`/`remove`/`set`): needs an email-link session of the
 *   account; without one EMAIL_LINK_REQUIRED. Afterwards
 *   `notifyDevicesOfRootSignedEntry` is called (a seam, see device-notices.ts).
 * - a phone (`device.kind` approve-app) needs a passkey registration from the
 *   app address. Refused without it
 *   (PASSKEY_REQUIRED).
 */
import { createHash } from 'crypto';
import { decodeDidKey, encodeDidKey } from '@humanagencyp/hap-core';
import { sql, type Transaction } from 'kysely';
import {
  validateEntryShape,
  verifyChain,
  type ChainEntry,
  type ChainState,
  type CheckKey,
} from '@humanagencyp/hap-core/device-keys';
import { getDb, type Database } from '../db';
import { refuse } from './errors';
import { notifyDevicesOfRootSignedEntry, notifyIdentityReset } from './device-notices';
import { sendDeviceEventMail } from './device-event-mail';
import { installDeviceNoticeChannel } from './device-notice-channel';

// The notice seams go to the real channel in production (a test that sets its own sink replaces it).
installDeviceNoticeChannel();
import { applyDueResets } from './identity-reset';
import { matchRegistration, parseRegistration, type ParsedPasskey } from './passkey-registration';

/**
 * Phone-first setup (a `genesis` whose device is a phone) is off. A phone joins only through an `add` by a
 * granting device, with its registration stored under a pairing id. The verification below stays for when this is
 * switched on again; with the constant false it is never reached for a genesis.
 */
export const PHONE_GENESIS_ENABLED = false;

export interface ChainHead {
  seq: number;
  hash: string;
}

export interface StoredChain {
  userId: string;
  rootDid: string;
  entries: ChainEntry[];
  head: ChainHead;
  /** True for a chain served from history (its owner took a new identity or was deleted): verifies the past, never a live device list. */
  retired?: true;
}

type Trx = Transaction<Database>;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

function isUniqueViolation(err: unknown): boolean {
  return typeof err === 'object' && err !== null && (err as { code?: string }).code === '23505';
}

export function hashEnrolmentCode(code: string): string {
  return createHash('sha256').update(code, 'utf8').digest('hex');
}

async function loadEntries(db: Trx | ReturnType<typeof getDb>, userId: string): Promise<{ entries: ChainEntry[]; head: ChainHead | null }> {
  const { rows } = await sql<{ seq: number; entry_hash: string; entry: ChainEntry }>`
    select seq, entry_hash, entry from device_chain_entries where user_id = ${userId} order by seq
  `.execute(db);
  if (rows.length === 0) return { entries: [], head: null };
  const last = rows[rows.length - 1];
  return { entries: rows.map((r) => r.entry), head: { seq: last.seq, hash: last.entry_hash } };
}

/** The chain of a root DID, or null. `since` returns the entries after that seq only. `viewerUserId`: the signed-in caller; a retired chain is served only to a member of a team that names the DID. */
export async function getChainByRootDid(rootDid: string, since?: number, viewerUserId?: string): Promise<StoredChain | null> {
  const { rows } = await sql<{ id: string }>`select id from users where root_did = ${rootDid}`.execute(getDb());
  // No account holds this DID now (never had it, took a new identity, or was deleted): the chain may still be
  // needed to verify a team's list history. Only a DID named in a stored team list or anchor is served this way.
  if (!rows[0]) return getRetainedChain(rootDid, since, viewerUserId);
  // A request for a new root DID whose delay ran out takes effect now; the old chain is then history.
  if ((await applyDueResets(rows[0].id)) > 0) return getRetainedChain(rootDid, since, viewerUserId);
  const { entries, head } = await loadEntries(getDb(), rows[0].id);
  if (!head) return null;
  return {
    userId: rows[0].id,
    rootDid,
    entries: since === undefined ? entries : entries.filter((e) => e.seq > since),
    head,
  };
}

/** The teams whose stored list (signer or old admin of a hand-over) or anchor names this DID as admin. */
async function teamsNaming(db: Trx | ReturnType<typeof getDb>, did: string): Promise<string[]> {
  const { rows } = await sql<{ team_id: string }>`
    select team_id from team_member_lists where list->>'admin_did' = ${did}
    union select team_id from team_member_lists where list->'handover'->>'admin_did' = ${did}
    union select team_id from team_anchors where anchor->>'admin_did' = ${did}
  `.execute(db);
  return rows.map((r) => r.team_id);
}

/**
 * Is this person an ACTIVE member of one of those teams, or waiting to be admitted to one (an anchor that no list has admitted yet)?
 * A member who left, was removed or is disabled reads nothing: neither their old membership row nor the anchor that was admitted long ago counts.
 */
async function isPartOfAny(db: Trx | ReturnType<typeof getDb>, userId: string, teamIds: string[]): Promise<boolean> {
  if (teamIds.length === 0) return false;
  const { rows } = await sql<{ x: number }>`
    select 1 as x where
      exists (select 1 from group_members where user_id = ${userId} and group_id in (${sql.join(teamIds)}) and coalesce(status, 'active') = 'active')
      or exists (select 1 from team_anchors where user_id = ${userId} and team_id in (${sql.join(teamIds)}) and admitted_in_version is null)
  `.execute(db);
  return rows.length > 0;
}

/** Is a chain of this root DID kept in history (a new identity, or a deleted account that a team names)? */
export async function isRootDidInHistory(db: Trx | ReturnType<typeof getDb>, did: string): Promise<boolean> {
  const { rows } = await sql<{ x: number }>`select 1 as x from device_chain_history where entry->>'root_did' = ${did} limit 1`.execute(db);
  return rows.length > 0;
}

/**
 * The chain of a DID no account holds any more, exactly as it was when it ended (a new identity moved it to
 * `device_chain_history`; a deleted account's chain was copied there by `retainChainOfDeletedUser`). Read-only,
 * public keys only, marked `retired`. Served only to a signed-in member of a team whose stored list, hand-over or
 * anchor names the DID, and only while such a team record exists (`deleteGroup` removes the copy with the last one).
 * Everyone else, and a DID no team names, gets null (404).
 */
async function getRetainedChain(rootDid: string, since: number | undefined, viewerUserId: string | undefined): Promise<StoredChain | null> {
  const db = getDb();
  if (!viewerUserId) return null;
  const teams = await teamsNaming(db, rootDid);
  if (!(await isPartOfAny(db, viewerUserId, teams))) return null;
  const { rows: ids } = await sql<{ reset_id: string; user_id: string }>`
    select reset_id, user_id from device_chain_history
    where entry->>'root_did' = ${rootDid} order by stored_at desc, reset_id limit 1
  `.execute(db);
  if (!ids[0]) return null;
  const { rows } = await sql<{ seq: number; entry_hash: string; entry: ChainEntry }>`
    select seq, entry_hash, entry from device_chain_history where reset_id = ${ids[0].reset_id} order by seq
  `.execute(db);
  if (rows.length === 0) return null;
  const last = rows[rows.length - 1];
  const entries = rows.map((r) => r.entry);
  return {
    userId: ids[0].user_id,
    rootDid,
    entries: since === undefined ? entries : entries.filter((e) => e.seq > since),
    head: { seq: last.seq, hash: last.entry_hash },
    retired: true,
  };
}

/**
 * Called by `deleteUser` inside the transaction that deletes the account: when a team names the chain's DID, copy the
 * chain to `device_chain_history` (reset_id `deleted:<userId>`), so it stays readable by DID. Idempotent.
 * The caller has applied a due new identity first (`applyDueResets`).
 */
export async function retainChainOfDeletedUser(trx: Trx, userId: string): Promise<boolean> {
  const { rows } = await sql<{ root_did: string | null }>`select root_did from users where id = ${userId} for update`.execute(trx);
  const did = rows[0]?.root_did;
  if (!did) return false;
  if ((await teamsNaming(trx, did)).length === 0) return false;
  await sql`
    insert into device_chain_history (reset_id, user_id, seq, entry_hash, entry, stored_at)
    select ${'deleted:' + userId}, user_id, seq, entry_hash, entry, stored_at from device_chain_entries where user_id = ${userId}
    on conflict do nothing
  `.execute(trx);
  return true;
}

/**
 * After a team's records are deleted: remove the retained chains of the DIDs it named that no other team names.
 * Returns the number of DIDs purged.
 */
export async function purgeRetainedChains(trx: Trx, dids: string[]): Promise<number> {
  let n = 0;
  for (const did of dids) {
    if ((await teamsNaming(trx, did)).length > 0) continue;
    await sql`delete from device_chain_history where entry->>'root_did' = ${did}`.execute(trx);
    n += 1;
  }
  return n;
}

/** The admin DIDs a team's stored lists and anchors name (before the team's records are deleted). */
export async function didsNamedByTeam(trx: Trx, teamId: string): Promise<string[]> {
  const { rows } = await sql<{ did: string }>`
    select list->>'admin_did' as did from team_member_lists where team_id = ${teamId}
    union select list->'handover'->>'admin_did' from team_member_lists where team_id = ${teamId}
    union select anchor->>'admin_did' from team_anchors where team_id = ${teamId}
  `.execute(trx);
  return rows.map((r) => r.did).filter((d): d is string => typeof d === 'string');
}

/** The verified chain state of an account, for sign-in. Null when the account has no chain. */
export async function verifiedStateOf(userId: string): Promise<{ rootDid: string; state: ChainState } | null> {
  await applyDueResets(userId); // a due request for a new root DID takes effect before anything is verified
  const { rows } = await sql<{ root_did: string | null }>`select root_did from users where id = ${userId}`.execute(getDb());
  const rootDid = rows[0]?.root_did;
  if (!rootDid) return null;
  const { entries } = await loadEntries(getDb(), userId);
  if (entries.length === 0) return null;
  return { rootDid, state: await verifyChain({ expectedRootDid: rootDid, entries }) };
}

/**
 * Write the derived device rows from a verified state, and end the sessions of
 * every removed device in the same transaction ("Removing a device
 * deletes its sessions … in the same transaction").
 */
async function deriveDevices(trx: Trx, userId: string, state: ChainState): Promise<void> {
  for (const d of Object.values(state.devices)) {
    const check = d.check === null ? null : JSON.stringify(d.check);
    const { rows } = await sql<{ user_id: string }>`
      insert into devices (key_id, user_id, sign_pub, read_pub, kind, label, "check", added_seq, removed_seq)
      values (${d.key_id}, ${userId}, ${d.sign_pub}, ${d.read_pub}, ${d.kind}, ${d.label},
              ${check}::jsonb, ${d.added_seq}, ${d.removed_seq})
      on conflict (key_id) do update
        set "check" = excluded."check", removed_seq = excluded.removed_seq
        where devices.user_id = excluded.user_id and devices.retired_reset_id is null
      returning user_id
    `.execute(trx);
    // No row back: the key belongs to another account's chain, or to an old chain of this account
    // that a new root DID retired (key_id stays globally unique; a new chain needs fresh keys).
    if (!rows[0]) refuse(409, 'KEY_REUSED', 'this device key belongs to another or an earlier identity');
    if (d.removed_seq !== null) {
      await sql`delete from sessions where kind = 'device' and device_key_id = ${d.key_id}`.execute(trx);
      // The phone's own passkey, and every dashboard passkey this device approved: they end with it.
      await sql`delete from passkeys where kind in ('app', 'dashboard') and registered_by_key_id = ${d.key_id} and user_id = ${userId}`.execute(trx);
      // A removed phone gets no notification again (its subscription is deleted in the same transaction).
      await sql`delete from push_subscriptions where key_id = ${d.key_id}`.execute(trx);
    }
  }
}

async function insertEntry(trx: Trx, userId: string, entry: ChainEntry, hash: string): Promise<void> {
  try {
    await sql`
      insert into device_chain_entries (user_id, seq, entry_hash, entry, stored_at)
      values (${userId}, ${entry.seq}, ${hash}, ${JSON.stringify(entry)}::jsonb, ${nowSec()})
    `.execute(trx);
  } catch (err) {
    // The unique index on a `rotate-root`'s new root key (migration 024): the same key is never in force at two accounts.
    if (isUniqueViolation(err) && (err as { constraint?: string }).constraint === 'device_chain_entries_new_root_idx') {
      refuse(409, 'ROOT_KEY_TAKEN', 'this recovery key is already used by another identity');
    }
    if (isUniqueViolation(err)) refuse(409, 'CHAIN_HEAD_MOVED', 'another entry was stored at this seq; fetch the chain');
    throw err;
  }
}

/**
 * ROOT_KEY_TAKEN: a root key (public, 32 bytes base64url) that is, or was, the root of ANOTHER account
 * cannot become the root of this one. Root public keys are not secret (they sit in every chain), so
 * without this an account could take over another account's key as its own root and make the
 * recovery lookup by that key ambiguous. Checked for a `rotate-root`'s `new_root` and for a
 * `genesis`'s root DID; the unique index of migration 024 backs the first case against a race.
 */
export async function refuseTakenRootKey(db: Trx | ReturnType<typeof getDb>, userId: string, rootPub: string): Promise<void> {
  let did: string;
  try {
    did = encodeDidKey(b64uBytesOf(rootPub));
  } catch {
    return; // not a key: verifyChain refuses it
  }
  const { rows: asFirst } = await sql<{ id: string }>`select id from users where root_did = ${did} and id <> ${userId} limit 1`.execute(db);
  const { rows: asRotated } = await sql<{ user_id: string }>`
    select user_id from device_chain_entries
    where entry->>'op' = 'rotate-root' and entry->>'new_root' = ${rootPub} and user_id <> ${userId} limit 1
  `.execute(db);
  if (asFirst[0] || asRotated[0]) refuse(409, 'ROOT_KEY_TAKEN', 'this recovery key is already used by another identity');
}

function b64uBytesOf(s: string): Uint8Array {
  return Uint8Array.from(Buffer.from(s, 'base64url'));
}

/** The base64url root public key of a `did:key`, or null. */
function rootPubOfDid(did: string): string | null {
  try {
    return Buffer.from(decodeDidKey(did)).toString('base64url');
  } catch {
    return null;
  }
}

/** A phone is stored in the same transaction as its passkey (table `passkeys`). */
async function insertPhonePasskey(trx: Trx, userId: string, keyId: string, p: ParsedPasskey): Promise<void> {
  try {
    await sql`
      insert into passkeys (credential_id, user_id, kind, origin, public_key, sign_count, registered_by_key_id, created_at)
      values (${p.reg.cred_id}, ${userId}, 'app', ${p.origin}, ${p.reg.pub}, ${p.signCount}, ${keyId}, ${nowSec()})
    `.execute(trx);
  } catch (err) {
    if (isUniqueViolation(err)) refuse(409, 'PASSKEY_TAKEN', 'this passkey is already registered');
    throw err;
  }
}

/**
 * Store a `genesis` with a one-time enrolment code.
 * Sets users.root_did, and users.did = root_did with the old DID in previous_did.
 */
export async function appendGenesis(rawEntry: unknown, enrolmentCode: unknown, rawPasskey?: unknown): Promise<{ userId: string; head: ChainHead }> {
  const entry = validateEntryShape(rawEntry);
  if (entry.op !== 'genesis') refuse(400, 'BAD_OP', 'only a genesis entry is stored with an enrolment code');
  refusePasskeyOnComputer(entry, []);
  // A phone creates the identity only with its passkey registration, made at the app address, for this device key.
  let phone: ParsedPasskey | null = null;
  if (entry.device?.kind === 'approve-app') {
    if (!PHONE_GENESIS_ENABLED) refuse(409, 'PHONE_GENESIS_OFF', 'an identity is not created on a phone; a phone joins with an add from a device that is already in the chain');
    phone = parseRegistration(rawPasskey);
    matchRegistration(phone, entry.device.key_id, entry.device.check);
  }
  if (typeof enrolmentCode !== 'string' || enrolmentCode.length === 0 || enrolmentCode.length > 128) {
    refuse(403, 'ENROLMENT_CODE_INVALID', 'enrolment code missing or malformed');
  }
  const codeHash = hashEnrolmentCode(enrolmentCode);

  return getDb().transaction().execute(async (trx) => {
    // Lock order is users, then the code (applyOne in identity-reset.ts takes the same order, so the two cannot deadlock).
    const { rows: peek } = await sql<{ user_id: string }>`select user_id from enrolment_codes where code_hash = ${codeHash}`.execute(trx);
    if (peek[0]) await sql`select id from users where id = ${peek[0].user_id} for update`.execute(trx);
    const { rows: codes } = await sql<{ user_id: string; expires_at: number; used_at: number | null; bound_key_id: string | null }>`
      select user_id, expires_at, used_at, bound_key_id from enrolment_codes where code_hash = ${codeHash} for update
    `.execute(trx);
    const code = codes[0];
    if (!code) refuse(403, 'ENROLMENT_CODE_INVALID', 'unknown enrolment code');
    if (code.used_at !== null) refuse(409, 'ENROLMENT_CODE_USED', 'this enrolment code was already used');
    if (code.expires_at <= nowSec()) refuse(403, 'ENROLMENT_CODE_EXPIRED', 'this enrolment code has expired');

    // A code issued by Connect (20.18) is bound to the gateway's key: the genesis must admit exactly that key.
    // Refused before the code is used, so the real gateway can still use it.
    if (code.bound_key_id !== null && entry.device?.key_id !== code.bound_key_id) {
      refuse(403, 'ENROLMENT_KEY_MISMATCH', 'this enrolment code is bound to another device key');
    }

    const { rows: users } = await sql<{ id: string; root_did: string | null; status: string }>`
      select id, root_did, status from users where id = ${code.user_id} for update
    `.execute(trx);
    const user = users[0];
    if (!user) refuse(403, 'ENROLMENT_CODE_INVALID', 'account not found');
    if (user.status === 'suspended') refuse(403, 'ACCOUNT_SUSPENDED', 'account suspended');
    const existing = await loadEntries(trx, user.id);
    if (user.root_did || existing.head) refuse(409, 'CHAIN_EXISTS', 'this account already has a device chain');
    // A root DID that a new root DID took effect for is retired for good (a review finding): reusing it would
    // name the old identity again, with the mandates, tickets and approver entries that still carry it.
    const { rows: retired } = await sql<{ n: string }>`select count(*)::text as n from identity_resets where state = 'applied' and old_root_did = ${entry.root_did}`.execute(trx);
    if (Number(retired[0].n) > 0) refuse(409, 'ROOT_DID_RETIRED', 'this root DID was given up by a new root DID and cannot be used again');

    // A DID whose chain is kept as history (a team's list history still needs it as it was) can never be enrolled again.
    if (await isRootDidInHistory(trx, entry.root_did)) refuse(409, 'ROOT_DID_RETIRED', 'a chain of this root DID is kept as history and cannot be started again');

    // The mirror of ROOT_KEY_TAKEN for a rotate-root: a new identity cannot start on a key that is another account's rotated root.
    const genesisPub = rootPubOfDid(entry.root_did);
    if (genesisPub) await refuseTakenRootKey(trx, user.id, genesisPub);

    const state = await verifyChain({ expectedRootDid: entry.root_did, entries: [entry] });
    const hash = state.hashes[0];

    await sql`update enrolment_codes set used_at = ${nowSec()} where code_hash = ${codeHash}`.execute(trx);
    try {
      await sql`
        update users set root_did = ${entry.root_did}, previous_did = did, did = ${entry.root_did}
        where id = ${user.id}
      `.execute(trx);
    } catch (err) {
      if (isUniqueViolation(err)) refuse(409, 'ROOT_DID_TAKEN', 'this root DID belongs to another account');
      throw err;
    }
    await insertEntry(trx, user.id, entry, hash);
    await deriveDevices(trx, user.id, state);
    if (phone && entry.device) await insertPhonePasskey(trx, user.id, entry.device.key_id, phone);
    return { userId: user.id, head: { seq: 0, hash } };
  });
}

/** What a caller proved about itself. Each member is set only when that session was presented and valid. */
export interface AppendAuth {
  /** A device session (bearer token). */
  device?: { userId: string } | null;
  /** A dashboard session opened from an email link. */
  emailLink?: { userId: string } | null;
}

/** Entries the root key signs: `signer: "root"`, `reset` and `rotate-root` (3.2). */
export function isRootSignedEntry(entry: ChainEntry): boolean {
  return entry.signer === 'root' || entry.op === 'reset' || entry.op === 'rotate-root';
}

/**
 * Append one entry after genesis, under the session the plan requires for it
 * (who may append which entry):
 * - root-signed (incl. `reset`, `rotate-root`): an email-link session of the
 *   account, in addition to the root signature that verifyChain checks
 *   ("code AND email link"). A device session is not enough, and is not needed:
 *   after a total loss there is no device yet.
 * - device-signed `add`, `remove`, `set`: a device session of that account.
 * 409 CHAIN_HEAD_MOVED (with the current head) when the entry is not for the next seq.
 */
/**
 * A root-signed `set` (recovery code + email link) only ADDS a Touch ID key to a computer that has none: never replaces or
 * clears a check key, never for a phone, and never with a key another active device already holds. `devices` is the account's
 * active devices BEFORE the entry (the `devices` table). Used at stage (recovery.ts) and again at append.
 */
export function refuseRootSetUnlessAdd(entry: ChainEntry, devices: Array<{ key_id: string; kind: string; check: CheckKey | null }>): void {
  if (entry.op !== 'set' || entry.signer !== 'root') return;
  if (!entry.check || entry.check.type !== 'platform') refuse(400, 'BAD_OP', 'a root-signed set only adds a computer\'s platform check key');
  const target = devices.find((d) => d.key_id === entry.target);
  if (!target || target.kind !== 'gateway') refuse(400, 'BAD_OP', 'a root-signed set adds a check key to a computer only');
  if (target.check !== null) refuse(400, 'BAD_OP', 'a root-signed set only adds a check key to a computer that has none; it never replaces one');
  const pub = entry.check.pub;
  if (devices.some((d) => d.key_id !== target.key_id && d.check?.pub === pub)) refuse(400, 'BAD_OP', 'this check key already belongs to another device');
}

/**
 * A device's kind is bound to its check key at enrolment (recheck R5 F2): a passkey (`webauthn`) is a phone's check key,
 * made at the phone app's address, and only an `approve-app` may carry one. A device that calls itself a computer
 * (`gateway`) with a passkey would get a computer's session without the phone's route list and idle limit, so it is
 * refused, and so is a `set` that would give a computer a passkey. Checked for every entry that admits a device or
 * changes a check key (`genesis`, `add`, `reset`, `set`). `devices` is the account's active devices before the entry.
 */
export function refusePasskeyOnComputer(entry: ChainEntry, devices: Array<{ key_id: string; kind: string }>): void {
  if (entry.device && entry.device.kind !== 'approve-app' && entry.device.check?.type === 'webauthn') {
    refuse(400, 'DEVICE_KIND_MISMATCH', 'a device with a passkey is admitted as a phone only, never as a computer');
  }
  if (entry.op === 'set' && entry.check?.type === 'webauthn' && entry.target !== null) {
    const target = devices.find((d) => d.key_id === entry.target);
    if (target && target.kind !== 'approve-app') refuse(400, 'DEVICE_KIND_MISMATCH', 'a computer never gets a passkey as its check key');
  }
}

export async function appendEntry(rawEntry: unknown, auth: AppendAuth, opts: { pairingId?: unknown } = {}): Promise<{ head: ChainHead }> {
  const entry = validateEntryShape(rawEntry);
  if (entry.op === 'genesis') refuse(409, 'CHAIN_EXISTS', 'this account already has a device chain');
  let userId: string;
  if (isRootSignedEntry(entry)) {
    if (!auth.emailLink) {
      refuse(403, 'EMAIL_LINK_REQUIRED', 'an entry signed by the recovery code needs an email-link session of this account');
    }
    userId = auth.emailLink.userId;
  } else {
    if (!auth.device) refuse(401, 'DEVICE_SESSION_REQUIRED', 'a device session of this identity is required');
    userId = auth.device.userId;
  }
  // A root-signed entry never admits a phone: the passkey rule belongs to the device-signed `add` below (and `reset` has its own refusal in recovery.ts).
  if (isRootSignedEntry(entry) && entry.device?.kind === 'approve-app') {
    refuse(400, 'PASSKEY_REQUIRED', 'a phone is admitted by a granting device, together with its passkey registration');
  }
  await applyDueResets(userId); // lazily, before the chain is read: a due new root DID has no chain to extend

  const result = await getDb().transaction().execute(async (trx) => {
    const { rows: users } = await sql<{ root_did: string | null }>`
      select root_did from users where id = ${userId} for update
    `.execute(trx);
    const rootDid = users[0]?.root_did;
    if (!rootDid) refuse(409, 'NO_CHAIN', 'this account has no device chain');
    const { entries, head } = await loadEntries(trx, userId);
    if (!head) refuse(409, 'NO_CHAIN', 'this account has no device chain');
    if (entry.seq <= head.seq) {
      refuse(409, 'CHAIN_HEAD_MOVED', 'the chain has moved on; fetch it and sign again', { head });
    }
    // Devices to tell about a root-signed entry: every one active before it.
    const { rows: before } = await sql<{ key_id: string; kind: string; check: CheckKey | null; label: string }>`
      select key_id, kind, "check", label from devices where user_id = ${userId} and removed_seq is null
    `.execute(trx);
    refuseRootSetUnlessAdd(entry, before);
    refusePasskeyOnComputer(entry, before);
    // The AS's own head is the stored head: a chain that does not extend it is refused.
    const state = await verifyChain({ expectedRootDid: rootDid, entries: [...entries, entry], storedHead: head });
    const hash = state.hashes[entry.seq];
    if (entry.op === 'rotate-root' && entry.new_root) await refuseTakenRootKey(trx, userId, entry.new_root);
    // One label names one active device: case-insensitive after NFC and trim. A `genesis` cannot collide and a
    // `set` changes no label, so only an `add` can.
    if (entry.op === 'add' && entry.device) {
      const norm = (l: string) => l.normalize('NFC').trim().toLowerCase();
      const wanted = norm(entry.device.label);
      const clash = Object.values(state.devices).some((d) => d.removed_seq === null && d.key_id !== entry.device!.key_id && norm(d.label) === wanted);
      if (clash) refuse(409, 'LABEL_TAKEN', 'another active device of this identity already has this label');
    }
    // A phone's check key is its passkey, made at the app address and stored with the `add`. A `set` that gave a
    // phone another check key would put a passkey in force that never passed that guard.
    if (entry.op === 'set' && entry.check !== null && entry.target !== null && state.devices[entry.target]?.kind === 'approve-app') {
      refuse(400, 'PASSKEY_REQUIRED', 'a phone gets a new passkey by being paired again, not by a `set`');
    }
    let phonePasskey: ParsedPasskey | null = null;
    if (entry.op === 'add' && entry.device?.kind === 'approve-app') {
      // The new phone stored its registration under the pairing id; only that mailbox, of this person, still open.
      const pairingId = opts.pairingId;
      if (typeof pairingId !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(pairingId)) {
        refuse(400, 'PASSKEY_REQUIRED', 'a phone is admitted only together with the pairing id under which its passkey registration was stored');
      }
      const { rows: boxes } = await sql<{ user_id: string; expires_at: number; passkey: unknown }>`
        select user_id, expires_at, passkey from pairing_mailboxes where pairing_id = ${pairingId} for update
      `.execute(trx);
      const box = boxes[0];
      if (!box || box.user_id !== userId || box.expires_at <= nowSec() || !box.passkey) {
        refuse(400, 'PASSKEY_REQUIRED', 'no passkey registration was stored under this pairing id for this person');
      }
      phonePasskey = parseRegistration(box.passkey);
      matchRegistration(phonePasskey, entry.device.key_id, entry.device.check);
    }
    let closedResets: Array<{ id: string; effective_at: number }> = [];
    await insertEntry(trx, userId, entry, hash);
    // A root-signed entry (recovery code AND email link) shows the person has the code: an open request
    // for a new root DID would otherwise wipe the chain just recovered, 72 hours later. It is closed here.
    // cancelled_by_key_id stays null: it is not a device's cancel and does not count towards an override.
    if (isRootSignedEntry(entry)) {
      const { rows: closed } = await sql<{ id: string; effective_at: number }>`
        update identity_resets set state = 'cancelled', cancelled_at = ${nowSec()}
        where user_id = ${userId} and state = 'open' returning id, effective_at
      `.execute(trx);
      closedResets = closed;
    }
    // For a `reset` this ends the sessions of every old device in this same transaction.
    await deriveDevices(trx, userId, state);
    if (phonePasskey && entry.device) await insertPhonePasskey(trx, userId, entry.device.key_id, phonePasskey);
    const removedDevices = Object.values(state.devices).filter((d) => d.removed_seq === entry.seq);
    const removed = removedDevices.map((d) => d.key_id);
    const touchIdFor = entry.op === 'set' && entry.signer === 'root' ? before.find((d) => d.key_id === entry.target)?.label ?? null : null;
    return { head: { seq: entry.seq, hash }, recipients: before.map((r) => r.key_id), removed, removedDevices, closedResets, touchIdFor };
  });

  // The account's email: one mail per stored change, after the commit; a failed send never undoes it.
  const at = Math.floor(Date.now() / 1000);
  if (entry.op === 'add' && entry.device) {
    await sendDeviceEventMail(userId, { type: 'added', label: entry.device.label, kind: entry.device.kind, at });
  } else if (entry.op === 'remove') {
    for (const d of result.removedDevices) await sendDeviceEventMail(userId, { type: 'removed', label: d.label, kind: d.kind, at });
  } else if (entry.op === 'rotate-root') {
    await sendDeviceEventMail(userId, { type: 'recovery-replaced', at });
  } else if (entry.op === 'reset') {
    await sendDeviceEventMail(userId, { type: 'reset', at, newDevice: entry.device?.label ?? null });
  } else if (entry.op === 'set' && entry.signer === 'root' && result.touchIdFor !== null) {
    await sendDeviceEventMail(userId, { type: 'touch-id-on', label: result.touchIdFor, at });
  }

  // After the commit, never inside it: a notice for an entry that was not stored must not exist.
  for (const c of result.closedResets) {
    // The person has the code: the open request for a new root DID is closed. Every device is told.
    const { rows: u } = await sql<{ email: string }>`select email from users where id = ${userId}`.execute(getDb());
    await notifyIdentityReset({ userId, kind: 'cancelled', resetId: c.id, effectiveAt: c.effective_at, recipientKeyIds: result.recipients, accountEmail: u[0]?.email ?? '' });
  }
  if (isRootSignedEntry(entry)) {
    await notifyDevicesOfRootSignedEntry({
      userId, op: entry.op, seq: entry.seq, entryHash: result.head.hash,
      recipientKeyIds: result.recipients, removedKeyIds: result.removed,
      ...(result.touchIdFor !== null ? { targetLabel: result.touchIdFor } : {}),
    });
  }
  return { head: result.head };
}

/**
 * Append a device-signed `add`, `remove` or `set` for the account of a device
 * session. Kept for callers that only hold a device session.
 */
export async function appendDeviceEntry(rawEntry: unknown, session: { userId: string }): Promise<{ head: ChainHead }> {
  return appendEntry(rawEntry, { device: session });
}
