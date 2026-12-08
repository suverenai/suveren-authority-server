/**
 * Proposal content encrypted to every device (device-keys plan 5; build step 8, AS side).
 *
 * The content encryption is v0.8's, unchanged. Only the set of wraps grows: one wrap per ACTIVE device of
 * each reader, kept beside the proposal as `content_device_keys` (`{ "<key_id>": { ct, enc } }`), and the
 * card context as a second opaque ciphertext, `content_context`.
 *
 * The AS never reads a wrap and never reads the context. It checks SHAPE and WHO:
 * - a wrap whose key id is not an active device of a reader of the proposal is refused (`PROPOSAL_APPROVERS_INVALID`);
 * - a re-wrap (`POST /api/proposals/:id/wraps`) adds wraps for other active devices of the CALLER only; a wrap for
 *   another person's device is refused (`WRAP_NOT_YOURS`), a wrap already stored is never replaced;
 * - a device session reads back its own wrap only; cookie and API-key callers get today's body exactly.
 *
 * Nothing here writes or reads while SUVEREN_DEVICE_KEYS is off: the callers check the flag.
 */
import { sql } from 'kysely';
import { MAX_ACTIVE_DEVICES } from '@humanagencyp/hap-core/device-keys';
import { MAX_CONTENT_RECIPIENTS } from '../proposal-content';
import { getDb, type Executor } from '../db';
import { refuse } from './errors';

/**
 * The wire contract allows up to MAX_CONTENT_RECIPIENTS (50) readers, and a chain holds at most MAX_ACTIVE_DEVICES (5)
 * active devices, so a proposal can legitimately carry 50 × 5 wraps. The cap equals that product; the gateway needs no
 * pre-check of its own.
 */
export const MAX_DEVICE_WRAPS = MAX_CONTENT_RECIPIENTS * MAX_ACTIVE_DEVICES;
/** The card context is a few kilobytes of display rules and one linked record; 64 KB of base64url is a hard ceiling. */
export const MAX_CONTEXT_CHARS = 64 * 1024;
const MAX_WRAP_CHARS = 512;
const B64U = /^[A-Za-z0-9_-]+$/;
const KEY_ID = /^[A-Za-z0-9_-]{43}$/;

export interface Wrap {
  ct: string;
  enc: string;
}

function wrapOf(x: unknown, keyId: string): Wrap {
  if (typeof x !== 'object' || x === null || Array.isArray(x)) refuse(400, 'PROPOSAL_NOT_ENCRYPTED', `content.device_keys.${keyId} must be { ct, enc }`);
  const o = x as Record<string, unknown>;
  const members = Object.keys(o).sort();
  if (members.length !== 2 || members[0] !== 'ct' || members[1] !== 'enc') refuse(400, 'PROPOSAL_NOT_ENCRYPTED', `content.device_keys.${keyId} is exactly { ct, enc }`);
  for (const k of ['ct', 'enc'] as const) {
    const v = o[k];
    if (typeof v !== 'string' || v.length === 0 || v.length > MAX_WRAP_CHARS || !B64U.test(v)) {
      refuse(400, 'PROPOSAL_NOT_ENCRYPTED', `content.device_keys.${keyId}.${k} must be base64url`);
    }
  }
  return { ct: o.ct as string, enc: o.enc as string };
}

/** Shape of `content.device_keys`: key ids with `{ ct, enc }` wraps. Throws a refusal, never returns a partial result. */
export function deviceKeysOf(x: unknown): Record<string, Wrap> {
  if (typeof x !== 'object' || x === null || Array.isArray(x)) refuse(400, 'PROPOSAL_NOT_ENCRYPTED', 'content.device_keys must be an object of { key_id: { ct, enc } }');
  const entries = Object.entries(x as Record<string, unknown>);
  if (entries.length === 0) refuse(400, 'PROPOSAL_NOT_ENCRYPTED', 'content.device_keys names no device');
  if (entries.length > MAX_DEVICE_WRAPS) refuse(400, 'PROPOSAL_NOT_ENCRYPTED', `content.device_keys names more than ${MAX_DEVICE_WRAPS} devices`);
  const out: Record<string, Wrap> = {};
  for (const [keyId, w] of entries) {
    if (!KEY_ID.test(keyId)) refuse(400, 'PROPOSAL_NOT_ENCRYPTED', 'a content.device_keys name must be a device key id');
    out[keyId] = wrapOf(w, keyId);
  }
  return out;
}

/** Shape of `content.context`: one base64url string, opaque. */
export function contextOf(x: unknown): string {
  if (typeof x !== 'string' || x.length === 0 || !B64U.test(x)) refuse(400, 'PROPOSAL_NOT_ENCRYPTED', 'content.context must be a base64url string');
  if (x.length > MAX_CONTEXT_CHARS) refuse(413, 'PROPOSAL_CONTENT_TOO_LARGE', `content.context exceeds ${MAX_CONTEXT_CHARS} chars`);
  return x;
}

/** The owners of the named devices, active ones only. A key id missing from the answer is unknown or removed. */
async function activeOwners(keyIds: string[], db: Executor): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  if (keyIds.length === 0) return out;
  const { rows } = await sql<{ key_id: string; user_id: string }>`
    select key_id, user_id from devices where key_id in (${sql.join(keyIds)}) and removed_seq is null
  `.execute(db);
  for (const r of rows) out.set(r.key_id, r.user_id);
  return out;
}

/**
 * At submission: every wrap is for an active device of a reader of this proposal (the mandate owner, the
 * submitting person, a signed decider). The error code is the v0.8 one for a reader set that does not match.
 */
export async function checkSubmittedWraps(wraps: Record<string, Wrap>, readerUserIds: ReadonlySet<string>, db: Executor = getDb()): Promise<void> {
  const owners = await activeOwners(Object.keys(wraps), db);
  for (const keyId of Object.keys(wraps)) {
    const owner = owners.get(keyId);
    if (!owner || !readerUserIds.has(owner)) {
      refuse(400, 'PROPOSAL_APPROVERS_INVALID', 'content.device_keys carries a wrap for a key that is not an active device of a reader of this proposal.', { field: 'content.device_keys', key_id: keyId });
    }
  }
}

export interface StoredWraps {
  deviceKeys: Record<string, Wrap> | null;
  context: string | null;
}

/** The wraps and context of the given proposals, by id. Rows with neither are absent from the map. */
export async function wrapsOf(proposalIds: string[], db: Executor = getDb()): Promise<Map<string, StoredWraps>> {
  const out = new Map<string, StoredWraps>();
  if (proposalIds.length === 0) return out;
  const { rows } = await sql<{ id: string; content_device_keys: Record<string, Wrap> | null; content_context: string | null }>`
    select id, content_device_keys, content_context from proposals where id in (${sql.join(proposalIds)})
  `.execute(db);
  for (const r of rows) {
    if (r.content_device_keys !== null || r.content_context !== null) out.set(r.id, { deviceKeys: r.content_device_keys, context: r.content_context });
  }
  return out;
}

/**
 * `POST /api/proposals/:id/wraps`: a device that can open the content key (it holds a wrap of its own) adds wraps for
 * other active devices of the SAME person. The caller's person must be a reader of the proposal (the caller checks that).
 */
export async function addProposalWraps(args: { proposalId: string; userId: string; keyId: string; deviceKeys: unknown }): Promise<{ added: string[]; existing: string[] }> {
  const wraps = deviceKeysOf(args.deviceKeys);
  const owners = await activeOwners(Object.keys(wraps), getDb());
  for (const keyId of Object.keys(wraps)) {
    const owner = owners.get(keyId);
    if (!owner) refuse(409, 'DEVICE_KEYS_INVALID', 'a wrap is for a key that is not an active device', { key_id: keyId });
    if (owner !== args.userId) refuse(409, 'WRAP_NOT_YOURS', 'a wrap may only be added for another device of your own', { key_id: keyId });
  }
  return getDb().transaction().execute(async (trx) => {
    const { rows } = await sql<{ content_ciphertext: string | null; content_device_keys: Record<string, Wrap> | null }>`
      select content_ciphertext, content_device_keys from proposals where id = ${args.proposalId} for update
    `.execute(trx);
    const row = rows[0];
    if (!row) refuse(404, 'PROPOSAL_NOT_FOUND', 'no such proposal');
    // Content deleted by retention, or a proposal that never had device wraps: nothing to add to.
    if (row.content_ciphertext === null || row.content_device_keys === null) refuse(409, 'NO_DEVICE_WRAPS', 'this proposal carries no device wraps');
    // A device that cannot open the content key cannot hand it on.
    if (!row.content_device_keys[args.keyId]) refuse(403, 'NOT_A_READER_DEVICE', 'this device holds no wrap of this proposal, so it cannot add one for another device');
    const have = row.content_device_keys;
    const added: string[] = [];
    const existing: string[] = [];
    const merged = { ...have };
    for (const [k, w] of Object.entries(wraps)) {
      if (have[k]) { existing.push(k); continue; }   // never replaced
      merged[k] = w;
      added.push(k);
    }
    if (Object.keys(merged).length > MAX_DEVICE_WRAPS) refuse(400, 'PROPOSAL_NOT_ENCRYPTED', `a proposal carries at most ${MAX_DEVICE_WRAPS} device wraps`);
    if (added.length > 0) await sql`update proposals set content_device_keys = ${JSON.stringify(merged)}::jsonb where id = ${args.proposalId}`.execute(trx);
    return { added, existing };
  });
}
