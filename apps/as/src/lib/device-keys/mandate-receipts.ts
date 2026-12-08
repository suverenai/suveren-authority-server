/**
 * Mandate receipts (device-keys plan 4.4, DEC-23; build step 13, AS side).
 *
 * A gateway that received a grant answers with `{ receipt, sig }`
 * (`suveren-mandate-receipt`, signed by its device key). The AS only carries it: it
 * checks that the receipt is the session's own gateway's, that it verifies against the
 * owner's chain, and that it names the grant stored for that version (`grant_hash`).
 * The phone verifies the signature again before it shows "received". A receipt is
 * stored once per (mandate, version, gateway); the very same receipt again answers as
 * stored, a different one is refused (a gateway's receipt is not replaced).
 */
import { sql } from 'kysely';
import { verifyReceipt, type MandateReceipt } from '@humanagencyp/hap-core/device-keys';
import { getDb } from '../db';
import { verifiedStateOf } from './chain-store';
import { grantsOfMandate, grantsVisibleTo } from './mandate-grants';
import { refuse } from './errors';

export interface StoredReceipt {
  mandateId: string;
  mandateVersion: number;
  keyId: string;
  grantHash: string;
  receipt: MandateReceipt;
  sig: string;
  storedAt: number;
}

export async function storeReceipt(args: { userId: string; sessionKeyId: string; mandateId: string; env: { receipt: unknown; sig: unknown } }): Promise<{ status: 200 | 201; stored: StoredReceipt }> {
  const { env } = args;
  if (typeof env.receipt !== 'object' || env.receipt === null || Array.isArray(env.receipt)) refuse(400, 'MALFORMED', 'receipt must be an object');
  if (typeof env.sig !== 'string' || env.sig.length === 0) refuse(400, 'MALFORMED', 'sig must be a string');

  const verified = await verifiedStateOf(args.userId);
  if (!verified) refuse(403, 'NOT_ACTIVE', 'this account has no device chain');

  // The grant the receipt answers: a stored grant or change of THIS mandate, of the owner.
  const raw = env.receipt as Record<string, unknown>;
  const rows = await grantsOfMandate(args.mandateId);
  if (rows.some((r) => r.op === 'revoke')) refuse(409, 'MANDATE_REVOKED', 'this mandate was revoked; a revocation is final');
  const grant = rows.find((r) => r.op !== 'revoke' && r.mandateVersion === raw.mandate_version);
  if (!grant) refuse(404, 'GRANT_NOT_FOUND', 'no grant is stored for the version this receipt names');
  if (grant.userId !== args.userId) refuse(403, 'NOT_AUTHORIZED_FOR_MANDATE', 'this mandate is not yours');

  let receipt: MandateReceipt;
  try {
    receipt = await verifyReceipt(env, { chain: verified.state, grant: grant.grant });
  } catch (e) {
    const code = (e as { name?: string; code?: string })?.name === 'DeviceKeysError' ? (e as { code: string }).code : null;
    if (!code) throw e;
    refuse(code === 'MALFORMED' ? 400 : code === 'CHAIN_AHEAD' || code === 'GRANT_MISMATCH' ? 409 : 403, code, `receipt refused: ${(e as Error).message}`);
  }
  // The receipt is the gateway's own: signed by the key of the session that sends it.
  if (receipt.key_id !== args.sessionKeyId) refuse(403, 'DEVICE_MISMATCH', 'a receipt is stored by the gateway that signed it');
  // The receiving device is a computer that gates tool calls; a phone does not receive mandates this way.
  const { rows: dev } = await sql<{ kind: string }>`select kind from devices where key_id = ${receipt.key_id}`.execute(getDb());
  if (dev[0]?.kind !== 'gateway') refuse(403, 'DEVICE_KIND_NOT_ALLOWED', 'only a gateway answers a grant with a receipt');

  const now = Math.floor(Date.now() / 1000);
  const { rows: ins } = await sql<{ mandate_id: string }>`
    insert into mandate_receipts (mandate_id, mandate_version, key_id, user_id, grant_hash, receipt, sig, stored_at)
    values (${args.mandateId}, ${receipt.mandate_version}, ${receipt.key_id}, ${args.userId}, ${receipt.grant_hash}, ${JSON.stringify(receipt)}::jsonb, ${env.sig}, ${now})
    on conflict (mandate_id, mandate_version, key_id) do nothing returning mandate_id
  `.execute(getDb());
  const stored: StoredReceipt = { mandateId: args.mandateId, mandateVersion: receipt.mandate_version, keyId: receipt.key_id, grantHash: receipt.grant_hash, receipt, sig: env.sig, storedAt: now };
  if (ins[0]) return { status: 201, stored };
  const { rows: old } = await sql<{ receipt: MandateReceipt; sig: string; stored_at: string | number }>`
    select receipt, sig, stored_at from mandate_receipts where mandate_id = ${args.mandateId} and mandate_version = ${receipt.mandate_version} and key_id = ${receipt.key_id}
  `.execute(getDb());
  if (old[0].sig !== env.sig) refuse(409, 'RECEIPT_EXISTS', 'this gateway already answered this version; a receipt is not replaced');
  return { status: 200, stored: { ...stored, storedAt: Number(old[0].stored_at) } };
}

/** The receipts of a mandate, for a caller who may see its grants. */
export async function receiptsVisibleTo(callerUserId: string, mandateId: string): Promise<StoredReceipt[]> {
  if ((await grantsVisibleTo(callerUserId, mandateId)).length === 0) return [];
  const { rows } = await sql<{ mandate_version: number; key_id: string; grant_hash: string; receipt: MandateReceipt; sig: string; stored_at: string | number }>`
    select mandate_version, key_id, grant_hash, receipt, sig, stored_at from mandate_receipts where mandate_id = ${mandateId} order by mandate_version, stored_at
  `.execute(getDb());
  return rows.map((r) => ({ mandateId, mandateVersion: r.mandate_version, keyId: r.key_id, grantHash: r.grant_hash, receipt: r.receipt, sig: r.sig, storedAt: Number(r.stored_at) }));
}
