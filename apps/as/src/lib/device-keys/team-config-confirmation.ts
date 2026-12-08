/**
 * C6 (security plan): a team's caps and approvers change only with the admin's own device signature.
 *
 * Reuses the change-confirmation channel (change-confirmations.ts) and adds the one thing it leaves to the
 * gateway: here the Authority Server itself must refuse, so it checks the answer too. A change is allowed when,
 * for the request id the admin names:
 *   - the request is the admin's own, unexpired, and answered `allow`;
 *   - the answer's `change_hash` is the hash of THIS change ({@link teamConfigChangeHash}), so a confirmation of
 *     one change cannot be used for another;
 *   - the answering device is still an active device of the admin, its signature over the answer verifies, and
 *     its WebAuthn check over the answer verifies against the check key stored for it.
 * The request is consumed (deleted) in the same step: one confirmation, one change.
 *
 * What the phone shows for the hash is the client's business; the hash is defined here:
 *   hex(sha256(signedBytes({ typ: 'suveren-team-config-change', v: 1, team_id, profile_id, change })))
 * where `change` is the PUT body as the admin sends it, or null for a delete.
 */
import { sql } from 'kysely';
import { b64uBytes, objectHash, signedBytes, verifyCheck, verifyEd25519, type CheckKey } from '@humanagencyp/hap-core/device-keys';
import { getDb } from '../db';
import { refuse } from './errors';
import { checkRequestId } from './change-confirmations';

export const TEAM_CONFIG_CHANGE_TYP = 'suveren-team-config-change';

export async function teamConfigChangeHash(teamId: string, profileId: string, change: unknown): Promise<string> {
  const h = await objectHash({ typ: TEAM_CONFIG_CHANGE_TYP, v: 1, team_id: teamId, profile_id: profileId, change: change ?? null });
  return h.startsWith('sha256:') ? h.slice(7) : h;
}

interface AnsweredRow {
  user_id: string;
  expires_at: number | string;
  answer: { root_did: string; key_id: string; change_hash: string; decision: string } | null;
  answer_sig: string | null;
  answer_check: unknown;
}

/** Refuses (DeviceRouteError) unless the named request confirms exactly this change; consumes it when it does. */
export async function consumeTeamConfigConfirmation(args: { adminUserId: string; requestId: unknown; teamId: string; profileId: string; change: unknown }): Promise<void> {
  if (args.requestId === undefined || args.requestId === null || args.requestId === '') {
    refuse(403, 'DEVICE_CONFIRMATION_REQUIRED', 'Confirm this change on your phone first.');
  }
  const id = checkRequestId(args.requestId);
  const { rows } = await sql<AnsweredRow>`select user_id, expires_at, answer, answer_sig, answer_check from change_confirmations where request_id = ${id}`.execute(getDb());
  const r = rows[0];
  const now = Math.floor(Date.now() / 1000);
  if (!r || r.user_id !== args.adminUserId || Number(r.expires_at) <= now || !r.answer) {
    refuse(403, 'DEVICE_CONFIRMATION_REQUIRED', 'No confirmed request of yours matches this change.');
  }
  const answer = r.answer!;
  if (answer.decision !== 'allow') refuse(403, 'DEVICE_CONFIRMATION_DENIED', 'The change was not allowed on the device.');
  if (answer.change_hash !== (await teamConfigChangeHash(args.teamId, args.profileId, args.change))) {
    refuse(403, 'DEVICE_CONFIRMATION_MISMATCH', 'The confirmation is for another change.');
  }
  const { rows: devs } = await sql<{ sign_pub: string; check: CheckKey | null; removed_seq: number | null; user_id: string }>`
    select sign_pub, "check", removed_seq, user_id from devices where key_id = ${answer.key_id}
  `.execute(getDb());
  const dev = devs[0];
  if (!dev || dev.user_id !== args.adminUserId || dev.removed_seq !== null || !dev.check) {
    refuse(403, 'DEVICE_CONFIRMATION_MISMATCH', 'The device that confirmed is no longer one of your active devices.');
  }
  const sig = r.answer_sig;
  let sigOk = false;
  try {
    sigOk = typeof sig === 'string' && (await verifyEd25519(b64uBytes(dev!.sign_pub, 32, 'sign_pub'), signedBytes(answer), b64uBytes(sig, 64, 'sig')));
  } catch {
    sigOk = false;
  }
  if (!sigOk || r.answer_check === null || !(await verifyCheck(dev!.check!, await objectHash(answer), r.answer_check))) {
    refuse(403, 'DEVICE_CONFIRMATION_MISMATCH', 'The confirmation does not verify.');
  }
  // One confirmation, one change. If another request consumed it first, nothing is left to delete.
  const gone = await sql`delete from change_confirmations where request_id = ${id} and user_id = ${args.adminUserId}`.execute(getDb());
  if (!gone.numAffectedRows || Number(gone.numAffectedRows) === 0) refuse(403, 'DEVICE_CONFIRMATION_REQUIRED', 'This confirmation was already used.');
}
