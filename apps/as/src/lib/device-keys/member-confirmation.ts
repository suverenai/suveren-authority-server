/**
 * Support confirms a team admin's new root DID (DEC-62, C): the safety net behind
 * confirmMemberRootDid (approver-confirmation.ts), for the case that the admin who replaced their
 * own root DID cannot be confirmed by a new admin. Two steps by two different staff admins,
 * as for the override of a new root DID (identity-reset.ts):
 *  1. `proposeSupportConfirmation`: staff admin 1 records the verification (held_at, summary).
 *     Pending: it changes nothing.
 *  2. `confirmSupportConfirmation`: staff admin 2, a DIFFERENT admin, in their own session.
 *     Only this lifts the member's `reconfirm_required`.
 *  `withdrawSupportConfirmation`: either staff admin withdraws a pending one.
 * Strict: only for the group's admin (anyone else is confirmed by the team admin), only while they
 * await re-confirmation, never by a staff admin who is the member, and the confirmation must
 * see the same root DID the proposal named. Both names are stored.
 */
import { randomBytes } from 'crypto';
import { sql } from 'kysely';
import { b64uEncode } from '@humanagencyp/hap-core/device-keys';
import { getDb } from '../db';
import { getGroup } from '../groups-store';
import { applyConfirmation } from './approver-confirmation';
import { parseAttestation } from './identity-reset';
import { refuse } from './errors';

interface RequestRow {
  id: string;
  group_id: string;
  user_id: string;
  state: 'pending' | 'confirmed' | 'withdrawn';
  root_did: string;
  proposed_by: string;
  attestation: { held_at: number; summary: string };
  proposed_at: number;
}

export interface MemberConfirmationView {
  id: string;
  state: RequestRow['state'];
  user_id: string;
  group_id: string;
}

const view = (r: RequestRow): MemberConfirmationView => ({ id: r.id, state: r.state, user_id: r.user_id, group_id: r.group_id });
const nowSec = () => Math.floor(Date.now() / 1000);
const CALL_MAX_AGE_SECONDS = 30 * 24 * 60 * 60;

/** Locks the member's account, then their membership; refuses what can never be confirmed by support. */
async function lockAndCheck(trx: import('kysely').Transaction<import('../db').Database>, groupId: string, memberId: string, staffId: string): Promise<{ rootDid: string }> {
  const group = await getGroup(groupId);
  if (!group || group.isPersonal) refuse(404, 'NOT_FOUND', 'no such team');
  if (staffId === memberId) refuse(403, 'ADMIN_IS_ACCOUNT', 'a staff admin cannot act on their own account');
  const { rows: u } = await sql<{ root_did: string | null }>`select root_did from users where id = ${memberId} for update`.execute(trx);
  if (!u[0]) refuse(404, 'NOT_FOUND', 'no such member');
  const { rows: m } = await sql<{ reconfirm_required: boolean }>`
    select reconfirm_required from group_members where group_id = ${groupId} and user_id = ${memberId} for update
  `.execute(trx);
  if (!m[0]) refuse(404, 'NOT_FOUND', 'not a member of this team');
  if (group.createdBy !== memberId) refuse(409, 'TEAM_ADMIN_CONFIRMS', 'only the team admin\'s own new identity is confirmed by support; the team admin confirms everyone else');
  if (!m[0].reconfirm_required) refuse(409, 'NOT_AWAITING', 'this member does not await a confirmation');
  if (!u[0].root_did) refuse(409, 'NO_ROOT_DID', 'the member has no root DID to confirm yet');
  return { rootDid: u[0].root_did };
}

export async function proposeSupportConfirmation(groupId: string, memberId: string, staffId: string, attestation: unknown): Promise<MemberConfirmationView> {
  const att = parseAttestation(attestation);
  const row = await getDb().transaction().execute(async (trx) => {
    const { rootDid } = await lockAndCheck(trx, groupId, memberId, staffId);
    const now = nowSec();
    if (att.held_at > now + 60 || att.held_at < now - CALL_MAX_AGE_SECONDS) {
      refuse(403, 'CONFIRMATION_CHECK_FAILED', 'the verification must have been held in the last 30 days', { check: 'call' });
    }
    const { rows: pending } = await sql<{ id: string }>`
      select id from member_confirmation_requests where group_id = ${groupId} and user_id = ${memberId} and state = 'pending' for update
    `.execute(trx);
    if (pending[0]) refuse(409, 'CONFIRMATION_PENDING', 'a confirmation is already proposed and waits for a second admin');
    const id = b64uEncode(new Uint8Array(randomBytes(16)));
    const { rows } = await sql<RequestRow>`
      insert into member_confirmation_requests (id, group_id, user_id, state, root_did, proposed_by, attestation, proposed_at)
      values (${id}, ${groupId}, ${memberId}, 'pending', ${rootDid}, ${staffId}, ${JSON.stringify(att)}::jsonb, ${now})
      returning *
    `.execute(trx);
    return rows[0];
  });
  return view(row);
}

async function lockPending(trx: import('kysely').Transaction<import('../db').Database>, groupId: string, memberId: string): Promise<RequestRow> {
  const { rows } = await sql<RequestRow>`
    select * from member_confirmation_requests where group_id = ${groupId} and user_id = ${memberId} and state = 'pending' for update
  `.execute(trx);
  if (!rows[0]) refuse(409, 'NO_PENDING_CONFIRMATION', 'no confirmation is proposed for this member');
  return rows[0];
}

export async function confirmSupportConfirmation(groupId: string, memberId: string, staffId: string): Promise<MemberConfirmationView> {
  const row = await getDb().transaction().execute(async (trx) => {
    const { rootDid } = await lockAndCheck(trx, groupId, memberId, staffId);
    const pending = await lockPending(trx, groupId, memberId);
    if (pending.proposed_by === staffId) refuse(403, 'SECOND_ADMIN_REQUIRED', 'a second, different admin must confirm');
    if (pending.root_did !== rootDid) refuse(409, 'ROOT_CHANGED', 'the member took another root DID since this was proposed; propose again');
    await applyConfirmation(trx, groupId, memberId);
    const { rows } = await sql<RequestRow>`
      update member_confirmation_requests set state = 'confirmed', confirmed_by = ${staffId}, confirmed_at = ${nowSec()}
      where id = ${pending.id} returning *
    `.execute(trx);
    console.info('[device-keys] member identity confirmed by support', groupId, memberId, 'proposed by', pending.proposed_by, 'confirmed by', staffId);
    return rows[0];
  });
  return view(row);
}

export async function withdrawSupportConfirmation(groupId: string, memberId: string, staffId: string): Promise<MemberConfirmationView> {
  const row = await getDb().transaction().execute(async (trx) => {
    const { rows: u } = await sql<{ id: string }>`select id from users where id = ${memberId} for update`.execute(trx);
    if (!u[0]) refuse(404, 'NOT_FOUND', 'no such member');
    if (staffId === memberId) refuse(403, 'ADMIN_IS_ACCOUNT', 'a staff admin cannot act on their own account');
    const pending = await lockPending(trx, groupId, memberId);
    const { rows } = await sql<RequestRow>`
      update member_confirmation_requests set state = 'withdrawn', withdrawn_by = ${staffId}, withdrawn_at = ${nowSec()}
      where id = ${pending.id} returning *
    `.execute(trx);
    return rows[0];
  });
  return view(row);
}
