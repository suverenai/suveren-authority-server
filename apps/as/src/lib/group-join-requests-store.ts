/**
 * Group Join Requests — Postgres (`group_join_requests`). WS0 (work-plan
 * "Added 2026-10-11 — an account is Personal OR in one team").
 *
 * Entering an invite code creates a row here, not a `group_members` row.
 * The group admin confirms (→ groups-store.addMemberDirect + WS1 side
 * effects, see api/groups/[id]/requests/[userId]/route.ts) or declines
 * (→ row deleted). The person can withdraw their own pending request.
 *
 * One row per user (primary key `user_id`): decision 1's singleton-team
 * invariant means a person has at most one meaningful pending request at a
 * time, enforced directly by the primary key rather than re-checked in
 * application code.
 */

import { sql } from 'kysely';
import { getDb } from './db';

export interface GroupJoinRequest {
  userId: string;
  groupId: string;
  requestedAt: number;
}

interface JoinRequestRow {
  user_id: string;
  group_id: string;
  requested_at: number;
}

function fromRow(row: JoinRequestRow): GroupJoinRequest {
  return { userId: row.user_id, groupId: row.group_id, requestedAt: row.requested_at };
}

/**
 * Create a pending join request. Throws on a unique-constraint violation if
 * the user already has one — callers check `getJoinRequestForUser` first to
 * return the canonical `REQUEST_PENDING` error instead of a raw DB error, but
 * this still fails closed on a concurrent double-submit.
 */
export async function createJoinRequest(
  groupId: string,
  userId: string,
  /** Device keys (DEC-73): the root DID and label copied onto the request, in the same transaction. */
  identity?: { memberDid: string; memberName: string },
): Promise<GroupJoinRequest> {
  const requestedAt = Math.floor(Date.now() / 1000);
  await getDb().transaction().execute(async (trx) => {
    await sql`
      insert into group_join_requests (user_id, group_id, requested_at)
      values (${userId}, ${groupId}, ${requestedAt})
    `.execute(trx);
    if (identity) {
      await sql`update group_join_requests set member_did = ${identity.memberDid}, member_name = ${identity.memberName} where user_id = ${userId}`.execute(trx);
    }
  });
  return { userId, groupId, requestedAt };
}

export async function getJoinRequestForUser(userId: string): Promise<GroupJoinRequest | null> {
  const { rows } = await sql<JoinRequestRow>`
    select * from group_join_requests where user_id = ${userId}
  `.execute(getDb());
  return rows[0] ? fromRow(rows[0]) : null;
}

/** Oldest first — the Members page's "Requests to join" queue order. */
export async function getJoinRequestsForGroup(groupId: string): Promise<GroupJoinRequest[]> {
  const { rows } = await sql<JoinRequestRow>`
    select * from group_join_requests where group_id = ${groupId} order by requested_at asc
  `.execute(getDb());
  return rows.map(fromRow);
}

export async function deleteJoinRequestForUser(userId: string): Promise<boolean> {
  const { rows } = await sql<{ user_id: string }>`
    delete from group_join_requests where user_id = ${userId} returning user_id
  `.execute(getDb());
  return rows.length > 0;
}

/** Test-only: no production code path calls this. */
export async function resetJoinRequestsStore(): Promise<void> {
  await sql`truncate table group_join_requests`.execute(getDb());
}
