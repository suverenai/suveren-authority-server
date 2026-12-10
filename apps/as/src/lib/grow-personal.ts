/**
 * Grow Personal into a team — option B (owner decision 2026-12-10;
 * HAP/temp/open-items-2026-12-10/grow-personal-design.md).
 *
 * "Create a team" turns the caller's OWN Personal workspace into that team, in
 * place: same group id, the caller stays its admin (`created_by`), their
 * mandates stay with the terms they were signed under. A new, empty Personal
 * row is made for the caller in the same transaction, so every released
 * gateway sees today's shape for a team admin: a team plus a paused Personal
 * (risk R1 in the team-of-one plan). Joining ANOTHER team and leaving a team
 * are unchanged.
 *
 * Everything here is behind `SUVEREN_GROW_PERSONAL=on` (default off). Off,
 * no caller reaches this module and every route answers exactly as before.
 * Anything new defaults to the protective behaviour: no team settings are
 * written (no new mandate until the admin switches an area on), the invite
 * code is replaced, and pending join requests into the old Personal row go.
 */
import { randomUUID } from 'crypto';
import { sql } from 'kysely';
import { getDb, withTransaction, type Executor } from './db';
import { createPersonalWorkspace, getGroup, type Group } from './groups-store';
import { getUserById } from './users';
import { mandateVersionFor } from './hap-version';

export { growPersonalEnabled, recordHandoverEpoch } from './grow-personal-epochs';
import { insertEpoch } from './grow-personal-epochs';

export type RuleEpochKind = 'grown' | 'handover';

export interface RuleEpoch {
  id: number;
  groupId: string;
  kind: RuleEpochKind;
  at: number;
  adminUserId: string;
  mandateIds: string[];
  dismissedAt: number | null;
}

interface EpochRow {
  id: string;
  group_id: string;
  kind: RuleEpochKind;
  at: string | number;
  admin_user_id: string;
  mandate_ids: string[];
  dismissed_at: string | number | null;
}

function epochFromRow(r: EpochRow): RuleEpoch {
  return {
    id: Number(r.id),
    groupId: r.group_id,
    kind: r.kind,
    at: Number(r.at),
    adminUserId: r.admin_user_id,
    mandateIds: r.mandate_ids ?? [],
    dismissedAt: r.dismissed_at === null ? null : Number(r.dismissed_at),
  };
}

const nowSec = () => Math.floor(Date.now() / 1000);

export class GrowRefused extends Error {
  constructor(readonly status: number, message: string) {
    super(message);
  }
}

/**
 * Turn `personalGroupId` (the caller's own Personal row) into the team
 * `teamName`, in one transaction. Returns the converted group (same id) and
 * its new invite code.
 *
 * Refuses (GrowRefused 409) when the row is no longer the caller's Personal
 * workspace or the caller is already active in a team — a second click, or a
 * create racing a join confirm, converts at most once.
 */
export async function growPersonalIntoTeam(
  userId: string,
  personalGroupId: string,
  teamName: string,
): Promise<{ group: Group; inviteCode: string; keptMandates: number }> {
  const user = await getUserById(userId);
  const inviteCode = randomUUID().replace(/-/g, '').slice(0, 8);

  const keptMandates = await withTransaction(async (trx) => {
    const { rows: locked } = await sql<{ is_personal: boolean; owner_user_id: string | null }>`
      select is_personal, owner_user_id from groups where id = ${personalGroupId} for update
    `.execute(trx);
    if (!locked[0] || !locked[0].is_personal || locked[0].owner_user_id !== userId) {
      throw new GrowRefused(409, 'This workspace is no longer your Personal workspace.');
    }
    const { rows: active } = await sql<{ n: string }>`
      select count(*)::text as n from group_members m join groups g on g.id = m.group_id
      where m.user_id = ${userId} and g.is_personal = false and coalesce(m.status, 'active') = 'active'
    `.execute(trx);
    if (Number(active[0].n) > 0) {
      throw new GrowRefused(409, 'You already belong to an active team. Leave your current team before creating a new one.');
    }

    await sql`
      update groups set
        name = ${teamName}, is_personal = false, allow_lazy_enable = false, owner_user_id = null,
        invite_code = ${inviteCode}, invite_expires_at = null
      where id = ${personalGroupId}
    `.execute(trx);
    // Nobody joins through a request made against the old Personal code.
    await sql`delete from group_join_requests where group_id = ${personalGroupId}`.execute(trx);
    await insertEpoch(personalGroupId, 'grown', userId, trx);
    // R1: a fresh Personal row, so released gateways still find one (paused while the account is in the team).
    await createPersonalWorkspace(userId, user?.name ?? 'My', trx);

    return liveMandateCount(personalGroupId, trx);
  });

  const group = await getGroup(personalGroupId);
  if (!group) throw new Error('growPersonalIntoTeam: converted group not found');
  return { group, inviteCode, keptMandates };
}

/** Unrevoked mandates of a group — the same count the create preview lists (`summarizePersonalEnding`). */
async function liveMandateCount(groupId: string, db: Executor = getDb()): Promise<number> {
  const { rows } = await sql<{ n: string }>`
    select count(*)::text as n from authorizations a
    where a.group_id = ${groupId}
      and not exists (select 1 from authorization_revocations r where r.authorization_id = a.authorization_id)
  `.execute(db);
  return Number(rows[0].n);
}

export async function latestEpoch(groupId: string, kind?: RuleEpochKind): Promise<RuleEpoch | null> {
  const k = kind ? sql`and kind = ${kind}` : sql``;
  const { rows } = await sql<EpochRow>`
    select * from group_rule_epochs where group_id = ${groupId} ${k} order by at desc, id desc limit 1
  `.execute(getDb());
  return rows[0] ? epochFromRow(rows[0]) : null;
}

export async function dismissLatestEpoch(groupId: string): Promise<boolean> {
  const latest = await latestEpoch(groupId);
  if (!latest) return false;
  await sql`update group_rule_epochs set dismissed_at = ${nowSec()} where id = ${latest.id} and dismissed_at is null`.execute(getDb());
  return true;
}

export interface EarlierRulesMandate {
  authorizationId: string;
  profileId: string;
  title: string | null;
  commitmentMode: string | null;
  version: string | null;
  createdAt: number;
  owner: { userId: string; name: string | null };
  /** v0.7 and kept from the Personal workspace this team grew from: it reads the team at ticket time. */
  signAgain: boolean;
}

/**
 * The mandates named by the group's latest rule epoch that are still live (unrevoked, not expired), oldest first.
 * `onlyOwner` limits the list to one account's mandates.
 */
export async function earlierRulesMandates(groupId: string, onlyOwner?: string): Promise<EarlierRulesMandate[]> {
  const latest = await latestEpoch(groupId);
  if (!latest) return [];
  const grown = latest.kind === 'grown' ? latest : await latestEpoch(groupId, 'grown');
  if (latest.mandateIds.length === 0) return [];
  const owner = onlyOwner ? sql`and a.created_by = ${onlyOwner}` : sql``;
  const { rows } = await sql<{
    authorization_id: string; profile_id: string; title: string | null; commitment_mode: string | null;
    created_at: string | number; created_by: string; name: string | null;
  }>`
    select a.authorization_id, a.profile_id, a.title, a.commitment_mode, a.created_at, a.created_by, u.name
    from authorizations a
    left join users u on u.id = a.created_by
    where a.group_id = ${groupId} and a.authorization_id = any(${latest.mandateIds}) ${owner}
      and not exists (select 1 from authorization_revocations r where r.authorization_id = a.authorization_id)
      and exists (select 1 from authorization_attestations t where t.authorization_id = a.authorization_id and t.expires_at > ${nowSec()})
    order by a.created_at asc, a.authorization_id asc
  `.execute(getDb());
  const grownIds = new Set(grown?.mandateIds ?? []);
  const out: EarlierRulesMandate[] = [];
  for (const r of rows) {
    const version = await mandateVersionFor(r.authorization_id);
    const createdAt = Number(r.created_at);
    out.push({
      authorizationId: r.authorization_id,
      profileId: r.profile_id,
      title: r.title,
      commitmentMode: r.commitment_mode,
      version,
      createdAt,
      owner: { userId: r.created_by, name: r.name },
      signAgain: version === '0.7' && grownIds.has(r.authorization_id),
    });
  }
  return out;
}

/**
 * R4: the account is the only active member of `groupId`. While that holds,
 * an identity reset treats the account as Personal (the support override is
 * open to it, and no team admin's re-confirmation is required, because none
 * other exists).
 */
export async function isSoleActiveMember(groupId: string, userId: string, db: Executor = getDb()): Promise<boolean> {
  const { rows } = await sql<{ user_id: string }>`
    select user_id from group_members where group_id = ${groupId} and coalesce(status, 'active') = 'active'
  `.execute(db);
  return rows.length === 1 && rows[0].user_id === userId;
}
