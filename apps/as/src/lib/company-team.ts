/**
 * Self-hosted: accounts are team only (owner decision 2026-12-10).
 *
 * On a self-hosted install every account belongs to the company's team and no Personal workspace exists. The
 * company team is the oldest non-personal group on the server (no extra column, no migration); the first account
 * made on a fresh install creates it, named after `ISSUER_NAME` (SUVEREN_ISSUER_NAME), and is its team admin. Every
 * later account becomes a member.
 *
 * Master (suveren.ai) is untouched: `provisionWorkspace` calls `createPersonalWorkspace` there, exactly what each
 * account-making path called before.
 */
import { randomUUID } from 'crypto';
import { sql } from 'kysely';
import { getDb, type Executor } from './db';
import { ISSUER_NAME, isOneCompany } from './config';
import { createPersonalWorkspace, getGroup, type Group } from './groups-store';
import { generateKeyBearingDid, getUserByEmailCaseInsensitive } from './users';

/** The refusal code for the team actions a team-only server does not offer (create / leave / delete a team). */
export const TEAM_ONLY = 'TEAM_ONLY';

/** The texts a person reads on a team-only server (approved 2026-12-10). */
export const TEAM_ONLY_TEXT = {
  create: 'This server has one team. Your administrator adds people to it.',
  leave: 'You cannot leave the team yourself. Ask your administrator to remove your account.',
  delete: 'The company team cannot be deleted. Remove accounts one by one instead.',
  /** An account that is in no team (its administrator removed it from the team). */
  noTeam: 'Your account is in no team right now. Ask your administrator.',
} as const;

/** The refusal code for an account in no team on a team-only server (GET /api/mandates/mine, GET /api/proposals). */
export const NO_TEAM = 'NO_TEAM';

const LOCK_KEY = 'suveren:company-team';

function inviteCode(): string {
  return randomUUID().replace(/-/g, '').slice(0, 8);
}

/** The company team: the oldest non-personal group, or null on a fresh install. */
export async function getCompanyTeam(db: Executor = getDb()): Promise<Group | null> {
  const { rows } = await sql<{ id: string }>`
    select id from groups where is_personal = false order by created_at asc, id asc limit 1
  `.execute(db);
  return rows[0] ? getGroup(rows[0].id) : null;
}

export interface CompanyTeamPlacement {
  group: Group;
  /** true: this account created the team and is its team admin. */
  created: boolean;
}

async function place(userId: string, trx: Executor): Promise<CompanyTeamPlacement> {
  // Two `create-admin` runs at once must not make two teams.
  await sql`select pg_advisory_xact_lock(hashtextextended(${LOCK_KEY}, 0))`.execute(trx);
  const { rows } = await sql<{ id: string }>`
    select id from groups where is_personal = false order by created_at asc, id asc limit 1
  `.execute(trx);
  const now = Math.floor(Date.now() / 1000);
  if (!rows[0]) {
    // The same two rows createGroup writes: the creator is the team admin, domains [].
    const id = randomUUID();
    await sql`
      insert into groups (id, name, created_by, invite_code, invite_expires_at, created_at, is_personal, owner_user_id, allow_lazy_enable)
      values (${id}, ${ISSUER_NAME}, ${userId}, ${inviteCode()}, null, ${now}, false, null, false)
    `.execute(trx);
    await sql`
      insert into group_members (group_id, user_id, domains, joined_at)
      values (${id}, ${userId}, ${JSON.stringify([])}::jsonb, ${now})
    `.execute(trx);
    return {
      group: { id, name: ISSUER_NAME, createdBy: userId, inviteCode: '', inviteExpiresAt: null, createdAt: now },
      created: true,
    };
  }
  // The member row addMemberDirect writes: domains [userId]. An existing member is left as it is.
  await sql`
    insert into group_members (group_id, user_id, domains, joined_at)
    values (${rows[0].id}, ${userId}, ${JSON.stringify([userId])}::jsonb, ${now})
    on conflict do nothing
  `.execute(trx);
  const { rows: g } = await sql<{ name: string; created_by: string; invite_code: string; created_at: number }>`
    select name, created_by, invite_code, created_at from groups where id = ${rows[0].id}
  `.execute(trx);
  return {
    group: { id: rows[0].id, name: g[0].name, createdBy: g[0].created_by, inviteCode: g[0].invite_code, inviteExpiresAt: null, createdAt: Number(g[0].created_at) },
    created: false,
  };
}

/**
 * Put `userId` into the company team, creating the team (with `userId` as its team admin) when there is none yet.
 * Idempotent. Inside a caller's transaction pass it as `db`; otherwise this opens its own.
 */
export async function joinCompanyTeam(userId: string, db: Executor = getDb()): Promise<CompanyTeamPlacement> {
  if ((db as { isTransaction?: boolean }).isTransaction) return place(userId, db);
  return getDb().transaction().execute((trx) => place(userId, trx));
}

/**
 * DRAFT (the owner chooses; options in the pull request): an existing account without a workspace is not put back into a company
 * team that has a signed member list. Returns the refusal text, or null.
 */
export async function repairRefusal(): Promise<string | null> {
  const { deviceKeysEnabled } = await import('./device-keys/flag');
  if (!deviceKeysEnabled()) return null;
  const team = await getCompanyTeam();
  if (!team) return null;
  const { teamHasList } = await import('./device-keys/team-trust');
  if (!(await teamHasList(team.id))) return null;
  return 'This account is not in the team. The team keeps a signed member list, so the team admin adds this person on their Suveren Gateway (Team page); nothing was changed here.';
}

/** Does this account belong to any group (team or Personal)? */
export async function hasAnyWorkspace(userId: string, db: Executor = getDb()): Promise<boolean> {
  const { rows } = await sql<{ n: number }>`select count(*)::int as n from group_members where user_id = ${userId}`.execute(db);
  return (rows[0]?.n ?? 0) > 0;
}

/**
 * The workspace a NEW account gets: self-hosted → the company team; master → its Personal workspace (unchanged).
 * Every path that makes an account calls this instead of `createPersonalWorkspace` directly.
 */
export async function provisionWorkspace(userId: string, userName: string, db: Executor = getDb()): Promise<void> {
  if (isOneCompany) {
    await joinCompanyTeam(userId, db);
    return;
  }
  await createPersonalWorkspace(userId, userName, db);
}

/**
 * Self-hosted: the administrator adds a person (admin dashboard, owner decision 2026-12-11). The account and its place
 * in the company team are made in one transaction. The address is compared without regard to case; an address that
 * already has an account is refused (`exists`) and nothing is made. No API key is made: the person connects their
 * gateway with the Connect sign-in (by email, or with a one-time code from the administrator).
 */
export async function addTeamMember(
  name: string,
  email: string,
): Promise<{ ok: true; user: { id: string; name: string; email: string }; team: CompanyTeamPlacement } | { ok: false; exists: true }> {
  if (!isOneCompany) throw new Error('adding team members is for a self-hosted server');
  const did = await generateKeyBearingDid();
  return getDb().transaction().execute(async (trx) => {
    if (await getUserByEmailCaseInsensitive(email, trx)) return { ok: false as const, exists: true as const };
    const id = randomUUID();
    const { rows } = await sql<{ id: string }>`
      insert into users (id, name, email, api_key_hash, did, status, created_at)
      values (${id}, ${name}, ${email}, '', ${did}, 'active', ${Date.now()})
      on conflict (email) do nothing returning id
    `.execute(trx);
    if (rows.length === 0) return { ok: false as const, exists: true as const };
    const team = await joinCompanyTeam(id, trx);
    return { ok: true as const, user: { id, name, email }, team };
  });
}
