/**
 * Teams: who is a colleague. Behind SUVEREN_DEVICE_KEYS=on.
 *
 * The AS stores and carries three signed objects of hap-core (`suveren-team-members`,
 * `suveren-team-anchor`, `suveren-team-leave`). It verifies them with hap-core so that garbage
 * does not fill the tables and a bad request fails early, but it NEVER vouches: every gateway
 * verifies again against the chains it holds itself.
 *
 * What the AS enforces (only what it can see):
 * - a list is stored only at `head + 1` (`409 LIST_HEAD_MOVED`; the primary key is the fork guard);
 * - version 1 is the admin alone; later versions are signed by the CURRENT admin's chain (same admin,
 *   no hand-over; a change of admin goes through admin-transfer with two signatures);
 * - every ADDED DID has an account with an anchor naming this admin and this team, and is either a
 *   pending requester of this team (whose request names the same root DID) or already a member;
 * - `members` adds only, `members/remove` removes only; the admin is never removed.
 * Membership rows (`group_members`) change in the same transaction as the stored list; the side
 * effects on mandates and proposals (member-side-effects.ts) run right after the commit, as the
 * existing routes do.
 */
import { sql, type Transaction } from 'kysely';
import {
  anchorHash,
  memberListHash,
  objectHash,
  validateAnchor,
  validateMemberList,
  verifyAnchor,
  verifyLeave,
  verifyMemberList,
  TEAM_TRUST_MAX_LEAVES,
  TEAM_TRUST_MAX_VERSIONS,
  type ChainState,
  type MemberList,
  type TeamAnchor,
} from '@humanagencyp/hap-core/device-keys';
import { getDb, type Database } from '../db';
import { getGroup, getGroupMember, memberStatus, type Group } from '../groups-store';
import { applyMemberSideEffects } from '../member-side-effects';
import { applyConfirmation } from './approver-confirmation';
import { verifiedStateOf } from './chain-store';
import { refuse } from './errors';

export type Trx = Transaction<Database>;

const nowSec = () => Math.floor(Date.now() / 1000);

/** Most anchors not yet used for an admission that one account may hold for one team. */
export const ANCHOR_MAX_VERSIONS = 16;

/** Most list versions one read returns (hap-core's cap for one `verifyTeamTrust` call). */
export const TRUST_READ_MAX_VERSIONS = TEAM_TRUST_MAX_VERSIONS;

// ─────────────────────────────────────────────────────────────────────────────
// helpers
// ─────────────────────────────────────────────────────────────────────────────

function isUniqueViolation(err: unknown): boolean {
  return typeof err === 'object' && err !== null && (err as { code?: string }).code === '23505';
}

function status(code: string): number {
  if (code === 'MALFORMED') return 400;
  if (code === 'CHAIN_AHEAD' || code === 'FORK' || code === 'BAD_VERSION' || code === 'BAD_PREV') return 409;
  return 403;
}

/** Run a hap-core verification; its refusal keeps its code (same names as every other verifier). */
export async function verifying<T>(fn: () => Promise<T> | T): Promise<T> {
  try {
    return await fn();
  } catch (e) {
    const x = e as { name?: string; code?: string; message?: string };
    if (x?.name === 'DeviceKeysError' && typeof x.code === 'string') refuse(status(x.code), x.code, x.message ?? x.code);
    throw e;
  }
}

function objectOf(v: unknown, what: string): Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) refuse(400, 'MALFORMED', `${what} must be an object`);
  return v as Record<string, unknown>;
}

export type Db = Trx | ReturnType<typeof getDb>;

/**
 * A team (not a Personal workspace) or 404. Inside a locked transaction pass `db` = the transaction: a read through
 * the pool there needs a second connection while the waiting holders keep theirs (pool starvation).
 */
export async function teamOf(teamId: string, db: Db = getDb()): Promise<Group> {
  const { rows } = await sql<{
    id: string; name: string; created_by: string; invite_code: string; invite_expires_at: number | null;
    created_at: number; is_personal: boolean; owner_user_id: string | null; allow_lazy_enable: boolean;
  }>`select * from groups where id = ${teamId}`.execute(db);
  const r = rows[0];
  if (!r || r.is_personal) refuse(404, 'NOT_FOUND', 'no such team');
  return {
    id: r.id, name: r.name, createdBy: r.created_by, inviteCode: r.invite_code, inviteExpiresAt: r.invite_expires_at, createdAt: r.created_at,
    ownerUserId: r.owner_user_id ?? undefined, allowLazyEnable: r.allow_lazy_enable || undefined,
  };
}

export async function rootDidOf(userId: string, db: Trx | ReturnType<typeof getDb> = getDb()): Promise<string | null> {
  const { rows } = await sql<{ root_did: string | null }>`select root_did from users where id = ${userId}`.execute(db);
  return rows[0]?.root_did ?? null;
}

export async function chainStateOf(userId: string): Promise<{ rootDid: string; state: ChainState }> {
  const v = await verifiedStateOf(userId);
  if (!v) refuse(403, 'NOT_ACTIVE', 'this account has no device chain');
  return v;
}

export interface StoredList {
  teamId: string;
  version: number;
  hash: string;
  list: MemberList;
  sigs: unknown[];
  storedAt: number;
}

interface ListRow {
  team_id: string;
  version: number;
  list_hash: string;
  list: MemberList;
  sigs: unknown[];
  stored_at: string | number;
}
const listOf = (r: ListRow): StoredList => ({ teamId: r.team_id, version: r.version, hash: r.list_hash, list: r.list, sigs: r.sigs, storedAt: Number(r.stored_at) });

export async function listHead(teamId: string, db: Trx | ReturnType<typeof getDb> = getDb()): Promise<StoredList | null> {
  const { rows } = await sql<ListRow>`select * from team_member_lists where team_id = ${teamId} order by version desc limit 1`.execute(db);
  return rows[0] ? listOf(rows[0]) : null;
}

/**
 * True when this account's DID (its root DID, or the DID the admin last signed for it) is in the CURRENT list head.
 * The legacy leave, disable and reactivate routes are closed for such a member only: a member the list does not
 * name yet (an existing team moving onto the list) keeps the legacy routes until the admin adds them.
 */
export async function memberIsListed(teamId: string, userId: string): Promise<boolean> {
  const head = await listHead(teamId);
  if (!head) return false;
  const { rows } = await sql<{ did: string | null; confirmed: string | null }>`
    select u.root_did as did, m.confirmed_root_did as confirmed from users u
    left join group_members m on m.user_id = u.id and m.group_id = ${teamId} where u.id = ${userId}
  `.execute(getDb());
  const dids = new Set([rows[0]?.did, rows[0]?.confirmed].filter((d): d is string => !!d));
  return head.list.members.some((m) => dids.has(m.did));
}

/**
 * The teams (not Personal workspaces) whose signed member list names this account. Used before an account is deleted on a server:
 * the list keeps naming the person until the team's admin signs the removal on their gateway, and the person who deletes the account
 * is told so.
 */
export async function teamsListingUser(userId: string): Promise<{ id: string; name: string }[]> {
  const { rows } = await sql<{ id: string; name: string }>`
    select g.id, g.name from group_members m join groups g on g.id = m.group_id where m.user_id = ${userId} and g.is_personal = false
  `.execute(getDb());
  const out: { id: string; name: string }[] = [];
  for (const g of rows) if (await memberIsListed(g.id, userId)) out.push({ id: g.id, name: g.name });
  return out;
}

/** True once the team has a signed member list: from then on the list, not the old confirm route, admits members. */
export async function teamHasList(teamId: string): Promise<boolean> {
  return (await listHead(teamId)) !== null;
}

/** List versions from `from` upward, contiguous, at most `limit`. */
export async function listsFrom(teamId: string, from: number, limit = TRUST_READ_MAX_VERSIONS): Promise<StoredList[]> {
  const { rows } = await sql<ListRow>`
    select * from team_member_lists where team_id = ${teamId} and version >= ${from} order by version asc limit ${limit}
  `.execute(getDb());
  return rows.map(listOf);
}

export interface StoredAnchor {
  userId: string;
  teamId: string;
  version: number;
  hash: string;
  anchor: TeamAnchor;
  sig: string;
  check: unknown;
  storedAt: number;
  /** The list version this anchor admitted its member in, or null while unused. */
  admittedInVersion: number | null;
}
interface AnchorRow {
  user_id: string;
  team_id: string;
  version: number;
  anchor_hash: string;
  anchor: TeamAnchor;
  sig: string;
  check: unknown;
  stored_at: string | number;
  admitted_in_version: number | null;
}
const anchorOf = (r: AnchorRow): StoredAnchor => ({
  userId: r.user_id, teamId: r.team_id, version: r.version, hash: r.anchor_hash, anchor: r.anchor, sig: r.sig, check: r.check, storedAt: Number(r.stored_at), admittedInVersion: r.admitted_in_version,
});

export async function anchorHead(userId: string, teamId: string, db: Trx | ReturnType<typeof getDb> = getDb()): Promise<StoredAnchor | null> {
  const { rows } = await sql<AnchorRow>`
    select user_id, team_id, version, anchor_hash, anchor, sig, "check", stored_at, admitted_in_version
    from team_anchors where user_id = ${userId} and team_id = ${teamId} order by seq desc limit 1
  `.execute(db);
  return rows[0] ? anchorOf(rows[0]) : null;
}

/** The admin's root DID, or null when the admin has no chain (a legacy team). */
export async function adminDidOf(group: Group, db: Db = getDb()): Promise<string | null> {
  return rootDidOf(group.createdBy, db);
}

/** Who may read a team's trust data and write an anchor: an active member, a requester with a pending request, or a left/removed member. */
export async function requireMemberOrRequester(group: Group, userId: string, db: Db = getDb()): Promise<'admin' | 'member' | 'requester'> {
  if (group.createdBy === userId) return 'admin';
  const { rows: m } = await sql<{ status: string | null }>`select status from group_members where group_id = ${group.id} and user_id = ${userId}`.execute(db);
  if (m[0] && (m[0].status ?? 'active') === 'active') return 'member';
  // A left or removed member may anchor again (the first step of a re-add) and sees what a requester sees.
  if (m[0]) return 'requester';
  const { rows } = await sql<{ user_id: string }>`select user_id from group_join_requests where user_id = ${userId} and group_id = ${group.id}`.execute(db);
  if (rows[0]) return 'requester';
  return refuse(403, 'NOT_IN_TEAM', 'not a member of this team, and no pending request to join it');
}

// ─────────────────────────────────────────────────────────────────────────────
// the join request (called by POST /api/groups/join and GET .../requests)
// ─────────────────────────────────────────────────────────────────────────────

/** The name from the sign-up as a list label: NFC, plain text, 1 to 64 characters. A label, never an identity. */
export function labelOf(name: string): string {
  const s = name.normalize('NFC').replace(/[\p{C}\p{Zl}\p{Zp}]/gu, ' ').replace(/\s+/g, ' ').trim();
  const cut = [...s].slice(0, 64).join('').trim();
  return cut.length > 0 ? cut : 'Member';
}

/**
 * A chain account may join only a team whose admin has a chain, and the reverse (a team
 * switches stage as a whole). Refuses with TEAM_STAGE_MISMATCH. Returns the root DID of the requester, or null.
 */
export async function checkJoinStage(group: Group, requesterUserId: string): Promise<string | null> {
  const requesterDid = await rootDidOf(requesterUserId);
  const adminDid = await adminDidOf(group);
  if ((requesterDid === null) !== (adminDid === null)) {
    refuse(409, 'TEAM_STAGE_MISMATCH', 'a team and its members must all use device keys, or none of them');
  }
  return requesterDid;
}

// ─────────────────────────────────────────────────────────────────────────────
// anchor
// ─────────────────────────────────────────────────────────────────────────────

/**
 * Store the session account's anchor for this team. Verified with hap-core against the account's own chain,
 * with `expect` = this team and, unless it clears the statement, this team's admin. Version is exactly head + 1
 * (`409 ANCHOR_HEAD_MOVED`, with the head in the refusal); the same anchor again answers as stored.
 */
export async function storeAnchor(args: { userId: string; teamId: string; env: { anchor: unknown; sig: unknown; check?: unknown } }): Promise<{ status: 200 | 201; stored: StoredAnchor }> {
  const group = await teamOf(args.teamId);
  const adminDid = await adminDidOf(group);
  if (!adminDid) refuse(409, 'TEAM_STAGE_MISMATCH', 'the admin of this team has no device chain');
  const own = await chainStateOf(args.userId);
  const parsed = await verifying(() => validateAnchor(args.env.anchor));
  const hash = await anchorHash(parsed);
  const check = args.env.check === undefined || args.env.check === null ? null : JSON.stringify(args.env.check);
  // The anchor check and the insert run under the team lock, so they cannot race with an add of the same team.
  return getDb().transaction().execute(async (trx) => {
    await lockTeam(trx, args.teamId);
    const role = await requireMemberOrRequester(await teamOf(args.teamId, trx), args.userId, trx);
    if (role === 'admin') refuse(403, 'ADMIN_HAS_NO_ANCHOR', 'the admin has no anchor: the admin’s own chain is the root of the team');
    const head = await anchorHead(args.userId, args.teamId, trx);
    if (head && head.hash === hash) return { status: 200 as const, stored: head };
    // A new identity (another root DID) starts a NEW line: version 1, prev null (hap-core: "prev is another line").
    const line = head && head.anchor.member_did === own.rootDid ? head : null;
    const wantVersion = line ? line.version + 1 : 1;
    if (parsed.version !== wantVersion) {
      refuse(409, 'ANCHOR_HEAD_MOVED', `the next anchor version is ${wantVersion}`, { head: head ? { version: head.version, hash: head.hash } : null });
    }
    // The cap counts anchors not yet used for an admission, so a person who is re-added over and over is never locked out.
    const { rows: unused } = await sql<{ n: string }>`
      select count(*) as n from team_anchors where user_id = ${args.userId} and team_id = ${args.teamId} and admitted_in_version is null
    `.execute(trx);
    if (Number(unused[0].n) >= ANCHOR_MAX_VERSIONS) refuse(429, 'ANCHOR_LIMIT', `at most ${ANCHOR_MAX_VERSIONS} unused anchors per person and team`);
    const anchor = await verifying(() =>
      verifyAnchor(args.env, {
        chain: own.state,
        prev: line ? line.anchor : null,
        expect: parsed.admin_did === null ? { team_id: args.teamId } : { team_id: args.teamId, admin_did: adminDid },
      }),
    );
    const storedAt = nowSec();
    try {
      await sql`
        insert into team_anchors (user_id, team_id, member_did, version, anchor_hash, anchor, sig, "check", stored_at)
        values (${args.userId}, ${args.teamId}, ${anchor.member_did}, ${anchor.version}, ${hash}, ${JSON.stringify(anchor)}::jsonb, ${String(args.env.sig)}, ${check}::jsonb, ${storedAt})
      `.execute(trx);
    } catch (e) {
      if (!isUniqueViolation(e)) throw e;
      refuse(409, 'ANCHOR_HEAD_MOVED', 'another anchor was stored first (or this anchor is stored for another line)');
    }
    return { status: 201 as const, stored: { userId: args.userId, teamId: args.teamId, version: anchor.version, hash, anchor, sig: String(args.env.sig), check: args.env.check ?? null, storedAt, admittedInVersion: null } };
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// member lists
// ─────────────────────────────────────────────────────────────────────────────

interface Added {
  did: string;
  userId: string;
}

/** The account of a DID, inside the transaction. */
export async function userOfDid(trx: Trx, did: string): Promise<string | null> {
  const { rows } = await sql<{ id: string }>`select id from users where root_did = ${did}`.execute(trx);
  return rows[0]?.id ?? null;
}

/** Lock the team row: lists of one team are stored one at a time. */
export async function lockTeam(trx: Trx, teamId: string): Promise<void> {
  await sql`select id from groups where id = ${teamId} for update`.execute(trx);
}

/** Verify `{ list, sigs }` for a new version of a team with the same admin (no hand-over). Returns the list and its predecessor. */
export async function verifyNext(args: { group: Group; adminUserId: string; env: { list: unknown; sigs: unknown }; head: StoredList | null }): Promise<MemberList> {
  const admin = await chainStateOf(args.adminUserId);
  const parsed = await verifying(() => validateMemberList(args.env.list));
  if (parsed.team_id !== args.group.id) refuse(400, 'TEAM_MISMATCH', 'the list names another team');
  const want = args.head ? args.head.version + 1 : 1;
  if (parsed.version !== want) {
    refuse(409, 'LIST_HEAD_MOVED', `the next list version is ${want}`, { head: args.head ? { version: args.head.version, hash: args.head.hash } : null });
  }
  return verifying(() => verifyMemberList(args.env, { chain: admin.state, prev: args.head ? args.head.list : null }));
}

export async function insertList(trx: Trx, list: MemberList, hash: string, sigs: unknown, storedBy: string): Promise<void> {
  try {
    await sql`
      insert into team_member_lists (team_id, version, list_hash, list, sigs, stored_by, stored_at)
      values (${list.team_id}, ${list.version}, ${hash}, ${JSON.stringify(list)}::jsonb, ${JSON.stringify(sigs)}::jsonb, ${storedBy}, ${nowSec()})
    `.execute(trx);
  } catch (e) {
    if (!isUniqueViolation(e)) throw e;
    const h = await listHead(list.team_id, trx);
    refuse(409, 'LIST_HEAD_MOVED', 'another list version was stored first', { head: h ? { version: h.version, hash: h.hash } : null });
  }
}

/**
 * The admin posts list version head + 1 that ADDS members (or version 1: the admin alone).
 * Every added DID needs an account whose latest anchor names this admin and this team, and a pending request
 * of this team naming the same root DID (or an existing membership). In one transaction: the list is stored,
 * the member is added, the request is deleted and `confirmed_root_did` is the DID the admin signed.
 * Afterwards the join side effects run on the new member's Personal workspace, as `requests/:userId` does.
 */
export async function storeMembersList(args: {
  teamId: string;
  adminUserId: string;
  env: { list: unknown; sigs: unknown };
  requestUserId?: string;
}): Promise<{ stored: StoredList; added: string[]; ended: { mandates: number; proposals: number } }> {
  const group = await teamOf(args.teamId);
  if (group.createdBy !== args.adminUserId) refuse(403, 'ADMIN_REQUIRED', 'only the team admin can sign the member list');
  const adminDid = await adminDidOf(group);
  if (!adminDid) refuse(409, 'TEAM_STAGE_MISMATCH', 'the admin of this team has no device chain');

  const pre = await listHead(args.teamId);
  const list = await verifyNext({ group, adminUserId: args.adminUserId, env: args.env, head: pre });
  if (list.admin_did !== adminDid) refuse(403, 'WRONG_ROOT', 'the list names another admin than the team’s');
  const previous = new Set((pre?.list.members ?? []).map((m) => m.did));
  const next = new Set(list.members.map((m) => m.did));
  if ([...previous].some((d) => !next.has(d))) refuse(400, 'USE_REMOVE', 'this route only adds members; removals go to members/remove');
  const addedDids = [...next].filter((d) => !previous.has(d) && d !== adminDid);
  // Existing teams: version 1 may name existing active members too, each only with a fresh anchor
  // (checked below, same rule as every later add). Members left out stay active under the old flow until a later version adds them.
  const hash = await memberListHash(list);

  const added: Added[] = [];
  await getDb().transaction().execute(async (trx) => {
    await lockTeam(trx, args.teamId);
    const head = await listHead(args.teamId, trx);
    if ((head?.version ?? 0) !== (pre?.version ?? 0) || (head?.hash ?? null) !== (pre?.hash ?? null)) {
      refuse(409, 'LIST_HEAD_MOVED', 'another list version was stored first', { head: head ? { version: head.version, hash: head.hash } : null });
    }
    for (const did of addedDids) {
      const userId = await userOfDid(trx, did);
      if (!userId) refuse(409, 'NO_ACCOUNT_FOR_DID', `no account has the root DID ${did}`);
      const a = await anchorHead(userId, args.teamId, trx);
      if (!a || a.anchor.admin_did !== adminDid || a.anchor.team_id !== args.teamId || a.anchor.member_did !== did) {
        refuse(409, 'ANCHOR_REQUIRED', `${did} has not compared this admin yet (no anchor naming this admin and team)`, { did });
      }
      // One anchor admits once: a person who left or was removed needs a NEW anchor (or a fresh request) to be added again.
      if (a.admittedInVersion !== null) refuse(409, 'ANCHOR_REQUIRED', `${did} was admitted on this anchor already; a new anchor is needed`, { did });
      const { rows: req } = await sql<{ member_did: string | null }>`
        select member_did from group_join_requests where user_id = ${userId} and group_id = ${args.teamId}
      `.execute(trx);
      if (req[0]) {
        if (req[0].member_did !== did) refuse(409, 'MEMBER_DID_CHANGED', 'the requester’s root DID is not the one the request named', { did });
      } else {
        const { rows: m } = await sql<{ status: string | null }>`select status from group_members where group_id = ${args.teamId} and user_id = ${userId}`.execute(trx);
        if (!m[0]) refuse(409, 'NO_JOIN_REQUEST', `${did} has no pending request to join this team`, { did });
      }
      const { rows: other } = await sql<{ group_id: string }>`
        select m.group_id from group_members m join groups g on g.id = m.group_id
        where m.user_id = ${userId} and g.is_personal = false and m.group_id <> ${args.teamId} and coalesce(m.status, 'active') = 'active'
      `.execute(trx);
      if (other[0]) refuse(409, 'ALREADY_IN_TEAM', 'this person is already active in another team', { did });
      await sql`update team_anchors set admitted_in_version = ${list.version} where user_id = ${userId} and team_id = ${args.teamId} and member_did = ${did} and version = ${a.version}`.execute(trx);
      added.push({ did, userId });
    }
    if (args.requestUserId !== undefined && !added.some((a) => a.userId === args.requestUserId)) {
      refuse(400, 'REQUEST_NOT_IN_LIST', 'request_user_id is not among the members this list adds');
    }
    await insertList(trx, list, hash, args.env.sigs, args.adminUserId);
    const now = nowSec();
    for (const a of added) {
      await sql`
        insert into group_members (group_id, user_id, domains, joined_at)
        values (${args.teamId}, ${a.userId}, ${JSON.stringify([a.userId])}::jsonb, ${now})
        on conflict do nothing
      `.execute(trx);
      // a left or removed member is active again
      await sql`
        update group_members set status = 'active', disabled_at = null, disabled_by = null
        where group_id = ${args.teamId} and user_id = ${a.userId} and status = 'disabled'
      `.execute(trx);
      await sql`delete from group_join_requests where user_id = ${a.userId}`.execute(trx);
      await applyConfirmation(trx, args.teamId, a.userId);
    }
  });

  let mandates = 0;
  let proposals = 0;
  for (const a of added) {
    const { rows } = await sql<{ id: string }>`select id from groups where is_personal = true and owner_user_id = ${a.userId}`.execute(getDb());
    if (rows[0]) {
      const c = await applyMemberSideEffects(rows[0].id, a.userId, `Personal paused: joined team "${group.name}"`);
      mandates += c.mandatesRevoked;
      proposals += c.proposalsRejected;
    }
  }
  return { stored: { teamId: args.teamId, version: list.version, hash, list, sigs: args.env.sigs as unknown[], storedAt: nowSec() }, added: added.map((a) => a.did), ended: { mandates, proposals } };
}

/**
 * The admin posts list version head + 1 that REMOVES members (and adds none). The admin stays. Each removed DID's
 * account (by root DID, else by the DID the admin last signed for it) is disabled as the existing disable route
 * does, and the same side effects apply.
 */
export async function storeRemovalList(args: { teamId: string; adminUserId: string; env: { list: unknown; sigs: unknown } }): Promise<{ stored: StoredList; removed: string[] }> {
  const group = await teamOf(args.teamId);
  if (group.createdBy !== args.adminUserId) refuse(403, 'ADMIN_REQUIRED', 'only the team admin can sign the member list');
  const adminDid = await adminDidOf(group);
  if (!adminDid) refuse(409, 'TEAM_STAGE_MISMATCH', 'the admin of this team has no device chain');
  const pre = await listHead(args.teamId);
  if (!pre) refuse(409, 'NO_LIST', 'this team has no member list yet');
  const list = await verifyNext({ group, adminUserId: args.adminUserId, env: args.env, head: pre });
  if (list.admin_did !== adminDid) refuse(403, 'WRONG_ROOT', 'the list names another admin than the team’s');
  const previous = new Set(pre.list.members.map((m) => m.did));
  const next = new Set(list.members.map((m) => m.did));
  if ([...next].some((d) => !previous.has(d))) refuse(400, 'USE_MEMBERS', 'this route only removes members; additions go to members');
  const removed = [...previous].filter((d) => !next.has(d));
  if (removed.length === 0) refuse(400, 'NOTHING_REMOVED', 'the list removes nobody');
  const hash = await memberListHash(list);

  const ended: string[] = [];
  await getDb().transaction().execute(async (trx) => {
    await lockTeam(trx, args.teamId);
    const head = await listHead(args.teamId, trx);
    if (head?.version !== pre.version || head.hash !== pre.hash) {
      refuse(409, 'LIST_HEAD_MOVED', 'another list version was stored first', { head: head ? { version: head.version, hash: head.hash } : null });
    }
    await insertList(trx, list, hash, args.env.sigs, args.adminUserId);
    const now = nowSec();
    for (const did of removed) {
      const { rows } = await sql<{ user_id: string }>`
        select m.user_id from group_members m left join users u on u.id = m.user_id
        where m.group_id = ${args.teamId} and (u.root_did = ${did} or m.confirmed_root_did = ${did})
      `.execute(trx);
      for (const r of rows) {
        await sql`
          update group_members set status = 'disabled', disabled_at = ${now}, disabled_by = ${args.adminUserId}
          where group_id = ${args.teamId} and user_id = ${r.user_id} and coalesce(status, 'active') = 'active'
        `.execute(trx);
        ended.push(r.user_id);
      }
    }
  });
  for (const userId of ended) await applyMemberSideEffects(args.teamId, userId);
  return { stored: { teamId: args.teamId, version: list.version, hash, list, sigs: args.env.sigs as unknown[], storedAt: nowSec() }, removed };
}

/**
 * Change of admin (admin-transfer of a list-managed team). `callerUserId` is the OLD admin; `newAdminUserId` the new one.
 * The list names the new admin, carries a hand-over naming the old admin, holds the same members as before, and has
 * two signatures (a device of each admin, each with its check). Stored together with the new `groups.created_by`.
 */
export async function storeHandoverList(args: { teamId: string; callerUserId: string; newAdminUserId: string; env: { list: unknown; sigs: unknown } }): Promise<StoredList> {
  const group = await teamOf(args.teamId);
  if (group.createdBy !== args.callerUserId) refuse(403, 'ADMIN_REQUIRED', 'only the current admin can hand over');
  const pre = await listHead(args.teamId);
  if (!pre) refuse(409, 'NO_LIST', 'this team has no member list yet');
  const oldChain = await chainStateOf(args.callerUserId);
  const newDid = await rootDidOf(args.newAdminUserId);
  if (!newDid) refuse(409, 'TEAM_STAGE_MISMATCH', 'the new admin has no device chain');
  const newChain = await chainStateOf(args.newAdminUserId);
  const parsed = await verifying(() => validateMemberList(args.env.list));
  if (parsed.team_id !== args.teamId) refuse(400, 'TEAM_MISMATCH', 'the list names another team');
  if (parsed.version !== pre.version + 1) {
    refuse(409, 'LIST_HEAD_MOVED', `the next list version is ${pre.version + 1}`, { head: { version: pre.version, hash: pre.hash } });
  }
  if (parsed.admin_did !== newDid) refuse(400, 'WRONG_ROOT', 'the list does not name the new admin');
  const list = await verifying(() => verifyMemberList(args.env, { chain: newChain.state, oldAdminChain: oldChain.state, prev: pre.list }));
  const before = pre.list.members.map((m) => m.did).join(',');
  if (list.members.map((m) => m.did).join(',') !== before) refuse(400, 'MEMBERS_CHANGED', 'a hand-over does not change the members');
  const hash = await memberListHash(list);
  await getDb().transaction().execute(async (trx) => {
    await lockTeam(trx, args.teamId);
    const head = await listHead(args.teamId, trx);
    if (head?.version !== pre.version || head.hash !== pre.hash) {
      refuse(409, 'LIST_HEAD_MOVED', 'another list version was stored first', { head: head ? { version: head.version, hash: head.hash } : null });
    }
    await insertList(trx, list, hash, args.env.sigs, args.callerUserId);
    await sql`update groups set created_by = ${args.newAdminUserId} where id = ${args.teamId}`.execute(trx);
  });
  return { teamId: args.teamId, version: list.version, hash, list, sigs: args.env.sigs as unknown[], storedAt: nowSec() };
}

// ─────────────────────────────────────────────────────────────────────────────
// leave
// ─────────────────────────────────────────────────────────────────────────────

/**
 * A member's own signed leave (any active device, signature only). Stored so every gateway can apply it before
 * the admin signs the next list. The AS ends the membership at once (as `groups/:id/leave` does). The admin cannot
 * leave. `list_version` may not be above the head. The same leave again answers as stored.
 */
export async function storeLeave(args: { userId: string; teamId: string; env: { leave: unknown; sig: unknown; check?: unknown } }): Promise<{ status: 200 | 201; hash: string; listVersion: number }> {
  const group = await teamOf(args.teamId);
  if (group.createdBy === args.userId) refuse(409, 'ADMIN_CANNOT_LEAVE', 'the admin must hand over before leaving');
  const own = await chainStateOf(args.userId);
  const leave = await verifying(() => verifyLeave(args.env, { chain: own.state, expect: { team_id: args.teamId } }));
  const hash = await objectHash(leave);
  const { rows: dup } = await sql<{ list_version: number }>`select list_version from team_leaves where leave_hash = ${hash}`.execute(getDb());
  if (dup[0]) return { status: 200, hash, listVersion: dup[0].list_version };
  const head = await listHead(args.teamId);
  if (!head) refuse(409, 'NO_LIST', 'this team has no member list yet');
  if (leave.list_version > head.version) refuse(409, 'LIST_VERSION_AHEAD', 'the leave names a list version the team does not have', { head: { version: head.version, hash: head.hash } });
  const now = nowSec();
  await getDb().transaction().execute(async (trx) => {
    await lockTeam(trx, args.teamId);
    // checked again under the lock: the caller is not the admin (a hand-over may have just happened) and is active
    const { rows: g } = await sql<{ created_by: string }>`select created_by from groups where id = ${args.teamId}`.execute(trx);
    if (g[0]?.created_by === args.userId) refuse(409, 'ADMIN_CANNOT_LEAVE', 'the admin must hand over before leaving');
    const { rows: m } = await sql<{ status: string | null }>`select status from group_members where group_id = ${args.teamId} and user_id = ${args.userId}`.execute(trx);
    if (!m[0] || (m[0].status ?? 'active') !== 'active') refuse(403, 'NOT_IN_TEAM', 'not an active member of this team');
    await sql`
      insert into team_leaves (leave_hash, team_id, user_id, member_did, list_version, leave, sig, stored_at)
      values (${hash}, ${args.teamId}, ${args.userId}, ${leave.member_did}, ${leave.list_version}, ${JSON.stringify(leave)}::jsonb, ${String(args.env.sig)}, ${now})
      on conflict do nothing
    `.execute(trx);
    await sql`
      update group_members set status = 'disabled', disabled_at = ${now}, disabled_by = 'self'
      where group_id = ${args.teamId} and user_id = ${args.userId}
    `.execute(trx);
  });
  await applyMemberSideEffects(args.teamId, args.userId);
  return { status: 201, hash, listVersion: leave.list_version };
}

/**
 * Leaves of a team for a reader that reads list versions `from` .. `to` (`to` omitted: no upper end): those that name a
 * list version in that range, oldest stored first, after the cursor `after` (a `seq`), at most `limit` (default and
 * maximum: hap-core's cap). `truncated` says more exist after `next_after`: the reader MUST read on until it is false.
 */
export async function leavesFrom(
  teamId: string, from: number, to: number | null, after = 0, limit = TEAM_TRUST_MAX_LEAVES,
): Promise<{ leaves: { leave: unknown; sig: string; member_did: string; list_version: number; hash: string }[]; truncated: boolean; next_after: number | null }> {
  const lim = Math.max(1, Math.min(limit, TEAM_TRUST_MAX_LEAVES));
  const { rows } = await sql<{ seq: string; leave: unknown; sig: string; member_did: string; list_version: number; leave_hash: string }>`
    select seq, leave, sig, member_did, list_version, leave_hash from team_leaves
    where team_id = ${teamId} and list_version >= ${from} and (${to}::int is null or list_version <= ${to}::int) and seq > ${after}
    order by seq asc limit ${lim + 1}
  `.execute(getDb());
  const page = rows.slice(0, lim);
  const truncated = rows.length > lim;
  return {
    leaves: page.map((r) => ({ leave: r.leave, sig: r.sig, member_did: r.member_did, list_version: r.list_version, hash: r.leave_hash })),
    truncated,
    next_after: truncated ? Number(page[page.length - 1].seq) : null,
  };
}

/** The admin reads one person's anchor line head (the person is a requester or a member of this team). */
export async function anchorForAdmin(teamId: string, adminUserId: string, targetUserId: string): Promise<{ memberDid: string | null; anchor: StoredAnchor | null }> {
  const group = await teamOf(teamId);
  if (group.createdBy !== adminUserId) refuse(403, 'ADMIN_REQUIRED', 'only the team admin can read a member’s anchor');
  const { rows } = await sql<{ user_id: string }>`select user_id from group_join_requests where user_id = ${targetUserId} and group_id = ${teamId}`.execute(getDb());
  if (!rows[0] && !(await getGroupMember(teamId, targetUserId))) refuse(404, 'NOT_FOUND', 'this person has no request and is no member');
  return { memberDid: await rootDidOf(targetUserId), anchor: await anchorHead(targetUserId, teamId) };
}
