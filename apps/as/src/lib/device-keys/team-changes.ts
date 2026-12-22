/**
 * Teams: change of admin, a member's new identity and re-signing the member list (AS side).
 * Behind SUVEREN_DEVICE_KEYS=on. Builds on team-trust.ts; same rule: the AS verifies with hap-core so that garbage does
 * not fill the tables, carries, and NEVER vouches (every gateway verifies again against chains it holds itself).
 *
 * - Hand-over, signed by both, in three steps (each admin knows only its own device): `proposeHandover` (the old admin names
 *   her device and the new admin), `submitHandoverList` (the new admin builds and signs the list), `completeHandover` (the old
 *   admin adds her signature; stored with `groups.created_by` by `storeHandoverList`).
 *   The one-shot route `groups/:id/admin-transfer` with both signatures stays.
 * - Deferred, NOT built: the take-over by a member when the admin took a new identity (needs the two-person support confirmation first).
 * - `storeReplacementList`: a member took a new identity: the same person under a new DID is a NEW join
 *   (new anchor, the admin typed the new code); one list version replaces the old DID by the new one.
 * - `storeResignList`: the same members again, signed by a device that stays, when the device that signed the head
 *   list is no longer active (20.21.3 re-sign rule).
 * - `teamOffers`: what the admin's gateway offers to sign: remove (left, removed), replace (new identity), re-sign.
 */
import { sql } from 'kysely';
import { isActive, memberListHash, validateMemberList, verifyMemberList, type MemberList } from '@humanagencyp/hap-core/device-keys';
import { getDb } from '../db';
import { applyConfirmation } from './approver-confirmation';
import { refuse } from './errors';
import {
  adminDidOf, anchorHead, chainStateOf, insertList, listHead, lockTeam, requireMemberOrRequester, rootDidOf, storeHandoverList,
  teamOf, userOfDid, verifyNext, verifying, type Db, type StoredList,
} from './team-trust';

const nowSec = () => Math.floor(Date.now() / 1000);

/** A half-signed hand-over lapses after 7 days. */
export const HANDOVER_TTL_SECONDS = 7 * 24 * 60 * 60;

const dids = (l: MemberList) => l.members.map((m) => m.did);
const sameSet = (a: readonly string[], b: readonly string[]) => a.length === b.length && [...a].sort().join('\n') === [...b].sort().join('\n');

function sigsOf(v: unknown): { key_id: string; sig: string; check?: unknown }[] {
  if (!Array.isArray(v) || v.length === 0 || v.length > 2) refuse(400, 'MALFORMED', 'sigs must be a list of one or two signatures');
  return v.map((s) => {
    if (typeof s !== 'object' || s === null || typeof (s as { key_id?: unknown }).key_id !== 'string' || typeof (s as { sig?: unknown }).sig !== 'string') {
      refuse(400, 'MALFORMED', 'each signature needs key_id and sig');
    }
    return s as { key_id: string; sig: string; check?: unknown };
  });
}

// ─────────────────────────────────────────────────────────────────────────────
// hand-over signed by both
// ─────────────────────────────────────────────────────────────────────────────
//
// The list of a hand-over names a device of the NEW admin as its signer (`key_id`, `chain_seq`, `chain_head`) and a device of
// the OLD admin as `handover`. Each side knows only its own device, so the two build it in three steps through the AS:
//   1. the old admin names her device and the new admin (`proposeHandover`, nothing signed);
//   2. the new admin builds the list with that device, signs it, posts it (`submitHandoverList`);
//   3. the old admin checks the list, adds her signature (`completeHandover`); only then it is stored, with `groups.created_by`.
// Until step 3 it is a proposal that changes nothing.

interface ProposalRow {
  team_id: string; new_admin_user_id: string; proposed_by: string; handover: HandoverDevice; list: MemberList | null; sigs: unknown[] | null;
  created_at: string | number; expires_at: string | number;
}
export interface HandoverDevice { key_id: string; chain_seq: number; chain_head: string }
export interface HandoverProposal {
  teamId: string; newAdminUserId: string; proposedBy: string; handover: HandoverDevice; list: MemberList | null; sigs: unknown[] | null; createdAt: number; expiresAt: number;
}
const proposalOf = (r: ProposalRow): HandoverProposal => ({
  teamId: r.team_id, newAdminUserId: r.new_admin_user_id, proposedBy: r.proposed_by, handover: r.handover, list: r.list, sigs: r.sigs,
  createdAt: Number(r.created_at), expiresAt: Number(r.expires_at),
});

async function liveProposal(teamId: string): Promise<HandoverProposal | null> {
  const { rows } = await sql<ProposalRow>`select * from team_handover_proposals where team_id = ${teamId} and expires_at > ${nowSec()}`.execute(getDb());
  return rows[0] ? proposalOf(rows[0]) : null;
}

function deviceOf(v: unknown): HandoverDevice {
  if (typeof v !== 'object' || v === null) return refuse(400, 'MALFORMED', 'handover must name the old admin’s device');
  const o = v as Record<string, unknown>;
  if (typeof o.key_id !== 'string' || typeof o.chain_head !== 'string' || !Number.isSafeInteger(o.chain_seq) || (o.chain_seq as number) < 0) {
    return refuse(400, 'MALFORMED', 'handover needs key_id, chain_seq and chain_head');
  }
  return { key_id: o.key_id, chain_seq: o.chain_seq as number, chain_head: o.chain_head };
}

/**
 * Step 1. The OLD admin names the new admin (an active, listed member with a chain) and one granting device of her own chain
 * that will sign. Nothing is signed. A second proposal replaces the first.
 */
export async function proposeHandover(args: { teamId: string; callerUserId: string; newAdminDid: string; handover: unknown }): Promise<HandoverProposal> {
  const group = await teamOf(args.teamId);
  if (group.createdBy !== args.callerUserId) refuse(403, 'ADMIN_REQUIRED', 'only the current admin can hand over');
  const head = await listHead(args.teamId);
  if (!head) refuse(409, 'NO_LIST', 'this team has no member list yet');
  const mine = await chainStateOf(args.callerUserId);
  if (mine.rootDid !== head.list.admin_did) refuse(409, 'WRONG_ROOT', 'your identity is not the one the list names as admin');
  const device = deviceOf(args.handover);
  const dev = mine.state.devices[device.key_id];
  if (!dev || !isActive(mine.state, device.key_id) || !dev.check) refuse(400, 'NO_GRANTING_DEVICE', 'the hand-over must name an active device of yours that holds a check key');
  const newUser = await sql<{ id: string }>`select id from users where root_did = ${args.newAdminDid}`.execute(getDb());
  const newAdminUserId = newUser.rows[0]?.id;
  if (!newAdminUserId || newAdminUserId === args.callerUserId) refuse(404, 'NOT_IN_TEAM', 'the new admin must be another active member');
  if (!head.list.members.some((x) => x.did === args.newAdminDid)) refuse(409, 'NOT_IN_LIST', 'the new admin is not in the signed member list yet');
  const { rows: m } = await sql<{ status: string | null }>`select status from group_members where group_id = ${args.teamId} and user_id = ${newAdminUserId}`.execute(getDb());
  if (!m[0] || (m[0].status ?? 'active') !== 'active') refuse(404, 'NOT_IN_TEAM', 'the new admin must be an active member');
  const now = nowSec();
  await sql`
    insert into team_handover_proposals (team_id, new_admin_user_id, proposed_by, handover, list, sigs, created_at, expires_at)
    values (${args.teamId}, ${newAdminUserId}, ${args.callerUserId}, ${JSON.stringify(device)}::jsonb, null, null, ${now}, ${now + HANDOVER_TTL_SECONDS})
    on conflict (team_id) do update set new_admin_user_id = excluded.new_admin_user_id, proposed_by = excluded.proposed_by, handover = excluded.handover,
      list = null, sigs = null, created_at = excluded.created_at, expires_at = excluded.expires_at
  `.execute(getDb());
  return { teamId: args.teamId, newAdminUserId, proposedBy: args.callerUserId, handover: device, list: null, sigs: null, createdAt: now, expiresAt: now + HANDOVER_TTL_SECONDS };
}

/** The pending proposal, for the old admin and the proposed new admin only (a lapsed one reads as none). */
export async function pendingHandover(teamId: string, userId: string): Promise<HandoverProposal | null> {
  const p = await liveProposal(teamId);
  if (!p) return null;
  if (userId !== p.proposedBy && userId !== p.newAdminUserId) refuse(403, 'NOT_A_PARTY', 'only the two admins read a hand-over proposal');
  return p;
}

/**
 * Step 2. The NEW admin posts the list he built with the named hand-over device, signed by one of his own granting devices
 * (with its check). What the AS can see is checked: team, version head + 1, new admin, the hand-over as proposed, the same
 * members, one signature of the signer the list names. hap-core verifies both signatures in step 3.
 */
export async function submitHandoverList(args: { teamId: string; callerUserId: string; env: { list: unknown; sigs: unknown } }): Promise<HandoverProposal> {
  const p = await liveProposal(args.teamId);
  if (!p) refuse(404, 'NO_HANDOVER', 'no hand-over is proposed for this team');
  if (p.newAdminUserId !== args.callerUserId) refuse(403, 'NEW_ADMIN_REQUIRED', 'only the proposed new admin posts the list');
  const group = await teamOf(args.teamId);
  if (group.createdBy !== p.proposedBy) refuse(409, 'ADMIN_CHANGED', 'the admin changed since this was proposed');
  const head = await listHead(args.teamId);
  if (!head) refuse(409, 'NO_LIST', 'this team has no member list yet');
  const myDid = await rootDidOf(args.callerUserId);
  const list = await verifying(() => validateMemberList(args.env.list));
  const sigs = sigsOf(args.env.sigs);
  if (list.team_id !== args.teamId) refuse(400, 'TEAM_MISMATCH', 'the list names another team');
  if (list.version !== head.version + 1) refuse(409, 'LIST_HEAD_MOVED', `the next list version is ${head.version + 1}`, { head: { version: head.version, hash: head.hash } });
  if (list.admin_did !== myDid) refuse(400, 'WRONG_ROOT', 'the list does not name you as the new admin');
  const h = list.handover;
  if (!h || h.admin_did !== head.list.admin_did || h.key_id !== p.handover.key_id || h.chain_seq !== p.handover.chain_seq || h.chain_head !== p.handover.chain_head) {
    refuse(400, 'HANDOVER_REQUIRED', 'the list must name the old admin’s device as she proposed it');
  }
  if (!sameSet(dids(list), dids(head.list))) refuse(400, 'MEMBERS_CHANGED', 'a hand-over does not change the members');
  if (sigs.length !== 1 || sigs[0].key_id !== list.key_id || sigs[0].check === undefined) refuse(400, 'MALFORMED', 'the list carries the new admin’s signature with its check, and only that one');
  await sql`update team_handover_proposals set list = ${JSON.stringify(list)}::jsonb, sigs = ${JSON.stringify(sigs)}::jsonb where team_id = ${args.teamId}`.execute(getDb());
  return { ...p, list, sigs };
}

/**
 * Step 3. The OLD admin adds her signature (the device the list names, with its check). hap-core verifies both; the list is
 * stored with `groups.created_by` in one transaction (`storeHandoverList`); the proposal is deleted. A head that moved
 * meanwhile deletes it (409 LIST_HEAD_MOVED): start again.
 */
export async function completeHandover(args: { teamId: string; callerUserId: string; sigs: unknown }): Promise<StoredList> {
  const p = await liveProposal(args.teamId);
  if (!p) refuse(404, 'NO_HANDOVER', 'no hand-over is proposed for this team');
  if (p.proposedBy !== args.callerUserId) refuse(403, 'ADMIN_REQUIRED', 'only the old admin adds the last signature');
  if (!p.list || !p.sigs) refuse(409, 'LIST_NOT_SIGNED', 'the new admin has not signed the list yet');
  const mine = sigsOf(args.sigs);
  if (mine.length !== 1 || mine[0].key_id !== p.handover.key_id) refuse(400, 'MALFORMED', 'send your one signature, by the device the list names');
  try {
    const stored = await storeHandoverList({ teamId: args.teamId, callerUserId: p.proposedBy, newAdminUserId: p.newAdminUserId, env: { list: p.list, sigs: [...(p.sigs as unknown[]), mine[0]] } });
    await sql`delete from team_handover_proposals where team_id = ${args.teamId}`.execute(getDb());
    return stored;
  } catch (e) {
    if ((e as { code?: string })?.code === 'LIST_HEAD_MOVED') await sql`delete from team_handover_proposals where team_id = ${args.teamId}`.execute(getDb());
    throw e;
  }
}

/** Either admin withdraws a pending proposal. */
export async function withdrawHandover(teamId: string, userId: string): Promise<void> {
  const p = await pendingHandover(teamId, userId);
  if (!p) refuse(404, 'NO_HANDOVER', 'no hand-over is proposed for this team');
  await sql`delete from team_handover_proposals where team_id = ${teamId}`.execute(getDb());
}

// Deferred: a take-over by a member when the admin took a new identity. It changes `groups.created_by` (admission rights) and needs
// the two-person support confirmation first; neither is built, and the code was removed (see git history of this file).

// ─────────────────────────────────────────────────────────────────────────────
// a member's new identity = a new join
// ─────────────────────────────────────────────────────────────────────────────

/** Root DIDs this account gave up through a new root DID that took effect (newest first). */
async function retiredDidsOf(userId: string, db: Db = getDb()): Promise<string[]> {
  const { rows } = await sql<{ old_root_did: string }>`
    select old_root_did from identity_resets where user_id = ${userId} and state = 'applied' order by applied_at desc
  `.execute(db);
  return rows.map((r) => r.old_root_did);
}

/**
 * The admin posts list head + 1 that REPLACES the old DID of a member by the new one (same person, new identity).
 * Like a join: the new DID's account needs an anchor naming this admin and team (a new one: it was made after the new
 * identity; an anchor admits once), and an existing membership of this team. The old DID must be one the same account
 * gave up (`identity_resets`). No other change in the same version. `confirmed_root_did` becomes the new DID, the
 * re-confirmation is lifted. Replaces `members/:userId/confirm-identity` for a team with a list.
 */
export async function storeReplacementList(args: { teamId: string; adminUserId: string; env: { list: unknown; sigs: unknown } }): Promise<{ stored: StoredList; replaced: { old_did: string; new_did: string }[] }> {
  const group = await teamOf(args.teamId);
  if (group.createdBy !== args.adminUserId) refuse(403, 'ADMIN_REQUIRED', 'only the team admin can sign the member list');
  const adminDid = await adminDidOf(group);
  if (!adminDid) refuse(409, 'TEAM_STAGE_MISMATCH', 'the admin of this team has no device chain');
  const pre = await listHead(args.teamId);
  if (!pre) refuse(409, 'NO_LIST', 'this team has no member list yet');
  const list = await verifyNext({ group, adminUserId: args.adminUserId, env: args.env, head: pre });
  if (list.admin_did !== adminDid) refuse(403, 'WRONG_ROOT', 'the list names another admin than the team’s');
  const previous = new Set(dids(pre.list));
  const next = new Set(dids(list));
  const removed = [...previous].filter((d) => !next.has(d));
  const added = [...next].filter((d) => !previous.has(d));
  if (added.length === 0 || removed.length !== added.length) refuse(400, 'NOT_A_REPLACEMENT', 'a replacement removes one DID and adds one for each person, nothing else');
  if (removed.includes(adminDid)) refuse(400, 'NOT_A_REPLACEMENT', 'the admin is never replaced here');
  const hash = await memberListHash(list);

  const replaced: { old_did: string; new_did: string }[] = [];
  const userIds: string[] = [];
  await getDb().transaction().execute(async (trx) => {
    await lockTeam(trx, args.teamId);
    const head = await listHead(args.teamId, trx);
    if (head?.version !== pre.version || head.hash !== pre.hash) {
      refuse(409, 'LIST_HEAD_MOVED', 'another list version was stored first', { head: head ? { version: head.version, hash: head.hash } : null });
    }
    const unmatched = new Set(removed);
    for (const did of added) {
      const userId = await userOfDid(trx, did);
      if (!userId) refuse(409, 'NO_ACCOUNT_FOR_DID', `no account has the root DID ${did}`);
      const old = (await retiredDidsOf(userId, trx)).find((d) => unmatched.has(d));
      if (!old) refuse(409, 'NOT_A_REPLACEMENT', `${did} did not take a new identity that replaces a listed DID`, { did });
      unmatched.delete(old);
      const { rows: mem } = await sql<{ status: string | null }>`select status from group_members where group_id = ${args.teamId} and user_id = ${userId}`.execute(trx);
      if (!mem[0] || (mem[0].status ?? 'active') !== 'active') refuse(409, 'NOT_IN_TEAM', 'the person is not an active member of this team', { did });
      const a = await anchorHead(userId, args.teamId, trx);
      if (!a || a.anchor.admin_did !== adminDid || a.anchor.team_id !== args.teamId || a.anchor.member_did !== did) {
        refuse(409, 'ANCHOR_REQUIRED', `${did} has not compared this admin yet (no anchor naming this admin and team)`, { did });
      }
      if (a.admittedInVersion !== null) refuse(409, 'ANCHOR_REQUIRED', `${did} was admitted on this anchor already; a new anchor is needed`, { did });
      await sql`update team_anchors set admitted_in_version = ${list.version} where user_id = ${userId} and team_id = ${args.teamId} and member_did = ${did} and version = ${a.version}`.execute(trx);
      replaced.push({ old_did: old, new_did: did });
      userIds.push(userId);
    }
    if (unmatched.size > 0) refuse(400, 'NOT_A_REPLACEMENT', 'every removed DID must be replaced by the same person’s new DID');
    await insertList(trx, list, hash, args.env.sigs, args.adminUserId);
    for (const userId of userIds) await applyConfirmation(trx, args.teamId, userId);
  });
  // what the old identity could do ended when the new identity took effect (identity-reset.ts); nothing else to end here.
  return { stored: { teamId: args.teamId, version: list.version, hash, list, sigs: args.env.sigs as unknown[], storedAt: nowSec() }, replaced };
}

// ─────────────────────────────────────────────────────────────────────────────
// re-sign
// ─────────────────────────────────────────────────────────────────────────────

/** True when the device that signed the head list is no longer active in the admin's chain (20.21.3 re-sign rule). */
async function signerRemoved(head: StoredList, adminUserId: string): Promise<boolean> {
  const own = await chainStateOf(adminUserId);
  if (own.rootDid !== head.list.admin_did) return false; // another admin than the list's: not a re-sign case
  return !isActive(own.state, head.list.key_id);
}

/**
 * The admin posts the SAME members again as version head + 1, signed by a device that stays. Only while the device that
 * signed the head list is no longer active in the admin's chain (else 409 RESIGN_NOT_NEEDED), and only with the same
 * members (nothing added, nothing removed). Memberships do not change.
 */
export async function storeResignList(args: { teamId: string; adminUserId: string; env: { list: unknown; sigs: unknown } }): Promise<StoredList> {
  const group = await teamOf(args.teamId);
  if (group.createdBy !== args.adminUserId) refuse(403, 'ADMIN_REQUIRED', 'only the team admin can sign the member list');
  const pre = await listHead(args.teamId);
  if (!pre) refuse(409, 'NO_LIST', 'this team has no member list yet');
  if (!(await signerRemoved(pre, args.adminUserId))) refuse(409, 'RESIGN_NOT_NEEDED', 'the device that signed the current list is still one of your devices');
  const list = await verifyNext({ group, adminUserId: args.adminUserId, env: args.env, head: pre });
  if (list.admin_did !== pre.list.admin_did) refuse(403, 'WRONG_ROOT', 'a re-signed list keeps the admin');
  if (!sameSet(dids(list), dids(pre.list))) refuse(400, 'MEMBERS_CHANGED', 'a re-signed list keeps the same members');
  const hash = await memberListHash(list);
  await getDb().transaction().execute(async (trx) => {
    await lockTeam(trx, args.teamId);
    const head = await listHead(args.teamId, trx);
    if (head?.version !== pre.version || head.hash !== pre.hash) {
      refuse(409, 'LIST_HEAD_MOVED', 'another list version was stored first', { head: head ? { version: head.version, hash: head.hash } : null });
    }
    await insertList(trx, list, hash, args.env.sigs, args.adminUserId);
  });
  return { teamId: args.teamId, version: list.version, hash, list, sigs: args.env.sigs as unknown[], storedAt: nowSec() };
}

// ─────────────────────────────────────────────────────────────────────────────
// what the admin's gateway offers
// ─────────────────────────────────────────────────────────────────────────────

export type RemoveReason = 'left' | 'removed' | 'not_member';
export interface TeamOffers {
  head: { version: number; hash: string } | null;
  admin_did: string | null;
  /** True when the admin's account no longer has the identity the list names: a member may take over. */
  admin_gone: boolean;
  /** Admin only. Listed DIDs whose person left, was removed or has no membership: offer a list without them. */
  remove?: { did: string; name: string; user_id: string | null; reason: RemoveReason }[];
  /** Admin only. Listed DIDs whose person took a new identity: offer the replacement once the new DID is anchored. */
  replace?: { old_did: string; new_did: string | null; name: string; user_id: string; anchored: boolean }[];
  /** Admin only. The head list was signed by a device that is gone: offer the same list again. */
  resign?: { signer_key_id: string } | null;
}

/**
 * Pull-based "the AS tells the admin's devices" (20.21.4): computed from what the AS holds, never stored. A member (not the
 * admin) gets only `admin_gone`. A requester gets nothing.
 */
export async function teamOffers(teamId: string, userId: string): Promise<TeamOffers> {
  const group = await teamOf(teamId);
  const role = await requireMemberOrRequester(group, userId);
  if (role === 'requester') refuse(403, 'NOT_IN_TEAM', 'not an active member of this team');
  const head = await listHead(teamId);
  const adminNow = await rootDidOf(group.createdBy);
  const base: TeamOffers = {
    head: head ? { version: head.version, hash: head.hash } : null,
    admin_did: head ? head.list.admin_did : adminNow,
    admin_gone: !!head && adminNow !== head.list.admin_did,
  };
  if (role !== 'admin' || !head) return base;
  const adminDid = head.list.admin_did;
  const remove: NonNullable<TeamOffers['remove']> = [];
  const replace: NonNullable<TeamOffers['replace']> = [];
  for (const m of head.list.members) {
    if (m.did === adminDid) continue;
    const { rows } = await sql<{ user_id: string; root_did: string | null; status: string | null; disabled_by: string | null }>`
      select gm.user_id, u.root_did, gm.status, gm.disabled_by from group_members gm join users u on u.id = gm.user_id
      where gm.group_id = ${teamId} and (u.root_did = ${m.did} or gm.confirmed_root_did = ${m.did})
    `.execute(getDb());
    const row = rows[0];
    if (row && (row.status ?? 'active') === 'disabled') {
      remove.push({ did: m.did, name: m.name, user_id: row.user_id, reason: row.disabled_by === 'self' ? 'left' : 'removed' });
      continue;
    }
    if (row && row.root_did === m.did) continue; // active, same identity: nothing to offer
    // No active account has this DID any more: a person who took a new identity, or no member at all.
    const { rows: gone } = await sql<{ user_id: string }>`select user_id from identity_resets where old_root_did = ${m.did} and state = 'applied' limit 1`.execute(getDb());
    const uid = row?.user_id ?? gone[0]?.user_id ?? null;
    if (uid) {
      const { rows: mem } = await sql<{ status: string | null }>`select status from group_members where group_id = ${teamId} and user_id = ${uid}`.execute(getDb());
      if (!mem[0]) {
        remove.push({ did: m.did, name: m.name, user_id: uid, reason: 'not_member' });
        continue;
      }
      if ((mem[0].status ?? 'active') === 'disabled') {
        remove.push({ did: m.did, name: m.name, user_id: uid, reason: 'removed' });
        continue;
      }
      const newDid = await rootDidOf(uid);
      const a = newDid ? await anchorHead(uid, teamId) : null;
      replace.push({
        old_did: m.did, new_did: newDid, name: m.name, user_id: uid,
        anchored: !!a && !!newDid && a.anchor.admin_did === adminDid && a.anchor.member_did === newDid && a.admittedInVersion === null,
      });
      continue;
    }
    remove.push({ did: m.did, name: m.name, user_id: null, reason: 'not_member' });
  }
  let resign: TeamOffers['resign'] = null;
  if (adminNow === adminDid && (await signerRemoved(head, userId))) resign = { signer_key_id: head.list.key_id };
  return { ...base, remove, replace, resign };
}

// ─────────────────────────────────────────────────────────────────────────────
// who is in the team but not yet on the list
// ─────────────────────────────────────────────────────────────────────────────

export interface UnlistedMembers {
  head: { version: number; hash: string } | null;
  admin_did: string | null;
  /** Active members (not the admin) whose root DID, or the DID the admin last signed for them, the head list does not name. `did` is null for an account without a device chain. */
  members: { user_id: string; did: string | null; name: string }[];
}

/**
 * Admin only, read only, computed from what the AS holds and never stored: the active members of an existing team that the
 * member list does not name yet (a team made before lists, or a person added directly on a self-hosted server). The admin's
 * gateway offers each of them the compare-and-add step (`POST members` already takes an existing member with a fresh anchor).
 * With no list yet, every active member but the admin. The AS only points; the gateway shows, compares and signs.
 */
export async function teamUnlisted(teamId: string, userId: string): Promise<UnlistedMembers> {
  const group = await teamOf(teamId);
  if (group.createdBy !== userId) refuse(403, 'ADMIN_REQUIRED', 'only the team admin can read who is not on the member list');
  const head = await listHead(teamId);
  const adminNow = await rootDidOf(group.createdBy);
  const listed = new Set((head?.list.members ?? []).map((m) => m.did));
  const { rows } = await sql<{ user_id: string; root_did: string | null; confirmed: string | null; name: string | null }>`
    select gm.user_id, u.root_did, gm.confirmed_root_did as confirmed, u.name
    from group_members gm join users u on u.id = gm.user_id
    where gm.group_id = ${teamId} and coalesce(gm.status, 'active') = 'active' and gm.user_id <> ${group.createdBy}
    order by gm.joined_at asc, gm.user_id asc
  `.execute(getDb());
  const members = rows
    .filter((r) => !((r.root_did && listed.has(r.root_did)) || (r.confirmed && listed.has(r.confirmed))))
    .map((r) => ({ user_id: r.user_id, did: r.root_did, name: r.name ?? r.user_id }));
  return { head: head ? { version: head.version, hash: head.hash } : null, admin_did: head ? head.list.admin_did : adminNow, members };
}
