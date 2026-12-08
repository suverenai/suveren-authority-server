/**
 * Approval from any own device, AS side (design 20.21.6, build step 6).
 *
 * The AS stores and carries; it never vouches. Decisions are returned exactly as stored
 * (device-signed) and the gateway verifies them against the person's own chain.
 *
 * The spend makes one approved (committed) proposal usable for exactly ONE mandate creation
 * across all of the person's computers:
 * - `claimSpend`: atomic (insert, or take over a lapsed claim, in one statement). The second
 *   caller is refused (SPEND_CLAIMED / SPEND_DONE).
 * - `finishSpend` ("done"): after the AS issued the mandate (a `mandate_issuances` row of this
 *   person for the named mandate). Only the claiming device. Final.
 * - `releaseSpend`: only the claiming device, only while the claim is not spent and the mandate it
 *   names (if any) was not issued; deletes the claim so another attempt may follow.
 * - A lapsed claim (10 minutes, never spent) may be taken over, unless the mandate it names was issued.
 *
 * Who: the OWNER of the proposal's authorization (record.createdBy), by device session. A proposal's
 * creator who is not the owner (a team member filing on the owner's mandate) sees, claims and releases
 * nothing. The owner's own commit decision is required: an AI-proposed mandate is the owner's to approve.
 * The mandate_id is named at claim (the gateway picks it before asking the AS to issue); done must name
 * exactly that one. A claim on an ended (revoked or expired) mandate is refused.
 */
import { sql } from 'kysely';
import { getDb } from '../db';
import { getProposal, type Proposal } from '../proposal-store';
import { getAuthorization } from '../authz-store';
import { mandateEndedFor, deadMandateError, type MandateEnded } from '../proposal-mandate-state';
import { refuse } from './errors';

export const SPEND_CLAIM_SECONDS = 600;

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

export interface SpendState {
  state: 'free' | 'claimed' | 'spent';
  keyId?: string;
  mandateId?: string | null;
  baseVersion?: number;
  claimedAt?: number;
  spentAt?: number | null;
}

export async function spendStateOf(proposalId: string): Promise<SpendState> {
  const { rows } = await sql<{ key_id: string; mandate_id: string | null; base_version: number; claimed_at: string | number; spent_at: string | number | null }>`
    select key_id, mandate_id, base_version, claimed_at, spent_at from approval_spends where proposal_id = ${proposalId}`.execute(getDb());
  const r = rows[0];
  if (!r) return { state: 'free' };
  const claimedAt = Number(r.claimed_at);
  if (r.spent_at !== null) return { state: 'spent', keyId: r.key_id, mandateId: r.mandate_id, baseVersion: r.base_version, claimedAt, spentAt: Number(r.spent_at) };
  if (claimedAt > nowSec() - SPEND_CLAIM_SECONDS) return { state: 'claimed', keyId: r.key_id, mandateId: r.mandate_id, baseVersion: r.base_version, claimedAt, spentAt: null };
  return { state: 'free', keyId: r.key_id, mandateId: r.mandate_id, baseVersion: r.base_version, claimedAt, spentAt: null };
}

/**
 * Was the claim's mandate issued SINCE the claim? A new mandate has no issuance before; a CHANGE names a mandate that
 * already has version 1 etc., so only a version above `baseVersion` (the highest issued one when the claim was made)
 * counts. Versions, not timestamps: a version is exact, a clock second is not (an old issuance in the same second as
 * the claim would otherwise count).
 */
async function issued(mandateId: string | null | undefined, userId: string, baseVersion = 0): Promise<boolean> {
  if (!mandateId) return false;
  const { rows } = await sql`select 1 from mandate_issuances where mandate_id = ${mandateId} and user_id = ${userId} and mandate_version > ${baseVersion} limit 1`.execute(getDb());
  return rows.length > 0;
}

/** True when the person owns the proposal's authorization. The creator alone does not own it. */
export async function ownsProposal(p: Proposal, userId: string): Promise<boolean> {
  const record = await getAuthorization(p.authorizationId);
  return record?.createdBy === userId;
}

/** The proposal, if the person owns it. Unknown and foreign proposals answer the same (404). */
export async function ownedProposalOr404(id: string, userId: string): Promise<Proposal> {
  const p = await getProposal(id);
  if (!p || !(await ownsProposal(p, userId))) refuse(404, 'PROPOSAL_NOT_FOUND', 'proposal not found');
  return p;
}

export interface CommitDecisionRow {
  keyId: string;
  decision: unknown;
  sig: string;
  asChainSeq: number;
  storedAt: number;
}

/** The person's own stored decision on the proposal, as stored. */
export async function decisionOf(proposalId: string, userId: string): Promise<CommitDecisionRow | null> {
  const { rows } = await sql<{ key_id: string; decision: { decision?: string }; sig: string; as_chain_seq: number; stored_at: string | number }>`
    select key_id, decision, sig, as_chain_seq, stored_at from proposal_decisions where proposal_id = ${proposalId} and user_id = ${userId}`.execute(getDb());
  const r = rows[0];
  if (!r || r.decision?.decision !== 'commit') return null;
  return { keyId: r.key_id, decision: r.decision, sig: r.sig, asChainSeq: r.as_chain_seq, storedAt: Number(r.stored_at) };
}

/** Committed proposals of the person with this content hash (optionally this tool), with their decision and spend state. */
export async function committedFor(userId: string, contentHash: string, tool?: string) {
  const { rows } = await sql<{ id: string }>`
    select p.id from proposals p
    join authorizations a on a.authorization_id = p.authorization_id
    join proposal_decisions d on d.proposal_id = p.id and d.user_id = ${userId}
    where p.status = 'committed' and p.content_hash = ${contentHash}
      and a.created_by = ${userId}
      and (${tool ?? null}::text is null or p.tool = ${tool ?? null})
    order by p.created_at desc
  `.execute(getDb());
  const out: { proposal: Proposal; decision: CommitDecisionRow; spend: SpendState; mandateEnded: MandateEnded | null }[] = [];
  for (const r of rows) {
    const proposal = await getProposal(r.id);
    const decision = await decisionOf(r.id, userId);
    if (proposal && decision && proposal.status === 'committed') {
      out.push({ proposal, decision, spend: await spendStateOf(r.id), mandateEnded: await mandateEndedFor(proposal.authorizationId) });
    }
  }
  return out;
}

export async function claimSpend(args: { proposalId: string; userId: string; keyId: string; mandateId: string }): Promise<{ claimedAt: number; expiresAt: number }> {
  const p = await ownedProposalOr404(args.proposalId, args.userId);
  if (p.status !== 'committed') refuse(409, 'PROPOSAL_NOT_COMMITTED', 'only an approved (committed) proposal can be spent');
  const ended = await mandateEndedFor(p.authorizationId);
  if (ended) {
    const e = deadMandateError(ended);
    refuse(409, e.code, e.message);
  }
  if (!(await decisionOf(p.id, args.userId))) refuse(409, 'NO_DEVICE_DECISION', 'no device-signed approval of this person is on file');
  const prior = await spendStateOf(p.id);
  if (prior.state === 'spent') refuse(409, 'SPEND_DONE', 'this approval was already used to create a mandate');
  if (prior.state === 'claimed' && prior.keyId === args.keyId && prior.mandateId === args.mandateId) {
    // The same computer asking again for the same mandate while its claim is live: the same answer.
    return { claimedAt: prior.claimedAt as number, expiresAt: (prior.claimedAt as number) + SPEND_CLAIM_SECONDS };
  }
  const now = nowSec();
  // One statement: insert, or take over a lapsed, unspent claim whose mandate was not issued (checked in the
  // same statement, so a late issuance cannot slip between check and overwrite). Anything else returns no row.
  const { rows } = await sql`
    insert into approval_spends (proposal_id, user_id, mandate_id, key_id, base_version, claimed_at, spent_at)
    values (${p.id}, ${args.userId}, ${args.mandateId}, ${args.keyId},
      coalesce((select max(mandate_version) from mandate_issuances where mandate_id = ${args.mandateId} and user_id = ${args.userId}), 0),
      ${now}, null)
    on conflict (proposal_id) do update
      set key_id = excluded.key_id, mandate_id = excluded.mandate_id, base_version = excluded.base_version, claimed_at = excluded.claimed_at
      where approval_spends.spent_at is null
        and approval_spends.claimed_at <= ${now - SPEND_CLAIM_SECONDS}
        and not exists (
          select 1 from mandate_issuances mi
          where mi.mandate_id = approval_spends.mandate_id and mi.user_id = approval_spends.user_id
            and mi.mandate_version > approval_spends.base_version)
    returning proposal_id
  `.execute(getDb());
  if (rows.length === 0) {
    const now2 = await spendStateOf(p.id);
    if (now2.state === 'spent' || (now2.state === 'free' && now2.keyId && (await issued(now2.mandateId, args.userId, now2.baseVersion)))) {
      refuse(409, 'SPEND_DONE', 'this approval was already used to create a mandate');
    }
    refuse(409, 'SPEND_CLAIMED', 'another computer holds this approval right now');
  }
  return { claimedAt: now, expiresAt: now + SPEND_CLAIM_SECONDS };
}

export async function finishSpend(args: { proposalId: string; userId: string; keyId: string; mandateId: string }): Promise<{ spentAt: number }> {
  await ownedProposalOr404(args.proposalId, args.userId);
  const s = await spendStateOf(args.proposalId);
  if (s.state === 'spent') {
    if (s.keyId === args.keyId && s.mandateId === args.mandateId) return { spentAt: s.spentAt as number };
    refuse(409, 'SPEND_DONE', 'this approval was already used to create a mandate');
  }
  if (!s.keyId || s.keyId !== args.keyId) refuse(409, 'SPEND_NOT_HELD', 'this computer does not hold a claim on this approval');
  if (s.mandateId !== args.mandateId) refuse(409, 'SPEND_MANDATE_MISMATCH', 'done must name the mandate that was named at claim');
  if (!(await issued(args.mandateId, args.userId, s.baseVersion))) refuse(409, 'MANDATE_NOT_ISSUED', 'the Authority Server has not issued this mandate');
  const now = nowSec();
  const { rows } = await sql`
    update approval_spends set spent_at = ${now}, mandate_id = ${args.mandateId}
    where proposal_id = ${args.proposalId} and key_id = ${args.keyId} and spent_at is null
    returning proposal_id`.execute(getDb());
  if (rows.length === 0) refuse(409, 'SPEND_DONE', 'this approval was already used to create a mandate');
  return { spentAt: now };
}

export async function releaseSpend(args: { proposalId: string; userId: string; keyId: string }): Promise<void> {
  await ownedProposalOr404(args.proposalId, args.userId);
  const s = await spendStateOf(args.proposalId);
  if (s.state === 'spent') refuse(409, 'SPEND_DONE', 'this approval was already used to create a mandate; it cannot be released');
  if (!s.keyId || s.keyId !== args.keyId) refuse(409, 'SPEND_NOT_HELD', 'this computer does not hold a claim on this approval');
  if (await issued(s.mandateId, args.userId, s.baseVersion)) refuse(409, 'SPEND_DONE', 'the mandate was already issued; the approval cannot be released');
  // Delete only an unspent claim of this device: a concurrent done wins and this deletes nothing.
  const { rows } = await sql`
    delete from approval_spends where proposal_id = ${args.proposalId} and key_id = ${args.keyId} and spent_at is null
    returning proposal_id`.execute(getDb());
  if (rows.length === 0) refuse(409, 'SPEND_DONE', 'this approval was already used to create a mandate; it cannot be released');
}
