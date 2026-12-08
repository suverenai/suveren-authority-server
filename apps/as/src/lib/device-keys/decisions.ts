/**
 * Device-signed decisions (device-keys plan 4.2, DEC-47; build step 12, AS side).
 *
 * A decision is `{ decision, sig }` (hap-core `verifyDecision`) that a device of
 * the approver signed over one proposal. The approve, reject, resolve and
 * withdraw routes accept it as `device_decision`.
 *
 * Rules, in the strictest reading 4.2 supports:
 * - Flag off: the field is ignored and every route answers as before.
 * - A device session MUST send it (`DEVICE_DECISION_REQUIRED`), and the signing
 *   key must be the key of the session (`DEVICE_MISMATCH`).
 * - A legacy caller (cookie, API key) may omit it on an account WITHOUT a device
 *   chain; on an account with one (users.root_did set) it is required too. If a
 *   legacy caller sends one, it is verified the same way and a bad one is refused.
 * - Verified against the approver's verified chain at the AS's head: signature,
 *   key active, root DID, named head (3.3 rule 3), and proposal_id, mandate_id,
 *   action, action_type and proposal_content_hash equal the proposal's. The
 *   decision kind must be the one the route performs.
 * - `(user, nonce)` is used once (DECISION_NONCE_REUSED).
 * - Nothing here checks "the approver may decide this proposal": the routes
 *   already do that, before this runs.
 *
 * Storage: `proposal_decisions` (migration 016), one row per (proposal, person).
 * The row is written BEFORE the state change and removed again when the state
 * change loses its race, so a decision on file never exists for a proposal the
 * person did not decide; a crash between the two leaves a row with no state
 * change, which refuses a second decision by the same person (409
 * DEVICE_DECISION_EXISTS) rather than allowing an unsigned one.
 */
import { sql } from 'kysely';
import { verifyDecision, type Decision, type DecisionKind } from '@humanagencyp/hap-core/device-keys';
import { getDb, type Executor } from '../db';
import { latestMandatePayloadFor } from '../hap-version';
import type { AuthResult } from '../auth';
import { verifiedStateOf } from './chain-store';
import { deviceKeysEnabled } from './flag';
import { refuse } from './errors';
import { wrapsOf } from './proposal-wraps';

export interface VerifiedDeviceDecision {
  userId: string;
  decision: Decision;
  sig: string;
  asChainSeq: number;
}

export interface StoredDeviceDecision {
  proposalId: string;
  userId: string;
  keyId: string;
  deviceLabel: string | null;
  decision: Decision;
  sig: string;
  asChainSeq: number;
  storedAt: number;
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

/** The error codes of hap-core's verifier, as an HTTP status. */
function statusOf(code: string): number {
  switch (code) {
    case 'MALFORMED':
      return 400;
    case 'CHAIN_AHEAD':
    case 'PROPOSAL_MISMATCH':
      return 409;
    default:
      return 403; // WRONG_ROOT, NOT_ACTIVE, BAD_SIGNATURE, FORK
  }
}

/**
 * Check the request's `device_decision` for one proposal.
 *
 * Returns null when there is nothing to store (flag off, or a legacy caller who
 * sent none); throws a DeviceRouteError (answer it with `deviceDecisionError`)
 * on every refusal.
 */
export async function verifyDeviceDecisionFor(args: {
  auth: AuthResult;
  body: { device_decision?: unknown };
  proposal: { id: string; authorizationId: string; tool: string; contentHash: string };
  kind: DecisionKind;
}): Promise<VerifiedDeviceDecision | null> {
  if (!deviceKeysEnabled()) return null;
  const { auth, body, proposal, kind } = args;
  const raw = body.device_decision;
  if (raw === undefined || raw === null) {
    if (auth.authMode === 'device') {
      refuse(400, 'DEVICE_DECISION_REQUIRED', 'a device session must send device_decision: { decision, sig }');
    }
    // An account with a device chain decides with a device signature only (plan 23.1
    // rule 2: an account is never on both). A cookie or API key alone does not decide.
    const { rows: chainRows } = await sql<{ root_did: string | null }>`select root_did from users where id = ${auth.userId}`.execute(getDb());
    if (chainRows[0]?.root_did) {
      refuse(400, 'DEVICE_DECISION_REQUIRED', 'this account has a device chain; a decision needs a device signature');
    }
    return null;
  }
  if (typeof raw !== 'object' || Array.isArray(raw)) refuse(400, 'MALFORMED', 'device_decision must be { decision, sig }');
  const env = raw as { decision: unknown; sig: unknown };

  const verified = await verifiedStateOf(auth.userId);
  if (!verified) refuse(403, 'NOT_ACTIVE', 'this account has no device chain');

  // The mandate and the action type the proposal was submitted under. Where the
  // AS cannot tell what a decision must name, it refuses rather than guesses.
  const mandate = await latestMandatePayloadFor(proposal.authorizationId);
  if (!mandate?.mandate_id) refuse(409, 'PROPOSAL_MISMATCH', 'the proposal has no mandate the decision could name');
  const { rows } = await sql<{ action_type: string | null }>`select action_type from proposals where id = ${proposal.id}`.execute(getDb());
  const actionType = rows[0]?.action_type;
  if (!actionType) {
    refuse(409, 'ACTION_TYPE_UNKNOWN', 'this proposal was submitted without an action type, so a device decision on it cannot be checked');
  }

  let decision: Decision;
  try {
    decision = await verifyDecision(env, {
      chain: verified.state,
      expect: {
        proposal_id: proposal.id,
        mandate_id: mandate.mandate_id,
        action: proposal.tool,
        action_type: actionType,
        proposal_content_hash: proposal.contentHash,
      },
    });
  } catch (e) {
    const code = (e as { name?: string; code?: string })?.name === 'DeviceKeysError' ? (e as { code: string }).code : null;
    if (code) refuse(statusOf(code), code, `device decision refused: ${code}`);
    throw e;
  }

  if (decision.decision !== kind) {
    refuse(400, 'DECISION_KIND_MISMATCH', `this route takes a "${kind}" decision, the signed one is "${decision.decision}"`);
  }
  if (auth.authMode === 'device' && decision.key_id !== auth.deviceKeyId) {
    refuse(403, 'DEVICE_MISMATCH', 'the decision is signed by another device than the one signed in');
  }

  const seen = await sql<{ nonce: string }>`
    select nonce from proposal_decisions where user_id = ${auth.userId} and nonce = ${decision.nonce}
  `.execute(getDb());
  if (seen.rows[0]) refuse(409, 'DECISION_NONCE_REUSED', 'this decision nonce was used before');

  return { userId: auth.userId, decision, sig: env.sig as string, asChainSeq: verified.state.head.seq };
}

/** Store a verified decision. Always inside the transaction of the state change it belongs to. */
async function insertDeviceDecision(trx: Executor, v: VerifiedDeviceDecision): Promise<void> {
  try {
    await sql`
      insert into proposal_decisions (proposal_id, user_id, key_id, nonce, decision, sig, as_chain_seq, stored_at)
      values (${v.decision.proposal_id}, ${v.userId}, ${v.decision.key_id}, ${v.decision.nonce},
              ${JSON.stringify(v.decision)}::jsonb, ${v.sig}, ${v.asChainSeq}, ${nowSec()})
    `.execute(trx);
  } catch (err) {
    if ((err as { code?: string })?.code === '23505') {
      const constraint = String((err as { constraint?: string }).constraint ?? '');
      if (constraint.includes('nonce')) refuse(409, 'DECISION_NONCE_REUSED', 'this decision nonce was used before');
      refuse(409, 'DEVICE_DECISION_EXISTS', 'a device decision of this person is already on file for this proposal');
    }
    throw err;
  }
}

class StateChangeLost<R> extends Error {
  constructor(readonly result: R) {
    super('state change lost');
  }
}

/**
 * Run a state change (a CAS from proposal-store.ts, given the transaction) and
 * store the device decision in the SAME transaction: both happen or neither.
 * A CAS that answers `{ ok: false }` rolls the decision back and returns that
 * answer unchanged. With no decision (flag off, or a legacy caller without
 * one) the change runs as before, outside any transaction.
 */
export async function withDeviceDecision<R extends { ok: boolean }>(
  decision: VerifiedDeviceDecision | null,
  change: (trx: Executor) => Promise<R>,
): Promise<R> {
  if (!decision) return change(getDb());
  try {
    return await getDb().transaction().execute(async (trx) => {
      await insertDeviceDecision(trx, decision);
      const result = await change(trx);
      if (!result.ok) throw new StateChangeLost(result);
      return result;
    });
  } catch (e) {
    if (e instanceof StateChangeLost) return e.result as R;
    throw e;
  }
}

/** Stored decisions of the given proposals, for a device session's reads. */
export async function deviceDecisionsOf(proposalIds: string[]): Promise<Record<string, StoredDeviceDecision[]>> {
  const out: Record<string, StoredDeviceDecision[]> = {};
  if (proposalIds.length === 0) return out;
  const { rows } = await sql<{
    proposal_id: string; user_id: string; key_id: string; label: string | null;
    decision: Decision; sig: string; as_chain_seq: number; stored_at: string | number;
  }>`
    select d.proposal_id, d.user_id, d.key_id, v.label, d.decision, d.sig, d.as_chain_seq, d.stored_at
    from proposal_decisions d left join devices v on v.key_id = d.key_id
    where d.proposal_id in (${sql.join(proposalIds)})
    order by d.stored_at, d.user_id
  `.execute(getDb());
  for (const r of rows) {
    (out[r.proposal_id] ??= []).push({
      proposalId: r.proposal_id, userId: r.user_id, keyId: r.key_id, deviceLabel: r.label,
      decision: r.decision, sig: r.sig, asChainSeq: r.as_chain_seq, storedAt: Number(r.stored_at),
    });
  }
  return out;
}

/** Add `deviceDecisions` to proposals, for a device session only. Other callers get the list back untouched. */
export async function withDeviceDecisions<T extends { id: string }>(auth: AuthResult, proposals: T[]): Promise<T[] | (T & { deviceDecisions: StoredDeviceDecision[] })[]> {
  if (auth.authMode !== 'device') return proposals;
  const ids = proposals.map((p) => p.id);
  const by = await deviceDecisionsOf(ids);
  // The action type stored at submission (validated against the mandate's
  // profile, #134). A device decision signs it, so an approver's gateway that
  // did not submit the proposal needs it to build the decision. Device
  // sessions only: cookie and API-key callers get today's body exactly.
  const types: Record<string, string | null> = {};
  if (ids.length > 0) {
    const { rows } = await sql<{ id: string; action_type: string | null }>`
      select id, action_type from proposals where id in (${sql.join(ids)})
    `.execute(getDb());
    for (const r of rows) types[r.id] = r.action_type;
  }
  // Step 8 (plan 5): the caller's OWN wrap (never the others') and the card context, inside `content`.
  const wraps = await wrapsOf(ids);
  return proposals.map((p) => {
    const w = wraps.get(p.id);
    const content = (p as { content?: unknown }).content;
    const withWraps = w && content && typeof content === 'object'
      ? { content: { ...(content as object), device_keys: auth.deviceKeyId && w.deviceKeys?.[auth.deviceKeyId] ? { [auth.deviceKeyId]: w.deviceKeys[auth.deviceKeyId] } : {}, ...(w.context ? { context: w.context } : {}) } }
      : {};
    return {
      ...p,
      ...withWraps,
      deviceDecisions: by[p.id] ?? [],
      ...(types[p.id] ? { actionType: types[p.id] as string } : {}),
    };
  });
}
