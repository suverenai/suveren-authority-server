/**
 * SEAM 4 — idempotency: one key, one execution, one ticket, counted once.
 *
 * Contract (receipt route + receipts-store idempotency map, scoped by
 * (authorizationId, userId, key)):
 *   - same key + same body → the SAME ticket back (200, idempotent: true); no
 *     second ticket is stored and consumption does not move;
 *   - same key + different body (profile, action or executionContext) →
 *     409 IDEMPOTENCY_MISMATCH, nothing stored;
 *   - a replay returns the original ticket even after the grant was revoked or
 *     the cap was used up (the action already happened);
 *   - keys are per caller: two group members using the same key string get
 *     two different tickets;
 *   - automatic mode without a key → 400 IDEMPOTENCY_KEY_REQUIRED.
 *
 * KNOWN VIOLATION (reported to the lead, 2026-09-30): two PARALLEL requests
 * with the same key both pass the lookup (the key is recorded only after the
 * ticket is stored, with signature verification — real async work — in
 * between), so BOTH get a fresh ticket and consumption is counted twice. This
 * holds in memory today and on Redis. The `it.fails` case below asserts the
 * intended contract and currently fails; once the key is claimed atomically
 * with the ticket insert (e.g. a unique constraint in the same transaction)
 * it will pass and vitest will flag it — flip it to `it` then (via the lead).
 */
import { describe, it, expect } from 'vitest';
import { newActor, newProfile, grant, ticket, revoke, code, uid, type Actor } from './harness';
import {
  getWindowedConsumption,
  getAttestationReceipts,
  getReceiptByIdempotencyKey,
  recordIdempotencyKey,
  storeReceipt,
  createReceiptId,
  type ExecutionReceipt,
} from '../../lib/receipts-store';
import { mintAuthorizationId } from '../../lib/authz-store';
import { createGroup, joinGroup } from '../../lib/groups-store';
import { setProfileConfig } from '../../lib/profile-config-store';
import { attest } from './harness';

const BOUNDS = {
  charge_daily_max: { kind: 'cumulative_count' as const, window: 'daily' as const, appliesTo: ['charge'] },
  amount_daily_max: { kind: 'cumulative_sum' as const, of: 'amount', window: 'daily' as const, appliesTo: ['charge'] },
};

async function setup(limits = { charge_daily_max: 10, amount_daily_max: 1000 }) {
  const alice = await newActor('alice');
  const profile = await newProfile(alice.user.id, BOUNDS, ['charge', 'refund']);
  const authorizationId = await grant(alice, profile, { bounds: limits });
  return { alice, profile, authorizationId };
}

const consumed = async (a: Actor, profileId: string) =>
  (await getWindowedConsumption(a.group.id, profileId, 'charge')).daily;

describe('same key, same body → same ticket, counted once', () => {
  it('replay returns the original ticket unchanged and stores nothing new', async () => {
    const { alice, profile, authorizationId } = await setup();
    const key = uid('k');
    const first = await ticket(alice, { authorizationId, profile, idempotencyKey: key, executionContext: { amount: 30 } });
    expect(first.status).toBe(201);
    const again = await ticket(alice, { authorizationId, profile, idempotencyKey: key, executionContext: { amount: 30 } });
    expect(again.status).toBe(200);
    expect(again.body.idempotent).toBe(true);
    expect(again.body.ticket).toEqual(first.body.ticket);
    expect(await getAttestationReceipts(authorizationId)).toHaveLength(1);
    expect(await consumed(alice, profile.id)).toEqual({ count: 1, sums: { amount: 30 } });
  });

  it('three sequential replays still count once', async () => {
    const { alice, profile, authorizationId } = await setup();
    const key = uid('k');
    for (let i = 0; i < 4; i++) await ticket(alice, { authorizationId, profile, idempotencyKey: key, executionContext: { amount: 5 } });
    expect(await consumed(alice, profile.id)).toEqual({ count: 1, sums: { amount: 5 } });
  });

  it('a replay after the cap is used up returns the original, not LIMIT_EXCEEDED', async () => {
    const { alice, profile, authorizationId } = await setup({ charge_daily_max: 1, amount_daily_max: 1000 });
    const key = uid('k');
    const first = await ticket(alice, { authorizationId, profile, idempotencyKey: key });
    expect(code(await ticket(alice, { authorizationId, profile }))).toBe('CUMULATIVE_LIMIT_EXCEEDED');
    const replay = await ticket(alice, { authorizationId, profile, idempotencyKey: key });
    expect(replay.status).toBe(200);
    expect(replay.body.ticket.id).toBe(first.body.ticket.id);
  });

  it('a replay after revocation returns the original; a NEW key is refused', async () => {
    const { alice, profile, authorizationId } = await setup();
    const key = uid('k');
    const first = await ticket(alice, { authorizationId, profile, idempotencyKey: key });
    await revoke(alice, authorizationId);
    const replay = await ticket(alice, { authorizationId, profile, idempotencyKey: key });
    expect(replay.status).toBe(200);
    expect(replay.body.ticket.id).toBe(first.body.ticket.id);
    expect(code(await ticket(alice, { authorizationId, profile, idempotencyKey: uid('k') }))).toBe('MANDATE_REVOKED');
  });
});

describe('same key, different body → IDEMPOTENCY_MISMATCH', () => {
  it('REFUSES a different executionContext; nothing stored', async () => {
    const { alice, profile, authorizationId } = await setup();
    const key = uid('k');
    await ticket(alice, { authorizationId, profile, idempotencyKey: key, executionContext: { amount: 10 } });
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: key, executionContext: { amount: 999 } });
    expect(r.status).toBe(409);
    expect(code(r)).toBe('IDEMPOTENCY_MISMATCH');
    expect(r.body.ticket).toBeUndefined();
    expect(await consumed(alice, profile.id)).toEqual({ count: 1, sums: { amount: 10 } });
  });

  it('REFUSES a different action', async () => {
    const { alice, profile, authorizationId } = await setup();
    const key = uid('k');
    await ticket(alice, { authorizationId, profile, idempotencyKey: key });
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: key, action: 'pay__charge_twice' });
    expect(code(r)).toBe('IDEMPOTENCY_MISMATCH');
    expect(await getAttestationReceipts(authorizationId)).toHaveLength(1);
  });

  it('REFUSES a different profileId', async () => {
    const { alice, profile, authorizationId } = await setup();
    const other = await newProfile(alice.user.id, BOUNDS, ['charge']);
    const key = uid('k');
    await ticket(alice, { authorizationId, profile, idempotencyKey: key });
    const r = await ticket(alice, { authorizationId, profile: other, idempotencyKey: key });
    expect(code(r)).toBe('IDEMPOTENCY_MISMATCH');
  });

  it('REFUSES an added execution field (a superset is not "the same")', async () => {
    const { alice, profile, authorizationId } = await setup();
    const key = uid('k');
    await ticket(alice, { authorizationId, profile, idempotencyKey: key, executionContext: { amount: 10 } });
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: key, executionContext: { amount: 10, to: 'x' } });
    expect(code(r)).toBe('IDEMPOTENCY_MISMATCH');
  });

  it('key order in executionContext does not make a replay a mismatch', async () => {
    const { alice, profile, authorizationId } = await setup();
    const key = uid('k');
    const first = await ticket(alice, { authorizationId, profile, idempotencyKey: key, executionContext: { amount: 10, to: 'x' } });
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: key, executionContext: { to: 'x', amount: 10 } });
    expect(r.status).toBe(200);
    expect(r.body.ticket.id).toBe(first.body.ticket.id);
  });
});

describe('keys are scoped', () => {
  it('REFUSES an automatic ticket without a key (400 IDEMPOTENCY_KEY_REQUIRED), nothing consumed', async () => {
    const { alice, profile, authorizationId } = await setup();
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: null });
    expect(r.status).toBe(400);
    expect(code(r)).toBe('IDEMPOTENCY_KEY_REQUIRED');
    expect((await consumed(alice, profile.id)).count).toBe(0);
  });

  it('the same key under two different grants yields two tickets', async () => {
    const { alice, profile, authorizationId } = await setup();
    const second = await grant(alice, profile, { bounds: { charge_daily_max: 10, amount_daily_max: 1000 } });
    const key = uid('k');
    const a = await ticket(alice, { authorizationId, profile, idempotencyKey: key });
    const b = await ticket(alice, { authorizationId: second, profile, idempotencyKey: key });
    expect(a.status).toBe(201);
    expect(b.status).toBe(201);
    expect(a.body.ticket.id).not.toBe(b.body.ticket.id);
  });

  it('a teammate reusing the owner\'s key string gets no ticket (no cross-member replay; A3-1: not the owner)', async () => {
    const alice = await newActor('alice');
    const bob = await newActor('bob');
    const profile = await newProfile(alice.user.id, BOUNDS, ['charge']);
    const { group: team, inviteCode } = await createGroup('Team', alice.user.id);
    expect(await joinGroup(inviteCode, bob.user.id)).not.toBeNull();
    await setProfileConfig(team.id, profile.id, { approvers: [alice.user.id] });
    const teamAlice = { ...alice, group: team };
    const r = await attest(teamAlice, profile, { bounds: { charge_daily_max: 10, amount_daily_max: 1000 } });
    expect(r.status).toBe(201);
    const authorizationId = r.body.authorization_id as string;

    const key = uid('shared');
    const a = await ticket(alice, { authorizationId, profile, idempotencyKey: key });
    const b = await ticket(bob, { authorizationId, profile, idempotencyKey: key });
    expect(a.status).toBe(201);
    // Security review A3-1: a teammate gets no ticket on alice's mandate (so no replay of hers either).
    expect(b.status).toBe(403);
    expect(code(b)).toBe('NOT_AUTHORIZED_FOR_MANDATE');
    expect(b.body.ticket).toBeUndefined();
    expect((await getWindowedConsumption(team.id, profile.id, 'charge')).daily.count).toBe(1);
  });
});

describe('receipts-store idempotency map', () => {
  function receipt(): ExecutionReceipt {
    return {
      id: createReceiptId(),
      groupId: uid('g'),
      userId: 'alice',
      authorizationId: mintAuthorizationId(),
      profileId: 'community/u/p',
      path: 'community/u/p',
      action: 'pay__charge',
      actionType: 'charge',
      executionContext: {},
      cumulativeState: { daily: { amount: 0, count: 1 }, monthly: { amount: 0, count: 1 } },
      limits: {},
      timestamp: Math.floor(Date.now() / 1000),
      signature: 'sig',
    };
  }

  it('round-trips (authorizationId, userId, key) → receipt', async () => {
    const r = receipt();
    await storeReceipt(r);
    await recordIdempotencyKey(r.authorizationId!, 'alice', 'k1', r.id);
    expect(await getReceiptByIdempotencyKey(r.authorizationId!, 'alice', 'k1')).toEqual(r);
  });

  it('REFUSES to resolve for another user, another grant, or another key', async () => {
    const r = receipt();
    await storeReceipt(r);
    await recordIdempotencyKey(r.authorizationId!, 'alice', 'k1', r.id);
    expect(await getReceiptByIdempotencyKey(r.authorizationId!, 'bob', 'k1')).toBeNull();
    expect(await getReceiptByIdempotencyKey(mintAuthorizationId(), 'alice', 'k1')).toBeNull();
    expect(await getReceiptByIdempotencyKey(r.authorizationId!, 'alice', 'k2')).toBeNull();
  });

  it('a key pointing at a receipt that does not exist resolves to null, not a stub', async () => {
    const authz = mintAuthorizationId();
    await recordIdempotencyKey(authz, 'alice', 'dangling', createReceiptId());
    expect(await getReceiptByIdempotencyKey(authz, 'alice', 'dangling')).toBeNull();
  });
});

describe('concurrent replays', () => {
  it('FIXED (C1–C4, Postgres): parallel requests with one key → exactly one ticket, counted once', async () => {
    const { alice, profile, authorizationId } = await setup();
    const key = uid('k');
    const rs = await Promise.all(
      Array.from({ length: 4 }, () => ticket(alice, { authorizationId, profile, idempotencyKey: key, executionContext: { amount: 10 } })),
    );
    const ids = new Set(rs.filter(r => r.status === 200 || r.status === 201).map(r => r.body.ticket.id));
    expect(ids.size).toBe(1);
    expect(await getAttestationReceipts(authorizationId)).toHaveLength(1);
    expect(await consumed(alice, profile.id)).toEqual({ count: 1, sums: { amount: 10 } });
  });
});
