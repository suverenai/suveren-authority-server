/**
 * G4 — a ticket names the request it answers.
 *
 * Contract: when the ticket request carries `idempotencyKey`, the AS's
 * SIGNED ticket payload must carry it verbatim (string, exactly the
 * request's value) — on both the automatic path (where it is already
 * required) and the review path (where it is optional, carried through only
 * when sent). When the request sends none, the field is OMITTED entirely —
 * never emitted as `null`. A replay (same key, same body) returns the
 * ORIGINAL ticket unchanged — never re-signed — which must hold even for a
 * ticket stored before this field existed.
 *
 * Uses the real store-contract harness (real routes, real Postgres, real
 * Ed25519 signing — no mocks of signPayload or the stores) so hap-core's own
 * `verifyTicketSignature` can independently re-verify exactly what the AS
 * signed, the same way a holder of the ticket would.
 */
import { describe, it, expect } from 'vitest';
import { verifyTicketSignature, type TicketPayload } from '@humanagencyp/hap-core';
import { verifyPayload, signPayload } from '../lib/keys';
import { storeReceipt, getReceipt, createReceiptId, type ExecutionReceipt } from '../lib/receipts-store';
import { ticketSignedSubset } from '../lib/ticket-signed-subset';
import { newActor, newProfile, grant, ticket, propose, resolve, uid } from './store-contract/harness';

/**
 * Independently re-verify a stored/returned ticket's signature, using the
 * same shared reconstruction (lib/ticket-signed-subset.ts) the production
 * verify routes use, then hap-core's real verifyTicketSignature (which
 * resolves the key from the ticket's own `issuer`) for a v0.7-shaped
 * ticket. A pre-v0.7-shaped ticket (no mandateId, as built directly in the
 * last test below) was signed over the whole row instead, so it falls back
 * to the generic whole-object verifyPayload.
 */
async function verifies(receipt: Record<string, unknown>): Promise<boolean> {
  const { signature, ...rest } = receipt;
  if (typeof signature !== 'string') return false;
  if (!receipt.mandateId) {
    return verifyPayload(rest, signature);
  }
  try {
    await verifyTicketSignature({ ...ticketSignedSubset(rest), signature } as TicketPayload);
    return true;
  } catch {
    return false;
  }
}

describe('POST /api/as/ticket — G4: idempotencyKey carried into the signed payload', () => {
  it('automatic path: the signed receipt carries the request idempotencyKey verbatim, and independently verifies', async () => {
    const alice = await newActor('alice');
    const profile = await newProfile(alice.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });
    const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 10 } });
    const key = uid('idem');

    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: key });
    expect(r.status).toBe(201);
    expect(r.body.ticket.idempotencyKey).toBe(key);
    expect(await verifies(r.body.ticket)).toBe(true);
  });

  it('automatic path: flipping the signed idempotencyKey breaks verification (it is bound into the signature, not decoration)', async () => {
    const alice = await newActor('alice');
    const profile = await newProfile(alice.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });
    const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 10 } });
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: uid('idem') });
    expect(r.status).toBe(201);

    const tampered = { ...r.body.ticket, idempotencyKey: uid('different') };
    expect(await verifies(tampered)).toBe(false);
  });

  async function reviewGrant() {
    const alice = await newActor('alice');
    const profile = await newProfile(alice.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });
    const authorizationId = await grant(alice, profile, {
      bounds: { charge_daily_max: 10 },
      commitmentMode: 'review',
    });
    return { alice, profile, authorizationId };
  }

  it('review path: idempotencyKey sent with the proposal request is carried into the signed ticket', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile);
    expect(p.status).toBe(201);
    const proposalId = p.body.proposal.id as string;
    expect((await resolve(alice, proposalId, 'commit')).status).toBe(200);

    const key = uid('idem');
    const r = await ticket(alice, {
      authorizationId,
      profile,
      proposalId,
      idempotencyKey: key,
      toolArgs: { amount: 5 },
      executionContext: { amount: 5 },
    });
    expect(r.status).toBe(201);
    expect(r.body.ticket.idempotencyKey).toBe(key);
    expect(await verifies(r.body.ticket)).toBe(true);
  });

  it('review path: no idempotencyKey sent → the field is OMITTED from the signed ticket, never null', async () => {
    const { alice, profile, authorizationId } = await reviewGrant();
    const p = await propose(alice, authorizationId, profile);
    expect(p.status).toBe(201);
    const proposalId = p.body.proposal.id as string;
    expect((await resolve(alice, proposalId, 'commit')).status).toBe(200);

    const r = await ticket(alice, {
      authorizationId,
      profile,
      proposalId,
      idempotencyKey: null, // harness: omit the field from the request body entirely
      toolArgs: { amount: 5 },
      executionContext: { amount: 5 },
    });
    expect(r.status).toBe(201);
    expect('idempotencyKey' in r.body.ticket).toBe(false);
    expect(r.body.ticket.idempotencyKey).not.toBe(null); // never emitted as null either
    expect(await verifies(r.body.ticket)).toBe(true);
  });

  it('replay (same key, same body) returns the identical ticket — never re-signed', async () => {
    const alice = await newActor('alice');
    const profile = await newProfile(alice.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });
    const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 10 } });
    const key = uid('idem');

    const first = await ticket(alice, { authorizationId, profile, idempotencyKey: key });
    expect(first.status).toBe(201);

    const replay = await ticket(alice, { authorizationId, profile, idempotencyKey: key });
    expect(replay.status).toBe(200);
    expect(replay.body.idempotent).toBe(true);
    // Byte-identical to the original — including idempotencyKey and signature:
    // a replay reproduces the original artifact, it does not mint a new one.
    expect(replay.body.ticket).toEqual(first.body.ticket);
    expect(replay.body.ticket.signature).toBe(first.body.ticket.signature);
  });

  it('a receipt stored BEFORE this field existed (no idempotencyKey at all) is unaffected: it serializes and verifies exactly as it always did', async () => {
    // Simulates a pre-migration row: idempotencyKey was never part of the
    // signed payload, so it must be absent both from the object that was
    // signed and from what getReceipt() returns — not present-but-undefined,
    // not null, simply never part of the payload hap-core canonicalizes.
    const base: Omit<ExecutionReceipt, 'signature'> = {
      id: createReceiptId(),
      groupId: uid('g'),
      userId: 'legacy-user',
      authorizationId: uid('authz'),
      profileId: 'community/legacy/p',
      path: 'community/legacy/p',
      action: 'pay__charge',
      actionType: 'charge',
      executionContext: { amount: 7 },
      cumulativeState: { daily: { amount: 7, count: 1 }, monthly: { amount: 7, count: 1 } },
      limits: {},
      timestamp: Math.floor(Date.now() / 1000),
    };
    const signature = await signPayload(base);
    await storeReceipt({ ...base, signature });

    const fetched = await getReceipt(base.id);
    expect(fetched).not.toBeNull();
    // fromRow maps the NULL column to `undefined` (the same pattern every
    // other optional receipt field uses) — canonicalize() (hap-core) drops
    // `undefined` values when building the signed bytes, so this is
    // signature-equivalent to "the field was never there".
    expect(fetched!.idempotencyKey).toBeUndefined();
    expect(await verifies(fetched as unknown as Record<string, unknown>)).toBe(true);
  });
});
