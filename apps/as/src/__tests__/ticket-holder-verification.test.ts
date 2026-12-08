/**
 * Holder-side ticket verification, exactly as the protocol's own *Ticket
 * Verification* steps describe it (protocol.md → *Ticket Verification*):
 * "Any party holding the COMPLETE signed ticket ... Canonicalize the
 * ticket payload (... excluding signature) ... Verify the signature
 * against the canonical payload" — using hap-core's `verifyTicketSignature`
 * directly on the object `POST /api/as/ticket` actually returns, the same
 * way a real holder (the Suveren Gateway's ticket-verify.ts, or any other
 * Gatekeeper) does it. No `ticketSignedSubset` shortcut here — that helper
 * exists for THIS server's own `/api/as/verify-ticket` convenience endpoint;
 * a holder has no way to know which fields it needs, so the ticket it
 * receives must already be exactly what was signed.
 */
import { describe, it, expect } from 'vitest';
import { verifyTicketSignature, type TicketPayload } from '@humanagencyp/hap-core';
import { newActor, newProfile, grant, ticket, uid } from './store-contract/harness';

describe('a real ticket verifies against hap-core verifyTicketSignature (holder-side, no AS-side shortcuts)', () => {
  it('the object returned by POST /api/as/ticket IS the signed payload — no extra unsigned fields', async () => {
    const alice = await newActor('alice');
    const profile = await newProfile(alice.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });
    const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 10 } });
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: uid('idem') });
    expect(r.status).toBe(201);

    const received = r.body.ticket as Record<string, unknown>;

    // The spec names the AS's issuer DID as the trust anchor for this
    // verification — a real holder pins it the same way.
    await expect(
      verifyTicketSignature(received as unknown as TicketPayload, {
        trustedIssuers: [received.issuer as string],
      }),
    ).resolves.toBeUndefined();
  });

  it('an idempotent replay of the same ticket also verifies', async () => {
    const alice = await newActor('alice');
    const profile = await newProfile(alice.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });
    const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 10 } });
    const idempotencyKey = uid('idem');
    const first = await ticket(alice, { authorizationId, profile, idempotencyKey });
    expect(first.status).toBe(201);
    const replay = await ticket(alice, { authorizationId, profile, idempotencyKey });
    expect(replay.status).toBe(200);
    expect(replay.body.idempotent).toBe(true);

    const received = replay.body.ticket as Record<string, unknown>;
    await expect(
      verifyTicketSignature(received as unknown as TicketPayload, {
        trustedIssuers: [received.issuer as string],
      }),
    ).resolves.toBeUndefined();
  });
});
