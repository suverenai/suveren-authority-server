/**
 * `POST /api/as/verify-ticket` (v0.7; moved from .../verify-receipt, which
 * now answers 410) must only ever say `valid: true` about a
 * real ticket — never about some other object this server's key happens to
 * have signed.
 *
 * Two independent closes on the same gap (either one would be enough on its
 * own; both are in place as defense in depth):
 *   1. The G2 challenge endpoint signs domain-separated bytes
 *      (`"hap-as-challenge\0" || JCS(...)`, see challenge-route.test.ts),
 *      so its signature cannot equal a plain-JCS ticket signature for any
 *      payload.
 *   2. This route's own shape check (`isTicketShaped`) rejects anything
 *      carrying a `typ` field, or missing the fields every real ticket has
 *      (`id`, `profileId`, `action`, a numeric `timestamp`, and one of
 *      `authorizationId` / the retired `attestationHash`) — BEFORE it even
 *      calls verifyPayload.
 *
 * Covers: a real current ticket (issued through the real receipt route)
 * verifies; a pre-"authorization identity" legacy ticket shape
 * (`attestationHash`, no `authorizationId` — the shape every ticket stored
 * before that migration has) still verifies; the G2 challenge response does
 * NOT verify here.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as verifyTicketPOST } from '../app/api/as/verify-ticket/route';
import { POST as challengePOST } from '../app/api/as/challenge/route';
import { signPayload } from '../lib/keys';
import { storeReceipt, type ExecutionReceipt } from '../lib/receipts-store';
import { newActor, newProfile, grant, ticket, uid } from './store-contract/harness';

function verify(ticketObj: unknown): Promise<Response> {
  return verifyTicketPOST(
    new NextRequest('http://localhost/api/as/verify-ticket', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ticket: ticketObj }),
    }),
  );
}

describe('POST /api/as/verify-ticket — only ticket-shaped objects verify', () => {
  it('a real, current ticket (authorizationId-based) is valid', async () => {
    const alice = await newActor('alice');
    const profile = await newProfile(alice.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });
    const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 10 } });
    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: uid('idem') });
    expect(r.status).toBe(201);

    const res = await verify(r.body.ticket);
    expect(res.status).toBe(200);
    expect((await res.json()).valid).toBe(true);
  });

  it('a pre-authorization-identity legacy ticket (attestationHash, no authorizationId) is still valid', async () => {
    // The exact shape every ticket stored before the authorization-identity
    // migration has: a `attestationHash` reference, no `authorizationId`, no
    // `idempotencyKey` (field didn't exist yet either). Must keep verifying
    // forever — real historical tickets never get re-signed.
    const base: Omit<ExecutionReceipt, 'signature'> = {
      id: uid('rcpt'),
      groupId: uid('g'),
      userId: 'legacy-user',
      attestationHash: 'sha256:deadbeef00112233',
      profileId: 'github.com/humanagencyprotocol/hap-profiles/deploy@0.4',
      path: 'github.com/humanagencyprotocol/hap-profiles/deploy@0.4',
      action: 'deploy-github__release',
      actionType: 'release',
      executionContext: { action_type: 'release' },
      cumulativeState: { daily: { amount: 0, count: 1 }, monthly: { amount: 0, count: 1 } },
      limits: {},
      timestamp: 1_700_000_000,
    };
    const signature = await signPayload(base);
    await storeReceipt({ ...base, signature });

    const res = await verify({ ...base, signature });
    expect(res.status).toBe(200);
    expect((await res.json()).valid).toBe(true);
  });

  it('the G2 challenge response is NOT a valid ticket', async () => {
    const challengeRes = await challengePOST(
      new NextRequest('http://localhost/api/as/challenge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'x-forwarded-for': '203.0.113.70' },
        body: JSON.stringify({ nonce: Buffer.alloc(32, 7).toString('base64url') }),
      }),
    );
    expect(challengeRes.status).toBe(200);
    const challenge = await challengeRes.json();
    expect(challenge.typ).toBe('hap-as-challenge');

    const res = await verify(challenge);
    expect(res.status).toBe(200);
    expect((await res.json()).valid).toBe(false);
  });

  it('REFUSES an object with a `typ` field even if it otherwise looks ticket-shaped', async () => {
    const shaped = {
      typ: 'something-else',
      id: uid('rcpt'),
      profileId: 'p@0.1',
      action: 'pay__charge',
      timestamp: Math.floor(Date.now() / 1000),
      authorizationId: uid('authz'),
      signature: 'does-not-matter-shape-check-runs-first',
    };
    const res = await verify(shaped);
    expect(res.status).toBe(200);
    expect((await res.json()).valid).toBe(false);
  });

  it('REFUSES an object missing both authorizationId and attestationHash', async () => {
    const base = {
      id: uid('rcpt'),
      profileId: 'p@0.1',
      action: 'pay__charge',
      timestamp: Math.floor(Date.now() / 1000),
    };
    const signature = await signPayload(base);
    const res = await verify({ ...base, signature });
    expect(res.status).toBe(200);
    expect((await res.json()).valid).toBe(false);
  });
});
