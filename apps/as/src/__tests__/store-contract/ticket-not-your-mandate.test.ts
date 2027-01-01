/**
 * POST /api/as/ticket — a caller who did not give the mandate gets, byte for byte, the answer of an authorization that
 * does not exist, whatever hash they send; the owner still learns when their own hash does not match.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as ticketPOST } from '../../app/api/as/ticket/route';
import { getAuthorization, mintAuthorizationId } from '../../lib/authz-store';
import { newActor, newProfile, grant, uid, BASE, type Actor } from './harness';

const WRONG_HASH = `sha256:${'0'.repeat(64)}`;

async function ask(actor: Actor, body: Record<string, unknown>) {
  const res = await ticketPOST(new NextRequest(`${BASE}/api/as/ticket`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': actor.apiKey },
    body: JSON.stringify({ action: 'pay__charge', actionType: 'charge', executionContext: {}, idempotencyKey: uid('idem'), ...body }),
  }));
  return { status: res.status, text: await res.text() };
}

describe('a ticket request on another person\'s mandate', () => {
  it('is answered like a mandate that does not exist, with no hash, the right hash, a wrong hash, and with mandateId', async () => {
    const alice = await newActor('alice');
    const stranger = await newActor('stranger');
    const profile = await newProfile(alice.user.id, { charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } });
    const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 3 } });
    const { boundsHash } = (await getAuthorization(authorizationId))!;

    for (const hash of [{}, { boundsHash }, { boundsHash: WRONG_HASH }, { boundsHash: WRONG_HASH, mandateId: 'm-1' }, { boundsHash, mandateId: 'm-1' }]) {
      const theirs = await ask(stranger, { authorizationId, profileId: profile.id, ...hash });
      const none = await ask(stranger, { authorizationId: mintAuthorizationId(), profileId: profile.id, ...hash });
      expect(theirs, JSON.stringify(hash)).toEqual(none);
      expect(theirs.status).toBe(404);
      expect(JSON.parse(theirs.text)).toMatchObject({ approved: false, errors: [{ code: 'MANDATE_NOT_FOUND', field: 'authorizationId' }] });
      expect(theirs.text).not.toContain(boundsHash);
    }

    // Unchanged for the owner.
    const own = await ask(alice, { authorizationId, profileId: profile.id, boundsHash: WRONG_HASH });
    expect(own.status).toBe(409);
    expect(JSON.parse(own.text).errors[0]).toMatchObject({ code: 'BOUNDS_HASH_MISMATCH', expected: boundsHash, actual: WRONG_HASH });
    expect((await ask(alice, { authorizationId, profileId: profile.id, boundsHash })).status).toBe(201);
  });
});
