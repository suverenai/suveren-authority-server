/**
 * The owner's standing disclosure choice (review.md → "The owner's disclosure
 * choice can be standing"), through the real routes and the real database.
 *
 * Found 2026-10-06: mandates the gateway created from an approved AI proposal
 * never carried disclose_identity, so a verified owner's tickets came out
 * pseudonymous. With the standing choice set, the AS stamps the name on every
 * mandate the owner gives, whatever the request carries.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { decodeMandateBlob } from '@humanagencyp/hap-core';
import { newActor, newProfile, attest } from './store-contract/harness';
import { updateUser } from '../lib/users';
import { getAuthzAttestations } from '../lib/authz-store';
import { GET as disclosureGET, PUT as disclosurePUT } from '../app/api/users/me/identity-disclosure/route';

const BOUNDS = { charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } } as never;
const URL = 'http://localhost/api/users/me/identity-disclosure';

async function setting(apiKey: string, always?: boolean) {
  const res = always === undefined
    ? await disclosureGET(new NextRequest(URL, { headers: { 'X-API-Key': apiKey } }))
    : await disclosurePUT(new NextRequest(URL, {
        method: 'PUT', headers: { 'X-API-Key': apiKey, 'content-type': 'application/json' }, body: JSON.stringify({ always }),
      }));
  return { status: res.status, body: await res.json() };
}

async function subjectsOf(authorizationId: string) {
  const stored = await getAuthzAttestations(authorizationId);
  return decodeMandateBlob(stored[0].blob).payload.subjects;
}

describe('standing identity disclosure', () => {
  it('off by default; once set, a mandate without the request flag carries the verified name', async () => {
    const owner = await newActor('standing');
    await updateUser(owner.user.id, {
      identity: { verified_name: 'Ada Owner', method: 'as_vouched', trust_root: 'as', verifier: 'did:web:test', verified_at: 1 },
    });
    const profile = await newProfile(owner.user.id, BOUNDS);

    expect((await setting(owner.apiKey)).body).toMatchObject({ always: false, verified: true, name: 'Ada Owner', method: 'as_vouched' });
    const before = await attest(owner, profile, { bounds: { charge_daily_max: 5 } });
    expect(before.status).toBe(201);
    expect(await subjectsOf(before.body.authorization_id)).toBeUndefined();

    expect((await setting(owner.apiKey, true)).body).toMatchObject({ always: true });
    expect((await setting(owner.apiKey)).body.always).toBe(true);
    const after = await attest(owner, profile, { bounds: { charge_daily_max: 5 } });
    expect(after.status).toBe(201);
    expect((await subjectsOf(after.body.authorization_id))?.[0]).toMatchObject({ assurance: 'high', disclose: { name: 'Ada Owner' } });

    // Withdrawn: later mandates are pseudonymous again; the signed one stays as issued.
    await setting(owner.apiKey, false);
    const withdrawn = await attest(owner, profile, { bounds: { charge_daily_max: 5 } });
    expect(await subjectsOf(withdrawn.body.authorization_id)).toBeUndefined();
    expect((await subjectsOf(after.body.authorization_id))?.[0]?.disclose).toEqual({ name: 'Ada Owner' });
  });

  it('an unverified account can set the choice, but no name is attached', async () => {
    const owner = await newActor('standing-low');
    const profile = await newProfile(owner.user.id, BOUNDS);
    expect((await setting(owner.apiKey, true)).body).toMatchObject({ always: true, verified: false, name: null });
    const r = await attest(owner, profile, { bounds: { charge_daily_max: 5 } });
    expect(await subjectsOf(r.body.authorization_id)).toBeUndefined();
  });

  it('rejects a non-boolean and an unauthenticated caller', async () => {
    const owner = await newActor('standing-bad');
    const bad = await disclosurePUT(new NextRequest(URL, {
      method: 'PUT', headers: { 'X-API-Key': owner.apiKey, 'content-type': 'application/json' }, body: JSON.stringify({ always: 'yes' }),
    }));
    expect(bad.status).toBe(400);
    expect((await disclosureGET(new NextRequest(URL))).status).toBe(401);
  });
});
