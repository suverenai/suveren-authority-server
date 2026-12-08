/**
 * GET /api/proposals?domain=X lists only proposals the caller may see.
 *
 * Found 2026-10-05: the listing filtered by domain NAME alone. Every personal
 * workspace uses the domain 'owner', so `?domain=owner` returned the newest
 * pending proposals of every personal user — tool arguments included — to any
 * signed-in caller. A domain name is not a scope; group membership is (the
 * resolve route already required it).
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { newActor, newProfile, grant, propose } from './store-contract/harness';
import { GET as proposalsGET } from '../app/api/proposals/route';

const BOUNDS = { charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] } } as never;

async function list(apiKey: string, domain: string): Promise<string[]> {
  const res = await proposalsGET(new NextRequest(`http://localhost/api/proposals?domain=${encodeURIComponent(domain)}`, {
    headers: { 'X-API-Key': apiKey },
  }));
  expect(res.status).toBe(200);
  return ((await res.json()).proposals as Array<{ id: string }>).map((p) => p.id);
}

describe('GET /api/proposals?domain= — scoped to the caller', () => {
  it("personal users see only their own 'owner' proposals, never another user's", async () => {
    const alice = await newActor('alice-scope');
    const bob = await newActor('bob-scope');
    const aProfile = await newProfile(alice.user.id, BOUNDS);
    const bProfile = await newProfile(bob.user.id, BOUNDS);
    const aAuth = await grant(alice, aProfile, { bounds: { charge_daily_max: 50 }, commitmentMode: 'review' });
    const bAuth = await grant(bob, bProfile, { bounds: { charge_daily_max: 50 }, commitmentMode: 'review' });
    const aProp = (await propose(alice, aAuth, aProfile, { pending_domains: ['owner'] })).body.proposal.id;
    const bProp = (await propose(bob, bAuth, bProfile, { pending_domains: ['owner'] })).body.proposal.id;

    const aliceSees = await list(alice.apiKey, 'owner');
    expect(aliceSees).toContain(aProp);
    expect(aliceSees).not.toContain(bProp);

    const bobSees = await list(bob.apiKey, 'owner');
    expect(bobSees).toContain(bProp);
    expect(bobSees).not.toContain(aProp);
  });
});
