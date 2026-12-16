/**
 * Profiles come only from the configured sources.
 *
 * - POST /api/profiles is refused (405): there is no profile upload.
 * - A mandate that names a profile no source holds is refused (PROFILE_NOT_FOUND), whoever asks, and nothing is signed.
 * - GET /api/profiles and GET /api/profiles/:id keep their response shape; `type=community` answers an empty list.
 * - A profile a source does hold still resolves and is accepted.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { computeProfileHash } from '@humanagencyp/hap-core';
import { GET as profilesGET, POST as profilesPOST } from '../app/api/profiles/route';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { mintAuthorizationId } from '../lib/authz-store';
import { newActor, newProfile, uid } from './store-contract/harness';

async function postMandate(apiKey: string, body: Record<string, unknown>) {
  const res = await mandatePOST(
    new NextRequest('http://localhost/api/as/mandate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
      body: JSON.stringify(body),
    }),
  );
  return { status: res.status, body: await res.json() };
}

function mandateBody(actor: Awaited<ReturnType<typeof newActor>>, profileId: string, profileHash: string) {
  return {
    authorization_id: mintAuthorizationId(),
    profile_id: profileId,
    profile_hash: profileHash,
    supported_versions: ['0.7'],
    group_id: actor.group.id,
    bounds: { profile: profileId, charge_daily_max: 10 },
    scope_hash: 'sha256:ctx',
    domain: 'owner',
    did: actor.user.did,
    gate_content_hashes: { intent: 'sha256:intent' },
    execution_context_hash: 'sha256:ec',
    ttl: 3600,
    commitment_mode: 'automatic',
  };
}

describe('profiles come only from the configured sources', () => {
  it('POST /api/profiles is refused with 405 and creates nothing', async () => {
    const res = await profilesPOST();
    expect(res.status).toBe(405);
    expect(res.headers.get('Allow')).toContain('GET');
    expect(await res.json()).toEqual({ error: expect.stringContaining('configured sources') });
  });

  it('a mandate naming a profile that is in no source is refused with PROFILE_NOT_FOUND and nothing is signed', async () => {
    const actor = await newActor('unknown-profile');
    const id = `community/${actor.user.id}/${uid('not-in-a-source')}@1.0`;
    const r = await postMandate(actor.apiKey, mandateBody(actor, id, 'sha256:whatever'));
    expect(r.status).toBe(400);
    expect(r.body.approved).toBe(false);
    expect(r.body.errors[0].code).toBe('PROFILE_NOT_FOUND');
    expect(r.body.blob).toBeUndefined();
  });

  it('the same mandate under a profile a source serves is not refused for the profile', async () => {
    const actor = await newActor('known-profile');
    const profile = await newProfile(actor.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });
    const r = await postMandate(actor.apiKey, mandateBody(actor, profile.id, computeProfileHash(profile)));
    expect(r.body.errors?.[0]?.code).not.toBe('PROFILE_NOT_FOUND');
  });

  it('GET /api/profiles keeps its shape and lists no community profiles', async () => {
    const res = await profilesGET(new NextRequest('http://localhost/api/profiles?type=community'));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ profiles: [] });

    const all = await (await profilesGET(new NextRequest('http://localhost/api/profiles'))).json() as { profiles: Array<Record<string, unknown>> };
    expect(Array.isArray(all.profiles)).toBe(true);
    for (const p of all.profiles) {
      expect(p).toHaveProperty('id');
      expect(p).toHaveProperty('version');
      expect(p).toHaveProperty('description');
    }
  });
});
