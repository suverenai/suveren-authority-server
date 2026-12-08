/**
 * POST /api/as/mandate — version negotiation is the FIRST check (protocol.md
 * -> Version negotiation, v0.7). A request that omits `supported_versions`
 * is read as `["0.6"]` (the pre-v0.7 default) and MUST be refused before any
 * field-shape check runs — this is the "old gateway talking to a new AS"
 * detector, and it must fail with a re-approve-shaped message rather than a
 * confusing MALFORMED_MANDATE about some unrelated missing field.
 *
 * This AS issues and verifies v0.7 only (CLAUDE.md "Decided by the owner") —
 * there is no accepted overlap to negotiate down to.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { newActor, newProfile } from './store-contract/harness';
import { mintAuthorizationId } from '../lib/authz-store';
import { computeProfileHash } from '@humanagencyp/hap-core';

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

describe('POST /api/as/mandate — version negotiation', () => {
  it('a request with no supported_versions is read as ["0.6"] and refused with VERSION_UNSUPPORTED', async () => {
    const alice = await newActor('alice-vneg');
    const profile = await newProfile(alice.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });

    const { status, body } = await postMandate(alice.apiKey, {
      authorization_id: mintAuthorizationId(),
      profile_id: profile.id,
      profile_hash: computeProfileHash(profile),
      // supported_versions deliberately omitted
      group_id: alice.group.id,
      bounds: { profile: profile.id, charge_daily_max: 10 },
      scope_hash: 'sha256:ctx',
      domain: 'owner',
      did: alice.user.did,
      gate_content_hashes: { intent: 'sha256:intent' },
      execution_context_hash: 'sha256:ec',
      ttl: 3600,
      commitment_mode: 'automatic',
    });

    expect(status).toBe(426);
    expect(body.errors[0].code).toBe('VERSION_UNSUPPORTED');
    expect(body.errors[0].message.toLowerCase()).toContain('re-approve');
  });

  it('a request naming only an old version (e.g. ["0.6"]) is refused the same way', async () => {
    const alice = await newActor('alice-vneg2');
    const profile = await newProfile(alice.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });

    const { status, body } = await postMandate(alice.apiKey, {
      authorization_id: mintAuthorizationId(),
      profile_id: profile.id,
      profile_hash: computeProfileHash(profile),
      supported_versions: ['0.6'],
      group_id: alice.group.id,
      bounds: { profile: profile.id, charge_daily_max: 10 },
      scope_hash: 'sha256:ctx',
      domain: 'owner',
      did: alice.user.did,
      gate_content_hashes: { intent: 'sha256:intent' },
      execution_context_hash: 'sha256:ec',
      ttl: 3600,
      commitment_mode: 'automatic',
    });

    expect(status).toBe(426);
    expect(body.errors[0].code).toBe('VERSION_UNSUPPORTED');
  });

  it('a request naming ["0.7"] passes negotiation (gets past 426, on to normal processing)', async () => {
    const alice = await newActor('alice-vneg3');
    const profile = await newProfile(alice.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });

    const { status } = await postMandate(alice.apiKey, {
      authorization_id: mintAuthorizationId(),
      profile_id: profile.id,
      profile_hash: computeProfileHash(profile),
      supported_versions: ['0.7'],
      group_id: alice.group.id,
      bounds: { profile: profile.id, charge_daily_max: 10 },
      scope_hash: 'sha256:ctx',
      domain: 'owner',
      did: alice.user.did,
      gate_content_hashes: { intent: 'sha256:intent' },
      execution_context_hash: 'sha256:ec',
      ttl: 3600,
      commitment_mode: 'automatic',
    });

    expect(status).toBe(201);
  });
});
