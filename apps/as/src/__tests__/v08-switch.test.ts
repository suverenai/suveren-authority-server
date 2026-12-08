/**
 * The v0.8 wire switch (docs/v08-wire-plan.md, Track B; lib/hap-version.ts).
 *
 * Off (production until switch day): a request is served the highest version
 * both sides support — 0.8 to a 0.8 Gatekeeper, 0.7 to a 0.7 one — and a 0.7
 * mandate still gets tickets. On (`SUVEREN_HAP_V08_ONLY=1`): 0.8 only; a 0.7
 * request is 426 VERSION_UNSUPPORTED with a "grant again" message, and a
 * ticket against a 0.7 mandate is refused VERSION_UNSUPPORTED (the mandate
 * stays verifiable as evidence). The wire contract itself lives in
 * suveren-e2e test/v08-wire.test.ts; this pins the switch at the route.
 */
import { describe, it, expect, afterEach, vi } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { POST as ticketPOST } from '../app/api/as/ticket/route';
import { GET as compatGET } from '../app/api/as/compat/route';
import { newActor, newProfile } from './store-contract/harness';
import {
  mintAuthorizationId,
  createAuthorization,
  addAttestedDomain,
  publishAuthzAttestation,
} from '../lib/authz-store';
import { computeBoundsHash, computeProfileHash, computeExecutionContextHash, decodeMandateBlob, isKeyBearingDid } from '@humanagencyp/hap-core';
import { buildVerifyingMandateBlob } from './helpers/mandate-blob';
import { advertisedVersions, mandateVersionExercised } from '../lib/hap-version';

async function call(handler: (r: NextRequest) => Promise<Response>, path: string, apiKey: string, body: unknown) {
  const res = await handler(
    new NextRequest(`http://localhost${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
      body: JSON.stringify(body),
    }),
  );
  return { status: res.status, body: await res.json() };
}

async function setup(name: string) {
  const alice = await newActor(name);
  const profile = await newProfile(alice.user.id, {
    charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
  });
  const mandateBody = (supported: string[]) => ({
    authorization_id: mintAuthorizationId(),
    profile_id: profile.id,
    profile_hash: computeProfileHash(profile),
    supported_versions: supported,
    group_id: alice.group.id,
    bounds: { profile: profile.id, charge_daily_max: 10 },
    scope_hash: 'sha256:ctx',
    domain: 'owner',
    did: alice.user.did,
    gate_content_hashes: { intent: 'sha256:intent' },
    execution_context_hash: computeExecutionContextHash(profile),
    ttl: 3600,
    commitment_mode: 'automatic',
  });
  return { alice, profile, mandateBody };
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('v0.8 switch off (the transition)', () => {
  it('a new account carries a key-bearing did:key (Group roles, rule 2)', async () => {
    const { alice } = await setup('v08-did');
    expect(isKeyBearingDid(alice.user.did)).toBe(true);
    expect(alice.user.did).toMatch(/^did:key:z6Mk/);
  });

  it('negotiates: ["0.8","0.7"] gets a 0.8 mandate, ["0.7"] still gets a 0.7 one', async () => {
    const { alice, mandateBody } = await setup('v08-neg');
    const v08 = await call(mandatePOST, '/api/as/mandate', alice.apiKey, mandateBody(['0.8', '0.7']));
    expect(v08.status, JSON.stringify(v08.body)).toBe(201);
    expect(decodeMandateBlob(v08.body.blob).payload.version).toBe('0.8');
    const v07 = await call(mandatePOST, '/api/as/mandate', alice.apiKey, mandateBody(['0.7']));
    expect(v07.status, JSON.stringify(v07.body)).toBe(201);
    expect(decodeMandateBlob(v07.body.blob).payload.version).toBe('0.7');
  });

  it('advertises ["0.8","0.7"] and exercises both', async () => {
    expect([...advertisedVersions()]).toEqual(['0.8', '0.7']);
    expect(mandateVersionExercised('0.7')).toBe(true);
    expect(mandateVersionExercised('0.8')).toBe(true);
    const res = await compatGET(new NextRequest('http://localhost/api/as/compat'));
    expect((await res.json()).supportedVersions).toEqual(['0.8', '0.7']);
  });
});

describe('v0.8 switch on (SUVEREN_HAP_V08_ONLY=1)', () => {
  it('a 0.7-only request is 426 VERSION_UNSUPPORTED, telling the owner to grant again', async () => {
    const { alice, mandateBody } = await setup('v08-on-426');
    vi.stubEnv('SUVEREN_HAP_V08_ONLY', '1');
    const r = await call(mandatePOST, '/api/as/mandate', alice.apiKey, mandateBody(['0.7']));
    expect(r.status).toBe(426);
    expect(r.body.errors[0].code).toBe('VERSION_UNSUPPORTED');
    expect(r.body.errors[0].message.toLowerCase()).toContain('grant this mandate again');
  });

  it('a 0.8 request is served 0.8; compat lists ["0.8"] only', async () => {
    const { alice, mandateBody } = await setup('v08-on-ok');
    vi.stubEnv('SUVEREN_HAP_V08_ONLY', '1');
    const r = await call(mandatePOST, '/api/as/mandate', alice.apiKey, mandateBody(['0.8', '0.7']));
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    expect(decodeMandateBlob(r.body.blob).payload.version).toBe('0.8');
    const res = await compatGET(new NextRequest('http://localhost/api/as/compat'));
    expect((await res.json()).supportedVersions).toEqual(['0.8']);
  });

  it('a ticket against a 0.7 mandate is refused VERSION_UNSUPPORTED (grant again); with the switch off it issues', async () => {
    const { alice, profile } = await setup('v08-on-ticket');
    const now = Math.floor(Date.now() / 1000);
    const bounds = { profile: profile.id, charge_daily_max: 10 };
    const boundsHash = computeBoundsHash(bounds, profile);
    const authorizationId = mintAuthorizationId();
    await createAuthorization({
      authorizationId,
      boundsHash,
      contextHash: 'sha256:ctx',
      gateContentHashes: { intent: 'sha256:intent' },
      profileId: profile.id,
      bounds,
      requiredDomains: [alice.user.id],
      deferredCommitmentDomains: [],
      createdAt: now,
      createdBy: alice.user.id,
      groupId: alice.group.id,
      commitmentMode: 'automatic',
      version: 1,
    });
    await addAttestedDomain(authorizationId, alice.user.id);
    await publishAuthzAttestation({
      authorizationId,
      domain: alice.user.id,
      blob: await buildVerifyingMandateBlob(profile, boundsHash, 'sha256:ctx', now + 3600, { ownerDid: alice.user.did, version: '0.7' }),
      expiresAt: now + 3600,
      publishedAt: now,
    });
    const ticket = () => ({
      authorizationId, profileId: profile.id, action: 'charge_customer', actionType: 'charge',
      executionContext: {}, idempotencyKey: crypto.randomUUID(),
    });

    vi.stubEnv('SUVEREN_HAP_V08_ONLY', '1');
    const refused = await call(ticketPOST, '/api/as/ticket', alice.apiKey, ticket());
    expect(refused.body.errors[0].code).toBe('VERSION_UNSUPPORTED');
    expect(refused.body.errors[0].message.toLowerCase()).toContain('grant it again');

    vi.unstubAllEnvs();
    const issued = await call(ticketPOST, '/api/as/ticket', alice.apiKey, ticket());
    expect(issued.status, JSON.stringify(issued.body)).toBeLessThan(300);
    expect(issued.body.ticket.version).toBe('0.7');
  });
});
