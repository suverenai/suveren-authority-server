/**
 * POST /api/as/mandate — every refusal uses the standard wire envelope
 * (protocol.md -> Error Codes: "A code emitted by the AS on the wire MUST
 * appear in the `{ approved:false, errors:[{ code }] }` envelope").
 *
 * The mandate route used to answer refusals as a bare `{ error, detail }` —
 * no `approved` flag, no `errors` array, so a gateway written against the
 * documented envelope could not even read the code. This file does not
 * re-test each refusal's business logic (that is covered in the dedicated
 * test file for each check, e.g. attest-bounds-required.test.ts,
 * attest-team-approver-gate.test.ts, cross-user-attest.test.ts); it exists
 * to pin the envelope SHAPE itself across a representative sample of the
 * route's many response-construction sites — early request-shape checks,
 * profile checks, group/team checks, bounds checks, and the per-ceremony
 * identity checks — so a regression at any one site is caught here even if
 * its own dedicated test only checks the `code` value.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { computeProfileHash } from '@humanagencyp/hap-core';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { mintAuthorizationId } from '../lib/authz-store';
import { newActor, newProfile, grant, uid } from './store-contract/harness';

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

function baseBody(actor: Awaited<ReturnType<typeof newActor>>, profile: Awaited<ReturnType<typeof newProfile>>, overrides: Record<string, unknown> = {}) {
  return {
    authorization_id: mintAuthorizationId(),
    profile_id: profile.id,
    profile_hash: computeProfileHash(profile),
    supported_versions: ['0.7'],
    group_id: actor.group.id,
    bounds: { profile: profile.id, charge_daily_max: 10 },
    scope_hash: 'sha256:ctx',
    domain: 'owner',
    did: actor.user.did,
    gate_content_hashes: { intent: 'sha256:intent' },
    execution_context_hash: 'sha256:ec',
    ttl: 3600,
    commitment_mode: 'automatic',
    ...overrides,
  };
}

/** Every refusal MUST have this shape, whatever the code. */
function expectEnvelope(result: { status: number; body: unknown }, status: number, code: string) {
  expect(result.status).toBe(status);
  const body = result.body as { approved: boolean; errors: Array<{ code: string; message: string }> };
  expect(body.approved).toBe(false);
  expect(Array.isArray(body.errors)).toBe(true);
  expect(body.errors).toHaveLength(1);
  expect(body.errors[0].code).toBe(code);
  expect(typeof body.errors[0].message).toBe('string');
  expect(body.errors[0].message.length).toBeGreaterThan(0);
}

async function setup() {
  const alice = await newActor('alice-envelope');
  const profile = await newProfile(alice.user.id, {
    charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
  });
  return { alice, profile };
}

describe('POST /api/as/mandate — standard refusal envelope across many checks', () => {
  it('missing required field -> 400 MALFORMED_MANDATE', async () => {
    const { alice, profile } = await setup();
    const body = baseBody(alice, profile);
    delete (body as Record<string, unknown>).scope_hash;
    const r = await postMandate(alice.apiKey, body);
    expectEnvelope(r, 400, 'MALFORMED_MANDATE');
  });

  it('no supported_versions (read as pre-0.7) -> 426 VERSION_UNSUPPORTED', async () => {
    const { alice, profile } = await setup();
    const body = baseBody(alice, profile);
    delete (body as Record<string, unknown>).supported_versions;
    const r = await postMandate(alice.apiKey, body);
    expectEnvelope(r, 426, 'VERSION_UNSUPPORTED');
  });

  it('unknown profile_id -> 400 PROFILE_NOT_FOUND', async () => {
    const { alice, profile } = await setup();
    const r = await postMandate(alice.apiKey, baseBody(alice, profile, { profile_id: 'github.com/nobody/ghost@0.1', profile_hash: 'sha256:' + '0'.repeat(64) }));
    expectEnvelope(r, 400, 'PROFILE_NOT_FOUND');
  });

  it('profile_hash disagreement -> 409 PROFILE_HASH_MISMATCH', async () => {
    const { alice, profile } = await setup();
    const r = await postMandate(alice.apiKey, baseBody(alice, profile, { profile_hash: 'sha256:' + '0'.repeat(64) }));
    expectEnvelope(r, 409, 'PROFILE_HASH_MISMATCH');
  });

  it('unknown group_id -> 404 GROUP_NOT_FOUND (non-canonical; see mandate/route.ts)', async () => {
    const { alice, profile } = await setup();
    const r = await postMandate(alice.apiKey, baseBody(alice, profile, { group_id: uid('ghost-group') }));
    expectEnvelope(r, 404, 'GROUP_NOT_FOUND');
  });

  it('did does not match the authenticated identity -> 403 DID_MISMATCH (non-canonical)', async () => {
    const { alice, profile } = await setup();
    const r = await postMandate(alice.apiKey, baseBody(alice, profile, { did: 'did:key:zNotAlice' }));
    expectEnvelope(r, 403, 'DID_MISMATCH');
  });

  it('bounds_hash disagrees with bounds -> 409 BOUNDS_HASH_MISMATCH', async () => {
    const { alice, profile } = await setup();
    const r = await postMandate(alice.apiKey, baseBody(alice, profile, { bounds_hash: 'sha256:' + '1'.repeat(64) }));
    expectEnvelope(r, 409, 'BOUNDS_HASH_MISMATCH');
  });

  it('a revoked authorization_id reused -> 409 AUTHZ_REVOKED (non-canonical; AS ceremony bookkeeping)', async () => {
    const { alice, profile } = await setup();
    const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    const { revoke } = await import('./store-contract/harness');
    await revoke(alice, authorizationId);
    const r = await postMandate(alice.apiKey, baseBody(alice, profile, { authorization_id: authorizationId, bounds: { profile: profile.id, charge_daily_max: 5 } }));
    expectEnvelope(r, 409, 'AUTHZ_REVOKED');
  });

  it('same authorization_id reused with different content -> 409 AUTHZ_MISMATCH', async () => {
    const { alice, profile } = await setup();
    const authorizationId = await grant(alice, profile, { bounds: { charge_daily_max: 5 } });
    const r = await postMandate(alice.apiKey, baseBody(alice, profile, { authorization_id: authorizationId, bounds: { profile: profile.id, charge_daily_max: 999 } }));
    expectEnvelope(r, 409, 'AUTHZ_MISMATCH');
  });

  it('500 INTERNAL_ERROR also uses the same envelope', async () => {
    const { alice, profile } = await setup();
    // Malformed JSON body -> the route's own catch-all. Exercised via a raw
    // NextRequest whose .json() rejects, same as any unexpected throw inside
    // the handler would hit the same catch block.
    const res = await mandatePOST(
      new NextRequest('http://localhost/api/as/mandate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': alice.apiKey },
        body: '{ not valid json',
      }),
    );
    const body = await res.json();
    expectEnvelope({ status: res.status, body }, 500, 'INTERNAL_ERROR');
    void profile;
  });
});
