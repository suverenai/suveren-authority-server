/**
 * Integration verification for the unified attest route (Step 2).
 *
 * Exercises the POST /api/as/attest handler directly against the in-memory
 * store path. Seeds users, personal groups, team groups, and profiles; fires
 * real NextRequest objects; asserts on the NextResponse.
 *
 * Run with:
 *   node --import /path/to/tsx/dist/loader.mjs scripts/test-attest-route.ts
 */

import { NextRequest } from 'next/server';
import { registerUser, generateApiKey } from '../src/lib/users';
import { createPersonalWorkspace, createGroup, setMemberDomains, getGroup } from '../src/lib/groups-store';
import { setGroupPathDomains } from '../src/lib/path-domains-store';
import { createCommunityProfile } from '../src/lib/profiles-store';
import type { AgentProfile } from '@humanagencyp/hap-core';
import { POST } from '../src/app/api/as/attest/route';

let passed = 0;
let failed = 0;

function pass(msg: string) {
  passed++;
  console.log(`  ✓ ${msg}`);
}

function fail(msg: string, extra?: unknown) {
  failed++;
  console.log(`  ✗ ${msg}`);
  if (extra !== undefined) console.log(`      ${JSON.stringify(extra)}`);
}

function assert(cond: unknown, msg: string, extra?: unknown) {
  if (cond) pass(msg); else fail(msg, extra);
}

// ── Helpers ──────────────────────────────────────────────────────────────

async function postAttest(body: Record<string, unknown>, apiKey: string) {
  const req = new NextRequest('http://localhost:4100/api/as/attest', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-api-key': apiKey,
    },
    body: JSON.stringify(body),
  });
  const res = await POST(req);
  const json = await res.json();
  return { status: res.status, body: json as Record<string, unknown> };
}

function makeChargeProfile(id: string): AgentProfile {
  return {
    id,
    name: 'Test Charge',
    version: '0.4',
    description: 'Charge profile for integration tests',
    boundsSchema: {
      keyOrder: ['profile', 'amount_max'],
      fields: {
        profile: { type: 'string', required: true },
        amount_max: { type: 'number', required: true, constraint: { type: 'number', enforceable: ['max'] } },
      },
    },
    executionContextSchema: { fields: {} },
    requiredGates: ['bounds', 'intent', 'commitment', 'decision_owner'],
    ttl: { default: 3600, max: 86400 },
    retention_minimum: 604800,
  } as unknown as AgentProfile;
}

/**
 * Decode a base64url blob produced by encodeAttestationBlob.
 * Used to verify the signed payload contents.
 */
function decodeBlob(blob: string): { payload: Record<string, unknown>; signature: string } {
  const base64 = blob.replace(/-/g, '+').replace(/_/g, '/');
  const padding = base64.length % 4 === 0 ? '' : '='.repeat(4 - (base64.length % 4));
  const json = Buffer.from(base64 + padding, 'base64').toString('utf8');
  return JSON.parse(json);
}

async function main() {
  console.log('Attest Route Refactor — Step 2 verification');
  console.log('(in-memory store path, no Redis)\n');

  // Seed: Alice (personal user) and Bob (team user)
  const { user: alice } = await registerUser('Alice', 'alice@test.local');
  const aliceKey = await generateApiKey(alice.id);
  const alicePersonalGroup = await createPersonalWorkspace(alice.id, alice.name);

  const { user: bob } = await registerUser('Bob', 'bob@test.local');
  const bobKey = await generateApiKey(bob.id);
  const bobPersonalGroup = await createPersonalWorkspace(bob.id, bob.name);

  // Seed: register a test profile as a community profile so resolveProfile
  // can find it. The ID must start with community/{userId}/ per the
  // community profile validation rules.
  const testProfileId = `community/${alice.id}/charge-test@0.4`;
  const testProfile = await createCommunityProfile(makeChargeProfile(testProfileId), alice.id);

  // Seed: a team group where Bob is a finance member and Alice is a marketing member
  const { group: teamGroup } = await createGroup('Acme Team', bob.id);
  await setMemberDomains(teamGroup.id, bob.id, ['finance']);
  // Add Alice as a marketing member (createGroup only adds the creator; we
  // have to manually add Alice via the joinGroup pattern or directly via the
  // store. For the test, we use setMemberDomains which updates existing
  // members only — so we need a helper route. Instead, register Alice by
  // calling the store's join flow.)
  // Simplest: manually seed the membership via a direct call path.
  const { joinGroup } = await import('../src/lib/groups-store');
  await joinGroup(teamGroup.inviteCode, alice.id);
  await setMemberDomains(teamGroup.id, alice.id, ['marketing']);

  // Configure team group: charge profile requires finance domain.
  await setGroupPathDomains(teamGroup.id, {
    [testProfile.id]: ['finance'] as unknown as Record<string, string[]>,
  });

  const validAttestBody = {
    profile_id: testProfile.id,
    group_id: alicePersonalGroup.id,
    bounds: { profile: testProfile.id, amount_max: 100 },
    context_hash: 'sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    domain: 'owner',
    did: alice.did,
    gate_content_hashes: { intent: 'sha256:abc123' },
    execution_context_hash: 'sha256:def456',
    commitment_mode: 'automatic',
  };

  // ── Test 1: personal group attestation with commitment_mode: automatic ──
  console.log('Test 1: personal group, automatic mode');
  {
    const { status, body } = await postAttest(validAttestBody, aliceKey);
    assert(status === 201, `status 201 (got ${status})`, body);
    if (status !== 201) return; // bail out — can't decode a non-success blob
    assert(body.commitment_mode === 'automatic', 'response echoes commitment_mode: automatic');
    assert(body.attestation_id !== undefined, 'attestation_id is set');
    assert(typeof body.bounds_hash === 'string' && (body.bounds_hash as string).startsWith('sha256:'), 'bounds_hash is set');
    assert(body.status === 'active', 'status is active');
    assert(Array.isArray(body.attested_domains) && (body.attested_domains as string[]).includes('owner'), 'owner domain attested');
    // The critical check: commitment_mode is in the signed blob
    const blob = body.blob as string;
    const decoded = decodeBlob(blob);
    assert(decoded.payload.commitment_mode === 'automatic', 'signed blob contains commitment_mode: automatic');
    assert(typeof decoded.signature === 'string' && decoded.signature.length > 0, 'blob carries a signature');
  }

  // ── Test 2: personal group attestation with commitment_mode: review ─────
  console.log('\nTest 2: personal group, review mode');
  {
    const body = { ...validAttestBody, bounds: { profile: testProfile.id, amount_max: 50 }, commitment_mode: 'review' };
    const { status, body: res } = await postAttest(body, aliceKey);
    assert(status === 201, `status 201 (got ${status})`, res);
    if (status !== 201) return;
    assert(res.commitment_mode === 'review', 'response echoes commitment_mode: review');
    assert(res.commitment === 'deferred', 'legacy commitment field is "deferred"');
    const blob = res.blob as string;
    const decoded = decodeBlob(blob);
    assert(decoded.payload.commitment_mode === 'review', 'signed blob contains commitment_mode: review');
  }

  // ── Test 3: missing group_id is rejected ────────────────────────────────
  console.log('\nTest 3: missing group_id is rejected');
  {
    const { group_id: _, ...rest } = validAttestBody;
    const { status, body } = await postAttest(rest, aliceKey);
    assert(status === 400, `status 400 (got ${status})`, body);
    assert(typeof body.error === 'string' && (body.error as string).includes('group_id'), 'error mentions group_id');
  }

  // ── Test 4: missing commitment_mode is rejected ─────────────────────────
  console.log('\nTest 4: missing commitment_mode is rejected');
  {
    const { commitment_mode: _, ...rest } = validAttestBody;
    const { status, body } = await postAttest(rest, aliceKey);
    assert(status === 400, `status 400 (got ${status})`, body);
    assert(typeof body.error === 'string' && (body.error as string).includes('commitment_mode'), 'error mentions commitment_mode');
  }

  // ── Test 5: invalid commitment_mode is rejected ─────────────────────────
  console.log('\nTest 5: invalid commitment_mode is rejected');
  {
    const { status, body } = await postAttest(
      { ...validAttestBody, commitment_mode: 'sometimes' },
      aliceKey,
    );
    assert(status === 400, `status 400 (got ${status})`, body);
    assert(typeof body.error === 'string' && (body.error as string).includes('Invalid commitment_mode'), 'error mentions invalid value');
  }

  // ── Test 6: defer_commitment field is rejected (v0.3 removed) ──────────
  console.log('\nTest 6: defer_commitment is rejected');
  {
    const { status, body } = await postAttest(
      { ...validAttestBody, defer_commitment: true },
      aliceKey,
    );
    assert(status === 400, `status 400 (got ${status})`, body);
    assert(typeof body.error === 'string' && (body.error as string).includes('defer_commitment'), 'error mentions defer_commitment');
  }

  // ── Test 7: path field is rejected ──────────────────────────────────────
  console.log('\nTest 7: path field is rejected');
  {
    const { status, body } = await postAttest(
      { ...validAttestBody, path: 'some-path' },
      aliceKey,
    );
    assert(status === 400, `status 400 (got ${status})`, body);
    assert(typeof body.error === 'string' && (body.error as string).includes('path'), 'error mentions path');
  }

  // ── Test 8: user cannot attest in another user's personal group ────────
  console.log('\nTest 8: cross-user personal group attestation is rejected');
  {
    const body = { ...validAttestBody, group_id: bobPersonalGroup.id, did: alice.did };
    const { status, body: res } = await postAttest(body, aliceKey);
    assert(status === 403, `status 403 (got ${status})`, res);
    assert(typeof res.error === 'string' && (res.error as string).toLowerCase().includes('not a member'), 'error mentions membership');
  }

  // ── Test 9: team group attestation — Bob holds finance, passes ─────────
  console.log('\nTest 9: team group attestation (Bob, finance domain)');
  {
    const bobBody = {
      ...validAttestBody,
      group_id: teamGroup.id,
      domain: 'finance',
      did: bob.did,
      bounds: { profile: testProfile.id, amount_max: 200 },
    };
    const { status, body } = await postAttest(bobBody, bobKey);
    assert(status === 201, `status 201 (got ${status})`, body);
    assert(body.commitment_mode === 'automatic', 'commitment_mode echoed');
  }

  // ── Test 10: team group attestation — Alice holds marketing, fails ─────
  console.log('\nTest 10: team group attestation (Alice claiming finance, rejected)');
  {
    const aliceBody = {
      ...validAttestBody,
      group_id: teamGroup.id,
      domain: 'finance',
      did: alice.did,
      bounds: { profile: testProfile.id, amount_max: 75 },
    };
    const { status, body } = await postAttest(aliceBody, aliceKey);
    assert(status === 403, `status 403 (got ${status})`, body);
    assert(typeof body.error === 'string' && (body.error as string).includes('do not have domain'), 'error mentions missing domain');
  }

  // ── Test 11: lazy profile enablement on a personal group ───────────────
  console.log('\nTest 11: lazy profile enablement for personal groups');
  {
    // Use a fresh profile that hasn't been configured for Alice's personal group yet
    const lazyProfileId = `community/${alice.id}/charge-lazy@0.4`;
    await createCommunityProfile(makeChargeProfile(lazyProfileId), alice.id);

    // Sanity: Alice's personal group should have allowLazyEnable: true
    const freshAliceGroup = await getGroup(alicePersonalGroup.id);
    assert(freshAliceGroup?.allowLazyEnable === true, 'personal group has allowLazyEnable: true');

    const lazyBody = {
      ...validAttestBody,
      profile_id: lazyProfileId,
      bounds: { profile: lazyProfileId, amount_max: 10 },
    };
    const { status, body } = await postAttest(lazyBody, aliceKey);
    assert(status === 201, `status 201 on first attestation against new profile (got ${status})`, body);

    // Verify profileDomains was auto-populated
    const { getProfileDomains } = await import('../src/lib/path-domains-store');
    const domains = await getProfileDomains(alicePersonalGroup.id, lazyProfileId);
    assert(Array.isArray(domains) && domains.includes('owner'), 'profile was auto-enabled with owner domain');
  }

  // ── Test 12: team group rejects unconfigured profile (no lazy enable) ──
  console.log('\nTest 12: team group rejects unconfigured profile');
  {
    const unconfiguredProfileId = `community/${alice.id}/unconfigured@0.4`;
    await createCommunityProfile(makeChargeProfile(unconfiguredProfileId), alice.id);

    const body = {
      ...validAttestBody,
      group_id: teamGroup.id,
      domain: 'finance',
      did: bob.did,
      profile_id: unconfiguredProfileId,
      bounds: { profile: unconfiguredProfileId, amount_max: 25 },
    };
    const { status, body: res } = await postAttest(body, bobKey);
    assert(status === 400, `status 400 (got ${status})`, res);
    assert(
      typeof res.error === 'string' && (res.error as string).includes('not configured'),
      'error mentions not configured',
    );
  }

  // ── Test 13: unauthenticated request is rejected ───────────────────────
  console.log('\nTest 13: unauthenticated request is rejected');
  {
    const req = new NextRequest('http://localhost:4100/api/as/attest', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(validAttestBody),
    });
    const res = await POST(req);
    assert(res.status === 401, `status 401 (got ${res.status})`);
  }

  // ── Test 14: nonexistent group_id returns 404 ──────────────────────────
  console.log('\nTest 14: nonexistent group_id returns 404');
  {
    const body = { ...validAttestBody, group_id: 'grp_nonexistent' };
    const { status, body: res } = await postAttest(body, aliceKey);
    assert(status === 404, `status 404 (got ${status})`, res);
  }

  // ── Summary ────────────────────────────────────────────────────────────
  console.log('\n─────────────────────────────────────');
  console.log(`  ${passed} passed, ${failed} failed`);
  console.log('─────────────────────────────────────');

  if (failed > 0) process.exit(1);
}

main().catch((err) => {
  console.error('Test runner crashed:', err);
  process.exit(1);
});
