/**
 * v0.8 proposal readers are named by DID (protocol.md → Proposals, rule 2).
 *
 * Release blocker fixed here (2026-11-04): gateway 0.41.0 named readers by
 * ACCOUNT id, so every review proposal under a 0.8 mandate was refused
 * PROPOSAL_APPROVERS_INVALID. The fix: the pubkey route tells a gateway the
 * account's current DID (additive `did`, and a DID lookup), the gateway names
 * readers by DID, and may still send the same wraps by account id as `keys`
 * for 0.40 gateways — which the AS keeps on the row without letting them
 * widen `readers`.
 */
import { describe, it, expect } from 'vitest';
import { NextRequest } from 'next/server';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { POST as proposalsPOST } from '../app/api/proposals/route';
import { GET as proposalByIdGET } from '../app/api/proposals/[id]/route';
import { GET as pubkeyGET } from '../app/api/users/[userId]/pubkey/route';
import { newActor, newProfile } from './store-contract/harness';
import { mintAuthorizationId } from '../lib/authz-store';
import { setPubkey } from '../lib/pubkey-store';
import { computeProfileHash, computeExecutionContextHash, computeProposalContentHash, decodeMandateBlob } from '@humanagencyp/hap-core';

const wrap = () => ({ ct: Buffer.alloc(48, 1).toString('base64url'), enc: Buffer.alloc(32, 2).toString('base64url') });

async function post(handler: (r: NextRequest) => Promise<Response>, path: string, apiKey: string, body: unknown) {
  const res = await handler(new NextRequest(`http://localhost${path}`, {
    method: 'POST', headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey }, body: JSON.stringify(body),
  }));
  return { status: res.status, body: await res.json() };
}

async function getPubkey(apiKey: string, segment: string) {
  const res = await pubkeyGET(
    new NextRequest(`http://localhost/api/users/${encodeURIComponent(segment)}/pubkey`, { headers: { 'X-API-Key': apiKey } }),
    { params: Promise.resolve({ userId: encodeURIComponent(segment) }) },
  );
  return { status: res.status, body: await res.json() };
}

async function reviewMandate(name: string, supported: string[]) {
  const alice = await newActor(name);
  const profile = await newProfile(alice.user.id, {
    charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
  });
  const authorizationId = mintAuthorizationId();
  const m = await post(mandatePOST, '/api/as/mandate', alice.apiKey, {
    authorization_id: authorizationId,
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
    commitment_mode: 'review',
  });
  expect(m.status, JSON.stringify(m.body)).toBe(201);
  const payload = decodeMandateBlob(m.body.blob).payload;
  return { alice, profile, authorizationId, payload };
}

function proposalBody(authorizationId: string, profileId: string, content: Record<string, unknown>) {
  const hash = computeProposalContentHash({ amount: 1 });
  return {
    authorization_id: authorizationId,
    profile_id: profileId,
    tool: 'pay__charge',
    action: 'pay__charge',
    actionType: 'charge',
    execution_context: {},
    content: { v: 1, alg: 'HPKE-X25519-HKDF-SHA256-AES256GCM', ciphertext: Buffer.alloc(40, 3).toString('base64url'), hash, ...content },
    proposalContentHash: hash,
  };
}

describe('GET /api/users/:userId/pubkey — the reader DID', () => {
  it('returns the account\'s current DID beside the key (additive), and resolves a DID path segment', async () => {
    const { alice, payload } = await reviewMandate('readers-pubkey', ['0.8', '0.7']);
    await setPubkey(alice.user.id, Buffer.alloc(32, 7).toString('base64'));

    const byId = await getPubkey(alice.apiKey, alice.user.id);
    expect(byId.status).toBe(200);
    expect(byId.body.userId).toBe(alice.user.id);
    expect(byId.body.pubkey).toBe(Buffer.alloc(32, 7).toString('base64'));
    // The DID the signed mandate names as its owner.
    expect(byId.body.did).toBe(payload.mandate_owners[0].did);

    const byDid = await getPubkey(alice.apiKey, payload.mandate_owners[0].did);
    expect(byDid.status).toBe(200);
    expect(byDid.body).toEqual(byId.body);

    expect((await getPubkey(alice.apiKey, 'did:key:z6MkNobodyHere')).status).toBe(404);
  });
});

describe('POST /api/proposals under a 0.8 review mandate — readers by DID', () => {
  it('readers by account id are refused PROPOSAL_APPROVERS_INVALID (the 0.41.0 bug)', async () => {
    const { alice, profile, authorizationId, payload } = await reviewMandate('readers-byid', ['0.8', '0.7']);
    expect(payload.version).toBe('0.8');
    const r = await post(proposalsPOST, '/api/proposals', alice.apiKey, proposalBody(authorizationId, profile.id, {
      keys: { [alice.user.id]: wrap() }, encrypted_keys: { [alice.user.id]: wrap() }, readers: [alice.user.id], unreadable: [],
    }));
    expect(r.status).toBe(400);
    expect(r.body.errors?.[0]?.code ?? r.body.code).toBe('PROPOSAL_APPROVERS_INVALID');
  });

  it('readers by DID with the account-id `keys` beside them are accepted; the row keeps both wraps, readers stay the DID set', async () => {
    const { alice, profile, authorizationId, payload } = await reviewMandate('readers-bydid', ['0.8', '0.7']);
    const ownerDid = payload.mandate_owners[0].did;
    const r = await post(proposalsPOST, '/api/proposals', alice.apiKey, proposalBody(authorizationId, profile.id, {
      keys: { [alice.user.id]: wrap() }, encrypted_keys: { [ownerDid]: wrap() }, readers: [ownerDid], unreadable: [],
    }));
    expect(r.status, JSON.stringify(r.body)).toBe(201);

    const res = await proposalByIdGET(
      new NextRequest(`http://localhost/api/proposals/${r.body.proposal.id}`, { headers: { 'X-API-Key': alice.apiKey } }),
      { params: Promise.resolve({ id: r.body.proposal.id }) },
    );
    const { proposal } = await res.json();
    expect(Object.keys(proposal.content.keys).sort()).toEqual([alice.user.id, ownerDid].sort());
    expect(proposal.content.readers).toEqual([ownerDid]);
    expect(proposal.content.unreadable).toEqual([]);
  });

  it('a DID smuggled into `keys` is not kept — `keys` can never add a reader the check did not see', async () => {
    const { alice, profile, authorizationId, payload } = await reviewMandate('readers-smuggle', ['0.8', '0.7']);
    const ownerDid = payload.mandate_owners[0].did;
    const r = await post(proposalsPOST, '/api/proposals', alice.apiKey, proposalBody(authorizationId, profile.id, {
      keys: { 'did:key:z6MkIntruder': wrap() }, encrypted_keys: { [ownerDid]: wrap() }, readers: [ownerDid], unreadable: [],
    }));
    expect(r.status, JSON.stringify(r.body)).toBe(201);
    const res = await proposalByIdGET(
      new NextRequest(`http://localhost/api/proposals/${r.body.proposal.id}`, { headers: { 'X-API-Key': alice.apiKey } }),
      { params: Promise.resolve({ id: r.body.proposal.id }) },
    );
    const { proposal } = await res.json();
    expect(Object.keys(proposal.content.keys)).toEqual([ownerDid]);
    expect(proposal.content.readers).toEqual([ownerDid]);
  });

  it('a 0.7 review mandate is unchanged: the pre-0.8 envelope keyed by account id is accepted', async () => {
    const { alice, profile, authorizationId, payload } = await reviewMandate('readers-v07', ['0.7']);
    expect(payload.version).toBe('0.7');
    const body = proposalBody(authorizationId, profile.id, { keys: { [alice.user.id]: wrap() } });
    const r = await post(proposalsPOST, '/api/proposals', alice.apiKey, body);
    expect(r.status, JSON.stringify(r.body)).toBe(201);
  });
});
