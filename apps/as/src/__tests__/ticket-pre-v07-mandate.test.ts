/**
 * v0.7 wire switch — decided constraint (CLAUDE.md / phase1-brief): no
 * verification path for pre-0.7 mandates. A mandate that was signed under
 * the old vocabulary (attestation_id, context_hash, resolved_owners — none
 * of which hap-core v0.7 round-trips) must be refused at ticket time with
 * `VERSION_UNSUPPORTED` and a message telling the owner to re-approve it —
 * never silently treated as "unreadable" (500) or, worse, accepted.
 *
 * This is the one required-refusals row that only arises from DATA already
 * in the store before this AS adopted v0.7 (every mandate minted going
 * forward is v0.7-shaped by construction — the mandate route itself cannot
 * produce anything else). So this test bypasses the mandate route on
 * purpose and writes a pre-0.7-shaped blob directly through the store, the
 * same way a real pre-migration row would look.
 */
import { describe, it, expect } from 'vitest';
import {
  createAuthorization,
  publishAuthzAttestation,
  addAttestedDomain,
  mintAuthorizationId,
} from '../lib/authz-store';
import { newActor, newProfile, ticket, uid, nowSec } from './store-contract/harness';

function encodePreV07Blob(): string {
  // Minimal: decodeMandateBlob only base64url-decodes + JSON.parses; it does
  // not validate shape. The one fact that matters is `payload.version !==
  // '0.7'`, which is what routes this into the pre-v07 branch rather than
  // the (doomed, since none of these fields exist) v0.7 signature check.
  const legacyMandate = {
    payload: {
      version: '0.6',
      attestation_id: 'att_legacy',
      context_hash: 'sha256:legacy',
      resolved_owners: ['owner'],
      expires_at: nowSec() + 3600,
      commitment_mode: 'automatic',
    },
    signature: 'not-a-real-v0.7-signature',
  };
  return Buffer.from(JSON.stringify(legacyMandate)).toString('base64url');
}

describe('POST /api/as/ticket — a stored pre-0.7 mandate is refused, never accepted or 500d', () => {
  it('returns 409 VERSION_UNSUPPORTED with a re-approve message', async () => {
    const alice = await newActor('alice-prev07');
    const profile = await newProfile(alice.user.id, {
      charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
    });
    const authorizationId = mintAuthorizationId();

    await createAuthorization({
      authorizationId,
      boundsHash: 'sha256:legacy-bounds',
      contextHash: 'sha256:legacy-ctx',
      gateContentHashes: {},
      profileId: profile.id,
      bounds: { profile: profile.id, charge_daily_max: 10 } as never,
      requiredDomains: ['owner'],
      deferredCommitmentDomains: [],
      createdAt: nowSec(),
      createdBy: alice.user.id,
      groupId: alice.group.id,
      version: 1,
    });
    await addAttestedDomain(authorizationId, 'owner');
    await publishAuthzAttestation({
      authorizationId,
      domain: 'owner',
      blob: encodePreV07Blob(),
      expiresAt: nowSec() + 3600,
      publishedAt: nowSec(),
    });

    const r = await ticket(alice, { authorizationId, profile, idempotencyKey: uid('idem') });

    expect(r.status).toBe(409);
    expect(r.body.approved).toBe(false);
    expect(r.body.errors[0].code).toBe('VERSION_UNSUPPORTED');
    expect(r.body.errors[0].message.toLowerCase()).toContain('re-approve');
  });
});
