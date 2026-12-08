/**
 * Conformance vectors — content/0.7/vectors/required-refusals.json, read
 * directly (never copied into this file — expected codes come from the
 * file, not from a hardcoded mirror of it, so a changed row is caught
 * automatically rather than silently going stale).
 *
 * Every row is accounted for in exactly one of two ways:
 *   - DRIVEN: this file sends a real request built for the row through the
 *     real route handler (POST /api/as/mandate or POST /api/as/ticket) and
 *     asserts the standard envelope carries `row.expected_error`.
 *   - DECIDED_ELSEWHERE: the row is hap-core-decidable (no AS/store state
 *     involved — profile validation, canonicalisation, version negotiation,
 *     owner-signature cryptography) and hap-core's own
 *     `test/vectors/required-refusals.test.ts` already exercises it
 *     directly against the same file. This AS route's only remaining job
 *     for those rows is catching the thrown `HapError` and placing its
 *     `.code` into the wire envelope — generic wiring covered by
 *     mandate-error-envelope.test.ts's envelope-shape tests, not specific
 *     per-row behaviour this file needs to re-derive.
 *
 * `fail_closed_situations` describes Gatekeeper/Executor runtime behaviour
 * (network reachability, local archive writes, tool-manifest loading) this
 * AS has no state for at all — out of scope here by design (Phase 2, the
 * gateway's own table), not DECIDED_ELSEWHERE or DRIVEN.
 */
import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { NextRequest } from 'next/server';
import {
  computeProfileHash,
  decodeMandateBlob,
  signMandate,
  encodeMandateBlob,
  type AgentProfile,
  type MandatePayload,
} from '@humanagencyp/hap-core';
import { POST as mandatePOST } from '../app/api/as/mandate/route';
import { POST as ticketPOST } from '../app/api/as/ticket/route';
import { getPrivateKeyBytes } from '../lib/keys';
import {
  mintAuthorizationId,
  createAuthorization,
  addAttestedDomain,
  getRetainedAuthzAttestations,
  publishAuthzAttestation,
  revokeAuthorization,
} from '../lib/authz-store';
import { setProfileConfig } from '../lib/profile-config-store';
import { deleteAllCommunityProfiles } from '../lib/profiles-store';
import { getDb } from '../lib/db';
import { sql } from 'kysely';
import { createGroup } from '../lib/groups-store';
import {
  newActor,
  newProfile,
  grant,
  ticket,
  propose,
  resolve,
  uid,
  nowSec,
  type Actor,
  type BoundDef,
} from './store-contract/harness';
import { REQUIRED_REFUSALS_PATH, requireVectors, haveVectors } from './helpers/vectors-dir';

interface RefusalRow {
  id: string;
  situation: string;
  expected_error: string;
  note?: string;
}
interface VectorFile {
  ticket_request_refusals: RefusalRow[];
  mandate_request_refusals: RefusalRow[];
  fail_closed_situations: Array<{ id: string; situation: string; required_behaviour: string }>;
}

requireVectors();

describe.skipIf(!haveVectors)('conformance vectors — required-refusals (AS-decidable rows)', () => {
  // `describe.skipIf` still calls this factory to discover the suite's
  // shape even when the condition is true (Vitest only skips running the
  // `it()` bodies) — so this read must not throw when the file is absent,
  // or the whole file fails instead of skipping.
  const file: VectorFile = haveVectors
    ? JSON.parse(readFileSync(REQUIRED_REFUSALS_PATH, 'utf8'))
    : { ticket_request_refusals: [], mandate_request_refusals: [], fail_closed_situations: [] };
  const row = (id: string): RefusalRow => {
    const found = [...file.ticket_request_refusals, ...file.mandate_request_refusals].find((r) => r.id === id);
    if (!found) throw new Error(`required-refusals.json no longer has a row "${id}" — update this test`);
    return found;
  };

  // ── Request builders ───────────────────────────────────────────────────

  function postMandate(apiKey: string, body: Record<string, unknown>) {
    return mandatePOST(
      new NextRequest('http://localhost/api/as/mandate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
        body: JSON.stringify(body),
      }),
    ).then(async (res) => ({ status: res.status, body: await res.json() }));
  }

  function postTicket(apiKey: string, body: Record<string, unknown>) {
    return ticketPOST(
      new NextRequest('http://localhost/api/as/ticket', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
        body: JSON.stringify(body),
      }),
    ).then(async (res) => ({ status: res.status, body: await res.json() }));
  }

  function baseMandateBody(actor: Actor, profile: AgentProfile, bounds: Record<string, unknown>, overrides: Record<string, unknown> = {}) {
    return {
      authorization_id: mintAuthorizationId(),
      profile_id: profile.id,
      profile_hash: computeProfileHash(profile),
      supported_versions: ['0.7'],
      group_id: actor.group.id,
      bounds,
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

  /** A structurally-complete (all 6 fields present) cosign entry. The
   * signature is never cryptographically real — every row this file drives
   * with one is refused by a check that runs BEFORE signature verification
   * (field-presence/timing/nonce checks), confirmed from the route's own
   * check ordering. `owner-signature-invalid`/`owner-signature-required`
   * are hap-core-decidable (DECIDED_ELSEWHERE below), not driven here. */
  function cosignFields(nonce: string, overrides: Record<string, unknown> = {}) {
    return {
      alg: 'EdDSA',
      signature: 'garbage-signature-not-cryptographically-real',
      signed_at: nowSec(),
      nonce,
      binding: 'raw',
      signing_surface: 'gatekeeper_local',
      ...overrides,
    };
  }

  function expectEnvelope(result: { status: number; body: unknown }, expectedCode: string) {
    const body = result.body as { approved: boolean; errors: Array<{ code: string }> };
    expect(body.approved).toBe(false);
    expect(Array.isArray(body.errors)).toBe(true);
    expect(body.errors[0]?.code).toBe(expectedCode);
  }

  async function setup(actionTypes: string[] = ['charge']) {
    const actor = await newActor('vec-' + uid());
    // appliesTo MUST NOT be declared on a per_transaction bound (Bounds
    // Schema rule 7) — so it is omitted here on purpose.
    //
    // Since security batch C0 the Authority Server refuses a ticket for an action type that no bound of the profile governs
    // (BOUND_EXCEEDED, before any other bound is looked at): a per_transaction bound without `requiredFor` limits nothing for
    // an action that carries no amount, so it does not count. Every registered action type therefore also gets a daily count
    // of its own (a mandate need not set it; the profile declares it), so the rows below meet the refusal they name and
    // not the C0 refusal that comes first. The C0 refusal itself is tested in security-batch-c.test.ts.
    const counts: Record<string, BoundDef> = {};
    for (const t of actionTypes) counts[`${t}_daily_max`] = { kind: 'cumulative_count', window: 'daily', appliesTo: [t] };
    const profile = await newProfile(
      actor.user.id,
      { amount_max: { kind: 'per_transaction', of: 'amount' }, ...counts },
      actionTypes,
    );
    return { actor, profile };
  }

  /**
   * The ticket route's `loadVerifiedMandate` decodes each retained blob and
   * checks the SIGNED PAYLOAD's own `expires_at` (re-verifying the AS's own
   * signature) — unlike the proposal routes' revocation/expiry gate, which
   * trusts the stored row's `expiresAt` metadata column. So "expiring" a
   * mandate for a ticket-route test means re-signing a blob whose payload
   * really carries a past `expires_at`, not just editing the stored row.
   */
  async function expireMandate(authorizationId: string) {
    const [retained] = await getRetainedAuthzAttestations(authorizationId);
    const decoded = decodeMandateBlob(retained.blob);
    const expiredPayload: MandatePayload = { ...decoded.payload, expires_at: nowSec() - 10 };
    const resigned = await signMandate(expiredPayload, await getPrivateKeyBytes());
    const blob = encodeMandateBlob(resigned);
    await publishAuthzAttestation({
      authorizationId,
      domain: retained.domain,
      blob,
      expiresAt: nowSec() - 10,
      publishedAt: retained.publishedAt,
    });
  }

  // ── DRIVEN: ticket_request_refusals ─────────────────────────────────────

  describe('ticket_request_refusals — driven through POST /api/as/ticket', () => {
    it('no-action-type -> INVALID_ACTION_TYPE', async () => {
      // AS-own check (protocol.md -> Error Codes: INVALID_ACTION_TYPE is
      // "Emitted by: AS · ticket; Gatekeeper · local" — both enforce it,
      // independently; this exercises the AS's own, checked before the
      // authorizationId even needs to resolve to a real record).
      const actor = await newActor('vec-' + uid());
      const r = await postTicket(actor.apiKey, {
        authorizationId: mintAuthorizationId(),
        profileId: 'whatever@0.1',
        action: 'pay__charge',
        // actionType deliberately omitted
        executionContext: {},
      });
      expectEnvelope(r, row('no-action-type').expected_error);
    });

    it('unknown-bounds-hash (this AS keys on authorizationId) -> MANDATE_NOT_FOUND', async () => {
      const { actor, profile } = await setup();
      const r = await ticket(actor, { authorizationId: mintAuthorizationId(), profile });
      expectEnvelope(r, row('unknown-bounds-hash').expected_error);
    });

    it('expired-mandate -> MANDATE_EXPIRED', async () => {
      const { actor, profile } = await setup();
      const authorizationId = await grant(actor, profile, { bounds: { amount_max: 100 } });
      await expireMandate(authorizationId);
      const r = await ticket(actor, { authorizationId, profile });
      expectEnvelope(r, row('expired-mandate').expected_error);
    });

    it('revoked-mandate -> MANDATE_REVOKED', async () => {
      const { actor, profile } = await setup();
      const authorizationId = await grant(actor, profile, { bounds: { amount_max: 100 } });
      await revokeAuthorization(authorizationId, actor.user.id);
      const r = await ticket(actor, { authorizationId, profile });
      expectEnvelope(r, row('revoked-mandate').expected_error);
    });

    it('over-per-transaction-bound -> BOUND_EXCEEDED', async () => {
      const { actor, profile } = await setup();
      const authorizationId = await grant(actor, profile, { bounds: { amount_max: 100 } });
      const r = await ticket(actor, {
        authorizationId,
        profile,
        actionType: 'charge',
        executionContext: { amount: 150, action_type: 'charge' },
        idempotencyKey: uid('idem'),
      });
      expectEnvelope(r, row('over-per-transaction-bound').expected_error);
    });

    it('over-cumulative-bound -> CUMULATIVE_LIMIT_EXCEEDED', async () => {
      const actor = await newActor('vec-' + uid());
      const profile = await newProfile(actor.user.id, {
        charge_daily_max: { kind: 'cumulative_count', window: 'daily', appliesTo: ['charge'] },
      });
      const authorizationId = await grant(actor, profile, { bounds: { charge_daily_max: 1 } });
      const first = await ticket(actor, { authorizationId, profile, idempotencyKey: uid('idem') });
      expect(first.status).toBe(201);
      const second = await ticket(actor, { authorizationId, profile, idempotencyKey: uid('idem') });
      expectEnvelope(second, row('over-cumulative-bound').expected_error);
    });

    it('review-without-proposal -> PROPOSAL_REQUIRED', async () => {
      const { actor, profile } = await setup();
      const authorizationId = await grant(actor, profile, { bounds: { amount_max: 100 }, commitmentMode: 'review' });
      const r = await ticket(actor, { authorizationId, profile });
      expectEnvelope(r, row('review-without-proposal').expected_error);
    });

    it('above-cap -> APPROVAL_REQUIRED', async () => {
      const { actor, profile } = await setup();
      const body = baseMandateBody(actor, profile, { profile: profile.id, amount_max: 1000 }, {
        commitment_mode: 'review_above_cap',
        above_cap_caps: { amount_max: 100 },
        above_cap_approvers: [actor.user.id],
      });
      const m = await postMandate(actor.apiKey, body);
      expect(m.status).toBe(201);
      const r = await postTicket(actor.apiKey, {
        authorizationId: m.body.authorization_id,
        profileId: profile.id,
        action: 'pay__charge',
        actionType: 'charge',
        executionContext: { amount: 150, action_type: 'charge' },
        idempotencyKey: uid('idem'),
      });
      expectEnvelope(r, row('above-cap').expected_error);
    });

    it('missing-idempotency-key -> IDEMPOTENCY_KEY_REQUIRED', async () => {
      const { actor, profile } = await setup();
      const authorizationId = await grant(actor, profile, { bounds: { amount_max: 100 } });
      const r = await ticket(actor, { authorizationId, profile, idempotencyKey: null });
      expectEnvelope(r, row('missing-idempotency-key').expected_error);
    });

    it('reused-idempotency-key -> IDEMPOTENCY_MISMATCH', async () => {
      const { actor, profile } = await setup();
      const authorizationId = await grant(actor, profile, { bounds: { amount_max: 100 } });
      const key = uid('idem');
      const first = await ticket(actor, { authorizationId, profile, executionContext: { amount: 10, action_type: 'charge' }, idempotencyKey: key });
      expect(first.status).toBe(201);
      const second = await ticket(actor, { authorizationId, profile, executionContext: { amount: 20, action_type: 'charge' }, idempotencyKey: key });
      expectEnvelope(second, row('reused-idempotency-key').expected_error);
    });

    it('retired-identifier -> MALFORMED_TICKET_REQUEST', async () => {
      const { actor, profile } = await setup();
      const authorizationId = await grant(actor, profile, { bounds: { amount_max: 100 } });
      const r = await postTicket(actor.apiKey, {
        authorizationId,
        path: 'legacy/path', // retired identifier
        profileId: profile.id,
        action: 'pay__charge',
        actionType: 'charge',
        executionContext: {},
        idempotencyKey: uid('idem'),
      });
      expectEnvelope(r, row('retired-identifier').expected_error);
    });

    it('unknown-profile -> PROFILE_NOT_FOUND', async () => {
      // The row's situation: "the profile the mandate references cannot be resolved". Driven the way it arises: the mandate
      // names a profile the Authority Server no longer holds, and no snapshot of it was kept. (A request that names ANOTHER
      // profile than the mandate is a different refusal since security batch C2: MALFORMED_TICKET_REQUEST, v0.8 row
      // "profile-id-differs", asserted below.)
      const { actor, profile } = await setup();
      const authorizationId = await grant(actor, profile, { bounds: { amount_max: 100 } });
      await deleteAllCommunityProfiles();
      await sql`delete from profile_snapshots`.execute(getDb());
      // The publisher's history is not read from the network here: bundled mode holds no history, so "no revision" is a
      // complete answer (an unreadable history is a different refusal, 503 PROFILE_UNAVAILABLE, tested in profile-history.test.ts).
      const before = process.env.SUVEREN_PROFILE_SOURCE;
      process.env.SUVEREN_PROFILE_SOURCE = 'bundled';
      try {
        const r = await ticket(actor, { authorizationId, profile, idempotencyKey: uid('idem') });
        expectEnvelope(r, row('unknown-profile').expected_error);
      } finally {
        if (before === undefined) delete process.env.SUVEREN_PROFILE_SOURCE; else process.env.SUVEREN_PROFILE_SOURCE = before;
      }
    });

    it('a request that names another profile than the mandate is signed under -> MALFORMED_TICKET_REQUEST (every version, C2)', async () => {
      const { actor, profile } = await setup();
      const authorizationId = await grant(actor, profile, { bounds: { amount_max: 100 } });
      const r = await ticket(actor, {
        authorizationId,
        profile: { id: 'community/ghost/nonexistent@0.1' } as AgentProfile,
        idempotencyKey: uid('idem'),
      });
      expectEnvelope(r, 'MALFORMED_TICKET_REQUEST');
    });

    it('coverage-insufficient -> COVERAGE_INSUFFICIENT', async () => {
      // No live endpoint can mint a multi-required-domain authorization
      // today (every authorization this AS mints has exactly one required
      // domain — ticket/route.ts's own comment on this check); constructed
      // directly through the store, same as receipt-owner-coverage.test.ts.
      // The request through POST /api/as/ticket is still real.
      const actor = await newActor('vec-' + uid());
      const profile = await newProfile(actor.user.id, {
        amount_max: { kind: 'per_transaction', of: 'amount' },
      });
      const authorizationId = mintAuthorizationId();
      await createAuthorization({
        authorizationId,
        boundsHash: 'sha256:' + '0'.repeat(64),
        contextHash: 'sha256:ctx',
        gateContentHashes: {},
        profileId: profile.id,
        bounds: { profile: profile.id, amount_max: 100 } as never,
        requiredDomains: ['alice-required', 'bob-required'],
        deferredCommitmentDomains: [],
        createdAt: nowSec(),
        createdBy: actor.user.id,
        groupId: actor.group.id,
        version: 1,
      });
      await addAttestedDomain(authorizationId, 'alice-required'); // bob-required missing
      const r = await ticket(actor, { authorizationId, profile, idempotencyKey: uid('idem') });
      expectEnvelope(r, row('coverage-insufficient').expected_error);
    });
  });

  // ── DRIVEN: mandate_request_refusals ────────────────────────────────────

  describe('mandate_request_refusals — driven through POST /api/as/mandate', () => {
    it('profile-hash-mismatch -> PROFILE_HASH_MISMATCH', async () => {
      const { actor, profile } = await setup();
      const body = baseMandateBody(actor, profile, { profile: profile.id, amount_max: 100 }, {
        profile_hash: 'sha256:' + '1'.repeat(64),
      });
      const r = await postMandate(actor.apiKey, body);
      expectEnvelope(r, row('profile-hash-mismatch').expected_error);
    });

    it('bounds-hash-mismatch -> BOUNDS_HASH_MISMATCH', async () => {
      // AS-own check (protocol.md -> Error Codes: BOUNDS_HASH_MISMATCH is
      // "Emitted by: AS · mandate; Gatekeeper · local" — both enforce it).
      // The AS recomputes bounds_hash itself and never trusts a supplied
      // one that disagrees.
      const { actor, profile } = await setup();
      const body = baseMandateBody(actor, profile, { profile: profile.id, amount_max: 100 }, {
        bounds_hash: 'sha256:' + '9'.repeat(64),
      });
      const r = await postMandate(actor.apiKey, body);
      expectEnvelope(r, row('bounds-hash-mismatch').expected_error);
    });

    it('missing-scope-hash -> MALFORMED_MANDATE', async () => {
      const { actor, profile } = await setup();
      const body = baseMandateBody(actor, profile, { profile: profile.id, amount_max: 100 });
      delete (body as Record<string, unknown>).scope_hash;
      const r = await postMandate(actor.apiKey, body);
      expectEnvelope(r, row('missing-scope-hash').expected_error);
    });

    it('bounds-hash-only (plaintext bounds absent) -> MALFORMED_MANDATE', async () => {
      const { actor, profile } = await setup();
      const body = baseMandateBody(actor, profile, { profile: profile.id, amount_max: 100 });
      delete (body as Record<string, unknown>).bounds;
      (body as Record<string, unknown>).bounds_hash = 'sha256:' + '2'.repeat(64);
      const r = await postMandate(actor.apiKey, body);
      expectEnvelope(r, row('bounds-hash-only').expected_error);
    });

    it('owner-not-approver -> OWNER_NOT_APPROVER', async () => {
      const { actor, profile } = await setup();
      const { group } = await createGroup('team-vec', actor.user.id);
      await setProfileConfig(group.id, profile.id, { approvers: [uid('someone-else')] });
      const body = baseMandateBody(actor, profile, { profile: profile.id, amount_max: 100 }, { group_id: group.id });
      const r = await postMandate(actor.apiKey, body);
      expectEnvelope(r, row('owner-not-approver').expected_error);
    });

    it('cosigned-without-expires-at -> MALFORMED_MANDATE', async () => {
      const { actor, profile } = await setup();
      const body = baseMandateBody(actor, profile, { profile: profile.id, amount_max: 100 }, {
        mandate_owners: [{ did: actor.user.did, ...cosignFields(uid('nonce')) }],
        // expires_at deliberately omitted
      });
      const r = await postMandate(actor.apiKey, body);
      expectEnvelope(r, row('cosigned-without-expires-at').expected_error);
    });

    it('expires-at-without-signature -> MALFORMED_MANDATE', async () => {
      const { actor, profile } = await setup();
      const body = baseMandateBody(actor, profile, { profile: profile.id, amount_max: 100 }, {
        expires_at: nowSec() + 1000, // no cosigning mandate_owners entry at all
      });
      const r = await postMandate(actor.apiKey, body);
      expectEnvelope(r, row('expires-at-without-signature').expected_error);
    });

    it('expires-at-beyond-profile-max -> MALFORMED_MANDATE', async () => {
      const { actor, profile } = await setup();
      const body = baseMandateBody(actor, profile, { profile: profile.id, amount_max: 100 }, {
        mandate_owners: [{ did: actor.user.did, ...cosignFields(uid('nonce')) }],
        expires_at: nowSec() + profile.ttl.max + 10_000, // beyond the profile's max TTL
      });
      const r = await postMandate(actor.apiKey, body);
      expectEnvelope(r, row('expires-at-beyond-profile-max').expected_error);
    });

    it('nonce-reused -> MALFORMED_MANDATE', async () => {
      const { actor, profile } = await setup();
      const nonce = uid('nonce');
      const firstBody = baseMandateBody(actor, profile, { profile: profile.id, amount_max: 100 }, {
        mandate_owners: [{ did: actor.user.did, ...cosignFields(nonce) }],
        expires_at: nowSec() + 1000,
      });
      // First request claims the nonce (defence-in-depth against replay is
      // enforced at claim time, independent of whether this request's
      // signature itself later verifies) — its own outcome is not asserted.
      await postMandate(actor.apiKey, firstBody);

      const secondBody = baseMandateBody(actor, profile, { profile: profile.id, amount_max: 100 }, {
        mandate_owners: [{ did: actor.user.did, ...cosignFields(nonce) }], // SAME nonce
        expires_at: nowSec() + 1000,
      });
      const r = await postMandate(actor.apiKey, secondBody);
      expectEnvelope(r, row('nonce-reused').expected_error);
    });
  });

  // ── DECIDED_ELSEWHERE — hap-core-decidable rows ─────────────────────────

  /**
   * No AS/store state involved (profile validation, local canonicalisation,
   * version negotiation, owner-signature cryptography) — hap-core's own
   * test/vectors/required-refusals.test.ts exercises every one of these
   * directly against this exact file (same ids, same expected codes). This
   * AS's remaining job for each is just catching the HapError and placing
   * its `.code` in the envelope, which is generic wiring, not per-row
   * behaviour: every HapError-driven branch in mandate/route.ts falls back
   * to the same `const code = e instanceof HapError ? e.code : <default>;
   * errorResponse(status, { code, ... })` pattern, already covered by
   * mandate-error-envelope.test.ts.
   */
  const DECIDED_ELSEWHERE: Record<string, string> = {
    'applies-to-unregistered': 'hap-core validateProfile — profile authoring-time check, no AS state',
    'count-bound-without-applies-to': 'hap-core validateProfile — profile authoring-time check, no AS state',
    'bound-without-bound-type': 'hap-core validateProfile — profile authoring-time check, no AS state',
    'applies-to-on-per-transaction': 'hap-core validateProfile — profile authoring-time check, no AS state',
    'disclose-not-a-subset': 'hap-core checkDiscloseSubset — pure function, no AS state',
    'raw-newline-in-value': 'hap-core canonicalBounds/CanonicalValueError — pure function, no AS state',
    'no-common-version': 'hap-core negotiateVersion — pure function, no AS state (this AS\'s own version-negotiation wiring is covered separately by mandate-version-negotiation.test.ts, which exercises VERSION_UNSUPPORTED through the real route for the no-supported_versions and old-version-named cases)',
    'owner-signature-required': 'hap-core checkOwnerSignatureRequirement — pure function over MandatePayload + profile floor, no AS state or real keys needed',
    'owner-signature-invalid': 'hap-core verifyOwnerSignature — Ed25519 cryptographic verification, no AS state',
  };

  it('every DECIDED_ELSEWHERE row still names the code this file expects', () => {
    for (const id of Object.keys(DECIDED_ELSEWHERE)) {
      expect(row(id).expected_error, id).toBeTruthy();
    }
  });

  it('every row in required-refusals.json (minus fail_closed_situations) is DRIVEN or DECIDED_ELSEWHERE here, with no row unaccounted for', () => {
    const driven = new Set([
      // ticket_request_refusals
      'no-action-type', 'unknown-bounds-hash', 'expired-mandate', 'revoked-mandate',
      'over-per-transaction-bound', 'over-cumulative-bound', 'review-without-proposal', 'above-cap',
      'missing-idempotency-key', 'reused-idempotency-key', 'retired-identifier', 'unknown-profile',
      'coverage-insufficient',
      // mandate_request_refusals
      'profile-hash-mismatch', 'bounds-hash-mismatch', 'missing-scope-hash', 'bounds-hash-only',
      'owner-not-approver', 'cosigned-without-expires-at', 'expires-at-without-signature',
      'expires-at-beyond-profile-max', 'nonce-reused',
    ]);
    const decidedElsewhere = new Set(Object.keys(DECIDED_ELSEWHERE));

    const allRows = [...file.ticket_request_refusals, ...file.mandate_request_refusals].map((r) => r.id);
    const unaccounted = allRows.filter((id) => !driven.has(id) && !decidedElsewhere.has(id));
    expect(unaccounted, `unaccounted rows: ${unaccounted.join(', ')}`).toEqual([]);

    // The reverse direction too: no stale id lingers in either set after a
    // row is removed or renamed in the vector file.
    const allRowsSet = new Set(allRows);
    const staleDriven = [...driven].filter((id) => !allRowsSet.has(id));
    const staleDecided = [...decidedElsewhere].filter((id) => !allRowsSet.has(id));
    expect(staleDriven, `driven ids no longer in the vector file: ${staleDriven.join(', ')}`).toEqual([]);
    expect(staleDecided, `decided-elsewhere ids no longer in the vector file: ${staleDecided.join(', ')}`).toEqual([]);
  });

  it('fail_closed_situations rows are Gatekeeper/Executor runtime behaviour — out of this AS\'s scope (Phase 2, the gateway\'s table)', () => {
    expect(file.fail_closed_situations.length).toBeGreaterThan(0);
  });
});
