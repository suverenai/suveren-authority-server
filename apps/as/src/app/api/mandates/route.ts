import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import {
  isValidAuthorizationId,
  getAuthorizationForCaller,
  getAuthzAttestations,
  getAttestedDomains,
  getDeferredCommitmentDomains,
  getAuthzRevocation,
} from '@/lib/authz-store';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

/**
 * GET /api/mandates?authorization_id=<authz_…> — fetch an authorization's
 * live mandate blobs + state (v0.7; moved from GET /api/attestations, which
 * now answers 410). Feeds the gateway's mandate cache; the per-ceremony id
 * replaces the retired frame_hash reference.
 *
 * SECURITY FIX (2026-10-11): this route had no `requireAuth` at all, and
 * answered any authenticated-or-not caller with any id's bounds, mandate
 * blobs, revocation and domains. Now scoped via `getAuthorizationForCaller`
 * (authz-store.ts) to: the caller created it, OR appears in the
 * per-ceremony user index, OR is a currently active member of its group.
 *
 * Deliberately NOT a distinct 404 for "exists but you may not see it" vs.
 * "does not exist" — both answer with the SAME pre-existing empty shape
 * below (`{ mandates: [], complete: false }`, 200), which is what already
 * doesn't reveal existence. Real callers (suveren-gateway's attestation
 * cache resync, this file's own UI counterpart) duck-type on
 * `profile_id`/`auth` being present, not on the status code, so keeping the
 * existing shape here does not change their behaviour for a record they are
 * allowed to see, and does not newly throw for one they aren't.
 */
export async function GET(request: NextRequest) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    const authorizationId = new URL(request.url).searchParams.get('authorization_id');
    if (!authorizationId) {
      return NextResponse.json({ error: 'Missing query parameter: authorization_id' }, { status: 400 });
    }
    if (!isValidAuthorizationId(authorizationId)) {
      return NextResponse.json(
        { error: 'Invalid authorization_id: expected "authz_<uuid>" format' },
        { status: 400 },
      );
    }

    const record = await getAuthorizationForCaller(authorizationId, auth.userId);
    if (!record) {
      return NextResponse.json({
        authorization_id: authorizationId,
        mandates: [],
        complete: false,
      });
    }

    const [mandates, attestedDomains, deferredDomains, revocation] = await Promise.all([
      getAuthzAttestations(authorizationId),
      getAttestedDomains(authorizationId),
      getDeferredCommitmentDomains(authorizationId),
      // Surface revocation so the Gatekeeper can drop a revoked authorization from
      // its list/matching — otherwise a revoked-but-unexpired mandate keeps
      // being matched for new actions, producing dead proposals.
      getAuthzRevocation(authorizationId),
    ]);

    const isComplete = record.requiredDomains.every(d => attestedDomains.includes(d));

    return NextResponse.json({
      authorization_id: authorizationId,
      bounds_hash: record.boundsHash,
      scope_hash: record.contextHash,
      mandates: mandates.map(a => ({
        domain: a.domain,
        blob: a.blob,
        expires_at: a.expiresAt,
      })),
      complete: isComplete,
      revoked: revocation !== null,
      revoked_at: revocation?.revokedAt,
      bounds: record.bounds,
      profile_id: record.profileId,
      commitment_mode: record.commitmentMode ?? null,
      required_domains: record.requiredDomains,
      attested_domains: attestedDomains,
      deferred_commitment_domains: deferredDomains,
      title: record.title ?? null,
      version: record.version,
    });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    console.error('[AS] Mandates fetch error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
