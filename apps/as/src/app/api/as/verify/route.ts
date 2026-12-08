import { NextRequest, NextResponse } from 'next/server';
import { verifyMandate, decodeMandateBlob, HapError } from '@humanagencyp/hap-core';
import { getIssuerDid } from '@/lib/keys';
import { isValidAuthorizationId, getAuthzRevocation } from '@/lib/authz-store';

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
 * POST /api/as/verify — third-party mandate verification.
 *
 * protocol.md → "Verification API for Third Parties": the response MUST
 * contain only fields from the signed payload, plus the signature itself,
 * plus revocation status — nothing else. `authorization_id` is NOT part of
 * the signed payload (it names the decision; the payload's hashes fingerprint
 * its content — see authz-store.ts), so it cannot be recovered from the blob
 * alone. A caller that holds it MAY supply it to get a real revocation check;
 * without it, `revoked` is reported `null` (unknown) rather than guessed —
 * reporting `false` would be an unverifiable claim, not a fact.
 *
 * v0.7: uses hap-core's `verifyMandate`, which checks `version` (refusing
 * anything other than "0.7" with `VERSION_UNSUPPORTED` — no verification
 * path for 0.5/0.6, decided by the owner), the Ed25519 signature (resolved
 * from the mandate's own `issuer`, restricted here to THIS Authority
 * Server's own DID — this endpoint verifies mandates it issued, not
 * arbitrary third-party ones), expiry, and `mandate_owners` shape, in one
 * call — a strictly stronger "valid" than the pre-v0.7 signature-only check.
 */
export async function POST(request: NextRequest) {
  try {
    const { blob, authorization_id: authorizationId } = await request.json();
    if (!blob) {
      return NextResponse.json({ error: 'Missing blob' }, { status: 400 });
    }

    // Decode first so a malformed blob reports MALFORMED_MANDATE rather than
    // whatever verifyMandate's own internal decode failure happens to say.
    const decoded = decodeMandateBlob(blob);

    const issuer = await getIssuerDid();
    const payload = await verifyMandate(blob, { trustedIssuers: [issuer] });

    let revoked: boolean | null = null;
    let revokedAt: number | undefined;
    if (typeof authorizationId === 'string' && isValidAuthorizationId(authorizationId)) {
      const revocation = await getAuthzRevocation(authorizationId);
      revoked = revocation !== null;
      revokedAt = revocation?.revokedAt;
    }

    // protocol.md -> Verification API for Third Parties, rule 1: the
    // response MUST carry the signature itself, not only the payload.
    return NextResponse.json({
      valid: true,
      payload,
      signature: decoded.signature,
      revoked,
      ...(revokedAt !== undefined ? { revoked_at: revokedAt } : {}),
    });
  } catch (error) {
    const code = error instanceof HapError ? error.code : undefined;
    return NextResponse.json({ valid: false, error: String(error), ...(code ? { code } : {}) });
  }
}
