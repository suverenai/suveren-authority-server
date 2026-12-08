import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { getGroup } from '@/lib/groups-store';
import {
  isValidAuthorizationId,
  getAuthorization,
  getAuthzRevocation,
  revokeAuthorization,
} from '@/lib/authz-store';

/**
 * Revoke an authorization by its per-ceremony id.
 *
 * Revocation is PERMANENT: there is no un-revoke, and a revoked id can never
 * be attested or renewed again (the attest route rejects it with
 * AUTHZ_REVOKED). "I want it back" = a new ceremony with a new id.
 *
 * Replaces the legacy fingerprint-keyed revoke route — revoking by content
 * fingerprint was ambiguous whenever two grants shared identical bounds.
 * An id names exactly one decision, so a revoke can never hit the wrong grant.
 */
export async function POST(
  request: NextRequest,
  { params }: { params: { id: string } },
) {
  await ensureInit();

  try {
    const auth = await requireAuth(request);

    if (!isValidAuthorizationId(params.id)) {
      return NextResponse.json(
        { error: 'Invalid authorization id: expected "authz_<uuid>" format' },
        { status: 400 },
      );
    }

    const record = await getAuthorization(params.id);
    if (!record) {
      return NextResponse.json({ error: 'Authorization not found' }, { status: 404 });
    }

    // Idempotence guard: report an existing revocation rather than pretending
    // to revoke twice (mirrors the legacy route's 409 contract).
    const existing = await getAuthzRevocation(params.id);
    if (existing) {
      return NextResponse.json({ error: 'Already revoked', revocation: existing }, { status: 409 });
    }

    // Only the creator or the group admin may revoke.
    let authorized = record.createdBy === auth.userId;
    if (!authorized && record.groupId) {
      const group = await getGroup(record.groupId);
      if (group && group.createdBy === auth.userId) {
        authorized = true;
      }
    }
    if (!authorized) {
      return forbiddenResponse('Only the authorization creator or group admin can revoke');
    }

    const body = await request.json().catch(() => ({}));
    const reason = typeof body.reason === 'string' ? body.reason : undefined;

    const revocation = await revokeAuthorization(params.id, auth.userId, reason);
    return NextResponse.json({ revocation }, { status: 201 });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    console.error('[SP] Authorization revoke error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
