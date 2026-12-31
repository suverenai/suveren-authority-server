import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401, type AuthResult } from '@/lib/auth';
import { deviceKeysEnabled } from '@/lib/device-keys/flag';
import { accountHasChain } from '@/lib/device-keys/mandate-grants';
import { getGroup } from '@/lib/groups-store';
import {
  isValidAuthorizationId,
  getAuthorization,
  getAuthzRevocation,
  revokeAuthorization,
} from '@/lib/authz-store';

const DEVICE_SESSION_REQUIRED_MESSAGE =
  'To end this mandate, use your Suveren Gateway, or sign in here with your passkey.';

/**
 * May this caller revoke, as far as how it signed in goes? With device keys on and a device chain on the caller's
 * account: only a device session (a gateway signed in with its device key) or a dashboard session opened by passkey.
 * An API key, or a session it opened, is refused. Accounts without a chain, and the switch off: always true (unchanged).
 */
async function signedInStrongly(auth: AuthResult): Promise<boolean> {
  if (!deviceKeysEnabled()) return true;
  if (auth.authMode === 'device') return true;
  if (auth.authMode === 'session' && auth.sessionKind === 'browser' && auth.openedBy === 'passkey') return true;
  return !(await accountHasChain(auth.userId));
}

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
export async function POST(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(request);
    if (!(await signedInStrongly(auth))) {
      return forbiddenResponse(DEVICE_SESSION_REQUIRED_MESSAGE);
    }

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
