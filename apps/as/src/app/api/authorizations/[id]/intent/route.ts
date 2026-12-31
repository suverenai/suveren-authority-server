/**
 * GET /api/authorizations/[id]/intent
 *
 * Fetch the E2EE encrypted intent for an authorization, if the caller is
 * one of the frozen approvers. Replaces the frame-keyed intent route.
 *
 * Authorization model:
 *   - Caller must be authenticated.
 *   - The authorization record must have intentCiphertext (otherwise 404).
 *   - The caller's userId must appear in approversFrozen (otherwise 403).
 *
 * Response:
 *   {
 *     intentCiphertext: string,                   // base64
 *     encryptedKey: { ct: string; enc: string },  // caller's HPKE wrap
 *     approversFrozen: string[],                  // full frozen list
 *   }
 */

import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import { isValidAuthorizationId, getAuthorization } from '@/lib/authz-store';

export async function GET(request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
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

    // 404 if not found OR if no encrypted intent is stored.
    if (!record || !record.intentCiphertext) {
      return NextResponse.json({ error: 'Intent not found' }, { status: 404 });
    }

    // 403 if the caller is not in approversFrozen.
    if (!record.approversFrozen || !record.approversFrozen.includes(auth.userId)) {
      return forbiddenResponse('You are not an approver for this authority');
    }

    const encryptedKey = record.encryptedKeys?.[auth.userId];
    if (!encryptedKey) {
      // Should not happen if data was stored correctly, but guard defensively.
      return NextResponse.json(
        { error: 'No encrypted key found for your user ID' },
        { status: 404 },
      );
    }

    return NextResponse.json({
      intentCiphertext: record.intentCiphertext,
      encryptedKey,
      approversFrozen: record.approversFrozen,
    });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    console.error('[SP] intent GET error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
