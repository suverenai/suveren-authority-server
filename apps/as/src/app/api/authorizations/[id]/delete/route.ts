/**
 * POST /api/authorizations/[id]/delete — hard-delete a revoked authorization.
 *
 * Allowed only when:
 *   - the authorization is revoked (caller has explicitly killed it)
 *   - executionCount === 0 (no receipts depend on the intent chain)
 *
 * Live proposals (pending / committed) are auto-rejected on the way out so
 * they don't outlive the authorization they reference.
 *
 * The revocation entry is KEPT as a tombstone: deletion cleans up the row but
 * never re-opens the id for reuse (revocation is permanent by design).
 *
 * Auth: caller must be the authorization creator or the group admin.
 */

import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, forbiddenResponse, authErrorOr401 } from '@/lib/auth';
import {
  isValidAuthorizationId,
  getAuthorization,
  getAuthzRevocation,
  deleteAuthorization,
} from '@/lib/authz-store';
import { getGroup } from '@/lib/groups-store';
import { getAttestationReceipts } from '@/lib/receipts-store';
import { getProposalsByAuthorization, updateProposal } from '@/lib/proposal-store';

export async function POST(_request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    const auth = await requireAuth(_request);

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

    let authorized = record.createdBy === auth.userId;
    if (!authorized && record.groupId) {
      const group = await getGroup(record.groupId);
      if (group && group.createdBy === auth.userId) authorized = true;
    }
    if (!authorized) {
      return forbiddenResponse('Only the authorization creator or group admin can delete');
    }

    const revocation = await getAuthzRevocation(params.id);
    if (!revocation) {
      return NextResponse.json(
        { error: 'Only revoked authorizations can be deleted. Revoke it first.' },
        { status: 400 },
      );
    }

    const receipts = await getAttestationReceipts(params.id);
    if (receipts.length > 0) {
      return NextResponse.json(
        {
          error: 'Cannot delete: this authorization has executions. Receipts depend on the intent chain.',
          executionCount: receipts.length,
        },
        { status: 409 },
      );
    }

    const now = Math.floor(Date.now() / 1000);
    const proposals = await getProposalsByAuthorization(params.id);
    let rejectedCount = 0;
    for (const p of proposals) {
      if (p.status === 'pending' || p.status === 'committed') {
        p.status = 'rejected';
        p.approverRejectedBy = {
          userId: auth.userId,
          reason: 'Authority deleted',
          at: now,
        };
        await updateProposal(p);
        rejectedCount++;
      }
    }

    // Removes the record, domain sets, blobs, and index entries; the
    // revocation entry stays behind as the id's tombstone.
    await deleteAuthorization(params.id, auth.userId);

    return NextResponse.json(
      { ok: true, authorizationId: params.id, rejectedProposals: rejectedCount },
      { status: 200 },
    );
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    console.error('[SP] Delete authorization error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
