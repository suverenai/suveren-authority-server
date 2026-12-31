/**
 * GET /api/authorizations/[id] — fetch an authorization record summary.
 *
 * Used by the gateway MCP server to read aboveCap and approversFrozen
 * at action time so it can decide whether to route to above-cap approver flow.
 * Replaces the frame-keyed /api/as/frame/[hash] route.
 *
 * Returns a minimal safe subset (no E2EE intent fields — approver-only).
 * Auth: requireAuth.
 */

import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import { requireAuth, AuthError, authErrorOr401 } from '@/lib/auth';
import { isValidAuthorizationId, getAuthorization } from '@/lib/authz-store';
import { getGroupMember, memberStatus } from '@/lib/groups-store';
import { cumulativeUsageFor } from '@/lib/proposal-room';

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
    if (!record) {
      return NextResponse.json({ error: 'Authorization not found' }, { status: 404 });
    }

    // Team-wide consumption against this mandate's cumulative bounds (additive
    // field `cumulative_usage`, see lib/proposal-room.ts). Counts are the
    // GROUP's, so only an active member of the mandate's group is given them;
    // anyone else gets the summary exactly as before, without the field.
    const member = record.groupId ? await getGroupMember(record.groupId, auth.userId) : null;
    const activeMember = Boolean(member && memberStatus(member) !== 'disabled');
    // Neither the creator nor an active member of the mandate's group gets the same answer as an unknown id. Security review
    // A6-8: this used to hold for a phone session only, so any signed-in account read another tenant's mandate summary by id.
    if (record.createdBy !== auth.userId && !activeMember) {
      return NextResponse.json({ error: 'Authorization not found' }, { status: 404 });
    }
    const cumulativeUsage = activeMember
      ? await cumulativeUsageFor(record)
      : undefined;

    // Return only what the gateway needs for above-cap routing decisions.
    // Intentionally excludes intentCiphertext / encryptedKeys (approver-only).
    return NextResponse.json({
      authorization_id: record.authorizationId,
      bounds_hash: record.boundsHash,
      profile_id: record.profileId,
      above_cap: record.aboveCap ?? false,
      approvers_frozen: record.approversFrozen ?? [],
      created_by: record.createdBy,
      group_id: record.groupId,
      commitment_mode: record.commitmentMode ?? null,
      version: record.version,
      // Edit lineage — the id this grant superseded (provenance, may be null).
      replaces: record.replaces ?? null,
      ...(cumulativeUsage ? { cumulative_usage: cumulativeUsage } : {}),
    });
  } catch (error) {
    if (error instanceof AuthError) return authErrorOr401(error);
    console.error('[SP] Authorization fetch error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
