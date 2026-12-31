import { NextRequest, NextResponse } from 'next/server';
import { ensureInit } from '@/lib/init';
import {
  isValidAuthorizationId,
  getAuthorization,
  getAuthzAttestations,
  getAttestedDomains,
  getAuthzRevocation,
} from '@/lib/authz-store';
import { computeAttestationStatus } from '@/lib/auth-status';

/**
 * GET /api/authorizations/[id]/status — the authorization's computed status
 * (active / pending / expired / revoked) plus the revocation entry when
 * revoked. Replaces the frame-keyed status route.
 */
export async function GET(_request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  await ensureInit();

  try {
    if (!isValidAuthorizationId(params.id)) {
      return NextResponse.json(
        { error: 'Invalid authorization id: expected "authz_<uuid>" format' },
        { status: 400 },
      );
    }

    const revocation = await getAuthzRevocation(params.id);
    if (revocation) {
      return NextResponse.json({ status: 'revoked', revocation });
    }

    const record = await getAuthorization(params.id);
    if (!record) {
      return NextResponse.json({ error: 'Authorization not found' }, { status: 404 });
    }

    const [attestations, attestedDomains] = await Promise.all([
      getAuthzAttestations(params.id),
      getAttestedDomains(params.id),
    ]);
    const isComplete = record.requiredDomains.every(d => attestedDomains.includes(d));
    const status = computeAttestationStatus(
      { revoked: false, attestations, isComplete },
      Math.floor(Date.now() / 1000),
    );

    return NextResponse.json({ status });
  } catch (error) {
    console.error('[SP] Authorization status error:', error);
    return NextResponse.json({ error: 'Internal server error' }, { status: 500 });
  }
}
