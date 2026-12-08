import { NextRequest, NextResponse } from 'next/server';
import { getPublicReceiptView } from '@/lib/public-receipt';
import { rateLimit, callerKey, PUBLIC_RECEIPT_LIMIT, PUBLIC_RECEIPT_WINDOW_SECONDS } from '@/lib/rate-limit';

/**
 * GET /api/as/public-ticket/:id — public, unauthenticated lookup of a single
 * ticket, returning a REDACTED projection with the signature re-verified
 * server-side (v0.7; moved from /api/as/public-receipt/:id, which now 308s
 * here -- see Group B in the Phase 1 report: existing public links must keep
 * working, so this is a redirect, not a 410). Backs the /t/:id verify page
 * and lets anyone holding a "Verified by Suveren" link confirm the action
 * was genuinely authorized.
 *
 * Only the safe fields in PublicReceiptView are ever returned — never userId,
 * cumulativeState, limits, executionContext, or the signature itself.
 *
 * Public and unauthenticated, so volume is throttled per caller. Ticket ids are
 * random UUIDs (122 bits), so they cannot be guessed; the limit stops bulk
 * lookups of leaked or collected ids. The /t/:id page applies the same limit.
 */
export async function GET(
  request: NextRequest,
  { params }: { params: { id: string } },
) {
  const { ok, retryAfter } = await rateLimit(
    `public-ticket:${callerKey(request)}`,
    PUBLIC_RECEIPT_LIMIT,
    PUBLIC_RECEIPT_WINDOW_SECONDS,
  );
  if (!ok) {
    return NextResponse.json(
      { error: 'Too many lookups. Try again shortly.' },
      { status: 429, headers: { 'Retry-After': String(retryAfter) } },
    );
  }

  const view = await getPublicReceiptView(params.id);
  if (!view) {
    return NextResponse.json({ error: 'Ticket not found' }, { status: 404 });
  }
  return NextResponse.json(view);
}
