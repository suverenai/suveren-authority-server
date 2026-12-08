import { NextRequest, NextResponse } from 'next/server';
import { relativeRedirect } from '@/lib/relative-redirect';

/**
 * Permanent redirect (v0.7 wire switch, Group B): this path can appear in a
 * verifier's own tooling or bookmarked lookups — unlike the internal API
 * (Group A, 410, no alias), an existing public link here MUST keep working.
 * GET only.
 */
export async function GET(
  _request: NextRequest,
  { params }: { params: Promise<{ hash: string }> },
) {
  const { hash } = await params;
  return relativeRedirect(`/api/as/tickets/by-content/${encodeURIComponent(hash)}`, 308);
}
