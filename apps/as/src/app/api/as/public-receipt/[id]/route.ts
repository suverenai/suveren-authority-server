import { NextRequest, NextResponse } from 'next/server';
import { relativeRedirect } from '@/lib/relative-redirect';

/**
 * Permanent redirect (v0.7 wire switch, Group B): this path is printed in
 * sent emails, published pages, and held by external verifiers who have no
 * way to update a stored URL — unlike the internal API (Group A, 410, no
 * alias), an existing public link here MUST keep working. GET only.
 */
export async function GET(
  _request: NextRequest,
  { params }: { params: { id: string } },
) {
  return relativeRedirect(`/api/as/public-ticket/${encodeURIComponent(params.id)}`, 308);
}
