import { NextRequest, NextResponse } from 'next/server';
import { retiredRoute } from '@/lib/retired-route';

/**
 * Retired with the v0.7 wire switch -- mandate issuance moved to
 * POST /api/as/mandate (see its route for the full v0.7 logic). No alias:
 * any caller still posting here is speaking a pre-v0.7 wire version.
 */
export const dynamic = 'force-dynamic';

export async function POST(_request: NextRequest) {
  return retiredRoute('/api/as/mandate');
}

export async function OPTIONS() {
  return new NextResponse(null, { status: 204 });
}
