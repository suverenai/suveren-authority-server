import { NextRequest, NextResponse } from 'next/server';
import { retiredRoute } from '@/lib/retired-route';

/** Retired with the v0.7 wire switch -- moved to GET /api/tickets/mine. No alias. */
export const dynamic = 'force-dynamic';

export async function GET(_request: NextRequest) {
  return retiredRoute('/api/tickets/mine');
}

export async function OPTIONS() {
  return new NextResponse(null, { status: 204 });
}
