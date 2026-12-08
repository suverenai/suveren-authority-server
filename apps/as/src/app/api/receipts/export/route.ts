import { NextRequest, NextResponse } from 'next/server';
import { retiredRoute } from '@/lib/retired-route';

/** Retired with the v0.7 wire switch -- moved to GET /api/tickets/export. No alias. */
export const dynamic = 'force-dynamic';

export async function GET(_request: NextRequest) {
  return retiredRoute('/api/tickets/export');
}

export async function OPTIONS() {
  return new NextResponse(null, { status: 204 });
}
