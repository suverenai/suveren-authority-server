import { NextRequest, NextResponse } from 'next/server';
import { retiredRoute } from '@/lib/retired-route';

/**
 * Retired with the v0.7 wire switch -- moved to POST /api/as/verify-ticket.
 * No alias.
 */
export const dynamic = 'force-dynamic';

export async function POST(_request: NextRequest) {
  return retiredRoute('/api/as/verify-ticket');
}

export async function OPTIONS() {
  return new NextResponse(null, { status: 204 });
}
