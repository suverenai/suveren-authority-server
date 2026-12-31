import { NextRequest, NextResponse } from 'next/server';
import { retiredRoute } from '@/lib/retired-route';

/** Retired with the v0.7 wire switch -- moved to GET /api/groups/:id/mandates. No alias. */
export const dynamic = 'force-dynamic';

export async function GET(_request: NextRequest, props: { params: Promise<{ id: string }> }) {
  const params = await props.params;
  return retiredRoute(`/api/groups/${params.id}/mandates`);
}

export async function OPTIONS() {
  return new NextResponse(null, { status: 204 });
}
