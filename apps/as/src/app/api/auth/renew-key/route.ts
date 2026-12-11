import { NextResponse } from 'next/server';
import { isOneCompany } from '@/lib/config';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

// Key rotation is an enterprise feature. On self-serve plans, rotating would
// brick the gateway's local state: vault credentials, gate content, and the
// execution log are encrypted with a key derived from the API key. The managed
// re-encryption flow that solves this is gated to enterprise. The UI no longer
// exposes a renew button; this route stays wired up so direct callers (curl,
// older UI builds) get a clear error instead of silently corrupting data.
export function POST() {
  return NextResponse.json(
    {
      error:
        isOneCompany
          ? 'Key rotation is not available here. Contact your administrator if you have lost your key.'
          : 'Key rotation is an enterprise feature. Contact service@suveren.ai if you have lost your key.',
    },
    { status: 410 },
  );
}
