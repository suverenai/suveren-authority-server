import { NextRequest, NextResponse } from 'next/server';
import { PROTOCOL_VERSION } from '@humanagencyp/hap-core';
import { advertisedVersions, v08Only } from '@/lib/hap-version';
import { ensureInit } from '@/lib/init';
import { readClientIdentity, describeClient, minGatewayVersion } from '@/lib/client-compat';

/**
 * MUST be dynamic. This route touches Postgres (lib/db.ts) — without
 * this, `next build` prerenders it as a static response (see
 * api/as/pubkey/route.ts for the canonical example of the failure mode:
 * a build-time snapshot served forever instead of a live answer), and a
 * `next build` run with no reachable database (Docker image build, a
 * Vercel preview build) fails outright trying to connect.
 */
export const dynamic = 'force-dynamic';

/**
 * GET /api/as/compat — what this Authority Server expects of its clients.
 *
 * Unauthenticated and deliberately dull: it states requirements, never
 * anything about authorizations, tickets or users. A gateway can check it at
 * startup and warn its operator *before* an action is blocked mid-task, and a
 * third-party implementer can read it without an account.
 *
 * It also echoes back what the caller claimed to be, which makes "is my
 * version header actually arriving?" a one-request question rather than a
 * server-log excavation.
 *
 * v0.7: `protocolVersion`/`supportedVersions` now read from hap-core
 * directly (previously hardcoded `'0.6'`, which was wrong even before this
 * phase) — this file can no longer drift from what the AS actually issues
 * and verifies. `endpoints` names the hard-switch v0.7 paths; `/api/as/attest`
 * and `/api/as/receipt` answer 410.
 */
export async function GET(request: NextRequest) {
  await ensureInit();

  const client = readClientIdentity(request.headers);

  return NextResponse.json({
    // The protocol version this server implements. Compatibility lives here
    // and in hap-core — not in matching product version numbers, which cannot
    // express it (one live AS, many deployed gateways).
    protocolVersion: PROTOCOL_VERSION,
    // v0.8 wire: ["0.8", "0.7"] during the transition; ["0.8"] once the
    // switch (SUVEREN_HAP_V08_ONLY=1) is on — see lib/hap-version.ts.
    supportedVersions: advertisedVersions(),
    v08Only: v08Only(),

    ticket: {
      // Stated because it is the requirement most likely to break an older
      // or hand-written client, and the one that is invisible until it fires.
      actionTypeRequired: true,
      idempotencyKeyRequiredOnSynchronousPath: true,
      retiredFields: ['attestationHash', 'frame_hash', 'path'],
    },

    // null = no minimum enforced (the default). Set
    // SUVEREN_MIN_GATEWAY_VERSION to enforce one.
    minGatewayVersion: minGatewayVersion(),

    // v0.7 hard switch: the current paths. The pre-v0.7 names
    // (/api/as/attest, /api/as/receipt, /api/as/verify-receipt) answer 410.
    endpoints: {
      mandate: '/api/as/mandate',
      ticket: '/api/as/ticket',
      verifyMandate: '/api/as/verify',
      verifyTicket: '/api/as/verify-ticket',
    },

    you: {
      gatewayVersion: client.gatewayVersion,
      hapCoreVersion: client.hapCoreVersion,
      description: describeClient(client),
      identified: client.gatewayVersion !== null,
    },
  });
}

export async function OPTIONS() {
  return new NextResponse(null, { status: 204 });
}
