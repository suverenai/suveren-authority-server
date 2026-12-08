import { NextRequest, NextResponse } from 'next/server';
import { verifyTicketPayload } from '@/lib/keys';
import { ticketSignedSubset } from '@/lib/ticket-signed-subset';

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
 * A real ticket (ExecutionReceipt), across every schema version this AS has
 * ever written, always has: a string `id`, `profileId`, `action`, a numeric
 * `timestamp`, and a reference to the authority it executed under — either
 * `authorizationId` (current wire contract) or the retired `attestationHash`
 * (pre-authorization-identity tickets; see ticket/route.ts's "Retired
 * identifiers" comment — old STORED rows still carry it even though new
 * requests may no longer send it). No real ticket has ever carried a `typ`
 * discriminator field — that is exclusive to OTHER signed-but-not-a-ticket
 * objects this server produces, concretely the G2 challenge response
 * (`{ typ: "hap-as-challenge", ... }`). Rejecting on `typ`'s mere presence,
 * before even getting to field checks, is what stops a challenge response
 * — or anything else this key might sign in the future that adopts the same
 * convention — from being accepted here.
 */
function isTicketShaped(r: Record<string, unknown>): boolean {
  if ('typ' in r) return false;
  if (typeof r.id !== 'string' || r.id.length === 0) return false;
  if (typeof r.profileId !== 'string' || r.profileId.length === 0) return false;
  if (typeof r.action !== 'string' || r.action.length === 0) return false;
  if (typeof r.timestamp !== 'number') return false;
  const hasAuthorizationId = typeof r.authorizationId === 'string' && r.authorizationId.length > 0;
  const hasAttestationHash = typeof r.attestationHash === 'string' && r.attestationHash.length > 0;
  return hasAuthorizationId || hasAttestationHash;
}

/**
 * POST /api/as/verify-ticket — independently verify a signed mandate ticket
 * (v0.7; moved from POST /api/as/verify-receipt, which now answers 410 —
 * see lib/retired-route.ts).
 *
 * Tickets are Ed25519-signed by the AS over the ticket object minus its
 * `signature` field (see ticket/route.ts — for a v0.7 ticket this is the
 * exact wire TicketPayload shape, never the AS's own storage row). This
 * endpoint lets anyone holding a ticket confirm it was genuinely issued by
 * this AS and hasn't been altered, making the accountability record
 * verifiable after the fact.
 *
 * Restricted to ticket-shaped objects (`isTicketShaped`, above) — this
 * endpoint calls the same generic `verifyPayload` the G2 challenge endpoint
 * used to (before domain separation), and a signature-only check over an
 * arbitrary caller-supplied object says nothing about whether that object IS
 * a ticket. The shape check is defense in depth alongside the challenge
 * endpoint's domain-separated signing (`signChallenge`, lib/keys.ts): either
 * one closes this gap on its own.
 *
 * Body: { ticket: { ...ticketFields, signature } }
 * Returns: { valid: boolean } (200), or 400 on a malformed request.
 */
export async function POST(request: NextRequest) {
  try {
    const body = await request.json();
    const ticket = body?.ticket;

    if (!ticket || typeof ticket !== 'object' || Array.isArray(ticket)) {
      return NextResponse.json({ error: 'Missing or invalid field: ticket' }, { status: 400 });
    }

    const { signature, ...rest } = ticket as Record<string, unknown> & { signature?: unknown };
    if (typeof signature !== 'string' || signature.length === 0) {
      return NextResponse.json({ valid: false, error: 'Ticket has no signature' });
    }

    if (!isTicketShaped(rest)) {
      return NextResponse.json({ valid: false, error: 'Not a ticket' });
    }

    // v0.7 tickets are signed over the EXACT wire TicketPayload shape (see
    // api/as/ticket/route.ts) — a strict subset that excludes AS-internal
    // bookkeeping fields (`path`, `identity`) the full issuance response
    // (and therefore whatever a real holder has) still carries. Verifying
    // the whole object here would make every genuine v0.7 ticket fail.
    // Pre-v0.7 tickets (no `mandateId`) were signed over the whole object.
    const signed = ticketSignedSubset(rest);
    const valid = await verifyTicketPayload(signed, signature, !rest.mandateId);
    return NextResponse.json({ valid });
  } catch (error) {
    return NextResponse.json({ error: `Bad request: ${String(error)}` }, { status: 400 });
  }
}
