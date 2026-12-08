/**
 * v0.7 hard switch — shared body for every retired internal API route.
 *
 * Decided (CLAUDE.md / phase1-brief): `/api/as/receipt` -> `/api/as/ticket`
 * and friends are a hard switch, no alias. An old path answers 410 Gone
 * with a clear body naming the replacement — never a silent 404 (which
 * reads as "never existed") and never a 200 with degraded behaviour.
 *
 * Code: `VERSION_UNSUPPORTED` (canonical — protocol.md -> Error Codes:
 * "No protocol version is supported by both the requesting Gatekeeper and
 * the AS"). A gateway still speaking a retired path IS exactly this case —
 * it supports no version this AS still serves at that path — so this reuses
 * the real protocol code rather than an AS-invented one, and shares the
 * standard envelope (protocol.md -> Error Codes: "A code emitted by the AS
 * on the wire MUST appear in the `{ approved:false, errors:[{ code }] }`
 * envelope") so a gateway branches on `errors[0].code` identically whether
 * the refusal came from here or from a live mandate/ticket route.
 */
import { NextResponse } from 'next/server';
import { errorResponse } from './error-envelope';

export function retiredRoute(newPath: string): NextResponse {
  return errorResponse(410, {
    code: 'VERSION_UNSUPPORTED',
    message: 'This gateway is too old for this Authority Server — update the gateway.',
    replacement: newPath,
  });
}
