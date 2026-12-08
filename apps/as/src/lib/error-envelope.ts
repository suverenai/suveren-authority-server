import { NextResponse } from 'next/server';

/**
 * Shared wire envelope for every AS refusal — protocol.md -> *Error Codes*:
 * "A code emitted by the AS on the wire MUST appear in the
 * `{ "approved": false, "errors": [{ "code": … }] }` envelope." That rule is
 * stated once, under *Ticket Issuance*, but it names "the AS" generally, not
 * "the AS refusing a ticket" — every /api/as/* route that refuses a mandate
 * or ticket request uses this same shape so a gateway can branch on
 * `errors[0].code` identically regardless of which endpoint answered.
 *
 * `code` is not narrowed to hap-core's `HapErrorCode` here on purpose: this
 * envelope is also used for AS-specific, non-canonical codes the spec's
 * Validation Rules describe but does not assign a code to (e.g.
 * `ttl_exceeds_max`, `cap_exceeded`) — protocol.md's own text permits this
 * ("Codes prefixed with `INTERNAL_` or implementation-specific names are not
 * part of the protocol surface"). Each call site documents which case it is.
 */
export interface StructuredError {
  code: string;
  message: string;
  field?: string;
  expected?: unknown;
  actual?: unknown;
  [extra: string]: unknown;
}

export function errorResponse(status: number, error: StructuredError): NextResponse {
  return NextResponse.json({ approved: false, errors: [error] }, { status });
}
