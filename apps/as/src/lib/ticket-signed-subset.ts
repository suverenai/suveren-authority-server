/**
 * The exact subset of a stored/returned ticket object that is covered by
 * its Ed25519 signature (api/as/ticket/route.ts's `ticketPayload`) -- a
 * strict subset of both the storage row (which also carries AS-internal
 * `path`/`identity`) and the full issuance response a real holder keeps.
 *
 * Centralized here because every place that re-verifies a ticket's
 * signature (lib/public-receipt.ts, api/as/verify-ticket/route.ts, and the
 * test suite) must reconstruct BYTE-IDENTICAL input or verification fails
 * for every genuine v0.7 ticket -- this duplicated three times independently
 * is exactly how the idempotencyKey field went missing from one of them
 * during the v0.7 rewrite (see Phase 1 report).
 *
 * Pre-v0.7 tickets (no `mandateId`) were signed over the WHOLE object minus
 * `signature` -- returns the input unchanged (minus nothing extra to strip)
 * for that case, matching the original behaviour.
 */
export function ticketSignedSubset(ticket: Record<string, unknown>): Record<string, unknown> {
  if (!ticket.mandateId) return ticket;
  return {
    id: ticket.id,
    mandateId: ticket.mandateId,
    groupId: ticket.groupId,
    userId: ticket.userId,
    boundsHash: ticket.boundsHash,
    // Authorization Identity extension (not part of the spec's field list,
    // same footing as idempotencyKey below) -- signed since
    // ticket-holder-verification.test.ts (every genuine ticket's
    // authorizationId used to be present on the response WITHOUT being
    // part of the signed bytes, which is a no-op for this server's own
    // verify-ticket route -- it already stripped it here -- but broke
    // every OTHER holder, who has no reason to know to strip it).
    authorizationId: ticket.authorizationId,
    profileId: ticket.profileId,
    action: ticket.action,
    actionType: ticket.actionType,
    executionContext: ticket.executionContext,
    cumulativeState: ticket.cumulativeState,
    limits: ticket.limits,
    version: ticket.version,
    issuer: ticket.issuer,
    timestamp: ticket.timestamp,
    ...(ticket.contentHash !== undefined ? { contentHash: ticket.contentHash, contentBinding: ticket.contentBinding } : {}),
    ...(ticket.proposalId !== undefined ? { proposalId: ticket.proposalId } : {}),
    // v0.8 Ticket Payload rule 5 — the proposal's content fingerprint.
    ...(ticket.proposalContentHash !== undefined ? { proposalContentHash: ticket.proposalContentHash } : {}),
    // G4 extension (not part of the spec's field list) -- see
    // api/as/ticket/route.ts's ticketPayload for why this is signed.
    ...(ticket.idempotencyKey !== undefined ? { idempotencyKey: ticket.idempotencyKey } : {}),
  };
}
